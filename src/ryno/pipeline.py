"""Ryno pipeline orchestrator — Stages 0–4."""

from __future__ import annotations

import logging
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path

import yaml


# ── Clean YAML serializer ──
# PyYAML's default dumper produces ugly block scalars (|-) for strings.
# Use SafeDumper with a custom string representer that prefers plain/quoted style.
class _CleanDumper(yaml.SafeDumper):
    pass


def _str_representer(dumper: yaml.SafeDumper, data: str) -> yaml.ScalarNode:
    """Force plain scalar for safe strings, double-quoted otherwise."""
    if "\n" in data:
        return dumper.represent_scalar("tag:yaml.org,2002:str", data, style="|")
    return dumper.represent_scalar("tag:yaml.org,2002:str", data)


_CleanDumper.add_representer(str, _str_representer)

from ryno.agents.analyst import AnalystAgent
from ryno.agents.build_setup import BuildSetupAgent
from ryno.agents.cve_fetcher import CVEFetcherAgent
from ryno.agents.dashboard import DashboardAgent
from ryno.agents.reproducer import ReproducerAgent
from ryno.agents.threat_model import ThreatModelAgent
from ryno.config import RynoConfig, load_config
from kiss.core.models.model_info import get_available_models

logger = logging.getLogger(__name__)


def run_stage0(config: RynoConfig) -> None:
    """Stage 0: ThreatModelAgent (0a) and BuildSetupAgent (0b) in parallel."""
    workspace = config.workspace
    workspace.mkdir(parents=True, exist_ok=True)

    threat_model_path = workspace / "THREAT-MODEL.md"
    build_setup_path = workspace / "build" / "BUILD-SETUP.md"

    skip_threat = config.pipeline.resume and threat_model_path.exists()
    skip_build = config.pipeline.resume and build_setup_path.exists()

    if skip_threat:
        print("  [Stage 0a] THREAT-MODEL.md exists, skipping (resume=true)")
    if skip_build:
        print("  [Stage 0b] BUILD-SETUP.md exists, skipping (resume=true)")

    if skip_threat and skip_build:
        return

    # ── Launch agents in parallel ──
    futures = {}
    with ThreadPoolExecutor(max_workers=2) as pool:
        if not skip_threat:
            print("  [Stage 0a] Running ThreatModelAgent...")
            threat_agent = ThreatModelAgent("ThreatModel", config)
            futures[pool.submit(threat_agent.run_task)] = "0a"

        if not skip_build:
            print("  [Stage 0b] Running BuildSetupAgent...")
            build_agent = BuildSetupAgent("BuildSetup", config)
            futures[pool.submit(build_agent.run_task)] = "0b"

        for future in as_completed(futures):
            stage_tag = futures[future]
            try:
                future.result()
                if stage_tag == "0a":
                    print(f"  [Stage 0a] Done. Output: {threat_model_path}")
                else:
                    print(f"  [Stage 0b] Done. Output: {build_setup_path}")
            except Exception:
                logger.exception("Stage %s failed", stage_tag)
                raise


def run_stage1(config: RynoConfig) -> None:
    """Stage 1: CVEFetcherAgent.

    Always runs — the agent reads any existing cve-records.yaml,
    fetches new CVEs, and merges (append-only, dedup by CVE ID).
    """
    workspace = config.workspace
    cve_records_path = workspace / "cve-records.yaml"

    if cve_records_path.exists():
        print("  [Stage 1] cve-records.yaml exists — will merge new CVEs")
    else:
        print("  [Stage 1] No existing records — fresh fetch")

    print("  [Stage 1] Running CVEFetcherAgent...")
    agent = CVEFetcherAgent("CVEFetcher", config)
    agent.run_task()
    print(f"  [Stage 1] Done. Output: {cve_records_path}")


def run_stage2(config: RynoConfig) -> None:
    """Stage 2: AnalystAgent — one per unanalyzed CVE, parallel.

    For each CVE record in cve-records.yaml:
    - If ``analyzed_at`` is already set → skip (already processed).
    - If ``fix_commit`` is missing → skip (analyst needs the diff).
    - Otherwise: stamp ``analyzed_at`` on ALL eligible records and
      persist once before dispatching any agent. This ensures a crash
      mid-parallel-run won't re-dispatch in-flight CVEs on the next run.
      To force re-analysis, clear the field manually.

    Concurrency is bounded by ``config.pipeline.max_parallel``.
    """
    workspace = config.workspace
    cve_records_path = workspace / "cve-records.yaml"

    if not cve_records_path.exists():
        print("  [Stage 2] No cve-records.yaml found — skipping")
        return

    with open(cve_records_path) as f:
        data = yaml.safe_load(f)

    if not data or "records" not in data:
        print("  [Stage 2] No CVE records found — skipping")
        return

    records = data["records"]
    skipped_analyzed = sum(1 for r in records if r.get("analyzed_at"))
    skipped_no_fix = sum(
        1 for r in records if not r.get("analyzed_at") and not r.get("fix_commit")
    )
    eligible = [
        r for r in records if not r.get("analyzed_at") and r.get("fix_commit")
    ]

    if not eligible:
        print(f"  [Stage 2] Nothing to analyze — "
              f"previously analyzed: {skipped_analyzed}, no fix commit: {skipped_no_fix}")
        return

    # Stamp ALL eligible records before dispatching any agent so that a crash
    # mid-parallel-run still prevents re-dispatch on the next invocation.
    now = datetime.now(timezone.utc).isoformat()
    for record in eligible:
        record["analyzed_at"] = now
    with open(cve_records_path, "w") as f:
        yaml.dump(data, f, Dumper=_CleanDumper, default_flow_style=False, sort_keys=False)

    print(f"  [Stage 2] Dispatching {len(eligible)} analysts "
          f"(max_parallel={config.pipeline.max_parallel})...")
          
    # FIX(juyoung): stamp analyzed_at only on success to allow retry on failure
    import threading
    _records_lock = threading.Lock()

    def _run_analyst(record: dict) -> str:
        cve_id = record.get("cve_id", "unknown")
        AnalystAgent(f"Analyst-{cve_id}", config).run_task(cve_record=record)
        # Stamp only on success
        with _records_lock:
            with open(cve_records_path) as f:
                current = yaml.safe_load(f)
            for r in current["records"]:
                if r.get("cve_id") == cve_id:
                    r["analyzed_at"] = datetime.now(timezone.utc).isoformat()
                    break
            with open(cve_records_path, "w") as f:
                yaml.dump(current, f, Dumper=_CleanDumper, default_flow_style=False, sort_keys=False)
        return cve_id

    analyzed = 0
    with ThreadPoolExecutor(max_workers=config.pipeline.max_parallel) as pool:
        futures = {pool.submit(_run_analyst, r): r.get("cve_id", "unknown") for r in eligible}
        for future in as_completed(futures):
            cve_id = futures[future]
            try:
                future.result()
                analyzed += 1
                print(f"  [Stage 2] Done with {cve_id} ({analyzed}/{len(eligible)})")
            except Exception:
                logger.exception("[Stage 2] %s failed", cve_id)
                raise

    print(f"  [Stage 2] Complete — "
          f"analyzed: {analyzed}, "
          f"previously analyzed: {skipped_analyzed}, "
          f"no fix commit: {skipped_no_fix}")


def run_stage3(config: RynoConfig) -> None:
    """Stage 3: DashboardAgent — intermediate aggregation of analyst findings."""
    workspace = config.workspace
    dashboard_path = workspace / "DASHBOARD.md"

    if config.pipeline.resume and dashboard_path.exists():
        print("  [Stage 3] DASHBOARD.md exists, skipping (resume=true)")
        return

    print("  [Stage 3] Running DashboardAgent (intermediate)...")
    DashboardAgent("Dashboard-intermediate", config).run_task(stage="intermediate")
    print(f"  [Stage 3] Done. Output: {dashboard_path}")


# ── Stage 4 helpers ────────────────────────────────────────────────────────────

def _make_slug(file_line: str) -> str:
    """Derive a short filesystem-safe slug from a File:Line cell."""
    # Strip markdown backticks, take just the filename (drop directory path)
    clean = file_line.strip("`").strip()
    filename = clean.split("/")[-1] if "/" in clean else clean
    return re.sub(r"[^a-zA-Z0-9]+", "-", filename).strip("-")[:60]


def _parse_dashboard_findings(dashboard_path: Path) -> list[dict]:
    """Parse the All Findings table from DASHBOARD.md.

    Returns a list of dicts keyed by lowercased column headers, filtered to
    rows that have an actual numeric index (skips header and separator rows).
    Column names are normalised: spaces → underscores, parens/slashes dropped.
    """
    text = dashboard_path.read_text()
    findings: list[dict] = []
    cols: list[str] | None = None
    in_findings = False

    for line in text.splitlines():
        stripped = line.strip()

        # Locate the All Findings section so we parse the right table
        if "## 2. All Findings" in stripped or "## All Findings" in stripped:
            in_findings = True
            continue

        # Stop at the next top-level section
        if in_findings and stripped.startswith("## ") and "Findings" not in stripped:
            break

        if not in_findings or not stripped.startswith("|"):
            continue

        # Replace || inside cell content before splitting so it doesn't
        # create phantom empty cells that shift column alignment.
        safe = stripped.replace("||", "\x00")
        cells = [c.strip().replace("\x00", "||") for c in safe.split("|")[1:-1]]

        if cols is None:
            # Header row — normalise column names to safe keys
            cols = [
                re.sub(r"[^a-z0-9]+", "_", c.lower()).strip("_")
                for c in cells
            ]
            continue

        # Skip separator rows (e.g. |---|---|...)
        if all(re.fullmatch(r"-+", c) for c in cells if c):
            continue

        # Data rows start with a numeric index
        if cells and cells[0].isdigit():
            findings.append(dict(zip(cols, cells)))

    return findings


def _priority_level(cell: str) -> str:
    """Extract the priority keyword from a dashboard Priority cell."""
    for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        if level in cell.upper():
            return level
    return "UNKNOWN"


def _create_candidates(workspace: Path, findings: list[dict]) -> list[dict]:
    """Create candidates/{slug}/ directories and READMEs; return candidate list."""
    candidates_dir = workspace / "candidates"
    candidates_dir.mkdir(exist_ok=True)
    candidates: list[dict] = []
    seen_slugs: set[str] = set()

    # Detect which column name holds the file:line reference
    sample = findings[0] if findings else {}
    file_col = next((k for k in sample if "file" in k and "line" in k), None) or \
               next((k for k in sample if "file" in k), "file_line")
    cve_col  = next((k for k in sample if "cve" in k or "source" in k), "source_cve_s_")
    prio_col = next((k for k in sample if "priority" in k), "priority")

    # FIX(juyoung): Python-level deduplication by file:line in case DashboardAgent produces duplicates
    seen_file_lines: set[str] = set()
    deduped_findings: list[dict] = []
    for finding in findings:
        file_line = finding.get(file_col, "unknown")
        if file_line not in seen_file_lines:
            seen_file_lines.add(file_line)
            deduped_findings.append(finding)
    findings = deduped_findings
    
    for finding in findings:
        file_line = finding.get(file_col, "unknown")
        slug = _make_slug(file_line)

        # Guard against duplicate slugs from two findings in the same file
        if slug in seen_slugs:
            base = slug[:55]
            slug = f"{base}-{len(seen_slugs)}"
        seen_slugs.add(slug)

        cand_dir = candidates_dir / slug
        cand_dir.mkdir(exist_ok=True)
        (cand_dir / "poc").mkdir(exist_ok=True)
        (cand_dir / "results").mkdir(exist_ok=True)
        (cand_dir / "patch").mkdir(exist_ok=True)

        readme_path = cand_dir / "README.md"
        if not readme_path.exists():
            source_cves = finding.get(cve_col, "unknown")
            first_cve   = source_cves.split(",")[0].strip().strip("`").strip("*")
            report_path = workspace / "reports" / f"{first_cve}-ANALYSIS.md"

            # Collect remaining fields for the README
            other = {k: v for k, v in finding.items()
                     if k not in (file_col, cve_col, prio_col, "#")}
            other_lines = "\n".join(
                f"- **{k.replace('_', ' ').title()}**: {v}"
                for k, v in other.items() if v
            )

            readme_path.write_text(
                f"# Candidate: {slug}\n\n"
                f"## Finding\n"
                f"- **Source CVE(s)**: {source_cves}\n"
                f"- **File:Line**: `{file_line.strip('`')}`\n"
                f"- **Priority**: {_priority_level(finding.get(prio_col, ''))}\n"
                f"{other_lines}\n\n"
                f"## Reference Materials\n"
                f"- Full analyst report: {report_path}\n"
                f"- Build setup: {workspace}/build/BUILD-SETUP.md\n"
                f"- Threat model: {workspace}/THREAT-MODEL.md\n"
            )

        candidates.append({"slug": slug, "source_cves": finding.get(cve_col, "")})

    return candidates


def _dispatch_parallel(
    agent_class: type,
    candidates: list[dict],
    config: RynoConfig,
    stage_tag: str,
    use_worktree: bool = False,
) -> None:
    """Dispatch one agent per candidate in parallel, with optional worktree isolation."""
    workspace  = config.workspace
    repo       = config.project.repo
    max_workers = min(len(candidates), config.pipeline.max_parallel)
    worktrees: dict[str, Path] = {}

    if use_worktree:
        wt_root = workspace / "worktrees"
        wt_root.mkdir(exist_ok=True)
        for cand in candidates:
            slug   = cand["slug"]
            wt_path = wt_root / slug
            if not wt_path.exists():
                subprocess.run(
                    ["git", "worktree", "add", str(wt_path), "HEAD"],
                    cwd=repo, check=True,
                )
            worktrees[slug] = wt_path

    def _run_one(cand: dict) -> str:
        slug = cand["slug"]
        agent = agent_class(f"{stage_tag}-{slug}", config)
        kwargs: dict = {"slug": slug}
        if use_worktree:
            kwargs["worktree"] = str(worktrees[slug])
        agent.run_task(**kwargs)
        return slug

    completed = 0
    try:
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            futures = {pool.submit(_run_one, c): c["slug"] for c in candidates}
            for future in as_completed(futures):
                slug = futures[future]
                try:
                    future.result()
                    completed += 1
                    print(f"  [{stage_tag}] Done: {slug} ({completed}/{len(candidates)})")
                except Exception:
                    logger.exception("[%s] %s failed", stage_tag, slug)
                    raise
    finally:
        if use_worktree:
            for slug, wt_path in worktrees.items():
                subprocess.run(
                    ["git", "worktree", "remove", "--force", str(wt_path)],
                    cwd=repo, check=False,
                )


def run_stage4(config: RynoConfig) -> None:
    """Stage 4: ReproducerAgent — one per HIGH/CRITICAL finding, parallel.

    Reads DASHBOARD.md, extracts findings with Priority HIGH or CRITICAL,
    creates candidates/{slug}/ directories with READMEs, then dispatches
    one ReproducerAgent per candidate in a private git worktree. Candidates
    that already have a verdict.txt are skipped when resume=true.
    """
    workspace      = config.workspace
    dashboard_path = workspace / "DASHBOARD.md"

    if not dashboard_path.exists():
        print("  [Stage 4] No DASHBOARD.md found — skipping")
        return

    all_findings = _parse_dashboard_findings(dashboard_path)
    prio_col = next(
        (k for k in (all_findings[0] if all_findings else {}) if "priority" in k),
        "priority",
    )
    eligible = [
        f for f in all_findings
        if _priority_level(f.get(prio_col, "")) in ("CRITICAL", "HIGH")
    ]

    if not eligible:
        print("  [Stage 4] No HIGH/CRITICAL findings in dashboard — skipping")
        return

    candidates = _create_candidates(workspace, eligible)

    if config.pipeline.resume:
        pending = [
            c for c in candidates
            if not (workspace / "candidates" / c["slug"] / "results" / "verdict.txt").exists()
        ]
        skipped = len(candidates) - len(pending)
        if skipped:
            print(f"  [Stage 4] {skipped} candidate(s) already have verdicts — skipping")
    else:
        pending = candidates

    if not pending:
        print("  [Stage 4] All candidates already processed — skipping (resume=true)")
        return

    print(f"  [Stage 4] Dispatching {len(pending)} reproducer(s) "
          f"(max_parallel={config.pipeline.max_parallel})...")
    _dispatch_parallel(ReproducerAgent, pending, config, "Stage 4", use_worktree=True)


def main(config_path: str, from_stage: int = 0) -> None:
    """Run stages 0–4 of the Ryno pipeline.

    Args:
        config_path: Path to ryno.yaml.
        from_stage: Skip all stages before this number. Useful for re-running
            a specific stage without repeating earlier work.
    """
    config = load_config(config_path)
    # FIX(juyoung) - validate config.project.repo exists and config.pipeline.model is valid, else fail fast
    if not config.project.repo:
        print("Error: project.repo is not set in ryno.yaml")
        sys.exit(1)
    if not Path(config.project.repo).exists():
        print(f"Error: Repository path '{config.project.repo}' does not exist")
        sys.exit(1)
    if config.pipeline.model not in get_available_models():
        print(f"Error: Model '{config.pipeline.model}' is not available")
        sys.exit(1)
        
    workspace = config.workspace
    workspace.mkdir(parents=True, exist_ok=True)

    display_name = config.project.name or Path(config.project.repo).name
    print("═══ Ryno Pipeline ═══")
    print(f"  Target: {display_name} ({config.project.repo})")
    print(f"  Workspace: {workspace}")
    print(f"  Model: {config.pipeline.model}")
    print(f"  Max parallel: {config.pipeline.max_parallel}")
    if from_stage:
        print(f"  Starting from: stage {from_stage}")
    print()

    if from_stage <= 0:
        print("── Stage 0: Threat Modeling ──")
        run_stage0(config)
        print()

    if from_stage <= 1:
        print("── Stage 1: CVE Fetching ──")
        run_stage1(config)
        print()

    if from_stage <= 2:
        print("── Stage 2: CVE Analysis ──")
        run_stage2(config)
        print()

    if from_stage <= 3:
        print("── Stage 3: Dashboard ──")
        run_stage3(config)
        print()

    if from_stage <= 4:
        print("── Stage 4: Reproduction ──")
        run_stage4(config)
        print()

    # ── Summary ──
    _print_summary(config)

# FIX(juyoung): replace misleading Stage 0+1 summary with full pipeline summary
def _print_summary(config: RynoConfig) -> None:
    """Print end-of-pipeline summary covering all stages."""
    workspace = config.workspace

    print("═══ Ryno Pipeline Complete ═══")

    # Stage 0
    threat_model = workspace / "THREAT-MODEL.md"
    build_setup = workspace / "build" / "BUILD-SETUP.md"
    print(f"  Stage 0a — Threat Model: {'✓' if threat_model.exists() else '✗'}")
    print(f"  Stage 0b — Build Setup:  {'✓' if build_setup.exists() else '✗'}")

    # Stage 1
    cve_records_path = workspace / "cve-records.yaml"
    if cve_records_path.exists():
        with open(cve_records_path) as f:
            data = yaml.safe_load(f)
        if data and "records" in data:
            records = data["records"]
            meta = data.get("metadata", {})
            with_fix = sum(1 for r in records if r.get("fix_commit"))
            print(f"  Stage 1  — CVEs fetched: {len(records)} "
                  f"({meta.get('new_in_this_run', '?')} new, "
                  f"{with_fix} with fix commits)")
        else:
            print("  Stage 1  — No CVE records found")
    else:
        print("  Stage 1  — cve-records.yaml not found")

    # Stage 2
    reports_dir = workspace / "reports"
    if reports_dir.exists():
        reports = list(reports_dir.glob("*-ANALYSIS.md"))
        skipped = sum(1 for r in reports if "## Status: SKIPPED" in r.read_text())
        analyzed = len(reports) - skipped
        print(f"  Stage 2  — Reports: {analyzed} analyzed, {skipped} skipped")
    else:
        print("  Stage 2  — No reports found")

    # Stage 3
    dashboard = workspace / "DASHBOARD.md"
    print(f"  Stage 3  — Dashboard: {'✓' if dashboard.exists() else '✗'}")

    # Stage 4
    candidates_dir = workspace / "candidates"
    if candidates_dir.exists():
        candidates = [d for d in candidates_dir.iterdir() if d.is_dir()]
        triggered = sum(1 for c in candidates if (c / "results" / "verdict.txt").exists()
                       and (c / "results" / "verdict.txt").read_text().strip() == "TRIGGERED")
        clean = sum(1 for c in candidates if (c / "results" / "verdict.txt").exists()
                   and (c / "results" / "verdict.txt").read_text().strip() == "CLEAN")
        pending = sum(1 for c in candidates if not (c / "results" / "verdict.txt").exists())
        print(f"  Stage 4  — Candidates: {len(candidates)} total, "
              f"{triggered} TRIGGERED, {clean} CLEAN, {pending} pending")
    else:
        print("  Stage 4  — No candidates found")

    print(f"\n  Results in: {workspace}")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python -m ryno.pipeline <path-to-ryno.yaml>")
        sys.exit(1)
    main(sys.argv[1])
