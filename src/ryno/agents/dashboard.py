"""DashboardAgent — Stage 3 (intermediate) and Stage 7 (final) aggregation."""

from __future__ import annotations

from ryno.agents.base import RynoAgent
from ryno.config import RynoConfig

# FIX(juyoung): instruct DashboardAgent to recognize structured skip notes. 
_INTERMEDIATE_PROMPT = """\
You are a technical writer and security analyst. Aggregate all analyst
findings into a single intermediate dashboard for {project_name}.

## Inputs

1. Read every file matching {workspace}/reports/*-ANALYSIS.md.
   If no reports exist, write a minimal DASHBOARD.md that says no analyses
   have been run yet, and finish immediately.
2. Read {workspace}/THREAT-MODEL.md for the severity taxonomy and project
   context.

## What to produce

Write {workspace}/DASHBOARD.md with the following sections:

### 1. Header
- Project name and repository path
- Date (today's date)
- Git tree hash: run `git -C {project_root} rev-parse --short HEAD`
- Total CVEs analyzed (= number of report files read)
- Total distinct findings (after deduplication — see below)

### 2. Reference CVEs Analyzed
One row per analysis report:

| # | CVE ID | Type | Component | Findings |
|---|--------|------|-----------|----------|

- **Type**: the vulnerability class from the report (e.g. "Integer overflow",
  "NULL dereference", "Use-after-free")
- **Component**: affected subsystem or module
- **Findings**: number of similar findings the analyst identified (not counting
  the reference CVE itself)

### 3. All Findings

Split into **two subtables** separated by a heading — this acts as a visual
delimiter between actionable candidates and informational findings:

#### 3a. Candidates (CRITICAL / HIGH priority)

| # | Source CVE(s) | Component | File:Line | Issue | Impact | Exploitability | Capabilities | Priority | Reproduced | Reported | CVE Assigned |
|---|--------------|-----------|-----------|-------|--------|----------------|--------------|----------|-----------|---------|--------------|

#### 3b. Other Findings (MEDIUM / LOW priority)

| # | Source CVE(s) | Component | File:Line | Issue | Impact | Exploitability | Capabilities | Priority | Reproduced | Reported | CVE Assigned |
|---|--------------|-----------|-----------|-------|--------|----------------|--------------|----------|-----------|---------|--------------|

**Column definitions**:
- **Deduplicate**: if two analyst reports flagged the same file and line(s),
  merge into one row and list all source CVEs separated by commas.
- **Issue**: one-sentence description of what is wrong at that location.
- **Impact**: what the attacker gains — e.g. "RCE as root", "kernel LPE",
  "heap info leak", "DoS via NULL deref". Use the threat model's attacker
  scenarios as context.
- **Exploitability**: realistic barriers — e.g. "requires heap grooming",
  "race window ~1ms", "needs specific kernel config". Write "straightforward"
  if no significant barriers exist.
- **Capabilities**: what the attacker must already have — e.g.
  "none (remote, unauthenticated)", "local unprivileged user",
  "requires CAP_NET_ADMIN", "assumes prior compromise of renderer process".
- **Priority**: CRITICAL / HIGH / MEDIUM / LOW with a brief justification in
  parentheses.
- **Reproduced**: check {workspace}/candidates/ for a directory whose README
  references this File:Line, then read its results/verdict.txt. Values:
  TRIGGERED | CLEAN | INCONCLUSIVE | TIMEOUT | — (not yet run).
- **Reported**: read {workspace}/candidates/<slug>/results/reported.txt if it
  exists. Values: YES (+ date or ticket if present) | NO | — (not applicable).
- **CVE Assigned**: read {workspace}/candidates/<slug>/results/cve-assigned.txt
  if it exists. Values: CVE-YYYY-NNNNN | PENDING | — (not applicable).

**Within each subtable**: sort by Priority (CRITICAL first), then by
Exploitability difficulty ascending (easiest to exploit first).

### 4. Statistics

| Metric | Count |
|--------|------:|
| CVEs analyzed | N |
| CRITICAL findings | N |
| HIGH findings | N |
| MEDIUM findings | N |
| LOW findings | N |
| **Total distinct findings** | **N** |

Double-check every count before writing it.

## Rules
- Only report findings that are explicitly listed in a report under a
  "Similar Potential Vulnerabilities Found" (or equivalent) section. Do not
  infer or invent findings.
- A finding's identity key is its file path + line number(s). Use this key
  for deduplication — not the description text, which may differ across reports
  that independently found the same location.
- If a report contains a "## Status: SKIPPED" section, skip it and add a 
  footnote at the bottom of DASHBOARD.md listing the CVE ID and reason.
- Do not modify any existing files; only write {workspace}/DASHBOARD.md.
"""

_FINAL_PROMPT = """\
You are a technical writer and security analyst. Produce the final dashboard
and anti-pattern catalog for {project_name}.

## Inputs

Read all of:
1. {workspace}/reports/*-ANALYSIS.md — analyst findings
2. {workspace}/candidates/*/results/verdict.txt — reproduction verdicts
   (TRIGGERED / CLEAN / TIMEOUT / ERROR)
3. {workspace}/candidates/*/patch/ — patch results
4. {workspace}/FACT-CHECK.md — fact-check verdicts
5. {workspace}/THREAT-MODEL.md — severity taxonomy and project context

## What to produce

### File 1: {workspace}/SUMMARY.md

Same structure as the intermediate DASHBOARD.md, but with three additional
columns in the All Findings table:

Split into two subtables — CRITICAL/HIGH candidates above, MEDIUM/LOW below:

#### 3a. Candidates (CRITICAL / HIGH priority)

| # | Source CVE(s) | Component | File:Line | Issue | Impact | Exploitability | Capabilities | Priority | Reproduced | Reported | CVE Assigned | PoC | Patch | Fact-Check |
|---|--------------|-----------|-----------|-------|--------|----------------|--------------|----------|-----------|---------|--------------|-----|-------|------------|

#### 3b. Other Findings (MEDIUM / LOW priority)

| # | Source CVE(s) | Component | File:Line | Issue | Impact | Exploitability | Capabilities | Priority | Reproduced | Reported | CVE Assigned | PoC | Patch | Fact-Check |
|---|--------------|-----------|-----------|-------|--------|----------------|--------------|----------|-----------|---------|--------------|-----|-------|------------|

- **Impact**: what the attacker gains (e.g. "RCE as root", "kernel LPE",
  "heap info leak", "DoS via NULL deref").
- **Exploitability**: realistic barriers (e.g. "requires heap grooming",
  "race window ~1ms"). Write "straightforward" if no barriers.
- **Capabilities**: what the attacker must already have.
- **Priority**: CRITICAL / HIGH / MEDIUM / LOW with brief justification.
  Factor in the PoC verdict: TRIGGERED upgrades confidence; CLEAN may justify
  a downgrade if the reproducer was thorough.
- **Reproduced**: read candidates/<slug>/results/verdict.txt.
  Values: TRIGGERED | CLEAN | INCONCLUSIVE | TIMEOUT | — (not run).
- **Reported**: read candidates/<slug>/results/reported.txt if exists.
  Values: YES | NO | — (not applicable).
- **CVE Assigned**: read candidates/<slug>/results/cve-assigned.txt if exists.
  Values: CVE-YYYY-NNNNN | PENDING | — (not applicable).
- **PoC**: same as Reproduced (verdict from results/verdict.txt).
- **Patch**: read candidates/<slug>/results/patch-verdict.txt.
  Values: PASS | FAIL | PARTIAL | — (not generated).
- **Fact-Check**: from FACT-CHECK.md. Values: VERIFIED | DISPUTED | UNVERIFIABLE | —.

**Within each subtable**: sort by Priority, then Exploitability ascending.

Also extend the Statistics table:

| Metric | Count |
|--------|------:|
| CVEs analyzed | N |
| CRITICAL findings | N |
| HIGH findings | N |
| MEDIUM findings | N |
| LOW findings | N |
| PoC confirmed (TRIGGERED) | N |
| Reported to maintainers | N |
| CVEs assigned | N |
| Patches generated | N |
| Patches passing | N |
| Fact-check VERIFIED | N |
| **Total distinct findings** | **N** |

### File 2: {workspace}/ANTIPATTERNS.md

A cross-CVE anti-pattern catalog. Group all findings (across every analyst
report) by their root cause. For each distinct anti-pattern:

1. **Name** it — a short, descriptive label (e.g. "Missing NULL check after
   lookup", "Unchecked integer narrowing on attacker-controlled size").
2. **Describe the structural pattern** — what does vulnerable code look like?
   State it in terms a developer reading unfamiliar code would recognise.
3. **State the violated invariant** — what assumption does safe code rely on
   that the vulnerable code breaks?
4. **Give the fix pattern** — the minimal structural change that restores the
   invariant.
5. **Table of instances** — source CVE, number of findings, confirmed,
   patched.
6. **Applicability note** — one sentence on which other codebases or languages
   this pattern is likely to appear in.

Header of ANTIPATTERNS.md:
- Project name
- Date
- Number of source CVEs analyzed
- Number of distinct anti-patterns identified

End with a summary table:

| # | Anti-Pattern | Occurrences | Confirmed | Patched |
|---|-------------|-------------|-----------|---------|

## Rules
- Same deduplication and ranking rules as the intermediate dashboard.
- Anti-pattern grouping is your judgment call — prefer fewer, more general
  categories over many narrow ones. Aim for 3–10 patterns total.
- Do not modify any existing files; only write SUMMARY.md and ANTIPATTERNS.md.
"""


class DashboardAgent(RynoAgent):
    """Aggregates analyst findings into a dashboard. Runs at Stage 3 and Stage 7."""

    def __init__(self, name: str, config: RynoConfig):
        super().__init__(name, config)

    def run_task(
        self, stage: str = "intermediate", extra_tools: list | None = None
    ) -> None:
        """Run the dashboard agent.

        Args:
            stage: ``"intermediate"`` (Stage 3 — analysis results only) or
                ``"final"`` (Stage 7 — includes repro, patch, and fact-check).
            extra_tools: Additional tools beyond the default set.
        """
        template = _INTERMEDIATE_PROMPT if stage == "intermediate" else _FINAL_PROMPT
        self.role_prompt = template.format(
            project_name=self.config.project.name,
            project_root=self.config.project.repo,
            workspace=str(self.config.workspace),
        )
        super().run_task(extra_tools=extra_tools)
