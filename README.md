# 🦏 Ryno

**Multi-agent pipeline that finds and fixes security vulnerabilities in systems software.**

Ryno takes a target codebase, fetches its CVEs, analyzes each one's root cause in parallel, then scans for unpatched code following the same vulnerable anti-patterns — all automatically.

---

## How it works

```
ryno scan --config ryno.yaml
```

Today the orchestrator (`src/ryno/pipeline.py`) runs stages 0 → 4. Stages 5–7 are
planned (see the **Roadmap** section at the bottom).

```
 Stage 0 ─── ThreatModelAgent ──────── threat model & attack surface
             BuildSetupAgent ────────── sanitizer build, CodeQL DB

 Stage 1 ─── CVEFetcherAgent ───────── query NVD, find fix commits

 Stage 2 ─── AnalystAgent × N ──────── root cause + codebase scan (parallel)

 Stage 3 ─── DashboardAgent ────────── dedup, rank, triage

 Stage 4 ─── ReproducerAgent × M ───── PoC + sanitizer confirmation (parallel,
                                       isolated git worktrees)

 Stage 5 ─── PatchAgent × K ────────── generate & verify fixes (parallel)        # TODO
 Stage 6 ─── FactCheckerAgent ──────── cross-check all findings                  # TODO
 Stage 7 ─── DashboardAgent (final) ── SUMMARY.md + ANTIPATTERNS.md              # TODO
```

Each agent is a `RelentlessAgent` (KISS AI) subclass with auto-continuation and crash recovery.
The orchestrator is plain Python — no LLM in the control loop.
The filesystem is the message bus — every artifact is a file you can inspect.

You can resume a partial run, or jump straight to a specific stage:

```bash
ryno scan --config ryno.yaml                  # full pipeline (stages 0–4)
ryno scan --config ryno.yaml --from-stage 3   # skip stages 0,1,2 and start at 3
```

Resume behaviour is built in: each stage detects its own outputs and short-circuits
when they already exist, so re-running `ryno scan` after a crash is safe.

## Proven results

The numbers below come from real runs on production codebases. The first four
rows are from the manual / pre-pipeline experiments archived under
`agent-vulns/` in each target repo — these are what convinced us to build
Ryno. The last row is the first end-to-end run of the Ryno pipeline itself
(artifacts under `targets/ffmpeg/.ryno/`).

| Target | CVEs analyzed | Candidates | Reported | CVEs |
|--------|--------------:|-----------:|---------:|-----:|
| Linux kernel  | 42 | 19 | 5 | 2 awaiting |
| FFmpeg        | 30 | 23 | 6 | all awaiting |
| OpenSSL       | 60 | 12 | 5 | — |
| sudo          | 40 | 23 | 3 | — |

## Configuration

One `ryno.yaml` per target. Every field below is what the code actually reads
(`src/ryno/config.py`):

```yaml
project:
  name: ffmpeg                # optional, used only for display
  repo: ./targets/ffmpeg      # required — root of the target codebase
  language: c                 # optional
  description: ...            # optional

source:
  date_range: "2024-01-01:2025-12-31"   # optional NVD publishedDate window
  max_cves: 30                          # cap on records fetched per run
  min_severity: HIGH                    # CRITICAL | HIGH | MEDIUM | LOW

build:
  build_dir: ""               # optional — hint to BuildSetupAgent
  codeql_db: ""               # optional — path to a pre-built CodeQL DB
  build_script: ""            # optional — pre-existing build script

pipeline:
  max_parallel: auto          # 'auto' = os.cpu_count(); or an integer
  model: claude-sonnet-4-6    # any model from `ryno models`
```

## Workspace

All artifacts produced by the current pipeline live in `.ryno/` inside the
target repo:

```
.ryno/
├── THREAT-MODEL.md                  # Stage 0a — ThreatModelAgent
├── build/BUILD-SETUP.md             # Stage 0b — BuildSetupAgent
├── cve-records.yaml                 # Stage 1 — CVEFetcherAgent (append-only merge)
├── reports/
│   ├── CVE-*-ANALYSIS.md            # Stage 2 — AnalystAgent (one per CVE)
│   └── codeql/*.ql                  # Stage 2 — CodeQL queries authored by analysts
├── DASHBOARD.md                     # Stage 3 — DashboardAgent (intermediate)
├── candidates/<slug>/
│   ├── README.md                    # Stage 4 — per-candidate seed file
│   ├── poc/                         # Stage 4 — ReproducerAgent populates this
│   ├── results/                     #          (verdict.txt lives here)
│   └── patch/                       # reserved for the future PatchAgent
└── worktrees/<slug>/                # Stage 4 — ephemeral git worktrees,
                                     #          cleaned up after each run

# Planned (not yet emitted):
├── FACT-CHECK.md                    # Stage 6 — FactCheckerAgent          (TODO)
├── SUMMARY.md                       # Stage 7 — DashboardAgent (final)    (TODO)
└── ANTIPATTERNS.md                  # Stage 7 — DashboardAgent (final)    (TODO)
```

## Bring Your Own Key (BYOK)

Ryno requires you to supply your own API key to access the model provider.
Set the model in `ryno.yaml` and export the matching key:

| Provider     | Env variable          | Example models                                  |
|--------------|-----------------------|-------------------------------------------------|
| Anthropic    | `ANTHROPIC_API_KEY`   | `claude-sonnet-4-6`, `claude-opus-4-7`          |
| OpenAI       | `OPENAI_API_KEY`      | `gpt-5.5`, `o4-mini`                            |
| Google       | `GEMINI_API_KEY`      | `gemini-2.5-pro`, `gemini-3-flash-preview`      |
| OpenRouter   | `OPENROUTER_API_KEY`  | `openrouter/deepseek/deepseek-r1`               |
| Together     | `TOGETHER_API_KEY`    | `meta-llama/Llama-4-Maverick-*`                 |
| MiniMax      | `MINIMAX_API_KEY`     | `minimax-m2.5`                                  |
| Codex CLI    | *(via local CLI)*     | `codex/default`, `codex/gpt-5.2`                |
| Claude Code  | *(via local CLI)*     | `cc/sonnet`, `cc/opus`, `cc/haiku`              |

```bash
export ANTHROPIC_API_KEY="sk-ant-..."
```

To see which models are available with your current keys:

```bash
ryno models                          # all available models
ryno models --provider anthropic     # filter by provider
ryno models --fc-only                # only models with reliable function calling
```

Valid `--provider` values: `anthropic`, `openai`, `google`, `openrouter`,
`together`, `minimax`, `codex`, `claude-code`.

## Installation

**From GitHub (recommended):**

```bash
pip install git+https://github.com/rynoai/ryno.git
```

**From source (for development):**

```bash
git clone https://github.com/rynoai/ryno.git
cd ryno
pip install -e .
```

**With [uv](https://docs.astral.sh/uv/) (fastest):**

```bash
uv pip install git+https://github.com/rynoai/ryno.git

# or for development
git clone https://github.com/rynoai/ryno.git
cd ryno
uv pip install -e .
```

This installs the `ryno` command and pulls in
[kiss-agent-framework](https://github.com/marius-momeu/kiss_ai) automatically.

### Requirements

- Python ≥ 3.13
- At least one LLM API key (see [BYOK](#bring-your-own-key-byok) above)

## Roadmap

The orchestrator currently stops after Stage 4. The following stages are
designed but not yet implemented:

- **Stage 5 — `PatchAgent`**: generate and verify a fix per confirmed candidate.
- **Stage 6 — `FactCheckerAgent`**: cross-check every finding (re-runs PoCs,
  re-reads source, emits `FACT-CHECK.md`).
- **Stage 7 — `DashboardAgent` (final mode)**: produce the top-level
  `SUMMARY.md` and the cross-CVE `ANTIPATTERNS.md` catalog.

Contributions welcome.

## License

MIT
