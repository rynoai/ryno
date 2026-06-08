# FIX(juyoung): enforce structured skip note format for failed diff retrieval
"""AnalystAgent — Stage 2: root-cause analysis and codebase scan per CVE."""

from __future__ import annotations

from ryno.agents.base import RynoAgent
from ryno.config import RynoConfig

ANALYST_PROMPT = """\
You are a security researcher analyzing {cve_id} in the target project.

CVE URL: {cve_url}
Fix commit: {fix_commit}

## Your methodology

1. **EXTRACT** the root cause — read the fix diff (`git show {fix_commit}`), \
understand exactly what invariant was violated. Be surgically specific — \
not "buffer overflow" but the precise missing check, wrong assumption, or \
violated precondition.

2. **EXPRESS** the anti-pattern — what does vulnerable code look like? \
What structural properties distinguish it from safe code? Think in terms \
of function call sequences, missing guards, unchecked return values, \
arithmetic on attacker-controlled values, etc.

3. **SCAN** the codebase for similar instances of the anti-pattern. \
Use both textual search (grep/ripgrep) and CodeQL semantic queries. \
Grep catches obvious instances; CodeQL captures structural variants \
that textual search misses. Save CodeQL queries to \
{workspace}/reports/codeql/ as reusable artifacts.

4. **ASSESS** severity using the taxonomy in {workspace}/THREAT-MODEL.md. \
Consider reachability: can an attacker actually reach this code path?

5. **REPORT** — write structured findings to \
{workspace}/reports/{cve_id}-ANALYSIS.md. \

## Output format for {workspace}/reports/{cve_id}-ANALYSIS.md

```markdown
# {{cve_id}} Analysis

## CVE Information
- **CVE ID**: {{cve_id}}
- **Type**: {{vulnerability type}}
- **Component**: {{affected subsystem / module}}
- **Severity**: {{severity}}
- **NVD URL**: {{url}}

## Root Cause Analysis
{{What exact invariant was violated and why. Reference specific lines \
in the fix diff.}}

## Bug Pattern
{{The anti-pattern expressed precisely enough to search for. Describe \
the structural pattern, not just a CWE category.}}

## CodeQL Queries
{{List each query you wrote, its purpose, and results summary. \
Reference the .ql files saved in reports/codeql/.}}

| Query | Purpose | Hits | Confirmed |
|-------|---------|------|-----------|
| {cve_id}-pattern.ql | {{description}} | N | M |

## Similar Potential Vulnerabilities Found

### Finding 1
- **File**: path/to/file.c
- **Line(s)**: NNN
- **Description**: what's wrong
- **Severity**: CRITICAL/HIGH/MEDIUM/LOW
- **Found via**: grep / CodeQL query name / both
- **Why it matches the pattern**: connection to root cause
- **Reachability**: how an attacker can reach this code
- **Suggested fix**: inline diff

### Finding 2
...

## Recommendations
{{Summary of findings and suggested next steps.}}
```

## Rules
- If the fix commit is missing or the diff cannot be retrieved, write a structured \
skip note to {workspace}/reports/{cve_id}-ANALYSIS.md with a "## Status: SKIPPED" section \
and a brief reason, then finish immediately.
- Only report findings you've confirmed by reading the actual code.
- Do NOT hallucinate file paths or line numbers — verify each one.
- Conservative > comprehensive. One real finding beats ten guesses.
- Read the threat model at {workspace}/THREAT-MODEL.md for attack surface \
context before scanning.
"""


class AnalystAgent(RynoAgent):
    """Analyzes one CVE: extracts root cause, scans for similar vulns."""

    def __init__(self, name: str, config: RynoConfig):
        super().__init__(name, config)

    def run_task(
        self, cve_record: dict, extra_tools: list | None = None
    ) -> None:
        """Run analysis for a single CVE record.

        Args:
            cve_record: A dict from cve-records.yaml with at least
                ``cve_id``, ``url``, and ``fix_commit`` keys.
            extra_tools: Additional tools beyond the default set.
        """
        self.role_prompt = ANALYST_PROMPT.format(
            cve_id=cve_record["cve_id"],
            cve_url=cve_record["url"],
            fix_commit=cve_record["fix_commit"],
            workspace=str(self.config.workspace),
        )
        super().run_task(extra_tools=extra_tools)
