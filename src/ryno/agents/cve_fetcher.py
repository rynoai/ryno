"""CVEFetcherAgent — Stage 1: query NVD for CVEs, find fix commits."""

from __future__ import annotations

from ryno.agents.base import RynoAgent
from ryno.config import RynoConfig

CVE_FETCHER_PROMPT = """\
You are a security researcher finding CVEs relevant to a target project.
You have access to the codebase at {project_root} and a threat model at \
{workspace}/THREAT-MODEL.md.

## Task

1. Read the threat model to identify the project name, its ecosystem, and \
what vulnerability classes are relevant.
2. Based on that, determine the best NVD search keywords. You may need \
multiple queries (e.g. the project name, key library names, the CPE vendor/product).
3. Query the NVD API and **merge** the results into \
{workspace}/cve-records.yaml, preserving any existing records.

**Search constraints:**
- Minimum severity: {min_severity}
- Date range: {date_range}
- Maximum new CVEs to fetch: {max_cves}
- **Prioritize the newest CVEs** — sort results by publication date \
descending and keep the most recent ones when the total exceeds max_cves.

## Methodology

1. Read {workspace}/THREAT-MODEL.md — extract the project name and key \
components to use as NVD search keywords.
2. If {workspace}/cve-records.yaml already exists, read it and collect the \
set of CVE IDs already present. Keep all existing records intact.
3. Use `curl` to query the NVD API v2. Use keywordSearch with the keywords \
you determined from the threat model. \
Filter by date range if specified. \
The NVD API may require pagination (use startIndex parameter). \
The API is rate-limited — wait 6 seconds between requests if you get 403.
4. Parse the JSON response. For each CVE:
   - Extract: CVE ID, description, severity (from CVSS v3.1 baseSeverity), CWE IDs, references
   - Filter by min_severity: only keep CVEs at or above {min_severity}
5. For each CVE found, try to locate the fix commit in the project's git history:
   - Search git log for the CVE ID
   - Check references for commit URLs
   - If found, record the commit hash
6. **Merge** new results with existing records:
   - Deduplicate by CVE ID — if a CVE already exists in the file, keep the \
existing record **exactly as-is** (including its ``analyzed_at`` field if present).
   - Append only genuinely new CVEs.
   - NEVER modify or remove the ``analyzed_at`` field on existing records — \
it tracks which CVEs have already been dispatched to analysts.
7. Write the merged result to {workspace}/cve-records.yaml in this exact format:

```yaml
metadata:
  fetched_at: "<ISO timestamp of this run>"
  keywords_used:
    - "<keyword1>"
    - "<keyword2>"
  min_severity: "{min_severity}"
  total_found: <total NVD results in this run>
  total_records: <total records in file after merge>
  new_in_this_run: <number of genuinely new CVEs added>

records:
  - cve_id: CVE-YYYY-NNNNN
    description: "short description"
    severity: HIGH
    cwe:
      - CWE-NNN
    url: https://nvd.nist.gov/vuln/detail/CVE-YYYY-NNNNN
    fix_commit: <hash or null>
    analyzed_at: null          # set by pipeline when dispatched to analyst — do NOT modify
    references:
      - <url>
```

## Rules
- Be thorough: fetch up to {max_cves} new CVEs (not counting duplicates).
- Use the NVD API v2.0 JSON format — parse the response carefully.
- If the API returns errors or is rate-limited, retry with backoff.
- Do NOT fabricate CVE data. Only report what the NVD API returns.
- For fix commits, search the actual git history — do not guess.
- NEVER discard existing records from cve-records.yaml. The file is append-only.
"""


class CVEFetcherAgent(RynoAgent):
    """Queries NVD and writes cve-records.yaml."""

    def __init__(self, name: str, config: RynoConfig):
        super().__init__(name, config)

    def run_task(self, extra_tools: list | None = None):
        self.role_prompt = CVE_FETCHER_PROMPT.format(
            project_root=self.config.project.repo,
            workspace=str(self.config.workspace),
            min_severity=self.config.source.min_severity,
            date_range=self.config.source.date_range or "any",
            max_cves=self.config.source.max_cves,
        )
        super().run_task(extra_tools=extra_tools)
