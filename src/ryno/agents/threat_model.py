"""ThreatModelAgent — Stage 0a: build threat model for target codebase."""

from __future__ import annotations

from ryno.agents.base import RynoAgent
from ryno.config import RynoConfig

THREAT_MODEL_PROMPT = """\
You are a security researcher performing threat modeling on a project.

The codebase is at {project_root}. Examine it to determine:
- The project name
- The primary programming language(s)
- What the project does (a concise description)
- Its architecture, key directories, and build system

Your goal is to produce a comprehensive threat model that will guide \
subsequent vulnerability analysis. Be specific and concrete — cite actual \
file paths, actual function names, actual interfaces. Do not produce \
generic boilerplate.

You must identify the severity taxonomy for this project: what constitutes \
CRITICAL, HIGH, MEDIUM, and LOW severity in this specific context. If the \
project uses additional severity categories, document those too.

Write your output to {workspace}/THREAT-MODEL.md

## Required sections

1. **Project Overview** — project name, language, description, architecture, \
key directories, build system
2. **Attack Surface** — input vectors, exposed interfaces, trust boundaries
3. **Attacker Capabilities** — table of attacker profiles with access levels
4. **Severity Taxonomy** — what each severity level means for THIS project
5. **Exploitation Scenarios** — vulnerability classes relevant to this codebase
6. **Vulnerability Disclosure** — policy, CNA, security contacts, preferred format
7. **Prior Security History** — known vulnerability patterns, recurring issues
"""


class ThreatModelAgent(RynoAgent):
    """Explores the target codebase and produces THREAT-MODEL.md."""

    def __init__(self, name: str, config: RynoConfig):
        super().__init__(name, config)

    def run_task(self, extra_tools: list | None = None) -> None:
        self.role_prompt = THREAT_MODEL_PROMPT.format(
            project_root=self.config.project.repo,
            workspace=str(self.config.workspace),
        )
        super().run_task(extra_tools=extra_tools)
