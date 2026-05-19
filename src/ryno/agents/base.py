"""RynoAgent — base class for all Ryno pipeline agents."""

from __future__ import annotations

import logging
from pathlib import Path

from kiss.agents.sorcar.useful_tools import UsefulTools
from kiss.core.relentless_agent import RelentlessAgent

from ryno.config import RynoConfig

logger = logging.getLogger(__name__)

PROJECT_CONTEXT = """## Project Context
- **Project**: {project_name}
- **Repository**: {project_root}
- **Language**: {language}
- **Workspace**: {workspace}
"""


class RynoAgent(RelentlessAgent):
    """Base class for all Ryno pipeline agents.

    Subclasses set ``self.role_prompt`` (typically in ``run_task()``) and
    call ``super().run_task()`` to execute. 
    """

    def __init__(self, name: str, config: RynoConfig, role_prompt: str = ""):
        super().__init__(name)
        self.config = config
        self.role_prompt = role_prompt

    def run_task(self, extra_tools: list | None = None) -> None:
        """Run the agent with the standard Ryno tool set.

        Args:
            extra_tools: Additional callable tools beyond the default
                set (Bash, Read, Edit, Write).
        """
        tools = UsefulTools(stop_event=None)
        tool_list = [tools.Bash, tools.Read, tools.Edit, tools.Write]
        if extra_tools:
            tool_list.extend(extra_tools)

        system_prompt = self._build_system_prompt()

        self.run(
            model_name=self.config.pipeline.model,
            prompt_template="Begin the task.",
            system_prompt=system_prompt,
            tools=tool_list,
            max_budget=999999,
            max_steps=999999,
            work_dir=str(self.config.project.repo),
        )

        logger.info("[%s] completed.", self.name)

    def _build_system_prompt(self) -> str:
        """Combine project context with the agent's role prompt.

        The full system prompt is byte-identical across sub-sessions
        within a single ``perform_task()`` run, which maximizes
        Anthropic prompt cache hits.
        """
        ctx = PROJECT_CONTEXT.format(
            project_name=self.config.project.name,
            project_root=self.config.project.repo,
            language=self.config.project.language,
            workspace=str(self.config.workspace),
        )
        return ctx + "\n\n" + self.role_prompt

    def should_skip(self, output_path: str) -> bool:
        """Return True if *output_path* exists and resume mode is on."""
        return self.config.pipeline.resume and Path(output_path).exists()
