"""RynoAgent — base class for all Ryno pipeline agents."""

from __future__ import annotations

import logging
import os
from pathlib import Path

from anthropic import AnthropicBedrock
from kiss.agents.sorcar.useful_tools import UsefulTools
import kiss.core.kiss_agent as _kiss_agent
import kiss.core.models as _kiss_models
from kiss.core.models.anthropic_model import AnthropicModel as _AnthropicModel
from kiss.core.models.model import Attachment
from kiss.core.relentless_agent import RelentlessAgent

from ryno.config import RynoConfig

_BEDROCK_PREFIXES = ("us.anthropic.", "eu.anthropic.", "ap.anthropic.", "anthropic.")
_BEDROCK_OPENAI_PREFIX = "openai."
_DEFAULT_REGION = "us-east-1"


class _BedrockAnthropicModel(_AnthropicModel):
    """AnthropicModel that routes API calls through Amazon Bedrock.

    Reads AWS_BEARER_TOKEN_BEDROCK from the environment automatically via
    the AnthropicBedrock client; no explicit key wiring needed here.

    enable_cache is forced off because Bedrock rejects the top-level
    cache_control field that the kiss library otherwise injects by default.
    """

    def __init__(self, model_name, api_key="", model_config=None, token_callback=None, thinking_callback=None):
        mc = dict(model_config or {})
        mc.setdefault("enable_cache", False)
        super().__init__(model_name, api_key, mc, token_callback, thinking_callback)

    def initialize(self, prompt: str, attachments: list[Attachment] | None = None) -> None:
        super().initialize(prompt, attachments)
        self.client = AnthropicBedrock()


# Patch the kiss model registry so claude-* names return _BedrockAnthropicModel.
_kiss_models.AnthropicModel = _BedrockAnthropicModel

# KISSAgent imports `model` from model_info at module level, so patching
# model_info.model would have no effect there. We patch kiss_agent.model directly
# so Bedrock cross-region inference profile IDs (e.g. us.anthropic.claude-*)
# are routed to _BedrockAnthropicModel instead of raising KISSError.
_original_model_factory = _kiss_agent.model


def _bedrock_aware_model_factory(model_name, model_config=None, token_callback=None, thinking_callback=None):
    if any(model_name.startswith(p) for p in _BEDROCK_PREFIXES):
        return _BedrockAnthropicModel(
            model_name=model_name,
            api_key="",
            model_config=model_config,
            token_callback=token_callback,
            thinking_callback=thinking_callback,
        )
    if model_name.startswith(_BEDROCK_OPENAI_PREFIX):
        region = os.environ.get("AWS_REGION", _DEFAULT_REGION)
        merged = {
            "base_url": f"https://bedrock-runtime.{region}.amazonaws.com/openai/v1",
            "api_key": os.environ.get("AWS_BEARER_TOKEN_BEDROCK", ""),
            **(model_config or {}),
        }
        return _original_model_factory(model_name, merged, token_callback, thinking_callback)
    return _original_model_factory(model_name, model_config, token_callback, thinking_callback)


_kiss_agent.model = _bedrock_aware_model_factory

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
