"""Quick smoke test: call gpt-oss-20b via Bedrock using the ryno agent stack.

Run with:
    AWS_BEARER_TOKEN_BEDROCK=<token> python smoke_bedrock.py
"""

from ryno.agents.base import RynoAgent  # triggers the bedrock patches
from ryno.config import RynoConfig, ProjectConfig, PipelineConfig, SourceConfig, BuildConfig


config = RynoConfig(
    project=ProjectConfig(repo="/tmp", name="smoke-test", language="c"),
    source=SourceConfig(),
    build=BuildConfig(),
    pipeline=PipelineConfig(model="openai.gpt-oss-20b-1:0"),
)


class _PingAgent(RynoAgent):
    def run_task(self):
        self.role_prompt = "Reply with exactly: pong"
        super().run_task()


agent = _PingAgent("ping", config)
agent.run_task()
