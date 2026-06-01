"""Parse ryno.yaml into typed configuration."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

import yaml


@dataclass
class ProjectConfig:
    repo: str
    name: str = ""
    language: str = ""
    description: str = ""


@dataclass
class SourceConfig:
    date_range: str = ""
    max_cves: int = 30
    min_severity: str = "HIGH"


@dataclass
class BuildConfig:
    build_dir: str = ""
    codeql_db: str = ""
    build_script: str = ""


@dataclass
class PipelineConfig:
    max_parallel: int = 4
    model: str = "us.anthropic.claude-sonnet-4-6-20250514-v1:0"
    resume: bool = True
    api_base: str = ""
    api_key: str = ""


@dataclass
class RynoConfig:
    project: ProjectConfig = field(default_factory=lambda: ProjectConfig(""))
    source: SourceConfig = field(default_factory=SourceConfig)
    build: BuildConfig = field(default_factory=BuildConfig)
    pipeline: PipelineConfig = field(default_factory=PipelineConfig)

    @property
    def workspace(self) -> Path:
        return Path(self.project.repo) / ".ryno"


def load_config(config_path: str) -> RynoConfig:
    """Load and parse a ryno.yaml file."""
    with open(config_path) as f:
        raw = yaml.safe_load(f)

    proj = raw.get("project", {})
    src = raw.get("source", {})
    bld = raw.get("build", {})
    pipe = raw.get("pipeline", {})

    # Resolve max_parallel
    max_parallel = pipe.get("max_parallel", "auto")
    if max_parallel == "auto":
        max_parallel = os.cpu_count() or 4
    else:
        max_parallel = int(max_parallel)

    return RynoConfig(
        project=ProjectConfig(
            repo=proj.get("repo", ""),
            name=proj.get("name", ""),
            language=proj.get("language", ""),
            description=proj.get("description", ""),
        ),
        source=SourceConfig(
            date_range=src.get("date_range", ""),
            max_cves=int(src.get("max_cves", 30)),
            min_severity=src.get("min_severity", "HIGH"),
        ),
        build=BuildConfig(
            build_dir=bld.get("build_dir", ""),
            codeql_db=bld.get("codeql_db", ""),
            build_script=bld.get("build_script", ""),
        ),
        pipeline=PipelineConfig(
            max_parallel=max_parallel,
            model=pipe.get("model", "claude-sonnet-4-6"),
            api_base=pipe.get("api_base", os.environ.get("LITELLM_API_BASE", "")),
            api_key=pipe.get("api_key", os.environ.get("LITELLM_API_KEY", "")),
        ),
    )
