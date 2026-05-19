"""Data models for Ryno pipeline."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional


@dataclass
class CVERecord:
    cve_id: str
    description: str = ""
    severity: str = ""
    cwe: list[str] = field(default_factory=list)
    url: str = ""
    fix_commit: Optional[str] = None
    references: list[str] = field(default_factory=list)
