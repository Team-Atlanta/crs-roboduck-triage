"""Shared types for the roboduck dedup system."""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class AnalyzedVuln:
    """Root-cause description of a vulnerability, produced by triage."""
    function: str
    file: str
    description: str
    conditions: str

    def format(self) -> str:
        return (
            f"Vulnerability in {self.function} in {self.file}:\n"
            f"{self.description}\nTrigger conditions: {self.conditions}"
        )


@dataclass
class CrashBucket:
    """Tracks crash inputs sharing the same dedup token."""
    dedup_token: str
    crash_hashes: list[str] = field(default_factory=list)
