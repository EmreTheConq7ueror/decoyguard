"""Shared event type produced by monitors and consumed by the engine."""
from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass
class AccessEvent:
    ts: float                 # unix time
    path: str                 # decoy path that was touched
    kind: str                 # read | modify | delete
    pid: int = 0              # 0 = unknown (poll backend cannot attribute)
    process_path: str = ""    # exe path as reported by the OS, if known
    user: str = ""
    source: str = ""          # audit | poll | simulated
    record_id: int = 0


def norm(path: str) -> str:
    """Canonical key for comparing paths (case-insensitive on Windows)."""
    return os.path.normcase(os.path.abspath(path))
