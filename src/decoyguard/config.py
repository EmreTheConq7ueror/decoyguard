"""Configuration and on-disk locations."""
from __future__ import annotations

import json
import os
import sys
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path
from typing import List

IS_WINDOWS = sys.platform == "win32"


def data_dir() -> Path:
    """State directory (manifest, config, evidence log). Override: DECOYGUARD_HOME."""
    env = os.environ.get("DECOYGUARD_HOME")
    if env:
        return Path(env)
    if IS_WINDOWS:
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / "DecoyGuard"
    xdg = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return Path(xdg) / "decoyguard"


def manifest_path() -> Path:
    return data_dir() / "manifest.json"


def config_path() -> Path:
    return data_dir() / "config.json"


def evidence_path() -> Path:
    return data_dir() / "evidence.jsonl"


# Processes that legitimately touch arbitrary files. Matched by FULL PATH (not just
# the name, which malware can copy). %VARS% are expanded at match time.
DEFAULT_ALLOW = [
    r"%ProgramData%\Microsoft\Windows Defender\Platform\*\MsMpEng.exe",
    r"%ProgramData%\Microsoft\Windows Defender\Platform\*\MpCmdRun.exe",
    r"%ProgramFiles%\Windows Defender\MsMpEng.exe",
    r"%SystemRoot%\System32\SearchIndexer.exe",
    r"%SystemRoot%\System32\SearchProtocolHost.exe",
    r"%SystemRoot%\System32\SearchFilterHost.exe",
]

# Certificate subjects (substring match on the signer CN) that lower the risk score.
DEFAULT_TRUSTED_PUBLISHERS = [
    "Microsoft Windows",
    "Microsoft Corporation",
    "Google LLC",
    "Mozilla Corporation",
    "Brave Software",
]


@dataclass
class Config:
    poll_interval: float = 1.0          # seconds between monitor sweeps
    correlation_window: int = 60        # seconds: same process touching several decoy categories
    sweep_window: int = 5               # seconds: "grabbed many decoys at once" detection
    sweep_threshold: int = 3            # distinct decoys within sweep_window
    alert_threshold: int = 30           # score >= -> suspicious (alert)
    respond_threshold: int = 60         # score >= -> malicious (respond if enabled)
    respond: str = "alert"              # alert | suspend | kill
    kill_tree: bool = True              # kill child processes as well
    webhook_url: str = ""               # Slack / Discord / generic JSON endpoint
    allow_paths: List[str] = field(default_factory=lambda: list(DEFAULT_ALLOW))
    trusted_publishers: List[str] = field(default_factory=lambda: list(DEFAULT_TRUSTED_PUBLISHERS))

    @classmethod
    def load(cls, path: Path | None = None) -> "Config":
        path = path or config_path()
        cfg = cls()
        if path.exists():
            raw = json.loads(path.read_text(encoding="utf-8"))
            known = {f.name for f in fields(cls)}
            for k, v in raw.items():
                if k in known:
                    setattr(cfg, k, v)
        if cfg.respond not in ("alert", "suspend", "kill"):
            raise ValueError("config.respond must be alert, suspend or kill")
        return cfg

    def save(self, path: Path | None = None) -> None:
        path = path or config_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(asdict(self), indent=2), encoding="utf-8")
