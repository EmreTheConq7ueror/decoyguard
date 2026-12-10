"""Behavioural scoring.

One touched decoy is a signal; a *pattern* is a verdict. The score combines
what was touched, how, who touched it and how much of it in how little time.
A real stealer sweeps browsers + wallets + tokens within seconds - that
correlation is what separates it from a backup tool grazing one file.
"""
from __future__ import annotations

import fnmatch
import os
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Deque, Dict, List, Optional, Tuple

from .config import Config
from .events import AccessEvent
from .procinfo import ProcInfo, in_user_writable_location

CATEGORY_WEIGHT = {"browser": 40, "wallet": 45, "cloud": 35, "messaging": 35, "document": 25}
KIND_BONUS = {"read": 0, "modify": 10, "delete": 15}
LOLBINS = {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe",
           "regsvr32.exe", "python.exe", "pythonw.exe", "node.exe", "curl.exe", "bitsadmin.exe", "certutil.exe"}


@dataclass
class Verdict:
    score: int
    level: str                      # allowed | info | suspicious | malicious
    reasons: List[str] = field(default_factory=list)


def is_allowlisted(exe: str, cfg: Config) -> bool:
    if not exe:
        return False
    target = os.path.normcase(exe)
    for pattern in cfg.allow_paths:
        pat = os.path.normcase(os.path.expandvars(pattern))
        if fnmatch.fnmatchcase(target, pat):
            return True
    return False


def publisher_trusted(proc: ProcInfo, cfg: Config) -> bool:
    if proc.sig_status != "Valid" or not proc.publisher:
        return False
    pub = proc.publisher.lower()
    return any(t.lower() in pub for t in cfg.trusted_publishers)


class Scorer:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self._hist: Dict[str, Deque[Tuple[float, str, str]]] = defaultdict(deque)
        self._lock = threading.Lock()

    @staticmethod
    def actor_key(proc: Optional[ProcInfo]) -> str:
        if proc and proc.pid:
            return f"{proc.pid}:{proc.exe.lower()}"
        return "unattributed"

    def score(self, ev: AccessEvent, proc: Optional[ProcInfo], category: str) -> Verdict:
        cfg = self.cfg
        if proc and is_allowlisted(proc.exe, cfg):
            return Verdict(0, "allowed", [f"allow-listed process {proc.exe}"])

        reasons: List[str] = []
        score = CATEGORY_WEIGHT.get(category, 25)
        reasons.append(f"+{score} touched a '{category}' decoy")
        bonus = KIND_BONUS.get(ev.kind, 0)
        if bonus:
            score += bonus
            reasons.append(f"+{bonus} decoy was {ev.kind}d (tampering, not just reading)"
                           if ev.kind != "modify" else f"+{bonus} decoy was modified")

        if proc and proc.exe:
            if publisher_trusted(proc, cfg):
                score -= 20
                reasons.append(f"-20 validly signed by trusted publisher '{proc.publisher}'")
            elif proc.sig_status in ("NotSigned", "HashMismatch", "NotTrusted", "UnknownError"):
                score += 20
                reasons.append(f"+20 executable signature status: {proc.sig_status}")
            if in_user_writable_location(proc.exe):
                score += 15
                reasons.append("+15 runs from a user-writable location (AppData/Temp/Downloads/...)")
            if os.path.basename(proc.exe).lower() in LOLBINS:
                score += 10
                reasons.append(f"+10 scripting/living-off-the-land binary ({os.path.basename(proc.exe)})")
        else:
            reasons.append("+0 process could not be attributed (needs the 'audit' backend / admin)")

        now = ev.ts
        key = self.actor_key(proc)
        with self._lock:
            hist = self._hist[key]
            hist.append((now, ev.path, category))
            while hist and now - hist[0][0] > cfg.correlation_window:
                hist.popleft()
            cats = {c for _, _, c in hist}
            recent = {p for t, p, _ in hist if now - t <= cfg.sweep_window}
        if len(cats) > 1:
            extra = min(45, 15 * (len(cats) - 1))
            score += extra
            reasons.append(f"+{extra} same actor touched {len(cats)} decoy categories "
                           f"({', '.join(sorted(cats))}) within {cfg.correlation_window}s")
        if len(recent) >= cfg.sweep_threshold:
            score += 25
            reasons.append(f"+25 swept {len(recent)} distinct decoys within {cfg.sweep_window}s (stealer behaviour)")

        score = max(0, min(100, score))
        if score >= cfg.respond_threshold:
            level = "malicious"
        elif score >= cfg.alert_threshold:
            level = "suspicious"
        else:
            level = "info"
        return Verdict(score, level, reasons)
