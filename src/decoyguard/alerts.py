"""Alert sinks: console + optional webhook (Slack / Discord / generic JSON)."""
from __future__ import annotations

import json
import os
import sys
import threading
import urllib.request
from urllib.parse import urlparse

_COLORS = {"malicious": "1;31", "suspicious": "1;33", "info": "36", "allowed": "90", "tamper": "1;35", "notice": "37"}


def _enable_vt() -> bool:
    if os.environ.get("NO_COLOR") or not sys.stdout.isatty():
        return False
    if sys.platform != "win32":
        return True
    try:
        import ctypes
        k32 = ctypes.windll.kernel32
        h = k32.GetStdHandle(-11)
        mode = ctypes.c_uint32()
        if not k32.GetConsoleMode(h, ctypes.byref(mode)):
            return False
        return bool(k32.SetConsoleMode(h, mode.value | 0x0004))
    except Exception:
        return False


_COLOR = _enable_vt()


def paint(text: str, key: str) -> str:
    return f"\x1b[{_COLORS.get(key, '0')}m{text}\x1b[0m" if _COLOR else text


def format_alert(rec: dict) -> str:
    lvl = rec.get("level", "info").upper()
    lines = [paint(f"[{lvl}] score={rec.get('score', '-')}  {rec.get('kind', '')} of {rec.get('decoy_id', rec.get('message', ''))}",
                   rec.get("level", "info"))]
    if rec.get("path"):
        lines.append(f"    decoy  : {rec['path']}  (canary {rec.get('canary', '?')})")
    proc = rec.get("process") or {}
    if proc.get("exe"):
        lines.append(f"    process: {proc['exe']}  pid={proc.get('pid')}  sig={proc.get('sig_status')} {proc.get('publisher', '')}")
        if proc.get("cmdline"):
            lines.append(f"    cmdline: {' '.join(proc['cmdline'].split())[:200]}")
        if proc.get("parent_exe"):
            lines.append(f"    parent : {proc['parent_exe']}")
        if proc.get("sha256"):
            lines.append(f"    sha256 : {proc['sha256']}")
    elif rec.get("source"):
        lines.append(f"    process: unknown (backend '{rec['source']}' cannot attribute)")
    for r in rec.get("reasons", []):
        lines.append(f"      - {r}")
    if rec.get("response"):
        lines.append(paint(f"    response: {rec['response']}", rec.get("level", "info")))
    if rec.get("message") and not rec.get("path"):
        lines.append(f"    {rec['message']}")
    return "\n".join(lines)


class Alerter:
    def __init__(self, webhook_url: str = "", quiet: bool = False):
        self.webhook_url = webhook_url
        self.quiet = quiet
        self._print_lock = threading.Lock()

    def alert(self, rec: dict) -> None:
        if not self.quiet:
            with self._print_lock:
                print(format_alert(rec), flush=True)
        if self.webhook_url:
            threading.Thread(target=self._post, args=(rec,), daemon=True).start()

    def _post(self, rec: dict) -> None:
        url = self.webhook_url
        if urlparse(url).scheme not in ("http", "https"):
            return
        proc = (rec.get("process") or {}).get("exe", "unknown process")
        text = (f"DecoyGuard {rec.get('level', '').upper()} (score {rec.get('score')}): "
                f"{rec.get('kind', '')} of {rec.get('decoy_id', '')} by {proc} "
                f"[evidence hash {rec.get('hash', '')[:16]}]")
        body = json.dumps({"text": text, "content": text, "record": rec}).encode()
        req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json",
                                                              "User-Agent": "decoyguard"})
        try:
            urllib.request.urlopen(req, timeout=5).read()
        except Exception:
            pass  # alert delivery is best-effort; the evidence log is authoritative
