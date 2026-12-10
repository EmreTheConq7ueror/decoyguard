"""Active response: suspend or kill the offending process - carefully.

Guard rails: never act on system processes, trusted-publisher binaries,
DecoyGuard itself or its parent; re-verify the PID still maps to the same
executable immediately before acting (PIDs get reused).
"""
from __future__ import annotations

import os
import signal
import subprocess
from pathlib import Path
from typing import Tuple

from .config import IS_WINDOWS, Config
from .procinfo import ProcInfo, quick_exe
from .scoring import publisher_trusted


def is_protected(proc: ProcInfo, cfg: Config) -> str:
    """Return a reason string if this process must not be touched, else ''."""
    if proc.pid in (0, 4) or proc.pid in (os.getpid(), os.getppid()):
        return "system / self / parent process"
    root = os.environ.get("SystemRoot", r"C:\Windows").lower()
    exe = proc.exe.lower()
    if IS_WINDOWS and exe.startswith(root) and "\\temp\\" not in exe:
        return "Windows system binary"
    if publisher_trusted(proc, cfg):
        return f"signed by trusted publisher '{proc.publisher}'"
    return ""


def _same_process(proc: ProcInfo) -> bool:
    cur = quick_exe(proc.pid)
    return bool(cur) and os.path.normcase(cur) == os.path.normcase(proc.exe)


def suspend(pid: int) -> bool:
    if IS_WINDOWS:
        import ctypes
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.OpenProcess.restype = ctypes.c_void_p
        h = k32.OpenProcess(0x0800, False, pid)  # PROCESS_SUSPEND_RESUME
        if not h:
            return False
        try:
            return ctypes.WinDLL("ntdll").NtSuspendProcess(ctypes.c_void_p(h)) == 0
        finally:
            k32.CloseHandle(ctypes.c_void_p(h))
    os.kill(pid, signal.SIGSTOP)
    return True


def resume(pid: int) -> bool:
    if IS_WINDOWS:
        import ctypes
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.OpenProcess.restype = ctypes.c_void_p
        h = k32.OpenProcess(0x0800, False, pid)
        if not h:
            return False
        try:
            return ctypes.WinDLL("ntdll").NtResumeProcess(ctypes.c_void_p(h)) == 0
        finally:
            k32.CloseHandle(ctypes.c_void_p(h))
    os.kill(pid, signal.SIGCONT)
    return True


def kill(pid: int, tree: bool) -> bool:
    if IS_WINDOWS:
        args = ["taskkill", "/PID", str(pid), "/F"] + (["/T"] if tree else [])
        return subprocess.run(args, capture_output=True).returncode == 0
    os.kill(pid, signal.SIGKILL)
    return True


def respond(action: str, proc: ProcInfo, cfg: Config) -> Tuple[str, str]:
    """-> (outcome, detail). outcome: done | skipped | failed"""
    if action == "alert":
        return "skipped", "response mode is alert-only"
    if not proc.pid or not proc.exe:
        return "skipped", "no attributable process (use the audit backend)"
    why = is_protected(proc, cfg)
    if why:
        return "skipped", f"protected: {why}"
    if not _same_process(proc):
        return "skipped", "process already exited or PID was reused"
    try:
        ok = suspend(proc.pid) if action == "suspend" else kill(proc.pid, cfg.kill_tree)
    except OSError as exc:
        return "failed", str(exc)
    if ok:
        return "done", f"{action} {proc.name or Path(proc.exe).name} (pid {proc.pid})"
    if not _same_process(proc):  # lost a race with another event that already stopped it
        return "skipped", "process already terminated"
    return "failed", f"{action} refused by OS"
