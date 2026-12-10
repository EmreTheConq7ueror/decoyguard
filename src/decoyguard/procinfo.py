"""Who touched the decoy? Process attribution (exe, parent, signature, hash)."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, Optional, Tuple

from .config import IS_WINDOWS


@dataclass
class ProcInfo:
    pid: int = 0
    exe: str = ""
    name: str = ""
    cmdline: str = ""
    ppid: int = 0
    parent_exe: str = ""
    user: str = ""
    sig_status: str = "unknown"   # Valid | NotSigned | HashMismatch | NotTrusted | unknown
    publisher: str = ""
    sha256: str = ""
    alive: bool = False

    def to_dict(self) -> dict:
        return asdict(self)


_PS_LOOKUP = r"""
$ErrorActionPreference='SilentlyContinue'
[Console]::OutputEncoding=[Text.Encoding]::UTF8
$p = Get-CimInstance Win32_Process -Filter "ProcessId=__PID__"
if (-not $p) { '{}'; exit }
$par = Get-CimInstance Win32_Process -Filter "ProcessId=$($p.ParentProcessId)"
$sig = $null; if ($p.ExecutablePath) { $sig = Get-AuthenticodeSignature -LiteralPath $p.ExecutablePath }
$o = Invoke-CimMethod -InputObject $p -MethodName GetOwner
$pub = ''; if ($sig -and $sig.SignerCertificate) { $pub = $sig.SignerCertificate.Subject }
[pscustomobject]@{
  exe=$p.ExecutablePath; name=$p.Name; cmdline=$p.CommandLine; ppid=[int]$p.ParentProcessId
  parent_exe=$par.ExecutablePath; user=("$($o.Domain)\$($o.User)"); sig=("$($sig.Status)"); publisher=$pub
} | ConvertTo-Json -Compress
"""

_sig_cache: Dict[Tuple[str, float], Tuple[str, str, str]] = {}


def run_powershell(script: str, env: Optional[dict] = None, timeout: int = 60) -> Tuple[int, str, str]:
    enc = base64.b64encode(script.encode("utf-16le")).decode("ascii")
    full_env = dict(os.environ)
    full_env.update(env or {})
    cp = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-EncodedCommand", enc],
        capture_output=True, timeout=timeout, env=full_env,
    )
    return cp.returncode, cp.stdout.decode("utf-8", "replace"), cp.stderr.decode("utf-8", "replace")


def quick_exe(pid: int) -> str:
    """Cheap pid -> exe path (used to re-verify identity right before acting on a PID)."""
    if pid <= 0:
        return ""
    if IS_WINDOWS:
        import ctypes
        from ctypes import wintypes
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.OpenProcess.restype = wintypes.HANDLE
        h = k32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
        if not h:
            return ""
        try:
            buf = ctypes.create_unicode_buffer(32768)
            size = wintypes.DWORD(len(buf))
            ok = k32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size))
            return buf.value if ok else ""
        finally:
            k32.CloseHandle(h)
    try:
        return os.readlink(f"/proc/{pid}/exe")
    except OSError:
        return ""


def _hash_file(path: str, cap: int = 256 * 1024 * 1024) -> str:
    try:
        h = hashlib.sha256()
        read = 0
        with open(path, "rb") as fh:
            while read < cap:
                chunk = fh.read(1 << 20)
                if not chunk:
                    break
                h.update(chunk)
                read += len(chunk)
        return h.hexdigest()
    except OSError:
        return ""


def _publisher_cn(subject: str) -> str:
    for part in subject.split(","):
        part = part.strip()
        if part.upper().startswith("CN="):
            return part[3:].strip('"')
    return subject


def lookup(pid: int, exe_hint: str = "") -> ProcInfo:
    """Gather everything we can about `pid`. Never raises."""
    info = ProcInfo(pid=int(pid), exe=exe_hint)
    try:
        if IS_WINDOWS and pid > 0:
            rc, out, _ = run_powershell(_PS_LOOKUP.replace("__PID__", str(int(pid))), timeout=30)
            data = json.loads(out.strip() or "{}") if rc == 0 else {}
            if data:
                info.alive = True
                info.exe = data.get("exe") or exe_hint
                info.name = data.get("name") or Path(info.exe).name
                info.cmdline = data.get("cmdline") or ""
                info.ppid = int(data.get("ppid") or 0)
                info.parent_exe = data.get("parent_exe") or ""
                info.user = data.get("user") or ""
                info.sig_status = data.get("sig") or "unknown"
                info.publisher = _publisher_cn(data.get("publisher") or "")
        elif pid > 0:
            exe = quick_exe(pid)
            if exe:
                info.alive, info.exe, info.name = True, exe, Path(exe).name
                try:
                    info.cmdline = Path(f"/proc/{pid}/cmdline").read_bytes().replace(b"\0", b" ").decode("utf-8", "replace").strip()
                except OSError:
                    pass
        if not info.name and info.exe:
            info.name = Path(info.exe).name
        if info.exe and os.path.exists(info.exe):
            info.sha256 = _hash_file(info.exe)
    except Exception as exc:  # attribution must never crash the engine
        info.cmdline = info.cmdline or f"(lookup failed: {exc})"
    return info


def in_user_writable_location(exe: str) -> bool:
    e = exe.lower().replace("/", "\\")
    if not e:
        return False
    if "\\windows\\temp\\" in e:
        return True
    if e.startswith(os.environ.get("SystemRoot", r"c:\windows").lower()):
        return False
    markers = ("\\appdata\\", "\\temp\\", "\\downloads\\", "\\users\\public\\", "\\desktop\\", "$recycle.bin",
               "\\programdata\\")
    if "\\programdata\\microsoft\\" in e:
        return False
    return any(m in e for m in markers)
