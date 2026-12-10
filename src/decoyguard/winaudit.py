"""Windows 'audit' backend: kernel-attributed file access via SACLs + Security event 4663.

How it works
  1. `arm` (admin) enables the 'File System' audit subcategory and puts a SACL on each decoy
     (audit successful ReadData / WriteData / AppendData / Delete by Everyone).
  2. Whenever any process opens a decoy and uses it, Windows writes event 4663 to the Security
     log with the process id, image path and user. We read the log in-process through the
     Event Log API (wevtapi) - no console-encoding issues, no child processes.
  3. Filtering is by path, so unrelated file activity costs nothing.

Everything locale-dependent is avoided: the audit subcategory is addressed by GUID and events by
numeric id / field name.
"""
from __future__ import annotations

import calendar
import ctypes
import json
import os
import subprocess
import tempfile
import threading
import time
import xml.etree.ElementTree as ET
from typing import Callable, Iterable, List, Optional, Tuple

from .events import AccessEvent, norm
from .procinfo import run_powershell

FILE_SYSTEM_GUID = "{0CCE921D-69AE-11D9-BED3-505054503030}"
_NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

ERROR_ACCESS_DENIED = 5

# AccessMask bits (file objects)
READ_DATA, WRITE_DATA, APPEND_DATA, DELETE = 0x1, 0x2, 0x4, 0x10000


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


# ------------------------------------------------------------------ event log API
def _api():
    from ctypes import wintypes
    dll = ctypes.WinDLL("wevtapi", use_last_error=True)
    dll.EvtQuery.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
    dll.EvtQuery.restype = ctypes.c_void_p
    dll.EvtNext.argtypes = [ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p),
                            wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
    dll.EvtNext.restype = wintypes.BOOL
    dll.EvtRender.argtypes = [ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD,
                              ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD)]
    dll.EvtRender.restype = wintypes.BOOL
    dll.EvtClose.argtypes = [ctypes.c_void_p]
    dll.EvtClose.restype = wintypes.BOOL
    return dll


def _render(dll, handle) -> str:
    from ctypes import wintypes
    used, props = wintypes.DWORD(0), wintypes.DWORD(0)
    dll.EvtRender(None, handle, 1, 0, None, ctypes.byref(used), ctypes.byref(props))  # 1 = EvtRenderEventXml
    buf = ctypes.create_unicode_buffer(used.value // 2 + 2)
    if not dll.EvtRender(None, handle, 1, used.value, buf, ctypes.byref(used), ctypes.byref(props)):
        raise OSError(ctypes.get_last_error(), "EvtRender failed")
    return buf.value


def query_xml(channel: str, xpath: str, max_events: int = 500, reverse: bool = False) -> List[str]:
    """Return up to `max_events` event XML documents for an XPath query on `channel`."""
    from ctypes import wintypes
    dll = _api()
    flags = 0x1 | (0x200 if reverse else 0x100)  # EvtQueryChannelPath | reverse/forward direction
    h = dll.EvtQuery(None, channel, xpath, flags)
    if not h:
        err = ctypes.get_last_error()
        if err == ERROR_ACCESS_DENIED:
            raise PermissionError(f"reading the '{channel}' event log requires an elevated (administrator) shell")
        raise OSError(err, f"EvtQuery failed for channel '{channel}'")
    out: List[str] = []
    try:
        while len(out) < max_events:
            want = min(32, max_events - len(out))
            arr = (ctypes.c_void_p * want)()
            got = wintypes.DWORD(0)
            if not dll.EvtNext(h, want, arr, 200, 0, ctypes.byref(got)):
                break  # no more items / timeout
            for i in range(got.value):
                try:
                    out.append(_render(dll, arr[i]))
                finally:
                    dll.EvtClose(arr[i])
    finally:
        dll.EvtClose(h)
    return out


def latest_record_id(channel: str = "Security", event_id: int = 4663) -> int:
    xs = query_xml(channel, f"*[System[(EventID={event_id})]]", 1, reverse=True)
    return parse_record_id(xs[0]) if xs else 0


def parse_record_id(xml: str) -> int:
    root = ET.fromstring(xml)
    node = root.find("e:System/e:EventRecordID", _NS)
    return int(node.text) if node is not None and node.text else 0


def _event_time(root) -> float:
    node = root.find("e:System/e:TimeCreated", _NS)
    raw = node.get("SystemTime") if node is not None else None
    if not raw:
        return time.time()
    try:
        base, _, frac = raw.rstrip("Z").partition(".")
        t = calendar.timegm(time.strptime(base, "%Y-%m-%dT%H:%M:%S"))  # event time is UTC
        return t + (float("0." + frac) if frac else 0.0)
    except ValueError:
        return time.time()


def parse_security_event(xml: str) -> Optional[AccessEvent]:
    """Parse a 4663 ('An attempt was made to access an object') event into an AccessEvent."""
    root = ET.fromstring(xml)
    eid = root.find("e:System/e:EventID", _NS)
    if eid is None or eid.text != "4663":
        return None
    data = {d.get("Name"): (d.text or "") for d in root.findall("e:EventData/e:Data", _NS)}
    if data.get("ObjectType", "File") != "File":
        return None
    try:
        mask = int(data.get("AccessMask", "0x0"), 16)
        pid = int(data.get("ProcessId", "0x0"), 16)
    except ValueError:
        return None
    if mask & DELETE:
        kind = "delete"
    elif mask & (WRITE_DATA | APPEND_DATA):
        kind = "modify"
    elif mask & READ_DATA:
        kind = "read"
    else:
        return None
    user = f"{data.get('SubjectDomainName', '')}\\{data.get('SubjectUserName', '')}".strip("\\")
    return AccessEvent(ts=_event_time(root), path=data.get("ObjectName", ""), kind=kind, pid=pid,
                       process_path=data.get("ProcessName", ""), user=user, source="audit",
                       record_id=parse_record_id(xml))


# -------------------------------------------------------------- audit policy / SACLs
_SACL_PS = r"""
$ErrorActionPreference='Stop'
$paths = Get-Content -LiteralPath $env:DG_JSON -Raw -Encoding UTF8 | ConvertFrom-Json
$mode = $env:DG_MODE
$rights = [System.Security.AccessControl.FileSystemRights]'ReadData, WriteData, AppendData, Delete'
$sid = New-Object System.Security.Principal.SecurityIdentifier('S-1-1-0')
foreach ($p in $paths) {
  try {
    $fi = New-Object System.IO.FileInfo($p)
    $acl = $fi.GetAccessControl([System.Security.AccessControl.AccessControlSections]::Audit)
    $rule = New-Object System.Security.AccessControl.FileSystemAuditRule($sid, $rights, 'None', 'None', 'Success')
    if ($mode -eq 'add') { $acl.AddAuditRule($rule); $fi.SetAccessControl($acl); "ok`t$p" }
    elseif ($mode -eq 'remove') { [void]$acl.RemoveAuditRuleAll($rule); $fi.SetAccessControl($acl); "ok`t$p" }
    else {
      $n = @($acl.GetAuditRules($true, $false, [System.Security.Principal.SecurityIdentifier])).Count
      if ($n -gt 0) { "ok`t$p" } else { "missing`t$p" }
    }
  } catch { "err`t$p`t$($_.Exception.Message)" }
}
"""


def _sacl(paths: Iterable[str], mode: str) -> List[Tuple[str, str, str]]:
    fd, tmp = tempfile.mkstemp(suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(list(paths), fh)
        rc, out, err = run_powershell(_SACL_PS, env={"DG_JSON": tmp, "DG_MODE": mode})
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass
    rows = []
    for line in out.splitlines():
        parts = line.rstrip("\r").split("\t", 2)
        if len(parts) >= 2:
            rows.append((parts[0], parts[1], parts[2] if len(parts) > 2 else ""))
    if rc != 0 and not rows:
        raise RuntimeError(err.strip() or "PowerShell failed")
    return rows


def apply_sacls(paths: Iterable[str]) -> List[Tuple[str, str, str]]:
    return _sacl(paths, "add")


def remove_sacls(paths: Iterable[str]) -> List[Tuple[str, str, str]]:
    return _sacl(paths, "remove")


def missing_sacls(paths: Iterable[str]) -> List[str]:
    return [p for status, p, _ in _sacl(paths, "check") if status != "ok"]


def enable_audit_policy() -> Tuple[bool, str]:
    cp = subprocess.run(["auditpol", "/set", f"/subcategory:{FILE_SYSTEM_GUID}", "/success:enable"],
                        capture_output=True)
    return cp.returncode == 0, (cp.stdout + cp.stderr).decode("oem", "replace").strip()


def audit_policy_state() -> str:
    """Raw 'Inclusion Setting' text of the File System subcategory ('' if unreadable)."""
    cp = subprocess.run(["auditpol", "/get", f"/subcategory:{FILE_SYSTEM_GUID}", "/r"], capture_output=True)
    if cp.returncode != 0:
        return ""
    lines = [l for l in cp.stdout.decode("oem", "replace").splitlines() if l.strip()]
    if len(lines) < 2:
        return ""
    cols = lines[-1].split(",")
    return cols[4].strip() if len(cols) > 4 else ""


_SUCCESS_WORDS = ("success", "başar", "erfolg", "succès", "éxito", "exito", "sucesso", "successo")


def audit_policy_looks_enabled() -> Optional[bool]:
    state = audit_policy_state().lower()
    if not state:
        return None
    return any(w in state for w in _SUCCESS_WORDS)


# ------------------------------------------------------------------------ monitor
class AuditMonitor:
    name = "audit"
    TAMPER_CHECK_SECONDS = 120

    def __init__(self, get_paths: Callable[[], Iterable[str]], interval: float = 1.0,
                 on_notice: Optional[Callable[[str, str], None]] = None,
                 channel: str = "Security", event_id: int = 4663):
        self.get_paths, self.interval, self.on_notice = get_paths, interval, on_notice
        self.channel, self.event_id = channel, event_id

    def run(self, stop: threading.Event, emit: Callable[[AccessEvent], None]) -> None:
        last = latest_record_id(self.channel, self.event_id)   # raises PermissionError when not admin
        me = os.getpid()
        next_check = time.time() + self.TAMPER_CHECK_SECONDS
        while not stop.wait(self.interval):
            wanted = {norm(p) for p in self.get_paths()}
            xs = query_xml(self.channel,
                           f"*[System[(EventID={self.event_id}) and (EventRecordID>{last})]]", 500)
            for x in xs:
                try:
                    ev = parse_security_event(x)
                except ET.ParseError:
                    continue
                if ev is None:
                    continue
                last = max(last, ev.record_id)
                if ev.pid == me or norm(ev.path) not in wanted:
                    continue
                emit(ev)
            if self.on_notice and time.time() >= next_check:
                next_check = time.time() + self.TAMPER_CHECK_SECONDS
                self._tamper_check(wanted)

    def _tamper_check(self, wanted) -> None:
        try:
            if audit_policy_looks_enabled() is False:
                self.on_notice("tamper", "File System auditing was DISABLED - decoy reads are no longer logged by Windows")
            miss = missing_sacls([p for p in self.get_paths() if os.path.exists(p)])
            if miss:
                self.on_notice("tamper", f"audit SACL removed from {len(miss)} decoy(s), e.g. {miss[0]}")
        except Exception as exc:  # never kill the monitor for a failed self-check
            self.on_notice("notice", f"self-check failed: {exc}")
