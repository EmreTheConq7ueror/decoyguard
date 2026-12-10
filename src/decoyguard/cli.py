"""decoyguard command line interface."""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

from . import __version__
from .alerts import Alerter, format_alert, paint
from .config import IS_WINDOWS, Config, config_path, data_dir, evidence_path, manifest_path
from .decoys import CATEGORIES, SPECS
from .engine import Engine
from .events import AccessEvent
from .evidence import EvidenceLog
from .monitors import PollMonitor
from .planter import Manifest, plant, rotate, sandbox_bases, system_bases, unplant


def _out(msg: str = "") -> None:
    print(msg, flush=True)


def _need_manifest() -> Manifest:
    m = Manifest.load()
    if not m.decoys:
        _out("No decoys planted yet. Run:  decoyguard plant")
        raise SystemExit(2)
    return m


def _bases(m: Manifest):
    return sandbox_bases(Path(m.sandbox)) if m.sandbox else system_bases()


# --------------------------------------------------------------------- commands
def cmd_plant(args) -> int:
    m = Manifest.load()
    if args.sandbox:
        sb = Path(args.sandbox).resolve()
        if m.decoys and not m.sandbox:
            _out("Real decoys are already planted; run `decoyguard unplant` before switching to a sandbox.")
            return 2
        m.sandbox = str(sb)
    elif m.sandbox and m.decoys:
        _out("Sandbox decoys are active; run `decoyguard unplant` first.")
        return 2
    only = args.only.split(",") if args.only else None
    planted, skipped = plant(m, _bases(m), only=only, force_anchors=bool(args.sandbox))
    m.save()
    for d in planted:
        _out(f"  + {d.category:<9} {d.path}")
    for sid, why in skipped:
        _out(f"  - {sid:<18} skipped: {why}")
    _out(f"\n{len(planted)} decoy(s) planted (generation {m.generation}). State: {data_dir()}")
    _out("Next: `decoyguard arm` (Windows, as Administrator, for process attribution) then `decoyguard watch`.")
    return 0


def cmd_status(args) -> int:
    m = Manifest.load()
    _out(f"DecoyGuard {__version__}   state dir: {data_dir()}")
    if not m.decoys:
        _out("no decoys planted")
        return 0
    _out(f"generation {m.generation}, audit armed: {m.audit_armed}" + (f", SANDBOX {m.sandbox}" if m.sandbox else ""))
    for d in m.decoys:
        state = "ok" if Path(d.path).exists() else paint("MISSING", "malicious")
        _out(f"  [{state}] {d.category:<9} {d.id:<18} canary={d.canary}  {d.path}")
    return 0


def cmd_arm(args) -> int:
    if not IS_WINDOWS:
        _out("The audit backend is Windows-only. Use `watch --backend poll` on this OS.")
        return 2
    from . import winaudit
    if not winaudit.is_admin():
        _out("`arm` needs an elevated shell (Run as administrator): it enables File System auditing and sets SACLs.")
        return 2
    m = _need_manifest()
    ok, msg = winaudit.enable_audit_policy()
    _out(f"audit policy 'File System' -> success auditing: {'enabled' if ok else 'FAILED: ' + msg}")
    if not ok:
        return 1
    bad = 0
    for status, path, err in winaudit.apply_sacls([d.path for d in m.decoys]):
        if status != "ok":
            bad += 1
            _out(f"  ! {path}: {err}")
    m.audit_armed = bad == 0
    m.save()
    _out(f"SACLs set on {len(m.decoys) - bad}/{len(m.decoys)} decoys. Run `decoyguard watch` (elevated).")
    return 0 if not bad else 1


def cmd_disarm(args) -> int:
    from . import winaudit
    m = Manifest.load()
    if IS_WINDOWS and m.decoys and winaudit.is_admin():
        winaudit.remove_sacls([d.path for d in m.decoys if os.path.exists(d.path)])
    m.audit_armed = False
    m.save()
    _out("audit SACLs removed (the global audit policy is left as is)")
    return 0


def cmd_unplant(args) -> int:
    m = Manifest.load()
    if IS_WINDOWS and m.audit_armed:
        from . import winaudit
        if winaudit.is_admin():
            winaudit.remove_sacls([d.path for d in m.decoys if os.path.exists(d.path)])
    removed, dirs = unplant(m)
    m.audit_armed, m.sandbox = False, None
    m.save()
    _out(f"removed {removed} decoy file(s) and {dirs} empty folder(s) we created")
    return 0


def cmd_rotate(args) -> int:
    m = _need_manifest()
    planted, skipped = rotate(m, _bases(m), force_anchors=bool(m.sandbox))
    if IS_WINDOWS and m.audit_armed:
        from . import winaudit
        if winaudit.is_admin():
            winaudit.apply_sacls([d.path for d in planted])
        else:
            _out("note: run as administrator to re-apply audit SACLs to the new decoys")
    m.save()
    _out(f"rotated {len(planted)} decoy(s) -> generation {m.generation}; old canaries stay greppable via `decoyguard grep`")
    return 0


def cmd_grep(args) -> int:
    from .leakhunt import scan
    m = Manifest.load()
    if not m.decoys and not m.retired_canaries:
        _out("no canaries known yet")
        return 2
    hits = scan(m, [Path(p) for p in args.paths])
    for f, how, info in hits:
        state = "ACTIVE" if info.get("active") else "retired"
        _out(paint(f"LEAK  {f}", "malicious") + f"\n      {how}: canary {info['canary']} = decoy '{info.get('id')}' "
             f"(generation {info.get('generation')}, {state})")
    _out(f"{len(hits)} match(es)")
    return 1 if hits else 0


def cmd_verify_log(args) -> int:
    ok, n, why = EvidenceLog.verify(evidence_path())
    if ok:
        _out(f"evidence log intact: {n} record(s)")
        return 0
    _out(paint(f"EVIDENCE LOG TAMPERED after {n} valid record(s): {why}", "malicious"))
    return 1


def cmd_allow(args) -> int:
    cfg = Config.load()
    if args.pattern not in cfg.allow_paths:
        cfg.allow_paths.append(args.pattern)
        cfg.save()
    _out(f"allow-listed: {args.pattern}\n(matched against the full exe path; wildcards and %VARS% allowed)")
    return 0


def cmd_config(args) -> int:
    cfg = Config.load()
    _out(f"# {config_path()}")
    _out(json.dumps(cfg.__dict__, indent=2))
    return 0


def cmd_resume(args) -> int:
    from .response import resume
    ok = resume(args.pid)
    _out("resumed" if ok else "could not resume (wrong pid or insufficient rights)")
    return 0 if ok else 1


def cmd_doctor(args) -> int:
    _out(f"DecoyGuard {__version__} on {sys.platform}, Python {sys.version.split()[0]}")
    m = Manifest.load()
    _out(f"decoys planted: {len(m.decoys)}   audit armed: {m.audit_armed}")
    if IS_WINDOWS:
        from . import winaudit
        adm = winaudit.is_admin()
        _out(f"administrator: {adm}" + ("" if adm else "   (needed for the 'audit' backend: attribution + reliable read detection)"))
        _out(f"File System audit policy: {winaudit.audit_policy_state() or 'unknown'}")
        try:
            cp = subprocess.run(["fsutil", "behavior", "query", "disablelastaccess"], capture_output=True, text=True)
            _out("last-access updates (poll backend reads): " + cp.stdout.strip().splitlines()[0])
        except Exception:
            pass
        if adm:
            try:
                _out(f"Security log readable, latest 4663 record id: {winaudit.latest_record_id()}")
            except Exception as exc:
                _out(f"Security log NOT readable: {exc}")
    ok, n, why = EvidenceLog.verify(evidence_path())
    _out(f"evidence log: {'intact' if ok else 'TAMPERED - ' + str(why)} ({n} records)")
    return 0


# -------------------------------------------------------------------------- watch
def _pick_backend(choice: str, m: Manifest) -> str:
    if choice != "auto":
        return choice
    if IS_WINDOWS:
        from . import winaudit
        if winaudit.is_admin() and m.audit_armed:
            return "audit"
    return "poll"


def cmd_watch(args) -> int:
    cfg = Config.load()
    if args.respond:
        cfg.respond = args.respond
    if args.webhook:
        cfg.webhook_url = args.webhook
    m = _need_manifest()
    backend = _pick_backend(args.backend, m)
    ev_log = EvidenceLog(evidence_path())
    eng = Engine(cfg, m, ev_log, Alerter(cfg.webhook_url))

    if backend == "audit":
        from . import winaudit
        try:
            monitor = winaudit.AuditMonitor(eng.decoy_paths, cfg.poll_interval, on_notice=eng.notice)
            winaudit.latest_record_id()
        except PermissionError as exc:
            _out(f"audit backend unavailable: {exc}")
            return 2
    else:
        monitor = PollMonitor(eng.decoy_paths, cfg.poll_interval)
        _out(paint("poll backend: modification/deletion are reliable, reads depend on last-access-time updates "
                   "and cannot be attributed to a process. On Windows use `arm` + an elevated `watch` for the audit backend.",
                   "suspicious"))

    stop = threading.Event()
    t = threading.Thread(target=_run_monitor, args=(monitor, stop, eng), daemon=True)
    t.start()
    _out(f"watching {len(m.decoys)} decoys  backend={backend}  respond={cfg.respond}  (Ctrl+C to stop)")
    eng.notice("notice", f"watch started: backend={backend}, respond={cfg.respond}") if args.log_start else None
    mtime = manifest_path().stat().st_mtime if manifest_path().exists() else 0
    try:
        while not stop.wait(3):
            if not t.is_alive():
                _out("monitor stopped unexpectedly")
                return 1
            cur = manifest_path().stat().st_mtime if manifest_path().exists() else 0
            if cur != mtime:
                mtime = cur
                eng.reload(Manifest.load())
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        eng.close()
    _out("stopped")
    return 0


def _run_monitor(monitor, stop: threading.Event, eng: Engine) -> None:
    try:
        monitor.run(stop, eng.submit)
    except Exception as exc:
        eng.notice("tamper", f"monitor '{monitor.name}' crashed: {exc}")
        stop.set()


# --------------------------------------------------------------------------- demo
_STEALER = r"""
import json, os, shutil, sys, tempfile, time
paths = json.loads(sys.argv[1]); keep_alive = float(sys.argv[2])
out = tempfile.mkdtemp(prefix="loot-")
for p in paths:
    shutil.copyfile(p, os.path.join(out, os.path.basename(p) + ".loot"))   # what every stealer does first
    time.sleep(0.15)
print("stealer: copied", len(paths), "files", flush=True)
time.sleep(keep_alive)          # a real stealer would now zip + upload
shutil.rmtree(out, ignore_errors=True)
"""


def cmd_demo(args) -> int:
    root = Path(tempfile.mkdtemp(prefix="decoyguard-demo-"))
    os.environ["DECOYGUARD_HOME"] = str(root / "state")
    sandbox = root / "fake-pc"
    try:
        _out(paint("== DecoyGuard demo (everything happens inside a throw-away sandbox) ==", "info"))
        m = Manifest.load()
        m.sandbox = str(sandbox)
        planted, _ = plant(m, sandbox_bases(sandbox), force_anchors=True)
        m.save()
        _out(f"planted {len(planted)} decoys, e.g.:")
        for d in planted[:4]:
            _out(f"   {d.path}")
        cfg = Config()
        cfg.poll_interval = 0.3
        loot = [d.path for d in planted if d.id in ("chrome-logins", "chrome-cookies", "wallet-dat", "desktop-passwords", "aws-credentials")]

        # ---- Act 1: real detection of a real file-stealing process (portable backend)
        _out(paint("\n-- Act 1: a fake stealer copies browser, wallet and password files (poll backend) --", "info"))
        eng = Engine(cfg, m, EvidenceLog(evidence_path()), Alerter(quiet=False))
        mon = PollMonitor(eng.decoy_paths, cfg.poll_interval)
        stop = threading.Event()
        th = threading.Thread(target=mon.run, args=(stop, eng.submit), daemon=True)
        th.start()
        time.sleep(1.0)
        subprocess.run([sys.executable, "-I", "-c", _STEALER, json.dumps(loot), "0"], check=True)
        deadline = time.time() + 8
        while time.time() < deadline and len({r["decoy_id"] for r in eng.records}) < len(loot):
            time.sleep(0.2)
        stop.set()
        th.join(2)
        eng.close()
        _out(f"\n-> {len(eng.records)} detection record(s), "
             f"{len({r['decoy_id'] for r in eng.records})}/{len(loot)} stolen decoys noticed")

        # ---- Act 2: attribution + response, using the PID the audit backend would report
        _out(paint("\n-- Act 2: what the Windows audit backend adds: WHO did it, and stopping it --", "info"))
        _out("(events below are injected with the real PID of a live fake stealer, as event 4663 would provide)")
        cfg2 = Config()
        cfg2.respond = "kill"
        eng2 = Engine(cfg2, m, EvidenceLog(evidence_path()), Alerter(quiet=False))
        proc = subprocess.Popen([sys.executable, "-I", "-c", _STEALER, json.dumps(loot), "30"],
                                stdout=subprocess.DEVNULL)
        time.sleep(1.0)
        for d in planted:
            if d.path in loot:
                eng2.submit(AccessEvent(time.time(), d.path, "read", pid=proc.pid,
                                        process_path=sys.executable, source="simulated"))
        eng2._pool.shutdown(wait=True)
        try:
            code = proc.wait(timeout=5)
            _out(paint(f"\n-> stealer process (pid {proc.pid}) was terminated by DecoyGuard (exit code {code})", "malicious"))
        except subprocess.TimeoutExpired:
            proc.kill()
            _out("-> stealer survived (response did not trigger)")

        ok, n, _ = EvidenceLog.verify(evidence_path())
        _out(f"\nevidence log: {n} hash-chained records, intact={ok}")
        leak_hit = [d for d in planted if d.id == "desktop-passwords"][0]
        _out(f"canary of 'desktop-passwords' = {leak_hit.canary} -> `decoyguard grep <dump>` would pin any leak to that decoy")
        return 0
    finally:
        os.environ.pop("DECOYGUARD_HOME", None)
        shutil.rmtree(root, ignore_errors=True)


# --------------------------------------------------------------------------- main
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="decoyguard",
                                description="Catch infostealers with decoy credentials, cookies, wallets and keys.")
    p.add_argument("--version", action="version", version=f"decoyguard {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("plant", help="create decoy files (never overwrites existing files)")
    s.add_argument("--only", help=f"comma list of categories or decoy ids ({', '.join(CATEGORIES)})")
    s.add_argument("--sandbox", metavar="DIR", help="plant inside DIR instead of the real profile (for testing)")
    s.set_defaults(fn=cmd_plant)

    sub.add_parser("status", help="list decoys and their health").set_defaults(fn=cmd_status)
    sub.add_parser("arm", help="Windows/admin: enable audit policy + SACLs on decoys").set_defaults(fn=cmd_arm)
    sub.add_parser("disarm", help="remove audit SACLs").set_defaults(fn=cmd_disarm)

    s = sub.add_parser("watch", help="monitor decoys and react")
    s.add_argument("--backend", choices=["auto", "audit", "poll"], default="auto")
    s.add_argument("--respond", choices=["alert", "suspend", "kill"], help="what to do with a 'malicious' process")
    s.add_argument("--webhook", help="Slack/Discord/generic JSON webhook URL")
    s.add_argument("--log-start", action="store_true", help="write a start notice to the evidence log")
    s.set_defaults(fn=cmd_watch)

    sub.add_parser("rotate", help="regenerate all decoys with fresh content and new canaries").set_defaults(fn=cmd_rotate)
    sub.add_parser("unplant", help="remove every decoy we created").set_defaults(fn=cmd_unplant)

    s = sub.add_parser("grep", help="search files/folders for leaked decoy data (canaries, plain/UTF-16/base64)")
    s.add_argument("paths", nargs="+")
    s.set_defaults(fn=cmd_grep)

    sub.add_parser("verify-log", help="verify the evidence hash chain").set_defaults(fn=cmd_verify_log)
    sub.add_parser("doctor", help="check prerequisites").set_defaults(fn=cmd_doctor)
    sub.add_parser("demo", help="self-contained demonstration in a sandbox").set_defaults(fn=cmd_demo)
    sub.add_parser("config", help="show configuration").set_defaults(fn=cmd_config)

    s = sub.add_parser("allow", help="allow-list a process path pattern (e.g. your backup tool)")
    s.add_argument("pattern")
    s.set_defaults(fn=cmd_allow)

    s = sub.add_parser("resume", help="resume a process that was suspended by --respond suspend")
    s.add_argument("pid", type=int)
    s.set_defaults(fn=cmd_resume)
    return p


def main(argv=None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except Exception:
            pass
    args = build_parser().parse_args(argv)
    try:
        return args.fn(args)
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
