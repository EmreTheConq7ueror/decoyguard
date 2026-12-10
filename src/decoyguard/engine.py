"""Event pipeline: attribute -> score -> record -> alert -> respond."""
from __future__ import annotations

import threading
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from typing import Callable, Dict, Optional, Tuple

from . import procinfo
from .alerts import Alerter
from .config import Config
from .events import AccessEvent, norm
from .evidence import EvidenceLog
from .planter import Manifest
from .procinfo import ProcInfo
from .response import respond
from .scoring import Scorer, Verdict

ALERT_REPEAT_SECONDS = 30   # same actor, same-or-lower score: stay quiet for this long
LOOKUP_CACHE_SECONDS = 30


class Engine:
    def __init__(self, cfg: Config, manifest: Manifest, evidence: EvidenceLog, alerter: Alerter,
                 lookup: Callable[[int, str], ProcInfo] = procinfo.lookup):
        self.cfg, self.evidence, self.alerter, self._lookup = cfg, evidence, alerter, lookup
        self.scorer = Scorer(cfg)
        self.records: list = []          # in-memory copy of detections (used by demo / tests)
        self._by_path: Dict[str, object] = {}
        self._last_alert: Dict[str, Tuple[float, int]] = {}
        self._cache: Dict[int, Tuple[float, str, ProcInfo]] = {}
        self._lookup_lock = threading.Lock()
        self._pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix="dg-engine")
        self.reload(manifest)

    # ------------------------------------------------------------------ state
    def reload(self, manifest: Manifest) -> None:
        self._by_path = {norm(d.path): d for d in manifest.decoys}

    def decoy_paths(self):
        return [d.path for d in self._by_path.values()]

    def close(self) -> None:
        self._pool.shutdown(wait=True)

    # ----------------------------------------------------------------- intake
    def submit(self, ev: AccessEvent) -> None:
        self._pool.submit(self._safe_handle, ev)

    def _safe_handle(self, ev: AccessEvent) -> None:
        try:
            self.handle(ev)
        except Exception:
            traceback.print_exc()

    def _attribute(self, ev: AccessEvent) -> Optional[ProcInfo]:
        if ev.pid:
            with self._lookup_lock:
                hit = self._cache.get(ev.pid)
                if hit and time.time() - hit[0] < LOOKUP_CACHE_SECONDS and (
                        not ev.process_path or hit[1] == ev.process_path):
                    return hit[2]
                info = self._lookup(ev.pid, ev.process_path)
                if not info.alive and ev.process_path:
                    # already gone (short-lived stealer): keep what the audit event told us
                    info.exe = info.exe or ev.process_path
                self._cache[ev.pid] = (time.time(), ev.process_path, info)
                return info
        if ev.process_path:
            return ProcInfo(exe=ev.process_path, name=ev.process_path.rsplit("\\", 1)[-1])
        return None

    def handle(self, ev: AccessEvent) -> Optional[dict]:
        decoy = self._by_path.get(norm(ev.path))
        if decoy is None:
            return None
        proc = self._attribute(ev)
        verdict: Verdict = self.scorer.score(ev, proc, decoy.category)

        rec = {
            "type": "detection", "level": verdict.level, "score": verdict.score, "kind": ev.kind,
            "decoy_id": decoy.id, "category": decoy.category, "path": decoy.path, "canary": decoy.canary,
            "source": ev.source, "event_time": ev.ts, "process": proc.to_dict() if proc else None,
            "reasons": verdict.reasons,
        }
        if verdict.level == "malicious" and self.cfg.respond != "alert" and proc is not None:
            outcome, detail = respond(self.cfg.respond, proc, self.cfg)
            rec["response"] = f"{outcome}: {detail}"
        rec = self.evidence.append(rec)
        self.records.append(rec)

        if verdict.level in ("suspicious", "malicious") and self._should_alert(proc, verdict):
            self.alerter.alert(rec)
        return rec

    def _should_alert(self, proc: Optional[ProcInfo], verdict: Verdict) -> bool:
        key = Scorer.actor_key(proc)
        now = time.time()
        last = self._last_alert.get(key)
        if last and now - last[0] < ALERT_REPEAT_SECONDS and verdict.score <= last[1]:
            return False
        self._last_alert[key] = (now, verdict.score)
        return True

    def notice(self, level: str, message: str) -> dict:
        """Operational notices (tampering with audit config, backend errors...)."""
        rec = self.evidence.append({"type": "notice", "level": level, "message": message})
        self.alerter.alert(rec)
        return rec
