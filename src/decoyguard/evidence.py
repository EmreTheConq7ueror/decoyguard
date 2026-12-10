"""Tamper-evident evidence log.

Each JSONL record embeds the SHA-256 of the previous record, forming a hash
chain. Editing or deleting a record in the middle breaks the chain and
`verify` reports the first bad line. (Truncating the *tail* is invisible to
any local-only chain - forward the head hash via the webhook to anchor it.)
"""
from __future__ import annotations

import hashlib
import json
import threading
import time
from pathlib import Path
from typing import Optional, Tuple

GENESIS = "0" * 64


def _digest(rec: dict) -> str:
    body = {k: v for k, v in rec.items() if k != "hash"}
    blob = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(blob.encode("ascii")).hexdigest()


class EvidenceLog:
    def __init__(self, path: Path):
        self.path = Path(path)
        self._lock = threading.Lock()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._seq, self._prev = self._tail()

    def _tail(self) -> Tuple[int, str]:
        if not self.path.exists():
            return 0, GENESIS
        last = None
        with open(self.path, "r", encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    last = line
        if not last:
            return 0, GENESIS
        rec = json.loads(last)
        return rec["seq"], rec["hash"]

    def append(self, record: dict) -> dict:
        with self._lock:
            rec = dict(record)
            self._seq += 1
            rec["seq"] = self._seq
            rec["time"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            rec["prev"] = self._prev
            rec["hash"] = _digest(rec)
            with open(self.path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(rec, sort_keys=True, ensure_ascii=True) + "\n")
            self._prev = rec["hash"]
            return rec

    @staticmethod
    def verify(path: Path) -> Tuple[bool, int, Optional[str]]:
        """-> (ok, records_checked, problem description)"""
        path = Path(path)
        if not path.exists():
            return True, 0, None
        prev, n = GENESIS, 0
        with open(path, "r", encoding="utf-8") as fh:
            for lineno, line in enumerate(fh, start=1):
                if not line.strip():
                    continue
                try:
                    rec = json.loads(line)
                except ValueError:
                    return False, n, f"line {lineno}: not valid JSON"
                if rec.get("prev") != prev:
                    return False, n, f"line {lineno}: chain broken (record removed or reordered)"
                if rec.get("seq") != n + 1:
                    return False, n, f"line {lineno}: unexpected sequence number"
                if _digest(rec) != rec.get("hash"):
                    return False, n, f"line {lineno}: record was modified"
                prev, n = rec["hash"], n + 1
        return True, n, None
