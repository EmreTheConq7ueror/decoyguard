"""Portable poll backend: modification, deletion and (best-effort) read detection."""
from __future__ import annotations

import os
import threading
import time
from typing import Callable, Dict, Iterable, Tuple

from .events import AccessEvent

Snapshot = Tuple[int, int, int]  # mtime_ns, size, atime_ns


class PollMonitor:
    """Watches decoys by stat().

    * modify / delete / rename: reliable.
    * read: relies on the filesystem updating *last access time*. Planted decoys are back-dated,
      so any later read moves atime. Works on NTFS when last-access updates are enabled (default
      'system managed' on current Windows) and on 'strictatime' mounts; relatime/noatime weaken it.
    * cannot say WHO did it - use the Windows 'audit' backend for attribution.
    """
    name = "poll"

    def __init__(self, get_paths: Callable[[], Iterable[str]], interval: float = 1.0):
        self.get_paths = get_paths
        self.interval = interval
        self._state: Dict[str, Snapshot | None] = {}

    @staticmethod
    def _snap(path: str) -> Snapshot | None:
        try:
            st = os.stat(path)
        except OSError:
            return None
        return (st.st_mtime_ns, st.st_size, st.st_atime_ns)

    def sweep(self, emit: Callable[[AccessEvent], None]) -> None:
        now = time.time()
        for path in list(self.get_paths()):
            cur = self._snap(path)
            if path not in self._state:
                self._state[path] = cur       # first sight = baseline, no event
                continue
            prev = self._state[path]
            if prev is None:
                self._state[path] = cur       # was already reported missing
                continue
            if cur is None:
                emit(AccessEvent(now, path, "delete", source="poll"))
            elif (cur[0], cur[1]) != (prev[0], prev[1]):
                emit(AccessEvent(now, path, "modify", source="poll"))
            elif cur[2] != prev[2]:
                emit(AccessEvent(now, path, "read", source="poll"))
            self._state[path] = cur

    def run(self, stop: threading.Event, emit: Callable[[AccessEvent], None]) -> None:
        while not stop.is_set():
            self.sweep(emit)
            stop.wait(self.interval)
