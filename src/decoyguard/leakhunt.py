"""Hunt for exfiltrated decoys: search files/dirs for any known canary (plain, UTF-16, base64)."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
from typing import Dict, Iterator, List, Tuple

from . import canary as canary_mod
from .planter import Manifest

MAX_FILE = 512 * 1024 * 1024
CHUNK = 4 * 1024 * 1024


def _iter_files(targets: List[Path]) -> Iterator[Path]:
    for t in targets:
        if t.is_file():
            yield t
        elif t.is_dir():
            for root, _, files in os.walk(t):
                for f in files:
                    yield Path(root) / f


def scan(manifest: Manifest, targets: List[Path]) -> List[Tuple[str, str, dict]]:
    """-> [(file, how, canary_info)]. Also matches byte-identical copies (sha256) of decoy files."""
    known = manifest.all_canaries()
    patterns: List[Tuple[bytes, str]] = []
    for cid in known:
        for n in canary_mod.needles(cid):
            patterns.append((n, cid))
    hashes: Dict[str, str] = {d.sha256: d.canary for d in manifest.decoys}
    for r in manifest.retired_canaries:
        if r.get("sha256"):
            hashes[r["sha256"]] = r["canary"]
    overlap = max((len(p) for p, _ in patterns), default=1)

    hits: List[Tuple[str, str, dict]] = []
    for f in _iter_files(targets):
        try:
            if f.stat().st_size > MAX_FILE:
                continue
            found: Dict[str, str] = {}
            h = hashlib.sha256()
            tail = b""
            with open(f, "rb") as fh:
                while True:
                    chunk = fh.read(CHUNK)
                    if not chunk:
                        break
                    h.update(chunk)
                    buf = tail + chunk
                    for pat, cid in patterns:
                        if cid not in found and pat in buf:
                            found[cid] = "canary string"
                    tail = buf[-overlap:]
            if h.hexdigest() in hashes:
                found.setdefault(hashes[h.hexdigest()], "identical copy of decoy file")
            for cid, how in found.items():
                hits.append((str(f), how, known.get(cid, {"id": "?"}) | {"canary": cid}))
        except OSError:
            continue
    return hits
