"""Per-decoy canary identifiers and leak-hunting helpers.

Every decoy carries a unique canary id derived from a per-install secret seed.
If that id ever shows up in a stealer log, a paste, a dump or a C2 capture, you
know *which* decoy (and which generation of decoys) was exfiltrated - even when
the data was base64-encoded or UTF-16 encoded on the way out.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
from typing import List

CANARY_LEN = 12  # hex chars = 48 bits; accidental matches are negligible


def new_seed() -> str:
    return secrets.token_hex(16)


def canary_for(seed: str, relpath: str, generation: int) -> str:
    msg = f"{generation}|{relpath}".encode("utf-8")
    return hmac.new(seed.encode("utf-8"), msg, hashlib.sha256).hexdigest()[:CANARY_LEN]


def _b64_variants(data: bytes) -> List[bytes]:
    """Substrings of base64(data) that appear regardless of the 3-byte alignment."""
    out = []
    n = len(data)
    for k in range(3):
        enc = base64.b64encode(b"\x00" * k + data).decode("ascii")
        start = (0, 2, 3)[k]
        rem = (n + k) % 3
        end = len(enc) - {0: 0, 1: 3, 2: 2}[rem]
        piece = enc[start:end].rstrip("=")
        if len(piece) >= 8:
            out.append(piece.encode("ascii"))
    return out


def needles(canary: str) -> List[bytes]:
    """All byte patterns that prove a canary was copied (plain, upper, UTF-16, base64)."""
    forms = {canary, canary.upper()}
    result: List[bytes] = []
    for f in forms:
        ascii_b = f.encode("ascii")
        result.append(ascii_b)
        result.append(f.encode("utf-16le"))
        result.extend(_b64_variants(ascii_b))
        result.extend(_b64_variants(f.encode("utf-16le")))
    seen, uniq = set(), []
    for n in result:
        if n not in seen:
            seen.add(n)
            uniq.append(n)
    return uniq
