"""Plant, track, rotate and remove decoy files.

Safety rules (enforced here, covered by tests):
  * an existing file is NEVER overwritten or modified
  * browser decoys only go next to a browser that is really installed
    (a fake 'Profile 98' folder inside its User Data directory)
  * every file and every directory we create is recorded, so `unplant`
    removes exactly what we added and nothing else
"""
from __future__ import annotations

import hashlib
import json
import os
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

from . import canary as canary_mod
from .config import IS_WINDOWS, manifest_path
from .decoys import SPECS, Ctx, DecoySpec

ATIME_SENTINEL_AGE = 86400 * 2  # decoys are back-dated so any later read is detectable


@dataclass
class PlantedDecoy:
    id: str
    category: str
    path: str
    canary: str
    sha256: str
    size: int
    generation: int
    planted_at: float
    desc: str = ""
    created_dirs: List[str] = field(default_factory=list)


@dataclass
class Manifest:
    seed: str = field(default_factory=canary_mod.new_seed)
    generation: int = 0
    sandbox: Optional[str] = None
    audit_armed: bool = False
    decoys: List[PlantedDecoy] = field(default_factory=list)
    retired_canaries: List[dict] = field(default_factory=list)

    @classmethod
    def load(cls, path: Optional[Path] = None) -> "Manifest":
        path = path or manifest_path()
        if not path.exists():
            return cls()
        raw = json.loads(path.read_text(encoding="utf-8"))
        m = cls(seed=raw["seed"], generation=raw.get("generation", 0), sandbox=raw.get("sandbox"),
                audit_armed=raw.get("audit_armed", False), retired_canaries=raw.get("retired_canaries", []))
        m.decoys = [PlantedDecoy(**d) for d in raw.get("decoys", [])]
        return m

    def save(self, path: Optional[Path] = None) -> None:
        path = path or manifest_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(asdict(self), indent=2), encoding="utf-8")
        os.replace(tmp, path)

    def all_canaries(self) -> Dict[str, dict]:
        """canary id -> info, including canaries of decoys that were rotated out."""
        out = {d.canary: {"id": d.id, "path": d.path, "generation": d.generation, "active": True}
               for d in self.decoys}
        for r in self.retired_canaries:
            out.setdefault(r["canary"], {**r, "active": False})
        return out


# ------------------------------------------------------------------- locations
def _known_folder(csidl: int) -> Optional[Path]:
    if not IS_WINDOWS:
        return None
    try:
        import ctypes
        buf = ctypes.create_unicode_buffer(260)
        if ctypes.windll.shell32.SHGetFolderPathW(None, csidl, None, 0, buf) == 0 and buf.value:
            return Path(buf.value)
    except Exception:
        pass
    return None


def system_bases() -> Dict[str, Path]:
    home = Path.home()
    if IS_WINDOWS:
        appdata = Path(os.environ.get("APPDATA") or home / "AppData" / "Roaming")
        local = Path(os.environ.get("LOCALAPPDATA") or home / "AppData" / "Local")
    else:
        appdata = home / ".config"
        local = home / ".local" / "share"
    return {
        "home": home,
        "appdata": appdata,
        "localappdata": local,
        "documents": _known_folder(5) or home / "Documents",   # CSIDL_PERSONAL (follows OneDrive redirection)
        "desktop": _known_folder(0x10) or home / "Desktop",    # CSIDL_DESKTOPDIRECTORY
    }


def sandbox_bases(root: Path) -> Dict[str, Path]:
    return {
        "home": root / "home",
        "appdata": root / "home" / "AppData" / "Roaming",
        "localappdata": root / "home" / "AppData" / "Local",
        "documents": root / "home" / "Documents",
        "desktop": root / "home" / "Desktop",
    }


# ---------------------------------------------------------------------- planting
def _missing_parents(target: Path) -> List[Path]:
    missing: List[Path] = []
    p = target.parent
    while not p.exists():
        missing.append(p)
        if p.parent == p:
            break
        p = p.parent
    return list(reversed(missing))  # top-down


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def plant(
    manifest: Manifest,
    bases: Dict[str, Path],
    only: Optional[Iterable[str]] = None,
    force_anchors: bool = False,
    specs: Optional[List[DecoySpec]] = None,
) -> Tuple[List[PlantedDecoy], List[Tuple[str, str]]]:
    """Create decoys. Returns (planted, skipped[(spec id, reason)])."""
    only_set = set(only) if only else None
    planted: List[PlantedDecoy] = []
    skipped: List[Tuple[str, str]] = []
    gen = manifest.generation or 1
    manifest.generation = gen
    have = {d.id for d in manifest.decoys}

    for spec in (specs or SPECS):
        if only_set and spec.category not in only_set and spec.id not in only_set:
            continue
        if spec.id in have:
            skipped.append((spec.id, "already planted"))
            continue
        base = bases[spec.base]
        if spec.anchor and not force_anchors and not (base / spec.anchor).is_dir():
            skipped.append((spec.id, f"'{spec.anchor}' not present (software not installed)"))
            continue
        target = base / Path(*spec.rel.split("/"))
        if target.exists():
            skipped.append((spec.id, "file already exists - never overwritten"))
            continue
        if not force_anchors and spec.base in ("documents", "desktop") and not base.is_dir():
            skipped.append((spec.id, f"base folder {base} missing"))
            continue

        cid = canary_mod.canary_for(manifest.seed, spec.id, gen)
        data = spec.gen(Ctx(cid))
        new_dirs = _missing_parents(target)
        target.parent.mkdir(parents=True, exist_ok=True)
        with open(target, "xb") as fh:  # 'x' = fail instead of overwrite (race-safe)
            fh.write(data)
        st = target.stat()
        # Back-date atime so that any later *read* moves it (used by the portable poll backend).
        os.utime(target, ns=(st.st_mtime_ns - ATIME_SENTINEL_AGE * 10**9, st.st_mtime_ns))
        rec = PlantedDecoy(
            id=spec.id, category=spec.category, path=str(target), canary=cid, sha256=_sha256(data),
            size=len(data), generation=gen, planted_at=time.time(), desc=spec.desc,
            created_dirs=[str(d) for d in new_dirs],
        )
        manifest.decoys.append(rec)
        planted.append(rec)
    return planted, skipped


def unplant(manifest: Manifest, retire: bool = False) -> Tuple[int, int]:
    """Remove every decoy we planted (and directories we created if now empty)."""
    removed = 0
    dirs: List[str] = []
    for d in manifest.decoys:
        p = Path(d.path)
        try:
            if p.exists():
                p.unlink()
                removed += 1
        except OSError:
            pass
        dirs.extend(d.created_dirs)
        if retire:
            manifest.retired_canaries.append({"canary": d.canary, "id": d.id, "path": d.path,
                                              "generation": d.generation, "sha256": d.sha256})
    gone = 0
    for dpath in sorted(set(dirs), key=len, reverse=True):  # deepest first
        try:
            Path(dpath).rmdir()  # only succeeds when empty
            gone += 1
        except OSError:
            pass
    manifest.decoys = []
    return removed, gone


def rotate(manifest: Manifest, bases: Dict[str, Path], force_anchors: bool = False
           ) -> Tuple[List[PlantedDecoy], List[Tuple[str, str]]]:
    """Replace all decoys with fresh content and new canaries (old canaries stay greppable)."""
    ids = [d.id for d in manifest.decoys]
    unplant(manifest, retire=True)
    manifest.generation += 1
    specs = [s for s in SPECS if s.id in set(ids)]
    return plant(manifest, bases, force_anchors=force_anchors, specs=specs)
