from __future__ import annotations

from pathlib import Path
from typing import Dict, List, Tuple

from .config import CONFIG

# ═══════════════════════════════════════════════════════════════
# DISCOVERY
# ═══════════════════════════════════════════════════════════════

KINDS: Tuple[str, ...] = ("master", "minion", "roster", "pki", "pillar", "state", "install")

_VERSION_GLOBS: Tuple[str, ...] = (
    "opt/saltstack/salt/lib/python3*/site-packages/salt/_version.txt", "usr/lib/python3*/*-packages/salt/_version.txt",
    "usr/lib/python3*/*-packages/salt-*.dist-info/METADATA", "usr/lib/python3*/*-packages/salt-*.egg-info/PKG-INFO",
    "usr/lib/python3*/*-packages/salt/version.py", "usr/lib/python2*/*-packages/salt/version.py",
)

def _sls_files(p: Path) -> List[Path]:
    out: List[Path] = []
    lim = int(CONFIG.get("max_files", 600))
    depth = int(CONFIG.get("max_depth", 8))
    base_depth = len(p.parts)
    try:
        for f in sorted(p.rglob("*.sls")):
            if any(part.startswith(".") for part in f.parts[base_depth:]):
                continue
            if len(f.parts) - base_depth > depth:
                continue
            if f.is_file():
                out.append(f)
            if len(out) >= lim:
                break
    except OSError:
        pass
    return out

def expand_input(p: Path, kind: str) -> List[Path]:
    """Turn a user-supplied path into the files Salt itself would read."""
    if kind in ("master", "minion"):
        incl = kind + ".d"
        if p.is_file():
            files = [p]
            if p.name == kind and (p.parent / incl).is_dir():
                files += sorted(x for x in (p.parent / incl).glob("*.conf") if x.is_file())
            return files
        if p.is_dir():
            if p.name == incl:
                return sorted(x for x in p.glob("*.conf") if x.is_file())
            files = [p / kind] if (p / kind).is_file() else []
            if (p / incl).is_dir():
                files += sorted(x for x in (p / incl).glob("*.conf") if x.is_file())
            return files
        return []
    if kind in ("pillar", "state"):
        return [p] if p.is_file() else _sls_files(p) if p.is_dir() else []
    if kind == "roster":
        return [p] if p.is_file() else ([p / "roster"] if (p / "roster").is_file() else [])
    if kind == "pki":
        if not p.is_dir():
            return []
        subs = [p / s for s in ("master", "minion") if (p / s).is_dir()]
        return subs or [p]
    if kind == "install":
        if p.is_file():
            return [p]
        found: List[Path] = []
        for g in _VERSION_GLOBS:
            found.extend(sorted(p.glob(g)))
        return found[:1]
    return []

def discover(base: Path) -> Dict[str, List[Path]]:
    found: Dict[str, List[Path]] = {k: [] for k in KINDS}
    cands = [base / "etc" / "salt", base / "usr" / "local" / "etc" / "salt"]
    if (base / "master").is_file() or (base / "minion").is_file():
        cands.insert(0, base)
    for d in cands:
        if not d.is_dir():
            continue
        if (d / "master").is_file() or (d / "master.d").is_dir():
            found["master"].append(d)
        if (d / "minion").is_file() or (d / "minion.d").is_dir():
            found["minion"].append(d)
        if (d / "roster").is_file():
            found["roster"].append(d / "roster")
        if (d / "pki").is_dir():
            found["pki"].append(d / "pki")
    for sub, kind in (("srv/salt", "state"), ("srv/pillar", "pillar")):
        if (base / sub).is_dir():
            found[kind].append(base / sub)
    for g in _VERSION_GLOBS:
        hits = sorted(base.glob(g))
        if hits:
            found["install"].append(hits[0])
            break
    return found
