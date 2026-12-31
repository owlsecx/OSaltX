from __future__ import annotations

from .presence import path_is_dir, path_is_file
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
            if path_is_file(f):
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
        if path_is_file(p):
            files = [p]
            if p.name == kind and path_is_dir(p.parent / incl):
                files += sorted(x for x in (p.parent / incl).glob("*.conf") if path_is_file(x))
            return files
        if path_is_dir(p):
            if p.name == incl:
                return sorted(x for x in p.glob("*.conf") if path_is_file(x))
            files = [p / kind] if path_is_file(p / kind) else []
            if path_is_dir(p / incl):
                files += sorted(x for x in (p / incl).glob("*.conf") if path_is_file(x))
            return files
        return []
    if kind in ("pillar", "state"):
        return [p] if path_is_file(p) else _sls_files(p) if path_is_dir(p) else []
    if kind == "roster":
        return [p] if path_is_file(p) else ([p / "roster"] if path_is_file(p / "roster") else [])
    if kind == "pki":
        if not path_is_dir(p):
            return []
        subs = [p / s for s in ("master", "minion") if path_is_dir(p / s)]
        return subs or [p]
    if kind == "install":
        if path_is_file(p):
            return [p]
        found: List[Path] = []
        for g in _VERSION_GLOBS:
            found.extend(sorted(p.glob(g)))
        return found[:1]
    return []

def discover(base: Path) -> Dict[str, List[Path]]:
    found: Dict[str, List[Path]] = {k: [] for k in KINDS}
    cands = [base / "etc" / "salt", base / "usr" / "local" / "etc" / "salt"]
    if path_is_file(base / "master") or path_is_file(base / "minion"):
        cands.insert(0, base)
    for d in cands:
        if not path_is_dir(d):
            continue
        if path_is_file(d / "master") or path_is_dir(d / "master.d"):
            found["master"].append(d)
        if path_is_file(d / "minion") or path_is_dir(d / "minion.d"):
            found["minion"].append(d)
        if path_is_file(d / "roster"):
            found["roster"].append(d / "roster")
        if path_is_dir(d / "pki"):
            found["pki"].append(d / "pki")
    for sub, kind in (("srv/salt", "state"), ("srv/pillar", "pillar")):
        if path_is_dir(base / sub):
            found[kind].append(base / sub)
    for g in _VERSION_GLOBS:
        hits = sorted(base.glob(g))
        if hits:
            found["install"].append(hits[0])
            break
    return found
