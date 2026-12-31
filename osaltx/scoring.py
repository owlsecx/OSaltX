from __future__ import annotations

from .presence import path_is_dir
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from .checks_master import _SYS_ROOTS, audit_master, master_summary
from .checks_minion import audit_minion, minion_summary
from .checks_pillar import audit_pillar, tree_summary
from .checks_roster_pki import audit_install, audit_pki, audit_roster, install_summary, pki_summary, roster_summary
from .checks_shared import check_perms
from .checks_state import audit_state
from .colours import C
from .config import CONFIG
from .discovery import KINDS, expand_input
from .doc_model import Doc
from .findings import PRODUCTS, SEVERITIES, _SEV_PENALTY, _SEV_RANK, sev_at_least
from .identity import __version__
from .paths import Ctx
from .rules import finding
from .safe_run import _safe_run
from .ui import stamp
from .value_helpers import as_list, find_version_in_text, is_templated

# ═══════════════════════════════════════════════════════════════
# SCORING & ORCHESTRATION
# ═══════════════════════════════════════════════════════════════

def _letter(score: int) -> str:
    for th, g in ((95, "A+"), (85, "A"), (75, "B"), (60, "C"), (45, "D"), (30, "E")):
        if score >= th:
            return g
    return "F"

_GRADE_COLOR = {"A+": C.GREEN + C.BOLD, "A": C.GREEN, "B": C.GREEN, "C": C.YELLOW,
                "D": C.ORANGE, "E": C.RED, "F": C.RED + C.BOLD}

def grade_color(g: str) -> str:
    return _GRADE_COLOR.get(g, C.WHITE)

def compute_score(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    pen = 0
    per_rule: Dict[str, int] = {}
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        p = _SEV_PENALTY.get(f["severity"], 0)
        # diminishing returns for repeats of the same rule
        n = per_rule.get(f["rule"], 0)
        per_rule[f["rule"]] = n + 1
        pen += int(p / (1 + n))
    score = max(0, 100 - pen)
    g = _letter(score)
    if counts["critical"] and g not in ("E", "F"):
        g = "E"
    elif counts["high"] >= 3 and g in ("A+", "A", "B", "C"):
        g = "D"
    return {"score": score, "grade": g, "counts": counts}

def dedupe(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen: Set[Tuple[str, str, str, int]] = set()
    out = []
    for f in findings:
        k = (f["rule"], f["evidence"], f["file"], f["line"])
        if k in seen:
            continue
        seen.add(k)
        out.append(f)
    return out

def sort_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return sorted(findings, key=lambda f: (-_SEV_RANK.get(f["severity"], 0), f["rule"],
                                           f["file"], f["line"]))

_AUDITORS: Dict[str, Tuple[Any, Any]] = {
    "master":  (audit_master, master_summary),
    "minion":  (audit_minion, minion_summary),
    "pillar":  (audit_pillar, tree_summary),
    "state":   (audit_state, tree_summary),
    "roster":  (audit_roster, roster_summary),
    "pki":     (audit_pki, pki_summary),
    "install": (audit_install, install_summary),
}

def audit_doc(d: Doc) -> Dict[str, Any]:
    t0 = time.time()
    if d.kind != "pki" and not d.files and not d.read_errors and d.paths:
        d.load()
    ff: List[Dict[str, Any]] = []
    for disp, e in d.read_errors:
        ff.append(finding("OSX-085", file=disp, evidence=e))
    summary: Dict[str, Any] = {}
    role = PRODUCTS.get(d.kind, d.kind)
    fn, sfn = _AUDITORS[d.kind]
    _safe_run(ff, lambda: fn(d), d.display)
    try:
        summary = sfn(d)
        role = summary.get("role", role)
    except Exception as e:
        ff.append(finding("OSX-084", file=d.display, evidence=type(e).__name__ + ": " + str(e)))
    if d.kind in ("master", "minion", "roster", "pillar", "state"):
        _safe_run(ff, lambda: check_perms(d), d.display)
    if d.kind in ("master", "minion"):
        ff.append(finding("OSX-083", file=d.display, evidence=role + ", " + str(len(d.data)) + " top-level keys, " + str(len(d.files)) + " file(s)"))
    ff = sort_findings(dedupe(ff))
    return {
        "target": d.display, "path": str(d.paths[0]) if d.paths else d.display,
        "kind": d.kind, "role": role, "summary": summary, "findings": ff,
        "score": compute_score(ff), "elapsed": round(time.time() - t0, 3),
        "timestamp": stamp(utc=True) + "Z",
    }

def _follow_master(d: Doc, ctx: Ctx, seen: Set[str], extra: Dict[str, List[Path]]) -> None:
    """Queue pki_dir / file_roots / pillar_roots referenced by a master config."""
    if not CONFIG.get("follow_roots", True):
        return
    default_pki = "/etc/salt/pki/" + d.kind
    pki = d.ctx.real(str(d.get("pki_dir", default_pki)))
    beside = bool(d.paths) and any((base / "pki").resolve() == pki.parent.resolve() for base in (d.paths[0].parent, d.paths[0].parent.parent))
    if (d.has("pki_dir") or ctx.root or beside) and path_is_dir(pki) and str(pki.resolve()) not in seen:
        extra["pki"].append(pki)
        seen.add(str(pki.resolve()))
    if d.kind != "master":
        return
    for key, kind in (("file_roots", "state"), ("pillar_roots", "pillar")):
        roots = d.get(key)
        if not isinstance(roots, dict):
            continue
        for _env, dirs in roots.items():
            for x in as_list(dirs):
                s = str(x)
                if is_templated(s) or (s.rstrip("/") or "/") in _SYS_ROOTS:
                    continue
                rp = d.ctx.real(s)
                if path_is_dir(rp) and str(rp.resolve()) not in seen and (d.has(key) and (ctx.root or rp.is_absolute())):
                    extra[kind].append(rp)
                    seen.add(str(rp.resolve()))

def audit_targets(targets: Dict[str, List[Path]], ctx: Ctx, salt_version: Optional[str] = None) -> Dict[str, Any]:
    """targets: kind → list of files / directories."""
    reports: List[Dict[str, Any]] = []
    seen: Set[str] = {str(p.resolve()) for k in KINDS for p in targets.get(k, [])}
    extra: Dict[str, List[Path]] = {k: [] for k in KINDS}
    versions: List[Tuple[str, str]] = [(salt_version, "--salt-version")] if salt_version else []

    def run(kind: str, paths: List[Path], disp: str) -> Optional[Doc]:
        if not paths:
            return None
        d = Doc(kind, paths, ctx, disp).load()
        reports.append(audit_doc(d))
        return d

    for kind in ("master", "minion", "roster", "pki", "pillar", "state"):
        for p in list(targets.get(kind, [])) + extra.get(kind, []):
            if kind == "pki":
                for sub in expand_input(p, "pki"):
                    run("pki", [sub], ctx.display(sub) + "/")
                continue
            d = run(kind, expand_input(p, kind), ctx.display(p) + ("/" if path_is_dir(p) else ""))
            if d is not None and kind in ("master", "minion"):
                versions += [(v, sf.disp) for sf in d.files for v in [find_version_in_text(sf.text)] if v]
                _follow_master(d, ctx, seen, extra)
    if not salt_version:
        for p in targets.get("install", []):
            d = Doc("install", expand_input(p, "install"), ctx, ctx.display(p)).load()
            if d.version:
                versions.insert(0, (d.version, d.version_src))
                break
    if versions:
        d = Doc("install", [], ctx, versions[0][1])
        d.version, d.version_src = versions[0]
        reports.append(audit_doc(d))
    allf = [f for r in reports for f in r["findings"]]
    return {"tool": "OSaltX", "version": __version__, "generated": stamp(utc=True) + "Z",
            "root": str(ctx.root) if ctx.root else None, "reports": reports,
            "overall": compute_score(allf)}

def filter_min(result: Dict[str, Any], min_sev: str) -> Dict[str, Any]:
    if min_sev in ("info", "pass", ""):
        return result
    out = dict(result)
    out["reports"] = []
    for r in result["reports"]:
        r2 = dict(r)
        r2["findings"] = [f for f in r["findings"] if sev_at_least(f["severity"], min_sev)]
        out["reports"].append(r2)
    return out

def worst_severity(result: Dict[str, Any]) -> str:
    best = "pass"
    for r in result["reports"]:
        for f in r["findings"]:
            if _SEV_RANK.get(f["severity"], 0) > _SEV_RANK.get(best, 0):
                best = f["severity"]
    return best
