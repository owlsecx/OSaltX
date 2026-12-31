from __future__ import annotations

import re
from typing import Any, Dict, List

from .checks_shared import check_hygiene, scan_secret_leaves
from .doc_model import Doc, SaltFile
from .findings import PRODUCTS
from .knowledge import _PGP_RE
from .rules import finding
from .safe_run import _safe_run
from .value_helpers import as_list, is_wild_tgt

# ═══════════════════════════════════════════════════════════════
# PILLAR CHECKS
# ═══════════════════════════════════════════════════════════════

_SECRETY_SLS_RE = re.compile(r"(secret|password|passwd|cred|key|token|vault|private|cert|ssl|tls)", re.I)

def check_pillar_file(d: Doc, sf: SaltFile) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    gpg = "gpg" in sf.renderer
    pgp_blocks = len(_PGP_RE.findall(sf.text))
    if pgp_blocks:
        out.append(finding("OSX-046", file=sf.disp, evidence=str(pgp_blocks) + " PGP block(s)" +
                           ("" if gpg else " — but no |gpg renderer in shebang")))
    if sf.path.name == "top.sls":
        for env, tgts in sf.data.items():
            if not isinstance(tgts, dict):
                continue
            for tgt, slss in tgts.items():
                if not is_wild_tgt(str(tgt)):
                    continue
                for s in as_list(slss):
                    if isinstance(s, str) and _SECRETY_SLS_RE.search(s):
                        out.append(finding("OSX-045", file=sf.disp, line=sf.find_line(s), evidence=str(env) + " / '" + str(tgt) + "' → " + s))
        return out
    note = (" (gpg renderer present but value not encrypted)" if gpg else " — renderer: " + (sf.renderer or "jinja|yaml (no gpg)"))
    out.extend(scan_secret_leaves(sf, "OSX-042", note))
    return out

def audit_pillar(d: Doc) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    for sf in d.files:
        _safe_run(ff, lambda sf=sf: check_pillar_file(d, sf), sf.disp)
    _safe_run(ff, lambda: check_hygiene(d), d.display)
    return ff

def tree_summary(d: Doc) -> Dict[str, Any]:
    gpg = sum(1 for f in d.files if "gpg" in f.renderer)
    jin = sum(1 for f in d.files if f.y.jinja)
    return {"role": PRODUCTS.get(d.kind, d.kind), "sls files": str(len(d.files)),
            "gpg renderer": str(gpg) + " file(s)", "jinja": str(jin) + " file(s)"}
