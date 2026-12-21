from __future__ import annotations

import ipaddress
import re
from typing import Any, Dict, List

from .checks_shared import check_config_secrets, check_hygiene, check_logging, check_transport
from .doc_model import Doc
from .knowledge import _SPOOFABLE_GRAINS
from .rules import finding
from .safe_run import _safe_run
from .value_helpers import as_list, is_templated, tb

# ═══════════════════════════════════════════════════════════════
# MINION CHECKS
# ═══════════════════════════════════════════════════════════════

def check_minion_trust(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    masters = [str(x) for x in as_list(d.get("master", "salt"))]
    finger = d.get("master_finger")
    mtype = str(d.get("master_type", "str") or "str").lower()
    if mtype == "disable" or str(d.get("file_client", "")).lower() == "local" and not d.has("master"):
        return out
    mev = "master: " + ", ".join(masters) + ("" if d.has("master") else " (default)")
    if not finger or is_templated(finger):
        out.append(d.f("OSX-057", "master" if d.has("master") else "id", mev + ", master_finger unset"))
        ips = []
        for m in masters:
            h = m.split(":")[0] if m.count(":") == 1 else m
            try:
                ipaddress.ip_address(h.strip("[]"))
                ips.append(m)
            except ValueError:
                pass
        if ips:
            out.append(d.f("OSX-059", "master", "master: " + ", ".join(ips) + " (IP literal), no master_finger"))
    verify = tb(d.get("verify_master_pubkey_sign"))
    if not verify:
        out.append(d.f("OSX-058", "verify_master_pubkey_sign" if d.has("verify_master_pubkey_sign") else "master",
                       "verify_master_pubkey_sign: " + str(d.get("verify_master_pubkey_sign", "False (default)"))))
    if finger and not is_templated(finger) and verify:
        out.append(finding("OSX-086", file=d.where("master_finger")[0], line=d.where("master_finger")[1],
                           evidence="master_finger " + str(finger)[:23] + "… + verify_master_pubkey_sign"))
    mf = d.get("mine_functions")
    if isinstance(mf, dict):
        for alias, spec in mf.items():
            fn = str(alias)
            for x in as_list(spec):
                if isinstance(x, dict) and "mine_function" in x:
                    fn = str(x["mine_function"])
            if re.match(r"^cmd\.(run|shell|script|exec_code)", fn) or re.match(r"^(cmd\.|shadow\.|pillar\.)", fn):
                out.append(d.f("OSX-061", "mine_functions", "mine_functions." + str(alias) + " → " + fn, [str(alias)]))
    ag = [str(x) for x in as_list(d.get("autosign_grains"))]
    spoof = [g for g in ag if g in _SPOOFABLE_GRAINS]
    if spoof:
        out.append(d.f("OSX-062", "autosign_grains", "autosign_grains: " + ", ".join(spoof)))
    for key in ("ignore_host_keys", "no_host_keys"):
        if tb(d.get(key)):
            out.append(d.f("OSX-065", key, key + ": True"))
    return out

def minion_summary(d: Doc) -> Dict[str, Any]:
    return {"role": "salt-minion",
        "master": ", ".join(str(x) for x in as_list(d.get("master", "salt (default)"))),
        "master_finger": "pinned" if d.get("master_finger") else "unset",
        "verify_signature": str(bool(tb(d.get("verify_master_pubkey_sign")))),
        "transport": str(d.get("transport", "zeromq")),
        "id": str(d.get("id", "(hostname)")),
        "log_level": str(d.get("log_level", "warning")),
        "files": str(len(d.files))}

def audit_minion(d: Doc) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    for fn in (check_minion_trust, check_transport, check_logging, check_config_secrets, check_hygiene):
        _safe_run(ff, lambda fn=fn: fn(d), d.display)
    return ff
