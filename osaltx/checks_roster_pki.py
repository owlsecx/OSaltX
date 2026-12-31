from __future__ import annotations

from .presence import path_entries, path_is_dir, path_is_file
import re
from pathlib import Path
from typing import Any, Dict, List

from .config import CONFIG
from .doc_model import Doc
from .paths import file_mode, is_group_readable, is_group_writable, is_world_readable, is_world_writable, mode_str
from .rules import RULES, finding
from .value_helpers import is_literal_secret, mask_secret, parse_version, tb, version_cves

# ═══════════════════════════════════════════════════════════════
# ROSTER / PKI / INSTALL CHECKS
# ═══════════════════════════════════════════════════════════════

def audit_roster(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for sf in d.files:
        for host, conf in sf.data.items():
            if not isinstance(conf, dict):
                continue
            for k in ("passwd", "password", "sudo_password"):
                v = conf.get(k)
                if v is not None and is_literal_secret(v):
                    out.append(finding("OSX-064", file=sf.disp, line=sf.line([host, k]), evidence=str(host) + "." + k + ": " + mask_secret(v)))
            for k in ("ignore_host_keys", "no_host_keys"):
                if tb(conf.get(k)):
                    out.append(finding("OSX-065", file=sf.disp, line=sf.line([host, k]), evidence=str(host) + "." + k + ": True"))
            pk = conf.get("priv")
            if pk and CONFIG.get("check_perms", True):
                rp = d.ctx.real(str(pk))
                if path_is_file(rp) and is_world_readable(rp):
                    out.append(finding("OSX-069", file=d.ctx.display(rp), evidence="ssh key mode " + mode_str(rp)))
    return out

def roster_summary(d: Doc) -> Dict[str, Any]:
    n = sum(len([h for h in f.data if isinstance(f.data[h], dict)]) for f in d.files)
    return {"role": "salt-ssh roster", "hosts": str(n)}

_PRIV_KEY_NAMES = re.compile(r"^(master|minion|master_sign|syndic_master|minion_master_sign)?.*\.(pem|key|rsa)$")

def _is_private_key(p: Path) -> bool:
    n = p.name
    if n.endswith((".pub", ".crt")) or ".pub." in n:
        return False
    if _PRIV_KEY_NAMES.match(n):
        return True
    try:
        head = p.read_bytes()[:64]
        return b"PRIVATE KEY" in head
    except OSError:
        return False

def audit_pki(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    root = d.paths[0]
    disp = d.ctx.display(root)
    m = file_mode(root)
    if m is not None and m & 0o077:
        out.append(finding("OSX-068", file=disp, evidence="mode " + mode_str(root) + " (expected 0700)", severity="critical" if m & 0o002 else None))
    try:
        entries = sorted(root.rglob("*"))[:2000]
    except OSError:
        entries = []
    for p in entries:
        rel = d.ctx.display(p)
        try:
            if p.is_symlink():
                continue
            if path_is_dir(p):
                if p.name.startswith("minions") or p.name in ("ssh",):
                    if is_world_writable(p) or is_group_writable(p):
                        out.append(finding("OSX-071", file=rel, evidence="mode " + mode_str(p),
                                           severity="critical" if is_world_writable(p) else None))
                continue
            if _is_private_key(p):
                if is_world_readable(p):
                    out.append(finding("OSX-069", file=rel, evidence="mode " + mode_str(p)))
                elif is_group_readable(p):
                    out.append(finding("OSX-070", file=rel, evidence="mode " + mode_str(p)))
            elif p.parent.name.startswith("minions") and (is_world_writable(p) or is_group_writable(p)):
                out.append(finding("OSX-071", file=rel, evidence="accepted key writable, mode " + mode_str(p)))
        except OSError:
            continue
    return out

def pki_summary(d: Doc) -> Dict[str, Any]:
    root = d.paths[0]
    def cnt(sub: str) -> int:
        q = root / sub
        try:
            return len([x for x in path_entries(q) if path_is_file(x)]) if path_is_dir(q) else 0
        except OSError:
            return 0
    return {"role": "PKI directory", "mode": mode_str(root), "accepted": str(cnt("minions")),
            "pending": str(cnt("minions_pre")), "rejected": str(cnt("minions_rejected"))}

def audit_install(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    v = d.version
    if not v:
        return out
    vt = parse_version(v)
    if not vt:
        return out
    out.append(finding("OSX-079", file=d.version_src or d.display, evidence="Salt " + v))
    for rid in version_cves(vt):
        out.append(finding(rid, file=d.version_src or d.display, evidence="Salt " + v, title=RULES[rid]["title"] + " (" + v + ")"))
    return out

def install_summary(d: Doc) -> Dict[str, Any]:
    return {"role": "Salt installation", "version": d.version or "unknown", "source": d.version_src or "-"}
