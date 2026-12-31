from __future__ import annotations

from .presence import path_exists
import re
from typing import Any, Dict, List, Tuple

from .config import CONFIG
from .doc_model import Doc, SaltFile, _ev
from .knowledge import _PEM_PRIV_RE, _TOKEN_PATTERNS, _URL_CRED_RE
from .paths import is_group_writable, is_world_readable, is_world_writable, mode_str
from .rules import finding
from .value_helpers import is_literal_secret, is_secret_key, is_templated, last_named, mask_secret, tb, walk

# ═══════════════════════════════════════════════════════════════
# SHARED CHECKS
# ═══════════════════════════════════════════════════════════════

def check_perms(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not CONFIG.get("check_perms", True):
        return out
    for sf in d.files:
        p = sf.path
        if not path_exists(p):
            continue
        if is_world_writable(p) or is_group_writable(p):
            out.append(finding("OSX-074", file=sf.disp, evidence="mode " + mode_str(p), severity="high" if is_world_writable(p) else "medium"))
        if is_world_readable(p) and _file_holds_secret(sf):
            out.append(finding("OSX-073", file=sf.disp, evidence="mode " + mode_str(p) + ", holds inline secrets"))
    return out

def _file_holds_secret(sf: SaltFile) -> bool:
    if _PEM_PRIV_RE.search(sf.text):
        return True
    for path, val in walk(sf.data):
        if is_secret_key(last_named(path)) and is_literal_secret(val):
            return True
    return False

def check_hygiene(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for sf in d.files:
        if sf.error:
            out.append(finding("OSX-081", file=sf.disp, evidence="parse error: " + sf.error))
        for msg, ln in sf.y.warnings[:20]:
            out.append(finding("OSX-081", file=sf.disp, line=ln, evidence=msg))
        for path, ln in sf.y.dups:
            out.append(finding("OSX-082", file=sf.disp, line=ln, evidence=path))
        if sf.y.jinja:
            out.append(finding("OSX-080", file=sf.disp, line=sf.y.jinja[0][1],
                               evidence=str(len(sf.y.jinja)) + " Jinja statement line(s) skipped, first: " +
                               sf.y.jinja[0][0][:60]))
    for k, disp, ln in d.cross_dups:
        out.append(finding("OSX-082", file=disp, line=ln, evidence=k + " (also set in another include)"))
    return out

def scan_secret_leaves(sf: SaltFile, rid_plain: str, note: str = "", skip_url: Tuple[str, ...] = ()) -> List[Dict[str, Any]]:
    """PEM keys, well-known token formats, URL credentials and secret-named literal values."""
    out: List[Dict[str, Any]] = []
    for path, val in walk(sf.data):
        if not isinstance(val, str):
            continue
        dotted, ln = ".".join(path), sf.line(path)
        if _PEM_PRIV_RE.search(val):
            out.append(finding("OSX-043", file=sf.disp, line=ln, evidence=dotted + ": " + mask_secret(val)))
            continue
        tok = next(((n, m.group(0)) for n, rx in _TOKEN_PATTERNS for m in [rx.search(val)] if m), None)
        mu = _URL_CRED_RE.match(val)
        if tok:
            out.append(finding("OSX-044", file=sf.disp, line=ln, evidence=dotted + ": " + tok[0] + " " + mask_secret(tok[1])))
        elif mu and not is_templated(mu.group(2)):
            if not dotted.startswith(skip_url):
                out.append(finding(rid_plain, file=sf.disp, line=ln, evidence=dotted + ": credentials in URL " + mask_secret(mu.group(2))))
        elif is_secret_key(last_named(path)) and is_literal_secret(val):
            out.append(finding(rid_plain, file=sf.disp, line=ln, evidence=dotted + ": " + mask_secret(val) + note))
    if _PEM_PRIV_RE.search(sf.text) and not any(f["rule"] == "OSX-043" for f in out):
        out.append(finding("OSX-043", file=sf.disp, line=sf.find_line("PRIVATE KEY-----"), evidence="inline PEM private key block (masked)"))
    return out

def check_config_secrets(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for sf in d.files:
        out.extend(scan_secret_leaves(sf, "OSX-063", skip_url=("gitfs_remotes", "ext_pillar")))
    return out

_LOG_HIGH = {"trace", "garbage", "all", "profile"}

def check_logging(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for key in ("log_level", "log_level_logfile"):
        v = str(d.get(key, "") or "").strip().lower()
        if v in _LOG_HIGH:
            out.append(d.f("OSX-066", key, _ev(key, v)))
        elif v == "debug":
            out.append(d.f("OSX-067", key, _ev(key, v)))
    gl = d.get("log_granular_levels")
    if isinstance(gl, dict):
        for mod, lvl in gl.items():
            lv = str(lvl).lower()
            if lv in _LOG_HIGH:
                out.append(d.f("OSX-066", "log_granular_levels", _ev("log_granular_levels." + str(mod), lv), [mod]))
            elif lv == "debug":
                out.append(d.f("OSX-067", "log_granular_levels", _ev("log_granular_levels." + str(mod), lv), [mod]))
    return out

_LEGACY_SSL_RE = re.compile(r"(SSLv2|SSLv3|SSLv23|TLSv1$|TLSv1_1|TLSv1\.1|TLSv1_0|PROTOCOL_TLS$|PROTOCOL_TLSv1$)", re.I)

def check_transport(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    tr = str(d.get("transport", "zeromq") or "zeromq").lower()
    ssl_cfg = d.get("ssl")
    if tr == "tcp" and (ssl_cfg is None or ssl_cfg is False or str(ssl_cfg).lower() in ("none", "false")):
        out.append(d.f("OSX-023", "transport", "transport: tcp, ssl: " + str(ssl_cfg)))
    if isinstance(ssl_cfg, dict):
        cr = str(ssl_cfg.get("cert_reqs", "CERT_REQUIRED" if d.kind == "minion" else "") or "")
        if cr.upper().endswith(("CERT_NONE", "CERT_OPTIONAL")):
            out.append(d.f("OSX-024", "ssl", "ssl.cert_reqs: " + cr, ["cert_reqs"]))
        sv = str(ssl_cfg.get("ssl_version", "") or "")
        if sv and _LEGACY_SSL_RE.search(sv):
            out.append(d.f("OSX-025", "ssl", "ssl.ssl_version: " + sv, ["ssl_version"]))
    elif ssl_cfg is True and tr == "tcp":
        pass
    if tb(d.get("open_mode")):
        out.append(d.f("OSX-004" if d.kind == "master" else "OSX-060", "open_mode", "open_mode: True"))
    return out
