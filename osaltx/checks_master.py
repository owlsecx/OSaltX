from __future__ import annotations

from .presence import path_entries, path_exists, path_is_dir, path_is_file
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .checks_shared import check_config_secrets, check_hygiene, check_logging, check_transport
from .config import CONFIG
from .doc_model import Doc, _ev
from .knowledge import _BROAD_GROUPS, _DANGEROUS_FN_RE, _PRIV_GRANTS, _SPOOFABLE_GRAINS, _URL_CRED_RE
from .paths import is_group_readable, is_group_writable, is_world_readable, is_world_writable, mode_str
from .rules import finding
from .safe_run import _safe_run
from .value_helpers import acl_pairs, as_list, host_scope, is_literal_secret, is_wild_fn, is_wild_tgt, mask_secret, tb

# ═══════════════════════════════════════════════════════════════
# MASTER CHECKS
# ═══════════════════════════════════════════════════════════════

def _read_real(d: Doc, path_value: str) -> Tuple[Optional[Path], List[str]]:
    rp = d.ctx.real(str(path_value))
    try:
        if path_is_file(rp):
            return rp, rp.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        pass
    return (rp if path_exists(rp) else None), []

def _broad_autosign(pat: str) -> bool:
    p = pat.strip()
    if not p or p.startswith("#"):
        return False
    if p in ("*", ".*", "*.*", ".+", "^.*$", "*.", "?*") or re.fullmatch(r"[*?.+\\]+", p):
        return True
    # glob that only fixes a domain suffix, e.g. *.corp.example.com or web*
    return p.startswith("*") and p.count(".") <= 2

def check_master_auth(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    weak = False
    if tb(d.get("auto_accept")):
        out.append(d.f("OSX-001", "auto_accept", "auto_accept: True"))
        weak = True
    if tb(d.get("open_mode")):
        weak = True
    af = d.get("autosign_file")
    if af:
        rp, lines = _read_real(d, str(af))
        broad = [ln.strip() for ln in lines if _broad_autosign(ln)]
        if broad:
            weak = True
            out.append(d.f("OSX-002", "autosign_file", str(af) + " → " + ", ".join(broad[:4])))
        elif not lines and rp is None:
            out.append(d.f("OSX-002", "autosign_file", str(af) + " (file not found offline — review entries)", severity="low"))
        if rp is not None and CONFIG.get("check_perms", True) and (is_world_writable(rp) or is_group_writable(rp)):
            out.append(d.f("OSX-072", "autosign_file", str(af) + " mode " + mode_str(rp)))
    agd = d.get("autosign_grains_dir")
    if agd:
        rp = d.ctx.real(str(agd))
        broad_g: List[str] = []
        if path_is_dir(rp):
            try:
                for gf in sorted(path_entries(rp))[:50]:
                    if path_is_file(gf):
                        vals = gf.read_text(encoding="utf-8", errors="replace").splitlines()
                        if gf.name in _SPOOFABLE_GRAINS or any(_broad_autosign(v) for v in vals):
                            broad_g.append(gf.name)
            except OSError:
                pass
        out.append(d.f("OSX-003", "autosign_grains_dir", _ev("autosign_grains_dir", agd) +
                       ((" — spoofable / wildcard grains: " + ", ".join(broad_g)) if broad_g else ""),
                       severity="high" if broad_g else None))
        weak = weak or bool(broad_g)
    if tb(d.get("permissive_pki_access")):
        out.append(d.f("OSX-005", "permissive_pki_access", "permissive_pki_access: True"))
    if d.has("rotate_aes_key") and tb(d.get("rotate_aes_key")) is False:
        out.append(d.f("OSX-006", "rotate_aes_key", "rotate_aes_key: False"))
    if d.has("sign_pub_messages") and tb(d.get("sign_pub_messages")) is False:
        out.append(d.f("OSX-007", "sign_pub_messages", "sign_pub_messages: False"))
    if not tb(d.get("master_sign_pubkey")):
        out.append(d.f("OSX-008", "master_sign_pubkey" if d.has("master_sign_pubkey") else "interface",
                       "master_sign_pubkey: " + str(d.get("master_sign_pubkey", "False (default)"))))
    if not weak and not any(f["rule"] in ("OSX-001", "OSX-002", "OSX-003") for f in out):
        out.append(finding("OSX-087", file=d.display, evidence="auto_accept / open_mode off, no autosign wildcards"))
    return out

def _acl_eval(entries: Any) -> Tuple[bool, bool, List[str], List[str]]:
    """→ (full_rights, wildcard_fn_somewhere, privileged_grants, dangerous_fns)"""
    full = wild = False
    priv: List[str] = []
    danger: List[str] = []
    for t, fn in acl_pairs(entries):
        if t in _PRIV_GRANTS:
            priv.append(t)
            continue
        if fn in _PRIV_GRANTS:
            priv.append(fn)
            continue
        if is_wild_fn(fn):
            wild = True
            if is_wild_tgt(t):
                full = True
        elif _DANGEROUS_FN_RE.match(fn):
            danger.append(fn)
    return full, wild, sorted(set(priv)), sorted(set(danger))

def check_master_acl(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for key, rid_full, rid_wild in (("publisher_acl", "OSX-009", "OSX-010"), ("client_acl", "OSX-015", "OSX-015")):
        acl = d.get(key)
        if not isinstance(acl, dict) or not acl:
            continue
        for user, entries in acl.items():
            full, wild, priv, danger = _acl_eval(entries)
            u = str(user)
            ev = key + "." + u + ": " + json.dumps(entries, default=str)[:70]
            user_wild = is_wild_fn(u) or u.endswith("%")
            if full:
                out.append(d.f(rid_full, key, ev, [u], severity="critical"))
            elif wild or (user_wild and (danger or priv)):
                out.append(d.f(rid_wild, key, ev, [u], severity="high"))
            elif key == "client_acl":
                out.append(d.f("OSX-015", key, ev + " (deprecated option)", [u], severity="medium"))
        if key == "publisher_acl" and not d.get("publisher_acl_blacklist"):
            out.append(d.f("OSX-011", key, "publisher_acl set, publisher_acl_blacklist absent"))
    ea = d.get("external_auth")
    if isinstance(ea, dict):
        for backend, users in ea.items():
            if not isinstance(users, dict):
                continue
            for user, entries in users.items():
                u = str(user)
                full, wild, priv, danger = _acl_eval(entries)
                ev = "external_auth." + str(backend) + "." + u + ": " + json.dumps(entries, default=str)[:70]
                grp = u.endswith("%")
                broad = u.strip() in ("*", ".*") or (grp and u[:-1].strip().lower() in _BROAD_GROUPS)
                if full:
                    out.append(d.f("OSX-012", "external_auth", ev, [str(backend), u], severity="critical" if (broad or grp) else "high"))
                elif wild and (broad or grp):
                    out.append(d.f("OSX-012", "external_auth", ev, [str(backend), u], severity="high"))
                if priv:
                    out.append(d.f("OSX-013", "external_auth", ev + " grants " + ", ".join(priv),
                                   [str(backend), u], severity="critical" if broad else None))
                if broad and str(backend).lower() in ("pam", "ldap", "auto", "django", "mysql", "file"):
                    out.append(d.f("OSX-014", "external_auth", "external_auth." + str(backend) + ": " + u +
                                   " (" + ("every authenticated account" if not grp else "broad group") + ")",
                                   [str(backend), u]))
    for key, rid_full, rid_any in (("peer", "OSX-016", "OSX-017"), ("peer_run", "OSX-018", "OSX-019")):
        pv = d.get(key)
        if not isinstance(pv, dict) or not pv:
            continue
        for mregex, fns in pv.items():
            fl = [str(x) for x in as_list(fns)]
            ev = key + "." + str(mregex) + ": " + json.dumps(fl)[:70]
            if any(is_wild_fn(x) for x in fl):
                out.append(d.f(rid_full, key, ev, [str(mregex)], severity="critical" if is_wild_tgt(str(mregex)) else "high"))
            else:
                dang = [x for x in fl if _DANGEROUS_FN_RE.match(x) or x.startswith(("state.", "salt."))]
                out.append(d.f(rid_any, key, ev, [str(mregex)], severity="high" if dang else None))
    rx = d.get("reactor")
    for item in as_list(rx):
        if isinstance(item, dict):
            for tag in item:
                t = str(tag).strip()
                if t in ("*", "salt/*", "salt/**", "*/*") or re.fullmatch(r"[*/]+", t) or \
                        re.fullmatch(r"salt/minion/\*(/\*)?", t) or t.endswith("/*") and t.count("/") <= 1:
                    out.append(d.f("OSX-020", "reactor", "reactor tag: " + t))
    te = d.get("token_expire")
    if isinstance(te, (int, float)) and te > float(CONFIG.get("max_token_hours", 24)) * 3600:
        out.append(d.f("OSX-034", "token_expire", "token_expire: " + str(te) + "s (" + str(round(te / 3600, 1)) + "h)"))
    return out

def check_master_network(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    iface = str(d.get("interface", "0.0.0.0") or "0.0.0.0")
    ports = "publish_port " + str(d.get("publish_port", 4505)) + ", ret_port " + str(d.get("ret_port", 4506))
    sc = host_scope(iface)
    if sc == "wildcard":
        out.append(d.f("OSX-021", "interface", "interface: " + iface + ("" if d.has("interface") else " (default)") + " — " + ports))
    elif sc == "public":
        out.append(d.f("OSX-022", "interface", "interface: " + iface + " — " + ports))
    user = d.get("user")
    if user is None:
        out.append(d.f("OSX-026", "interface", "user not set (defaults to root)", severity="low"))
    elif str(user).strip() == "root":
        out.append(d.f("OSX-026", "user", "user: root"))
    if tb(d.get("file_recv")):
        out.append(d.f("OSX-027", "file_recv", "file_recv: True"))
    if tb(d.get("pillar_opts")):
        out.append(d.f("OSX-041", "pillar_opts", "pillar_opts: True"))
    for key in ("ignore_host_keys", "no_host_keys"):
        if tb(d.get(key)):
            out.append(d.f("OSX-065", key, key + ": True"))
    return out

def _remote_url(item: Any) -> Tuple[str, List[Dict[str, Any]]]:
    if isinstance(item, dict):
        for k, v in item.items():
            opts = [x for x in as_list(v) if isinstance(x, dict)]
            return str(k), opts
    return str(item or ""), []

def _check_remote(d: Doc, key: str, url: str, opts: List[Dict[str, Any]], sub: List[str], out: List[Dict[str, Any]]) -> None:
    u = url.strip()
    parts = u.split()
    if len(parts) == 2 and not parts[0].startswith(("http", "git", "ssh", "file")):
        u = parts[1]                       # git_pillar "branch url" style
    elif parts:
        u = parts[-1] if parts[0] in ("master", "main", "__env__", "base") else parts[0]
    low = u.lower()
    mu = _URL_CRED_RE.match(u)
    shown = u
    if mu:
        shown = u.replace(":" + mu.group(2) + "@", ":" + mask_secret(mu.group(2)) + "@")
        out.append(d.f("OSX-037", key, key + ": " + shown, sub))
    if low.startswith(("http://", "git://")):
        out.append(d.f("OSX-035", key, key + ": " + shown, sub))
    for o in opts:
        if "ssl_verify" in o and tb(o.get("ssl_verify")) is False:
            out.append(d.f("OSX-036", key, key + ": " + shown + " ssl_verify: False", sub))
        if tb(o.get("insecure_auth")):
            out.append(d.f("OSX-038", key, key + ": " + shown + " insecure_auth: True", sub))
        pw = o.get("password")
        if pw is not None and is_literal_secret(pw):
            out.append(d.f("OSX-063", key, key + ": " + shown + " password: " + mask_secret(pw), sub))

_SYS_ROOTS = {"/", "/etc", "/root", "/home", "/var", "/usr", "/boot", "/etc/salt", "/var/lib", "/proc"}

def check_master_fileserver(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    backends = [str(x).lower() for x in as_list(d.get("fileserver_backend", ["roots"]))]
    if "gitfs" in backends or "git" in backends or d.has("gitfs_remotes"):
        for i, item in enumerate(as_list(d.get("gitfs_remotes"))):
            url, opts = _remote_url(item)
            _check_remote(d, "gitfs_remotes", url, opts, [str(i)], out)
    for key in ("gitfs_ssl_verify", "git_pillar_ssl_verify", "winrepo_ssl_verify"):
        if d.has(key) and tb(d.get(key)) is False:
            out.append(d.f("OSX-036", key, key + ": False"))
    for key in ("gitfs_insecure_auth", "git_pillar_insecure_auth"):
        if tb(d.get(key)):
            out.append(d.f("OSX-038", key, key + ": True"))
    for i, item in enumerate(as_list(d.get("winrepo_remotes"))):
        url, opts = _remote_url(item)
        _check_remote(d, "winrepo_remotes", url, opts, [str(i)], out)
    for i, ext in enumerate(as_list(d.get("ext_pillar"))):
        if not isinstance(ext, dict):
            continue
        for mod, conf in ext.items():
            m = str(mod).lower()
            if m == "git":
                for j, rem in enumerate(as_list(conf)):
                    url, opts = _remote_url(rem)
                    _check_remote(d, "ext_pillar", url, opts, [str(i), str(mod), str(j)], out)
            elif m in ("cmd_yaml", "cmd_json", "cmd_str", "cmd_yamlex"):
                out.append(d.f("OSX-040", "ext_pillar", "ext_pillar " + m + ": " + str(conf)[:60], [str(i)]))
    for key in ("file_roots", "pillar_roots"):
        roots = d.get(key)
        if isinstance(roots, dict):
            for env, dirs in roots.items():
                for x in as_list(dirs):
                    s = str(x).rstrip("/") or "/"
                    if s in _SYS_ROOTS:
                        out.append(d.f("OSX-039", key, key + "." + str(env) + ": " + str(x), [str(env)]))
    return out

def _api_host_issue(d: Doc, key: str, conf: Dict[str, Any], out: List[Dict[str, Any]]) -> None:
    host = str(conf.get("host", "0.0.0.0") or "0.0.0.0")
    if host_scope(host) in ("wildcard", "public"):
        out.append(d.f("OSX-030", key, key + ".host: " + host + ("" if "host" in conf else " (default)") +
                       ", port " + str(conf.get("port", 8000)), ["host"]))

def check_salt_api(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    apis = [(k, d.get(k)) for k in ("rest_cherrypy", "rest_tornado") if isinstance(d.get(k), dict)]
    for key, conf in apis:
        if tb(conf.get("disable_ssl")):
            out.append(d.f("OSX-028" if key == "rest_cherrypy" else "OSX-032", key, key + ".disable_ssl: True", ["disable_ssl"]))
        elif not conf.get("ssl_crt") or not conf.get("ssl_key"):
            out.append(d.f("OSX-029", key, key + " missing " + ", ".join(k for k in ("ssl_crt", "ssl_key") if not conf.get(k))))
        _api_host_issue(d, key, conf, out)
        if tb(conf.get("webhook_disable_auth")):
            out.append(d.f("OSX-031", key, key + ".webhook_disable_auth: True", ["webhook_disable_auth"]))
        _api_key_perms(d, conf.get("ssl_key"), out)
    if apis:
        cl = d.get("netapi_enable_clients")
        cls = [str(x) for x in as_list(cl)]
        if cl is None or [x for x in cls if x in ("ssh", "*", "all", "wheel", "wheel_async")] or len(cls) >= 6:
            out.append(d.f("OSX-033", "netapi_enable_clients" if cl is not None else apis[0][0], "netapi_enable_clients: " +
                           (", ".join(cls) if cl is not None else "not declared (all clients on Salt < 3006)")))
    return out

def _api_key_perms(d: Doc, keypath: Any, out: List[Dict[str, Any]]) -> None:
    if not keypath or not CONFIG.get("check_perms", True):
        return
    rp = d.ctx.real(str(keypath))
    if path_is_file(rp):
        if is_world_readable(rp):
            out.append(finding("OSX-069", file=d.ctx.display(rp), evidence="TLS key mode " + mode_str(rp)))
        elif is_group_readable(rp):
            out.append(finding("OSX-070", file=d.ctx.display(rp), evidence="TLS key mode " + mode_str(rp)))

def master_summary(d: Doc) -> Dict[str, Any]:
    ea = d.get("external_auth")
    return {"role": "salt-master",
        "interface": str(d.get("interface", "0.0.0.0 (default)")),
        "user": str(d.get("user", "root (default)")),
        "transport": str(d.get("transport", "zeromq")),
        "auto_accept": str(bool(tb(d.get("auto_accept")))),
        "open_mode": str(bool(tb(d.get("open_mode")))),
        "eauth backends": ", ".join(ea.keys()) if isinstance(ea, dict) else "none",
        "fileserver": ", ".join(str(x) for x in as_list(d.get("fileserver_backend", ["roots"]))),
        "salt-api": ", ".join(k for k in ("rest_cherrypy", "rest_tornado") if d.has(k)) or "none",
        "peer": "enabled" if d.get("peer") else "disabled",
        "log_level": str(d.get("log_level", "warning")),
        "files": str(len(d.files))}

def audit_master(d: Doc) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    for fn in (check_master_auth, check_master_acl, check_master_network, check_master_fileserver,
               check_salt_api, check_transport, check_logging, check_config_secrets, check_hygiene):
        _safe_run(ff, lambda fn=fn: fn(d), d.display)
    return ff
