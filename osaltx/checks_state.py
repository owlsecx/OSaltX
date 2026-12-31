from __future__ import annotations

import re
from typing import Any, Dict, List, Tuple

from .checks_shared import check_hygiene
from .doc_model import Doc, SaltFile
from .knowledge import _PEM_PRIV_RE
from .rules import finding
from .safe_run import _safe_run
from .value_helpers import as_list, is_literal_secret, is_secret_key, is_templated, mask_secret, tb
from .yaml_parser import jinja_exprs

# ═══════════════════════════════════════════════════════════════
# STATE CHECKS
# ═══════════════════════════════════════════════════════════════

_CMD_FUNCS = {"run", "wait", "script", "shell", "call", "mod_watch", "wait_script", "run_bg"}
_MINION_CTRL_RE = re.compile(r"(\bgrains\b|\bdata\b\s*[\[.]|\bdata\.get\(|salt\[['\"]grains\.|\bopts\[['\"]id|"
                             r"\bevent\b|\btag\b)")
_QUOTE_FILTER_RE = re.compile(r"\|\s*(quote|shell_quote|regex_escape|int|float|yaml_dquote|json)\b")
_PIPE_SHELL_RE = re.compile(r"(curl|wget|fetch)\b[^|;]*\|\s*(sudo\s+)?(ba|z|da|k)?sh\b|"
                            r"(ba)?sh\s+-c\s+[\"']?\$\((curl|wget)", re.I)
_SALT_CMD_JINJA_RE = re.compile(r"salt\[['\"]cmd\.(run|shell|exec_code|script)|salt\.cmd\.(run|shell)")
_HASH_RE = re.compile(r"^\$(1|2[aby]?|5|6|y|argon2(id|i)?)\$")

def iter_states(data: Dict[str, Any]) -> List[Tuple[str, str, str, Dict[str, Any], List[str]]]:
    """→ [(state_id, module, function, merged_args, path)]"""
    out: List[Tuple[str, str, str, Dict[str, Any], List[str]]] = []
    for sid, body in data.items():
        if sid in ("include", "extend", "exclude") or not isinstance(body, dict):
            if sid == "extend" and isinstance(body, dict):
                out.extend(iter_states(body))
            continue
        for fkey, args in body.items():
            fk = str(fkey)
            if fk.startswith("__") or fk in ("order", "require", "watch"):
                continue
            mod, _, fun = fk.partition(".")
            argd: Dict[str, Any] = {}
            for a in as_list(args):
                if isinstance(a, dict):
                    argd.update(a)
                elif isinstance(a, str) and not fun:
                    fun = a
            out.append((str(sid), mod, fun, argd, [str(sid), fk]))
    return out

def _mode_world_writable(m: Any) -> bool:
    s = str(m).strip().strip("'\"")
    if not re.fullmatch(r"0?o?[0-7]{3,4}", s):
        return False
    try:
        v = int(s.replace("o", ""), 8)
    except ValueError:
        return False
    return bool(v & 0o002)

def check_state_file(d: Doc, sf: SaltFile) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for stmt, ln in sf.y.jinja:
        if _SALT_CMD_JINJA_RE.search(stmt):
            out.append(finding("OSX-056", file=sf.disp, line=ln, evidence=stmt[:90]))
    for ln, raw in enumerate(sf.text.splitlines(), 1):
        if "{{" in raw and _SALT_CMD_JINJA_RE.search(raw):
            out.append(finding("OSX-056", file=sf.disp, line=ln, evidence=raw.strip()[:90]))
    if sf.path.name == "top.sls":
        return out
    for sid, mod, fun, args, path in iter_states(sf.data):
        base_ln = sf.line(path) or sf.line([sid])
        if mod == "cmd" and fun in _CMD_FUNCS:
            name = str(args.get("name", sid) or "")
            if fun == "script":
                name = name + " " + str(args.get("args", "") or "")
            exprs = jinja_exprs(name)
            unsafe = [e for e in exprs if not _QUOTE_FILTER_RE.search(e)]
            if unsafe:
                ctrl = [e for e in unsafe if _MINION_CTRL_RE.search(e)]
                ln = sf.find_line("{{", base_ln) if base_ln else sf.find_line(name[:30])
                out.append(finding("OSX-047" if ctrl else "OSX-048", file=sf.disp, line=ln,
                                   evidence=sid + " cmd." + fun + ": {{ " + (ctrl or unsafe)[0][:60] + " }}"))
            if _PIPE_SHELL_RE.search(name):
                out.append(finding("OSX-049", file=sf.disp, line=sf.find_line(name.split()[0] if name.split() else "", base_ln),
                                   evidence=sid + ": " + name[:80]))
        src_list = [str(x) for x in as_list(args.get("source")) if isinstance(x, (str, int))]
        if mod == "cmd" and fun == "script" and "name" in args and str(args["name"]).startswith(("http", "ftp")):
            src_list.append(str(args["name"]))
        if mod in ("pkg",) and isinstance(args.get("sources"), list):
            for s in args["sources"]:
                if isinstance(s, dict):
                    src_list.extend(str(v) for v in s.values())
        remote = [s for s in src_list if re.match(r"^(https?|ftp)://", s, re.I)]
        for s in remote:
            if s.lower().startswith(("http://", "ftp://")):
                out.append(finding("OSX-050", file=sf.disp, line=sf.find_line(s[:40], base_ln),
                                   evidence=sid + " " + mod + "." + fun + " source: " + s[:80]))
        if remote and mod in ("file", "archive", "cmd"):
            if tb(args.get("skip_verify")):
                out.append(finding("OSX-051", file=sf.disp, line=sf.find_line("skip_verify", base_ln),
                                   evidence=sid + " " + mod + "." + fun + " skip_verify: True"))
            elif not args.get("source_hash") and not (mod == "cmd"):
                out.append(finding("OSX-051", file=sf.disp, line=base_ln,
                                   evidence=sid + " " + mod + "." + fun + " remote source without source_hash"))
        for mk in ("mode", "file_mode", "dir_mode"):
            if mk in args and _mode_world_writable(args[mk]):
                out.append(finding("OSX-052", file=sf.disp, line=sf.find_line(mk + ":", base_ln),
                                   evidence=sid + " " + mod + "." + fun + " " + mk + ": " + str(args[mk])))
        if mod == "pkgrepo" and "gpgcheck" in args and tb(args.get("gpgcheck")) is False:
            out.append(finding("OSX-053", file=sf.disp, line=sf.find_line("gpgcheck", base_ln),
                               evidence=sid + " pkgrepo." + fun + " gpgcheck: " + str(args.get("gpgcheck"))))
        if mod == "pkgrepo" and re.search(r"\[[^\]]*trusted=yes", str(args.get("name", "")) + str(args.get("humanname", ""))):
            out.append(finding("OSX-053", file=sf.disp, line=base_ln, evidence=sid + " apt source trusted=yes"))
        if mod == "user" and fun == "present" and args.get("password") is not None:
            pw = str(args.get("password"))
            if tb(args.get("hash_password")) or (not _HASH_RE.match(pw) and not is_templated(pw)):
                if is_literal_secret(pw):
                    out.append(finding("OSX-054", file=sf.disp, line=sf.find_line("password", base_ln),
                                       evidence=sid + " user.present password: " + mask_secret(pw)))
        else:
            for k, v in args.items():
                if is_secret_key(str(k)) and isinstance(v, str) and is_literal_secret(v) and not _HASH_RE.match(v):
                    out.append(finding("OSX-055", file=sf.disp, line=sf.find_line(str(k) + ":", base_ln),
                                       evidence=sid + " " + mod + "." + fun + " " + str(k) + ": " + mask_secret(v)))
    if _PEM_PRIV_RE.search(sf.text):
        out.append(finding("OSX-043", file=sf.disp, line=sf.find_line("PRIVATE KEY-----"), evidence="inline PEM private key block in state (masked)"))
    return out

def audit_state(d: Doc) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    for sf in d.files:
        _safe_run(ff, lambda sf=sf: check_state_file(d, sf), sf.disp)
    _safe_run(ff, lambda: check_hygiene(d), d.display)
    return ff
