from __future__ import annotations

import ipaddress
import re
from typing import Any, Dict, List, Optional, Tuple

from .config import CONFIG
from .knowledge import _PGP_RE, _SECRET_KEY_EXCL_RE, _SECRET_KEY_RE, _WILD_FN, _WILD_TGT

# ═══════════════════════════════════════════════════════════════
# VALUE HELPERS
# ═══════════════════════════════════════════════════════════════

def tb(v: Any) -> Optional[bool]:
    """Tri-state boolean: None when unset / unparsable."""
    if v is None:
        return None
    if isinstance(v, bool):
        return v
    if isinstance(v, (int, float)):
        return v != 0
    s = str(v).strip().lower()
    if s in ("true", "1", "yes", "on", "enabled"):
        return True
    if s in ("false", "0", "no", "off", "disabled", ""):
        return False
    return None

def host_scope(h: str) -> str:
    h = (h or "").strip().strip("[]")
    if not h or h in ("0.0.0.0", "::", "*", "0:0:0:0:0:0:0:0"):
        return "wildcard"
    if "{{" in h:
        return "template"
    if h.startswith("unix:"):
        return "unix"
    if h.lower() == "localhost":
        return "loopback"
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return "hostname"
    if ip.is_loopback:
        return "loopback"
    if ip.is_private or ip.is_link_local:
        return "private"
    return "public"

def mask_secret(s: Any) -> str:
    s = "" if s is None else str(s)
    if CONFIG.get("show_secrets"):
        return s
    if not s:
        return "''"
    if "\n" in s or "BEGIN" in s:
        return "<" + str(len(s)) + " bytes, masked>"
    if len(s) <= 6:
        return "*" * len(s)
    return s[:2] + "*" * min(10, max(4, len(s) - 4)) + s[-2:]

def is_reference(v: Any) -> bool:
    """Values pulled from env / files / templates are not inline secrets."""
    s = str(v or "").strip()
    return bool(re.match(r"^(\$\{|\{\{|env\(|file\(|@|vault:|<)", s)) or s.lower() in ("", "anonymous")

def as_list(v: Any) -> List[Any]:
    if v is None:
        return []
    if isinstance(v, list):
        return v
    return [v]

def is_templated(v: Any) -> bool:
    s = str(v or "")
    return "{{" in s or "{%" in s

def is_secret_key(k: str) -> bool:
    k = str(k)
    return bool(_SECRET_KEY_RE.search(k)) and not _SECRET_KEY_EXCL_RE.search(k)

def is_literal_secret(v: Any) -> bool:
    if v is None or isinstance(v, (bool, int, float, list, dict)):
        return False
    s = str(v).strip()
    if len(s) < int(CONFIG.get("min_secret_length", 4)):
        return False
    if is_reference(s) or is_templated(s) or _PGP_RE.search(s):
        return False
    if s.startswith(("salt://", "sdb://", "/", "~", "file://", "$")) or s.lower() in (
            "changeme", "none", "null", "required", "optional", "true", "false", "<secret>", "redacted"):
        return False
    return True

def walk(data: Any, path: Optional[List[str]] = None) -> List[Tuple[List[str], Any]]:
    """Yield (path, leaf) pairs for every scalar leaf."""
    path = path or []
    out: List[Tuple[List[str], Any]] = []
    if isinstance(data, dict):
        for k, v in data.items():
            out.extend(walk(v, path + [str(k)]))
    elif isinstance(data, list):
        for i, v in enumerate(data):
            out.extend(walk(v, path + [str(i)]))
    else:
        out.append((path, data))
    return out

def last_named(path: List[str]) -> str:
    for p in reversed(path):
        if not p.isdigit():
            return p
    return ""

def acl_pairs(v: Any) -> List[Tuple[str, str]]:
    """Normalise an ACL value (publisher_acl / external_auth / peer) to (target, function) pairs."""
    out: List[Tuple[str, str]] = []
    for x in as_list(v):
        if isinstance(x, dict):
            for t, fs in x.items():
                for f in as_list(fs):
                    if isinstance(f, dict):
                        for fn in f:
                            out.append((str(t), str(fn)))
                    else:
                        out.append((str(t), str(f)))
        elif x is not None:
            out.append(("*", str(x)))
    return out

def is_wild_fn(f: str) -> bool:
    f = str(f).strip()
    return f in _WILD_FN or f in (".*\\.*", "*.*", "[a-z]*", ".*_.*")

def is_wild_tgt(t: str) -> bool:
    t = str(t).strip()
    return t in _WILD_TGT or t.startswith("*") and len(t) <= 2

def parse_version(s: str) -> Optional[Tuple[int, ...]]:
    m = re.search(r"(\d{4})(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?", str(s))
    if not m:
        return None
    return tuple(int(x) for x in m.groups() if x is not None)

def _vlt(a: Tuple[int, ...], b: Tuple[int, ...]) -> bool:
    n = max(len(a), len(b))
    return tuple(list(a) + [0] * (n - len(a))) < tuple(list(b) + [0] * (n - len(b)))

def version_cves(v: Tuple[int, ...]) -> List[str]:
    """Map a Salt version tuple to the version rules that apply."""
    out: List[str] = []
    major = v[0]
    def vuln(fixes: Dict[int, Tuple[int, ...]]) -> bool:
        if major < 3000:
            return True                      # 2019.2.x and older — check vendor backports
        if major in fixes:
            return _vlt(v, fixes[major])
        return major < min(fixes)
    if (major < 3000 and _vlt(v, (2019, 2, 4))) or (major == 3000 and _vlt(v, (3000, 2))):
        out.append("OSX-075")
    if vuln({3000: (3000, 5), 3001: (3001, 3), 3002: (3002, 1)}):
        out.append("OSX-076")
    if vuln({3000: (3000, 8), 3001: (3001, 6), 3002: (3002, 5)}):
        out.append("OSX-077")
    if major < 3006:
        out.append("OSX-078")
    return out

_VERSION_TEXT_RE = re.compile(
    r"(?im)^(?:\s*#\s*)?(?:salt(?:stack)?(?:[- ](?:master|minion|api|call|ssh))?\s*[:=]?\s*v?|"
    r"__saltstack_version__\s*=\s*SaltStackVersion\()\s*((?:20\d\d\.\d+\.\d+)|(?:3\d{3}(?:[.,]\s*\d+)?(?:\.\d+)?))")

def find_version_in_text(text: str) -> Optional[str]:
    t = text.strip()
    if re.fullmatch(r"(20\d\d\.\d+\.\d+|3\d{3}(\.\d+){0,2})", t):
        return t
    mm = re.search(r"(?m)^Version:\s*((?:20\d\d|3\d{3})(?:\.\d+){0,2})\s*$", text)
    if mm and re.search(r"(?mi)^Name:\s*salt\s*$", text):
        return mm.group(1)
    m = _VERSION_TEXT_RE.search(text)
    if m:
        return re.sub(r",\s*", ".", m.group(1))
    return None
