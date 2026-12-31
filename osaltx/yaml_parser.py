from __future__ import annotations

import re
from typing import Any, Dict, List, Tuple

# ═══════════════════════════════════════════════════════════════
# YAML-SUBSET PARSER  (block maps / sequences, flow [] {}, quoted
#                      scalars, | > block scalars, #! renderer
#                      shebang; Jinja {% %} / {# #} lines skipped)
# ═══════════════════════════════════════════════════════════════

class ParseError(Exception):
    def __init__(self, msg: str, line: int = 0) -> None:
        super().__init__(msg)
        self.msg = msg
        self.line = line

_JINJA_STMT_RE = re.compile(r"^\s*(\{%-?|\{#|%\s)")
_JINJA_EXPR_RE = re.compile(r"\{\{-?\s*(.*?)\s*-?\}\}", re.S)
_KEY_RE = re.compile(r"""^("(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|\{\{.*?\}\}|[^'"\s#\-\[{][^#]*?|-[^\s#][^#]*?)\s*:(\s+(.*)|)$""")
_BLOCK_IND = ("|", "|-", "|+", ">", ">-", ">+")

def _unq(k: str) -> str:
    k = k.strip()
    if len(k) >= 2 and k[0] == k[-1] and k[0] in "'\"":
        inner = k[1:-1]
        return inner.replace("''", "'") if k[0] == "'" else inner.replace('\\"', '"')
    return k

def split_flow(s: str) -> List[str]:
    """Split a flow collection body on top-level commas (quote / bracket aware)."""
    parts: List[str] = []
    cur: List[str] = []
    depth, q = 0, ""
    for ch in s:
        if q:
            cur.append(ch)
            if ch == q:
                q = ""
            continue
        if ch in "'\"":
            q = ch
        elif ch in "[{(":
            depth += 1
        elif ch in "]})":
            depth -= 1
        elif ch == "," and depth == 0:
            parts.append("".join(cur).strip())
            cur = []
            continue
        cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        parts.append(tail)
    return parts

def _balanced(s: str) -> bool:
    depth, q = 0, ""
    for ch in s:
        if q:
            if ch == q:
                q = ""
            continue
        if ch in "'\"":
            q = ch
        elif ch in "[{":
            depth += 1
        elif ch in "]}":
            depth -= 1
    return depth <= 0

def yaml_scalar(v: str) -> Any:
    v = v.strip()
    if not v:
        return None
    if v.startswith(("{{", "{%")):
        return v                      # Jinja expression kept verbatim
    if v.startswith(("&", "*")) and " " not in v:
        return v                      # anchor / alias (not resolved)
    if v.startswith("!!") or v.startswith("!"):
        parts = v.split(None, 1)
        return yaml_scalar(parts[1]) if len(parts) > 1 else None
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
        return _unq(v)
    if v.startswith("[") and v.endswith("]"):
        return [yaml_scalar(x) for x in split_flow(v[1:-1])]
    if v.startswith("{") and v.endswith("}"):
        d: Dict[str, Any] = {}
        for x in split_flow(v[1:-1]):
            m = _KEY_RE.match(x)
            if m:
                d[_unq(m.group(1))] = yaml_scalar(m.group(3) or "")
            elif x:
                d[_unq(x)] = None
        return d
    low = v.lower()
    if low in ("true", "yes", "on"):
        return True
    if low in ("false", "no", "off"):
        return False
    if low in ("null", "~", "none"):
        return None
    if re.fullmatch(r"-?\d+", v):
        try:
            return int(v)
        except ValueError:
            return v
    if re.fullmatch(r"0o?[0-7]+", v):
        return v
    if re.fullmatch(r"-?\d+\.\d+", v):
        try:
            return float(v)
        except ValueError:
            return v
    return v

def _yaml_strip_comment(s: str) -> str:
    out, q = [], ""
    i = 0
    while i < len(s):
        ch = s[i]
        if q:
            if ch == q:
                q = ""
        elif ch in "'\"" and (i == 0 or s[i - 1] in " \t:[{,-"):
            q = ch
        elif ch == "#" and (i == 0 or s[i - 1] in " \t") and not s[i:].startswith("#}"):
            break
        out.append(ch)
        i += 1
    return "".join(out).rstrip()

class YamlLite:
    """Indentation-driven YAML subset parser with per-path line tracking."""

    def __init__(self, text: str) -> None:
        self.L: List[List[Any]] = []
        self.jinja: List[Tuple[str, int]] = []
        self.shebang = ""
        self.lines: Dict[str, int] = {}
        self.dups: List[Tuple[str, int]] = []
        self.warnings: List[Tuple[str, int]] = []
        self._prep(text)

    def _prep(self, text: str) -> None:
        in_jinja_comment = False
        for ln, raw in enumerate(text.splitlines(), 1):
            st = raw.strip()
            if ln == 1 and st.startswith("#!"):
                self.shebang = st[2:].strip()
                continue
            if in_jinja_comment:
                if "#}" in st:
                    in_jinja_comment = False
                continue
            if _JINJA_STMT_RE.match(raw):
                self.jinja.append((st, ln))
                if st.startswith("{#") and "#}" not in st:
                    in_jinja_comment = True
                continue
            s = _yaml_strip_comment(raw.replace("\t", "  "))
            if not s.strip() or s.strip() in ("---", "..."):
                continue
            self.L.append([len(s) - len(s.lstrip(" ")), s.strip(), ln, raw])

    @staticmethod
    def _is_item(body: str) -> bool:
        return body == "-" or body.startswith("- ")

    def parse(self) -> Dict[str, Any]:
        if not self.L:
            return {}
        val, i = self._block(0, self.L[0][0], [])
        root: Dict[str, Any] = val if isinstance(val, dict) else {"__root__": val}
        while i < len(self.L):
            li = self.L[i]
            self.warnings.append(("unexpected indentation: " + li[1][:50], li[2]))
            v2, j = self._block(i, li[0], [])
            if isinstance(v2, dict):
                for k, vv in v2.items():
                    if k in root:
                        self.dups.append((k, li[2]))
                    root[k] = vv
            i = j if j > i else i + 1
        return root

    def _block(self, i: int, ind: int, path: List[str]) -> Tuple[Any, int]:
        if self._is_item(self.L[i][1]):
            return self._seq(i, ind, path)
        return self._map(i, ind, path)

    def _flow_join(self, rest: str, i: int) -> Tuple[str, int]:
        while not _balanced(rest) and i < len(self.L):
            rest = rest + " " + self.L[i][1]
            i += 1
        return rest, i

    def _block_scalar(self, i: int, ind: int, fold: str) -> Tuple[str, int]:
        parts: List[str] = []
        while i < len(self.L) and self.L[i][0] > ind:
            parts.append(self.L[i][3].strip())
            i += 1
        return ("\n" if fold.startswith("|") else " ").join(parts), i

    def _value(self, rest: str, i: int, ind: int, p: List[str], seq_ok: bool) -> Tuple[Any, int]:
        rest = rest.strip()
        if rest.startswith("&") and " " in rest:
            rest = rest.split(None, 1)[1]
        elif rest.startswith("&"):
            rest = ""
        if rest in _BLOCK_IND:
            return self._block_scalar(i, ind, rest)
        if rest == "":
            if i < len(self.L) and (self.L[i][0] > ind or (seq_ok and self.L[i][0] == ind and self._is_item(self.L[i][1]))):
                return self._block(i, self.L[i][0], p)
            return None, i
        if rest[0] in "[{" and not rest.startswith("{{"):
            rest, i = self._flow_join(rest, i)
        return yaml_scalar(rest), i

    def _map(self, i: int, ind: int, path: List[str]) -> Tuple[Dict[str, Any], int]:
        d: Dict[str, Any] = {}
        while i < len(self.L):
            li = self.L[i]
            if li[0] < ind or (li[0] == ind and self._is_item(li[1])):
                break
            if li[0] > ind:
                self.warnings.append(("unexpected indentation: " + li[1][:50], li[2]))
                i += 1
                continue
            m = _KEY_RE.match(li[1])
            if not m:
                self.warnings.append(("unparsable line: " + li[1][:50], li[2]))
                i += 1
                continue
            key = _unq(m.group(1))
            p = path + [key]
            ps = ".".join(p)
            if key in d:
                self.dups.append((ps, li[2]))
            self.lines[ps] = li[2]
            d[key], i = self._value(m.group(3) or "", i + 1, ind, p, True)
        return d, i

    def _seq(self, i: int, ind: int, path: List[str]) -> Tuple[List[Any], int]:
        out: List[Any] = []
        while i < len(self.L):
            li = self.L[i]
            if li[0] < ind or (li[0] == ind and not self._is_item(li[1])):
                break
            if li[0] > ind:
                self.warnings.append(("unexpected indentation: " + li[1][:50], li[2]))
                i += 1
                continue
            item = li[1][1:].strip()
            p = path + [str(len(out))]
            self.lines[".".join(p)] = li[2]
            if not item:
                v, i = self._value("", i + 1, ind, p, False)
                out.append(v)
                continue
            off = len(li[1]) - len(item)
            if self._is_item(item):
                self.L[i] = [ind + off, item, li[2], li[3]]
                v, i = self._seq(i, ind + off, p)
                out.append(v)
                continue
            m = _KEY_RE.match(item)
            if m and not (item[0] in "[{" and not item.startswith("{{")):
                self.L[i] = [ind + off, item, li[2], li[3]]
                v, i = self._map(i, ind + off, p)
                out.append(v)
                continue
            v, i = self._value(item, i + 1, ind, p, False)
            out.append(v)
        return out, i

def parse_yaml(text: str) -> Tuple[Dict[str, Any], "YamlLite"]:
    y = YamlLite(text)
    return y.parse(), y

def jinja_exprs(s: str) -> List[str]:
    return [m.group(1) for m in _JINJA_EXPR_RE.finditer(str(s or ""))]
