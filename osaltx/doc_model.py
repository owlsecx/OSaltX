from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .config import CONFIG
from .paths import Ctx
from .rules import finding
from .value_helpers import find_version_in_text
from .yaml_parser import ParseError, YamlLite, parse_yaml

# ═══════════════════════════════════════════════════════════════
# DOCUMENT MODEL
# ═══════════════════════════════════════════════════════════════

class SaltFile:
    def __init__(self, path: Path, disp: str, text: str) -> None:
        self.path = path
        self.disp = disp
        self.text = text
        self.error = ""
        try:
            self.data, self.y = parse_yaml(text)
        except (ParseError, RecursionError, IndexError) as e:
            self.data, self.y = {}, YamlLite("")
            self.error = str(e)
        self.renderer = self.y.shebang.lower()

    def line(self, path: List[str]) -> int:
        while path:
            ln = self.y.lines.get(".".join(path))
            if ln:
                return ln
            path = path[:-1]
        return 0

    def find_line(self, needle: str, start: int = 0) -> int:
        if not needle:
            return start
        for i, ln in enumerate(self.text.splitlines(), 1):
            if i >= start and needle in ln:
                return i
        return start

class Doc:
    """A Salt target: merged master/minion config, an SLS tree, a roster, a PKI dir or an install."""

    def __init__(self, kind: str, paths: List[Path], ctx: Ctx, display: Optional[str] = None) -> None:
        self.kind = kind
        self.paths = paths
        self.ctx = ctx
        self.display = display or (ctx.display(paths[0]) if len(paths) == 1 else ctx.display(paths[0].parent) + "/")
        self.files: List[SaltFile] = []
        self.data: Dict[str, Any] = {}
        self.origin: Dict[str, SaltFile] = {}
        self.read_errors: List[Tuple[str, str]] = []
        self.cross_dups: List[Tuple[str, str, int]] = []
        self.version: Optional[str] = None
        self.version_src = ""

    def load(self) -> "Doc":
        if self.kind in ("pki",):
            return self
        lim = int(CONFIG.get("max_files", 600))
        for p in self.paths[:lim]:
            disp = self.ctx.display(p)
            try:
                if p.stat().st_size > 8 * 1024 * 1024:
                    self.read_errors.append((disp, "file larger than 8 MiB skipped"))
                    continue
                text = p.read_text(encoding="utf-8", errors="replace")
            except OSError as e:
                self.read_errors.append((disp, str(e)))
                continue
            sf = SaltFile(p, disp, text)
            self.files.append(sf)
            if self.kind == "install":
                v = find_version_in_text(text) or _version_from_name(p)
                if v and not self.version:
                    self.version, self.version_src = v, disp
                continue
            if self.kind in ("master", "minion", "roster"):
                for k, v in sf.data.items():
                    if k in self.data and k in self.origin and self.origin[k] is not sf:
                        self.cross_dups.append((k, disp, sf.line([k])))
                    self.data[k] = v
                    self.origin[k] = sf
        return self

    def get(self, key: str, default: Any = None) -> Any:
        return self.data.get(key, default)

    def has(self, key: str) -> bool:
        return key in self.data

    def where(self, key: str, sub: Optional[List[str]] = None) -> Tuple[str, int]:
        sf = self.origin.get(key)
        if sf is None:
            return (self.files[0].disp if self.files else self.display), 0
        return sf.disp, sf.line([key] + (sub or []))

    def f(self, rid: str, key: str, evidence: str = "", sub: Optional[List[str]] = None, **kw: Any) -> Dict[str, Any]:
        fl, ln = self.where(key, sub)
        if "file" in kw:
            fl = kw.pop("file")
            ln = kw.pop("line", 0)
        return finding(rid, evidence=evidence, file=fl, line=ln, **kw)

def _version_from_name(p: Path) -> Optional[str]:
    m = re.match(r"^salt-(\d{4}(?:\.\d+)*)\.(?:dist|egg)-info$", p.parent.name)
    if m:
        return m.group(1)
    return None

def _ev(key: str, val: Any) -> str:
    s = json.dumps(val, default=str) if isinstance(val, (list, dict)) else str(val)
    return key + ": " + (s if len(s) <= 90 else s[:87] + "…")
