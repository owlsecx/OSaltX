from __future__ import annotations

import argparse
import csv
import io
import json
import sys
from pathlib import Path
from typing import Dict, List, Optional

from .colours import set_no_color
from .config import CONFIG
from .demo import run_demo
from .discovery import KINDS, discover
from .exports import EXPORTERS, _md_esc
from .findings import SEVERITIES, sev_at_least
from .identity import __edition__, __website__
from .paths import Ctx
from .render import render_result
from .rules import RULES
from .scoring import audit_targets, filter_min, worst_severity
from .templates import HARDENED_TEMPLATES, explain_rule, template_text
from .value_helpers import parse_version

# ═══════════════════════════════════════════════════════════════
# CLI MODE
# ═══════════════════════════════════════════════════════════════

_EPILOG = """examples:
  OSaltX --master /etc/salt                               audit master + master.d (incl. salt-api)
  OSaltX --minion /etc/salt/minion                        audit a minion config
  OSaltX --pillar /srv/pillar --states /srv/salt          audit SLS trees
  OSaltX --pki /etc/salt/pki                              audit PKI dir / key permissions
  OSaltX --root /mnt/image                                discover & audit an offline tree
  OSaltX --scan --salt-version 3000.1                     discover on this host, add CVE check
  OSaltX --root /mnt/img --sarif -o osaltx.sarif --min-severity medium --fail-on high
  OSaltX --template master > master-hardened.conf
  OSaltX --demo                                           self-test (exit 3 if a detection is missed)

exit codes: 0 ok · 1 error · 2 --fail-on threshold reached · 3 demo self-test failed
"""

def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0

def _list_rules_text(fmt: str) -> str:
    rules = [RULES[k] for k in sorted(RULES)]
    if fmt in ("json", "sarif"):
        return json.dumps(rules, indent=2)
    if fmt == "csv":
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["id", "severity", "category", "scope", "title", "cwe", "mitre", "remediation"])
        for r in rules:
            w.writerow([r["id"], r["severity"], r["category"], r["product"], r["title"], r["cwe"], r["mitre"], r["remediation"]])
        return buf.getvalue()
    if fmt == "md":
        L = ["| ID | Severity | Scope | Category | Title | CWE | ATT&CK |", "|---|---|---|---|---|---|---|"]
        for r in rules:
            L.append("| " + " | ".join([r["id"], r["severity"], r["product"], r["category"], _md_esc(r["title"]), r["cwe"], r["mitre"]]) + " |")
        return "\n".join(L)
    L = []
    for r in rules:
        L.append(r["id"].ljust(9) + r["severity"].upper().ljust(10) + r["product"].ljust(8) +
                 r["category"].ljust(11) + r["title"] +
                 ("  [" + " ".join(x for x in (r["cwe"], r["mitre"]) if x) + "]" if r["cwe"] or r["mitre"] else ""))
    return "\n".join(L)

def _resolve_input(ctx: Ctx, c: str) -> Optional[Path]:
    p = ctx.real(c) if (ctx.root and c.startswith("/") and not Path(c).expanduser().exists()) else Path(c).expanduser()
    return p if (p.is_file() or p.is_dir()) else None

def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="OSaltX", epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
        description="OSaltX — offline, read-only SaltStack configuration-hardening auditor")
    for flag, mv, hp in (("--master", "FILE/DIR", "salt-master config, master.d dir or /etc/salt"),
                         ("--minion", "FILE/DIR", "salt-minion config, minion.d dir or /etc/salt"),
                         ("--pillar", "FILE/DIR", "pillar SLS file or tree"), ("--states", "FILE/DIR", "state SLS file or tree"),
                         ("--pki", "DIR", "pki dir (/etc/salt/pki[/master|/minion])"), ("--roster", "FILE", "salt-ssh roster file"),
                         ("--install", "FILE/DIR", "Salt package metadata (_version.txt / METADATA) or a prefix to search")):
        parser.add_argument(flag, metavar=mv, action="append", help=hp + " (repeatable)")
    parser.add_argument("--salt-version", metavar="VER", help="Salt version for the CVE check (e.g. 3000.1)")
    parser.add_argument("-r", "--root", metavar="DIR", help="offline filesystem root; discover configs & resolve paths inside it")
    parser.add_argument("--scan", action="store_true", help="discover configs on this host (or under --root)")
    parser.add_argument("--min-severity", choices=SEVERITIES, help="hide findings below this level")
    parser.add_argument("--fail-on", choices=["none"] + SEVERITIES[:5], help="exit 2 if any finding is at/above this severity")
    parser.add_argument("-f", "--format", choices=list(EXPORTERS), help="report format")
    parser.add_argument("--json", action="store_true", help="shortcut for --format json")
    parser.add_argument("--sarif", action="store_true", help="shortcut for --format sarif")
    parser.add_argument("--md", action="store_true", help="shortcut for --format md")
    parser.add_argument("--csv", action="store_true", help="shortcut for --format csv")
    parser.add_argument("-o", "--output", help="write report to file")
    parser.add_argument("--no-perms", action="store_true", help="skip file / PKI permission checks")
    parser.add_argument("--no-follow", action="store_true", help="do not follow pki_dir / file_roots / pillar_roots")
    parser.add_argument("--show-secrets", action="store_true", help="do not mask secrets in output")
    parser.add_argument("--list-rules", action="store_true", help="print the rule catalogue")
    parser.add_argument("--explain", metavar="RULE", help="explain one rule (e.g. OSX-001)")
    parser.add_argument("--template", nargs="?", const="all", choices=["all"] + list(HARDENED_TEMPLATES),
                        help="print a hardened configuration template")
    parser.add_argument("--demo", action="store_true", help="run the built-in self-test")
    parser.add_argument("-q", "--quiet", action="store_true", help="compact output (no refs / fixes)")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    parser.add_argument("--version", action="version", version=f"OSaltX {__edition__} ({__website__})")
    args = parser.parse_args(argv)

    if args.no_color:
        set_no_color(True)
    if args.no_perms:
        CONFIG["check_perms"] = False
    if args.no_follow:
        CONFIG["follow_roots"] = False
    if args.show_secrets:
        CONFIG["show_secrets"] = True
    fmt = ("json" if args.json else "sarif" if args.sarif else "md" if args.md else "csv" if args.csv else (args.format or "txt"))

    if args.list_rules:
        return _emit(_list_rules_text(fmt), args.output)
    if args.explain:
        txt = explain_rule(args.explain)
        if not txt:
            print(f"[ERROR] unknown rule: {args.explain}", file=sys.stderr)
            return 1
        return _emit(txt, args.output)
    if args.template:
        return _emit(template_text(args.template), args.output)
    if args.demo:
        return run_demo(verbose=not args.quiet)
    if args.salt_version and not parse_version(args.salt_version):
        print(f"[ERROR] cannot parse --salt-version: {args.salt_version}", file=sys.stderr)
        return 1

    if args.root and not Path(args.root).expanduser().is_dir():
        print(f"[ERROR] --root is not a directory: {args.root}", file=sys.stderr)
        return 1
    ctx = Ctx(args.root)
    targets: Dict[str, List[Path]] = {k: [] for k in KINDS}
    for key, vals in (("master", args.master), ("minion", args.minion), ("pillar", args.pillar),
                      ("state", args.states), ("pki", args.pki), ("roster", args.roster),
                      ("install", args.install)):
        for c in vals or []:
            p = _resolve_input(ctx, c)
            if p is None:
                print(f"[ERROR] not found: {c}", file=sys.stderr)
                return 1
            targets[key].append(p)
    if args.root or args.scan:
        base = ctx.root if ctx.root else Path("/")
        found = discover(base)
        known = {str(p.resolve()) for g in targets.values() for p in g}
        for k, v in found.items():
            for p in v:
                if str(p.resolve()) not in known:
                    targets[k].append(p)
        if not any(found.values()):
            print(f"[!] no SaltStack configuration discovered under {base}", file=sys.stderr)
    if not any(targets.values()) and not args.salt_version:
        if args.root or args.scan:
            return 0
        parser.print_help()
        return 0

    result = audit_targets(targets, ctx, args.salt_version)
    min_sev = args.min_severity or CONFIG.get("min_severity", "info")
    shown = filter_min(result, min_sev)

    rc = 0
    if fmt != "txt" or args.output:
        rc = _emit(EXPORTERS[fmt][0](shown), args.output)
    else:
        render_result(shown, verbose=not args.quiet)
    fail_on = args.fail_on or CONFIG.get("fail_on", "none")
    if fail_on and fail_on != "none":
        ws = worst_severity(result)
        if sev_at_least(ws, fail_on) and ws != "pass":
            print(f"[FAIL] worst severity '{ws}' ≥ --fail-on '{fail_on}'", file=sys.stderr)
            return 2
    return rc
