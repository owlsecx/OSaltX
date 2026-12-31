from __future__ import annotations

from .modules import module_compare
import sys
import time

from .colours import C, clear, color, no_color, pause, terminal_width
from .identity import __website__
from .modules import _module_audit_kind, module_about, module_audit_root, module_category_view, module_demo, module_explain, module_hardening_template, module_rules, module_scan_local, module_settings
from .ui import banner, err, warn

# ═══════════════════════════════════════════════════════════════
# MENU
# ═══════════════════════════════════════════════════════════════

_MENU_ITEMS = [
    ("1",  C.GREEN,   "Audit Master",         "master / master.d / salt-api"),
    ("2",  C.GREEN,   "Audit Minion",         "minion / minion.d"),
    ("3",  C.GREEN,   "Audit Pillar",         "pillar tree — plaintext secrets"),
    ("4",  C.GREEN,   "Audit States",         "state tree — cmd.run injection"),
    ("5",  C.GREEN,   "Audit PKI Dir",        "pki_dir / key permissions"),
    ("6",  C.GREEN,   "Audit Offline Root",   "discover & audit a mounted tree"),
    ("7",  C.GREEN,   "Scan This Host",       "find Salt configs locally (read-only)"),
    ("8",  C.CYAN,    "Category View",        "re-show last findings by category"),
    ("T",  C.MAGENTA, "Hardened Templates",   "secure master / minion / api / sls"),
    ("R",  C.MAGENTA, "Rule Catalogue",       "IDs, severity, CWE, ATT&CK"),
    ("E",  C.MAGENTA, "Explain Rule",         "details & remediation for one rule"),
    ("D",  C.BLUE,    "Self-Test Demo",       "weak vs hardened sets"),
    ("C",  C.CYAN,    "Compare Reports",      "what is new, what was resolved"),
    ("S",  C.YELLOW,  "Settings",             "thresholds, filters, masking ..."),
    ("A",  C.YELLOW,  "About",                "version & scoring model"),
    ("X",  C.RED,     "Exit",                 ""),
]

_DISPATCH = {
    "1": lambda: _module_audit_kind("master"),
    "2": lambda: _module_audit_kind("minion"),
    "3": lambda: _module_audit_kind("pillar"),
    "4": lambda: _module_audit_kind("state"),
    "5": lambda: _module_audit_kind("pki"),
    "6": module_audit_root,
    "7": module_scan_local,
    "8": module_category_view,
    "T": module_hardening_template,
    "R": module_rules,
    "E": module_explain,
    "D": module_demo,
    "C": module_compare, "S": module_settings,
    "A": module_about,
}

def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if no_color() else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        try:
            choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            try:
                pause()
            except EOFError:
                print()
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
