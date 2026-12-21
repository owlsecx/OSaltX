from __future__ import annotations

from typing import Dict, List

from .colours import C, color

# ═══════════════════════════════════════════════════════════════
# FINDING MODEL
# ═══════════════════════════════════════════════════════════════

SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info", "pass"]

_SEV_PENALTY: Dict[str, int] = {"critical": 40, "high": 20, "medium": 8, "low": 3, "info": 0, "pass": 0,}

_SEV_COLOR: Dict[str, str] = {"critical": C.RED + C.BOLD, "high": C.RED, "medium": C.ORANGE, "low": C.YELLOW, "info": C.BLUE, "pass": C.GREEN,}

_SEV_ICON: Dict[str, str] = {"critical": "[✘✘]", "high": "[✘]", "medium": "[!]", "low": "[~]", "info": "[i]", "pass": "[✔]",}

_SEV_RANK: Dict[str, int] = {s: i for i, s in enumerate(reversed(SEVERITIES))}  # pass=0 … critical=5

_SARIF_LEVEL: Dict[str, str] = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note", "pass": "none",}

CATEGORIES: Dict[str, str] = {
    "auth":       "Key Acceptance & Master Authentication",
    "acl":        "publisher_acl / external_auth / Peer",
    "network":    "Network Exposure & Transport",
    "api":        "salt-api (rest_cherrypy / tornado / wsgi)",
    "fileserver": "Fileserver, gitfs & ext_pillar",
    "pillar":     "Pillar Data & Secrets",
    "state":      "State (.sls) Injection & Integrity",
    "minion":     "Minion → Master Trust",
    "secrets":    "Secrets in Configuration",
    "logging":    "Logging & Debug",
    "pki":        "PKI & File Permissions",
    "version":    "Version & Known CVEs",
    "parser":     "Configuration Hygiene",
}

PRODUCTS: Dict[str, str] = {
    "master": "salt-master", "minion": "salt-minion", "pillar": "pillar tree", "state": "state tree",
    "pki": "PKI directory", "roster": "salt-ssh roster", "install": "Salt installation",
}

def sev_label(sev: str) -> str:
    return color(f"{_SEV_ICON.get(sev, '[?]')} {sev.upper():<8}", _SEV_COLOR.get(sev, C.WHITE))

def sev_at_least(sev: str, floor: str) -> bool:
    return _SEV_RANK.get(sev, 0) >= _SEV_RANK.get(floor, 0)
