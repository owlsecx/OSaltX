from __future__ import annotations

import re
from typing import List, Set, Tuple

# ═══════════════════════════════════════════════════════════════
# KNOWLEDGE BASE
# ═══════════════════════════════════════════════════════════════

_WILD_FN: Set[str] = {".*", "*", ".+", ".*.*", "*.*", "^.*$", ".*\\..*", "(.*)"}
_WILD_TGT: Set[str] = {"*", ".*", ".+", "^.*$", "", "G@*", "*.*"}
_PRIV_GRANTS: Set[str] = {"@wheel", "@runner", "@jobs"}
_DANGEROUS_FN_RE = re.compile(r"^(cmd|state|file|pkg|cp|archive|ssh|user|sudo|salt|saltutil|shadow|service)"
                              r"(\.|$|\*)", re.I)
_BROAD_GROUPS: Set[str] = {"users", "user", "staff", "everyone", "all", "domain users", "domain_users",
                           "authenticated users", "employees", "wheel", "adm", "admin", "sudo", "*", ".*"}
_SPOOFABLE_GRAINS: Set[str] = {"id", "os", "os_family", "osfinger", "fqdn", "host", "nodename", "domain",
                               "kernel", "osrelease", "ipv4", "fqdn_ip4", "localhost", "cpuarch", "machine_id"}
_SECRET_KEY_RE = re.compile(
    r"(pass(word|wd|phrase)?$|^pass|password|passwd|secret|token|api[_-]?key|apikey|private[_-]?key|"
    r"access[_-]?key|credential|auth[_-]?key|client[_-]?secret|^psk$|_psk$|\.pass$|^pw$|_pw$|keyfile_pass|"
    r"signing[_-]?key|encryption[_-]?key|^key$)", re.I)
_SECRET_KEY_EXCL_RE = re.compile(
    r"(_file|_path|_dir|_name|_url|_crt|_cert|_len|_length|_type|_expire|_size|_backend|_module|_hash|"
    r"_enc|_policy|_ttl|_timeout|_interval|_hint|_min|_max|_count|_lifetime|_prompt|_user|_username|_uri|"
    r"_algorithm|_method|_store|_cmd|_command|_regex|_template|_format|_source|_id)$|^token_expire|"
    r"^key_logfile|^keysize|^key_cache|^verify|^auth_|^eauth|^master_sign|^ssh_priv|^priv$", re.I)
_TOKEN_PATTERNS: List[Tuple[str, "re.Pattern[str]"]] = [
    ("AWS access key", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("Slack token", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("Stripe key", re.compile(r"\b[sr]k_live_[0-9a-zA-Z]{20,}\b")),
    ("Vault token", re.compile(r"\bhv[sb]\.[A-Za-z0-9_-]{20,}\b")),
]
_PEM_PRIV_RE = re.compile(r"-----BEGIN ([A-Z0-9 ]*)PRIVATE KEY-----")
_PGP_RE = re.compile(r"-----BEGIN PGP MESSAGE-----")
_URL_CRED_RE = re.compile(r"^[a-z][a-z0-9+.-]*://([^/@:\s]+):([^/@\s]+)@", re.I)
