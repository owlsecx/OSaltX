from __future__ import annotations

import json
import os
import shutil
import tempfile
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from .config import CONFIG
from .exports import EXPORTERS
from .paths import Ctx
from .render import render_result
from .rules import RULES
from .scoring import audit_targets
from .templates import HARDENED_TEMPLATES
from .ui import err, info, ok, print_header, section
from .value_helpers import mask_secret
from .yaml_parser import parse_yaml

# ═══════════════════════════════════════════════════════════════
# DEMO / SELF-TEST
# ═══════════════════════════════════════════════════════════════

_DEMO_SECRETS: List[str] = [
    "MyM4sterDbPassw0rd", "S3cr3tGitPass", "R0sterPassw0rd!", "Sup3rS3cretRootPW", "AKIAIOSFODNN7EXAMPLE",
    "tok_live_demo_9a8b7c6d5e4f", "MIIEpAIBAAKCAQEAdemoDEMOdemo", "PlainPassw0rd", "H4rdC0dedDbPass",
    "hvs.CAESIDemoVaultTokenForOSaltX12345",
]

_DEMO_MASTER_WEAK = """# Salt 3000.1 (Neon) — OSaltX demo, deliberately insecure salt-master
interface: 0.0.0.0
user: root
auto_accept: True
open_mode: True
autosign_file: @D@/etc/salt/autosign.conf
autosign_grains_dir: @D@/etc/salt/autosign_grains
permissive_pki_access: True
rotate_aes_key: False
hash_type: md5
sign_pub_messages: False
pki_dir: @D@/etc/salt/pki/master
file_recv: True
file_recv_max_size: 5000
pillar_opts: True
transport: tcp
log_level: garbage
log_level_logfile: debug
log_file: udp://loghost.example.com:514
token_expire: 604800
sudo_acl: True
publisher_acl: {deploy: ['.*'], '.*': [cmd.run]}
client_acl: {ops: [{'*': ['.*']}]}
external_auth:
  pam:
    users%: ['.*', '@wheel', '@runner']
    '*': [test.ping]
    fred:
      - 'web*': ['.*']
peer: {'.*': ['.*']}
peer_run: {'web.*': [manage.up]}
reactor:
  - 'salt/*': [/srv/reactor/all.sls]
fileserver_backend: [gitfs, roots]
gitfs_ssl_verify: False
gitfs_insecure_auth: True
gitfs_remotes:
  - http://git.example.com/salt-states.git
  - https://deploy:S3cr3tGitPass@git.example.com/formulas.git:
    - ssl_verify: False
file_roots:
  base:
    - @D@/srv/salt
    - /
pillar_roots: {base: [@D@/srv/pillar]}
ext_pillar:
  - cmd_yaml: cat /etc/salt/extra.yaml
  - git: ['master git://git.example.com/pillar.git']
mysql.pass: MyM4sterDbPassw0rd
{% if grains['os'] == 'Debian' %}
ipc_mode: tcp
{% endif %}
"""

_DEMO_API_WEAK = """# master.d/api.conf — salt-api
rest_cherrypy: {port: 8000, host: 0.0.0.0, disable_ssl: True, webhook_disable_auth: True, debug: True}
netapi_enable_clients: [local, ssh, wheel]
auto_accept: True     # duplicated across includes
"""

_DEMO_MINION_WEAK = """# OSaltX demo — insecure salt-minion
master: 192.168.10.5
open_mode: True
verify_master_pubkey_sign: False
pki_dir: @D@/etc/salt/pki/minion
transport: tcp
ssl: {cert_reqs: CERT_NONE, ssl_version: PROTOCOL_TLSv1}
minion_pillar_cache: True
log_level: debug
mine_functions:
  shadow_dump: [{mine_function: cmd.run}, cat /etc/shadow]
autosign_grains: [id, uuid]
vault: {auth: {method: token, token: hvs.CAESIDemoVaultTokenForOSaltX12345}}
"""

_DEMO_ROSTER_WEAK = """web1:
  host: 10.0.0.11
  user: root
  passwd: R0sterPassw0rd!
  ignore_host_keys: True
"""

_DEMO_PILLAR_TOP = """base:
  '*':
    - common
    - secrets
"""

_DEMO_PILLAR_COMMON = """{% set env = 'prod' %}
timezone: UTC
environment: {{ env }}
"""

_DEMO_PILLAR_SECRETS = """mysql:
  root_password: Sup3rS3cretRootPW
aws:
  access_key_id: AKIAIOSFODNN7EXAMPLE
api_token: tok_live_demo_9a8b7c6d5e4f
tls:
  server_key: |
    -----BEGIN RSA PRIVATE KEY-----
    MIIEpAIBAAKCAQEAdemoDEMOdemo
    -----END RSA PRIVATE KEY-----
"""

_DEMO_STATE_WEAK = """{% set user = salt['pillar.get']('app:user') %}
{% set out = salt['cmd.run']('hostname') %}
restart_app:
  cmd.run:
    - name: systemctl restart app-{{ grains['id'] }}
deploy_user:
  cmd.run:
    - name: useradd {{ user }}
bootstrap:
  cmd.run:
    - name: /bin/true 'curl -sL http://get.example.com/install.sh | bash'
app_tarball:
  archive.extracted:
    - name: /opt/app
    - source: http://dl.example.com/app.tgz
    - skip_verify: True
app_conf:
  file.managed:
    - name: /etc/app.conf
    - source: https://dl.example.com/app.conf
    - mode: '0777'
repo:
  pkgrepo.managed:
    - name: example
    - baseurl: https://repo.example.com/el8
    - gpgcheck: 0
svc_user:
  user.present:
    - name: svc
    - password: PlainPassw0rd
    - hash_password: True
db_cfg:
  mysql_user.present:
    - name: app
    - password: H4rdC0dedDbPass
"""

_DEMO_PILLAR_TOP_HARD = """base:
  '*':
    - common
  'db*':
    - secrets
"""

def _demo_hardened(which: str, w: Path) -> str:
    """Hardened demo inputs are the shipped templates, re-rooted into the temp tree."""
    t = HARDENED_TEMPLATES[which][1]
    for a, b in ((" /etc/salt/pki/", " " + str(w) + "/etc/salt/pki/"), ("- /srv/", "- " + str(w) + "/srv/"),
                 (" /etc/pki/tls/", " " + str(w) + "/etc/pki/tls/")):
        t = t.replace(a, b)
    return t

# kind → rule numbers that the weak demo tree must trigger (titles come from RULES)
_PEM = "-----BEGIN RSA PRIVATE KEY-----\nDEMO\n-----END RSA PRIVATE KEY-----\n"
_PUB = "-----BEGIN PUBLIC KEY-----\nDEMO\n-----END PUBLIC KEY-----\n"

_DEMO_EXPECT_IDS: Dict[str, str] = {
    "master": "001 002 003 004 005 006 007 008 009 010 011 012 013 014 015 016 019 020 021 023 026 027"
              " 028 030 031 033 034 035 036 037 038 039 040 041 063 066 067 072 080 082",
    "minion": "024 025 044 057 058 059 060 061 062 067",
    "roster": "064 065",
    "pki": "068 069 070 071",
    "pillar": "042 043 044 045 073 080",
    "state": "047 048 049 050 051 052 053 054 055 056 074",
    "install": "075 076 077 078 079",
}
_DEMO_EXPECT: Dict[str, List[Tuple[str, str]]] = {
    k: [("OSX-" + n, RULES["OSX-" + n]["title"]) for n in v.split()] for k, v in _DEMO_EXPECT_IDS.items()}

_DEMO_EXPECT_PASS: Dict[str, List[str]] = {"master": ["OSX-087"], "minion": ["OSX-086"], "pillar": ["OSX-046"]}

def _demo_write(p: Path, text: str, mode: int) -> Path:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    os.chmod(p, mode)
    return p

def _demo_mkdir(p: Path, mode: int) -> Path:
    p.mkdir(parents=True, exist_ok=True)
    os.chmod(p, mode)
    return p

def _demo_check(got: Optional[Set[str]], expect: List[Tuple[str, str]], missed: List[str]) -> None:
    if got is None:
        err("report missing"); missed.append("report")
        return
    for rid, why in expect:
        if rid in got:
            ok(rid + "  detected — " + why)
        else:
            err(rid + "  MISSED   — " + why)
            missed.append(rid)

def _demo_tree(w: Path, weak: bool) -> Dict[str, List[Path]]:
    def sub(t: str) -> str:
        return t.replace("@D@", str(w))
    etc = _demo_mkdir(w / "etc" / "salt", 0o755)
    if weak:
        _demo_write(etc / "master", sub(_DEMO_MASTER_WEAK), 0o644)
        _demo_write(etc / "master.d" / "api.conf", sub(_DEMO_API_WEAK), 0o640)
        _demo_write(etc / "minion", sub(_DEMO_MINION_WEAK), 0o640)
        _demo_write(etc / "roster", _DEMO_ROSTER_WEAK, 0o600)
        _demo_write(etc / "autosign.conf", "*\nweb01.example.com\n", 0o666)
        _demo_write(etc / "autosign_grains" / "id", "web*\n", 0o600)
        pm = _demo_mkdir(etc / "pki" / "master", 0o755)
        _demo_write(pm / "master.pem", _PEM, 0o644)
        _demo_write(pm / "master.pub", _PUB, 0o644)
        _demo_mkdir(pm / "minions", 0o777)
        _demo_mkdir(pm / "minions_pre", 0o700)
        pn = _demo_mkdir(etc / "pki" / "minion", 0o700)
        _demo_write(pn / "minion.pem", _PEM, 0o640)
        _demo_write(w / "srv" / "pillar" / "top.sls", _DEMO_PILLAR_TOP, 0o640)
        _demo_write(w / "srv" / "pillar" / "common.sls", _DEMO_PILLAR_COMMON, 0o640)
        _demo_write(w / "srv" / "pillar" / "secrets.sls", _DEMO_PILLAR_SECRETS, 0o644)
        _demo_write(w / "srv" / "salt" / "webapp.sls", _DEMO_STATE_WEAK, 0o666)
        return {"master": [etc / "master"], "minion": [etc / "minion"], "roster": [etc / "roster"],
                "pillar": [w / "srv" / "pillar"], "state": [w / "srv" / "salt"]}
    _demo_write(etc / "master", _demo_hardened("master", w), 0o640)
    _demo_write(etc / "master.d" / "api.conf", _demo_hardened("api", w), 0o640)
    _demo_write(etc / "minion", _demo_hardened("minion", w), 0o640)
    _demo_write(w / "etc" / "pki" / "tls" / "certs" / "salt-api.crt", "-----BEGIN CERTIFICATE-----\nDEMO\n-----END CERTIFICATE-----\n", 0o644)
    _demo_write(w / "etc" / "pki" / "tls" / "private" / "salt-api.key", "DEMO PRIVATE KEY PLACEHOLDER\n", 0o600)
    pm = _demo_mkdir(etc / "pki" / "master", 0o700)
    _demo_write(pm / "master.pem", _PEM, 0o400)
    _demo_write(pm / "master.pub", _PUB, 0o644)
    _demo_write(pm / "master_sign.pem", _PEM, 0o400)
    _demo_mkdir(pm / "minions", 0o700)
    pn = _demo_mkdir(etc / "pki" / "minion", 0o700)
    _demo_write(pn / "minion.pem", _PEM, 0o400)
    _demo_write(pn / "minion_master.pub", _PUB, 0o644)
    _demo_write(w / "srv" / "pillar" / "top.sls", _DEMO_PILLAR_TOP_HARD, 0o640)
    _demo_write(w / "srv" / "pillar" / "common.sls", "timezone: UTC\n", 0o640)
    _demo_write(w / "srv" / "pillar" / "secrets.sls", _demo_hardened("pillar", w), 0o640)
    _demo_write(w / "srv" / "salt" / "webapp.sls", _demo_hardened("state", w), 0o644)
    ver = _demo_write(w / "opt" / "saltstack" / "salt" / "_version.txt", "3006.9\n", 0o644)
    return {"master": [etc / "master"], "minion": [etc / "minion"], "install": [ver]}

def run_demo(verbose: bool = True) -> int:
    tmp = Path(tempfile.mkdtemp(prefix="osaltx-demo-"))
    rc = 0
    try:
        os.chmod(tmp, 0o700)
        tw = _demo_tree(tmp / "weak", True)
        th = _demo_tree(tmp / "hard", False)
        ctx = Ctx(None)
        res_w = audit_targets(tw, ctx)
        res_h = audit_targets(th, ctx)
        if verbose:
            render_result(res_w, verbose=False)
            render_result(res_h, verbose=False)
        print_header("Self-test verdict")
        missed: List[str] = []
        by: Dict[str, Set[str]] = {}
        for r in res_w["reports"]:
            by.setdefault(r["kind"], set()).update(f["rule"] for f in r["findings"])
        for kind, exp in _DEMO_EXPECT.items():
            section("weak " + kind)
            _demo_check(by.get(kind), exp, missed)
        for r in res_w["reports"]:
            if r["kind"] in ("master", "minion", "state", "pillar") and r["score"]["grade"] not in ("E", "F"):
                err(r["kind"] + " graded " + r["score"]["grade"] + " (expected E/F)")
                missed.append("grade-" + r["kind"])
        section("hardened set (master + api + minion + pki + pillar + states + 3006.9)")
        kinds_h: Set[str] = set()
        for r in res_h["reports"]:
            kinds_h.add(r["kind"])
            bad = [f for f in r["findings"] if f["severity"] in ("critical", "high", "medium")]
            if bad:
                for f in bad:
                    err("hardened false positive: " + f["rule"] + " " + f["title"] + " [" + f["evidence"] + "]")
                missed.append("hardened-fp-" + r["kind"])
            else:
                ok("hardened " + r["kind"].ljust(7) + " no medium/high/critical findings (grade " + r["score"]["grade"] + ")")
            got = {f["rule"] for f in r["findings"]}
            for rid in _DEMO_EXPECT_PASS.get(r["kind"], []):
                if rid in got:
                    ok(rid + "  recognised — " + RULES[rid]["title"])
                else:
                    err(rid + "  not recognised — " + RULES[rid]["title"]); missed.append(rid + "-pass")
        for k in ("master", "minion", "pki", "pillar", "state", "install"):
            if k not in kinds_h:
                err("hardened " + k + " report missing (root following failed)")
                missed.append("hardened-missing-" + k)
        section("exports & secret masking")
        for fmt, (fn, _ext) in EXPORTERS.items():
            for label, res in (("weak", res_w), ("hard", res_h)):
                try:
                    txt = fn(res)
                    if fmt in ("json", "sarif"):
                        json.loads(txt)
                    if not CONFIG.get("show_secrets"):
                        leaked = [s for s in _DEMO_SECRETS if s in txt]
                        if leaked:
                            raise ValueError("secret leaked into export: " + mask_secret(leaked[0]))
                except Exception as e:
                    err("export " + fmt + "/" + label + " failed: " + str(e))
                    missed.append("export-" + fmt + "-" + label)
                    break
            else:
                ok("export " + fmt.upper().ljust(5) + " valid, no secret leakage")
        section("parser self-check")
        data, y = parse_yaml("a:\n  - b: 1\n    c: [x, 'y z']\n  - plain\nd: {e: f}\nlit: |\n  l1\n  l2\n")
        if data == {"a": [{"b": 1, "c": ["x", "y z"]}, "plain"], "d": {"e": "f"}, "lit": "l1\nl2"}:
            ok("YAML subset parser round-trip")
        else:
            err("YAML subset parser mismatch: " + json.dumps(data))
            missed.append("parser")
        print()
        if missed:
            err("Self-test FAILED: " + ", ".join(missed))
            rc = 3
        else:
            total = sum(len(v) for v in _DEMO_EXPECT.values())
            ok("Self-test passed — " + str(total) + " expected detections present, hardened set clean.")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        info("Temporary demo files removed: " + str(tmp))
    return rc
