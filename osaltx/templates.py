from __future__ import annotations

import re
import textwrap
from typing import Dict, Optional, Tuple

from .findings import CATEGORIES, PRODUCTS
from .rules import RULES

# ═══════════════════════════════════════════════════════════════
# HARDENED TEMPLATES
# ═══════════════════════════════════════════════════════════════

HARDENED_TEMPLATES: Dict[str, Tuple[str, str]] = {
    "master": ("master-hardened.conf", """# ── OSaltX hardened baseline — /etc/salt/master (Salt 3006 LTS+) ──
interface: 10.0.0.5                 # management address only; firewall 4505/4506 to minion subnets
user: salt                          # chown -R salt: /etc/salt /var/cache/salt /var/log/salt /var/run/salt

# ── key acceptance ──
auto_accept: False
open_mode: False
# autosign_file / autosign_grains_dir: not used — accept with `salt-key -a <id>` after key.finger check
permissive_pki_access: False
pki_dir: /etc/salt/pki/master        # 0700, keys 0400
master_sign_pubkey: True             # salt-key --gen-signature; ship master_sign.pub to minions
sign_pub_messages: True
rotate_aes_key: True
hash_type: sha256

# ── least-privilege publishing ──
publisher_acl:
  deploy:
    - 'web*':
      - state.apply
      - test.ping
publisher_acl_blacklist:
  users:
    - root
  modules:
    - cmd
    - sudo
external_auth:
  pam:
    salt-admins%:
      - 'web*':
        - state.apply
        - test.ping
token_expire: 43200
# peer / peer_run: intentionally not configured

# ── data exposure ──
file_recv: False
pillar_opts: False
fileserver_backend:
  - roots
file_roots:
  base:
    - /srv/salt
pillar_roots:
  base:
    - /srv/pillar

# ── transport ──
transport: zeromq                    # for tcp add an ssl: block with CERT_REQUIRED
log_level: warning
log_level_logfile: warning
"""),
    "minion": ("minion-hardened.conf", """# ── OSaltX hardened baseline — /etc/salt/minion ──
master: salt.mgmt.example.internal
master_finger: '<output of salt-key -F master on the master>'
verify_master_pubkey_sign: True
always_verify_signature: True
open_mode: False
pki_dir: /etc/salt/pki/minion        # 0700, minion.pem 0400
hash_type: sha256
transport: zeromq
log_level: warning
minion_pillar_cache: False
mine_functions:
  network.ip_addrs: []
"""),
    "api": ("api-hardened.conf", """# ── OSaltX hardened baseline — /etc/salt/master.d/api.conf ──
rest_cherrypy:
  host: 127.0.0.1                    # publish through an authenticating HTTPS reverse proxy
  port: 8000
  ssl_crt: /etc/pki/tls/certs/salt-api.crt
  ssl_key: /etc/pki/tls/private/salt-api.key   # 0600
  # webhook_disable_auth: never set
netapi_enable_clients:
  - local
  - runner
"""),
    "pillar": ("pillar-secrets-hardened.sls", """#!yaml|gpg
# ── OSaltX hardened baseline — encrypted pillar ──
# gpg --homedir /etc/salt/gpgkeys --armor --batch --trust-model always -r salt-master -e <<< 'secret'
mysql:
  root_password: |
    -----BEGIN PGP MESSAGE-----
    <armored ciphertext>
    -----END PGP MESSAGE-----
"""),
    "state": ("state-hardened.sls", """# ── OSaltX hardened baseline — safe state patterns ──
restart_app:
  cmd.run:
    - name: systemctl restart app-{{ grains['id'] | quote }}
    - onlyif: test -f /etc/app.conf
app_tarball:
  archive.extracted:
    - name: /opt/app
    - source: https://dl.example.com/app.tgz
    - source_hash: sha256=<digest>
app_conf:
  file.managed:
    - name: /etc/app.conf
    - source: salt://app/files/app.conf
    - mode: '0640'
"""),
}

def template_text(which: str) -> str:
    if which in HARDENED_TEMPLATES:
        return HARDENED_TEMPLATES[which][1]
    return "\n".join(HARDENED_TEMPLATES[k][1] for k in HARDENED_TEMPLATES)

def explain_rule(rid: str) -> Optional[str]:
    rid = rid.strip().upper()
    if re.fullmatch(r"\d+", rid):
        rid = "OSX-" + rid.zfill(3)
    r = RULES.get(rid)
    if not r:
        return None
    L = [r["id"] + " — " + r["title"],
         "  severity    : " + r["severity"],
         "  category    : " + CATEGORIES.get(r["category"], r["category"]),
         "  applies to  : " + {"all": "master / minion / pillar / states", "api": "salt-api (master)"}.get(
             r["product"], PRODUCTS.get(r["product"], r["product"])),
         "  CWE         : " + (r["cwe"] or "-"),
         "  ATT&CK      : " + (r["mitre"] or "-"), ""]
    L += ["  " + x for x in textwrap.wrap("Why: " + r["description"], 90)]
    L.append("")
    L += ["  " + x for x in textwrap.wrap("Fix: " + r["remediation"], 90)]
    return "\n".join(L)
