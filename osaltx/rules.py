from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from .findings import _SEV_PENALTY

# ═══════════════════════════════════════════════════════════════
# RULE CATALOGUE  (id → metadata; CWE + MITRE ATT&CK mapping)
# ═══════════════════════════════════════════════════════════════

def _rule(rid: str, cat: str, sev: str, title: str, cwe: str, mitre: str,
          desc: str, fix: str, prod: str = "all") -> Tuple[str, Dict[str, str]]:
    return rid, {"id": rid, "category": cat, "severity": sev, "title": title,
                 "cwe": cwe, "mitre": mitre, "description": desc, "remediation": fix,
                 "product": prod}

RULES: Dict[str, Dict[str, str]] = dict([
    # ── key acceptance / master authentication ───────────────
    _rule('OSX-001', 'auth', 'critical', 'auto_accept: True — every minion key is accepted', 'CWE-306', 'T1078',
          'With auto_accept enabled the master accepts any public key presented on the ret port. Anyone who can reach TCP/4506 can enrol a rogue minion, receive pillar '
          'data targeted at its claimed id (including secrets) and send forged returns / events that can trigger reactors.',
          'Set auto_accept: False and accept keys explicitly with `salt-key -a <id>` after verifying the fingerprint (`salt-call --local key.finger` on the minion).', 'master'),
    _rule('OSX-002', 'auth', 'high', 'autosign_file contains broad / wildcard patterns', 'CWE-183', 'T1078',
          'autosign_file entries are glob or regex patterns matched against the *self-declared* minion id. A wildcard such as `*` or a broad domain glob is equivalent to'
          ' auto_accept for every matching name.',
          'Remove wildcard lines; list exact minion ids or switch to autosign_grains with an unguessable, pre-provisioned grain value (e.g. a one-time UUID).', 'master'),
    _rule('OSX-003', 'auth', 'medium', 'autosign_grains_dir enabled (grain-based autosigning)', 'CWE-290', 'T1078',
          'Grain-based autosigning trusts values that the minion itself reports. Unless the grain values are secret and per-host, any host can claim them and be accepted'
          ' automatically.', 'Only autosign on secret, single-use grain values and rotate them; prefer manual acceptance.', 'master'),
    _rule('OSX-004', 'auth', 'critical', 'open_mode: True — master authentication disabled', 'CWE-287', 'T1078',
          'open_mode makes the master accept any key and hand its AES session key to every caller. It is intended only for recovering from key loss and completely '
          'removes minion authentication.', 'Set open_mode: False (default) and restart salt-master; rotate the AES key afterwards.', 'master'),
    _rule('OSX-005', 'auth', 'high', 'permissive_pki_access: True', 'CWE-732', 'T1552.004',
          'permissive_pki_access lets the PKI directory be group-readable/writable so non-root users can read master.pem or drop keys into minions/.',
          'Set permissive_pki_access: False and chmod -R go-rwx the pki_dir.', 'master'),
    _rule('OSX-006', 'auth', 'medium', 'rotate_aes_key disabled', 'CWE-324', 'T1550',
          'With rotate_aes_key: False the AES session key is not rotated when a minion key is deleted, so a removed / decommissioned minion can keep decrypting '
          'publications.', 'Remove rotate_aes_key: False (default True).', 'master'),
    _rule('OSX-007', 'auth', 'medium', 'sign_pub_messages disabled', 'CWE-347', 'T1557',
          'Without signed publications a minion cannot verify that a job really originated at the master; combined with network access this eases job injection.',
          'Set sign_pub_messages: True on the master.', 'master'),
    _rule('OSX-008', 'auth', 'low', 'master_sign_pubkey not enabled', 'CWE-347', 'T1557',
          'The master does not sign its public key, so minions cannot use verify_master_pubkey_sign to detect a rogue master during (re-)authentication.',
          'Generate master_sign.pem (`salt-key --gen-signature`), set master_sign_pubkey: True and distribute master_sign.pub to minions.', 'master'),
    # ── ACL / eAuth / peer ───────────────────────────────────
    _rule('OSX-009', 'acl', 'critical', 'publisher_acl grants all functions on all targets', 'CWE-269', 'T1072',
          'A publisher_acl entry such as `user: [".*"]` or `"*": [".*"]` lets the local user publish any execution function (cmd.run, state.apply …) to every minion — '
          'remote code execution as root fleet-wide.', 'Restrict each user to explicit targets and functions, e.g. `deploy: [{"web*": ["state.apply"]}]`.', 'master'),
    _rule('OSX-010', 'acl', 'high', 'publisher_acl wildcard function or user pattern', 'CWE-269', 'T1072',
          'publisher_acl uses a wildcard user regex or a wildcard function list on a restricted target. This is still broader than needed and usually includes cmd.run.',
          'Enumerate the exact functions required; never use ".*" function lists.', 'master'),
    _rule('OSX-011', 'acl', 'low', 'publisher_acl without publisher_acl_blacklist', 'CWE-284', 'T1548',
          'No blacklist prevents a publisher_acl user from running dangerous modules (cmd, sudo, file.*).',
          'Add publisher_acl_blacklist: {users: [root, "^(?!sudo_).*$"], modules: [cmd, sudo]} as needed.', 'master'),
    _rule('OSX-012', 'acl', 'critical', 'external_auth grants full rights ("*": [".*"])', 'CWE-269', 'T1072',
          'An external_auth entry gives a user, a group or every authenticated user (`*`) all functions on all minions. Anyone with valid credentials for that backend '
          '(e.g. any PAM account) can run arbitrary commands as root on every minion through salt-api.',
          'Grant least privilege per user: explicit target + explicit functions; remove "*" users and ".*" lists.', 'master'),
    _rule('OSX-013', 'acl', 'high', 'external_auth grants @wheel / @runner / @jobs', 'CWE-269', 'T1098',
          '@wheel exposes key management and config writes (wheel.key.accept, wheel.file_roots.write); @runner exposes master-side runners (salt.cmd, state.orchestrate).'
          ' These are master-root equivalent.', 'Grant only specific wheel / runner functions to dedicated admin identities.', 'master'),
    _rule('OSX-014', 'acl', 'high', 'eauth pam: broad group / wildcard user', 'CWE-284', 'T1078',
          'A PAM eauth group such as users%, staff%, domain users% or the `*` user matches most accounts on the master host or directory, turning every login into Salt '
          'access.', 'Use a dedicated group (e.g. salt-admins%) or explicit user names.', 'master'),
    _rule('OSX-015', 'acl', 'high', 'client_acl (deprecated) is configured permissively', 'CWE-269', 'T1072',
          'client_acl is the pre-2016.11 name of publisher_acl. It is still honoured and frequently left with broad patterns after upgrades.',
          'Migrate to publisher_acl with explicit functions and remove client_acl.', 'master'),
    _rule('OSX-016', 'acl', 'critical', 'peer: minions may publish any function to any minion', 'CWE-284', 'T1570',
          'A peer entry like `".*": [".*"]` lets every minion publish arbitrary commands to every other minion — compromise of one minion means compromise of the fleet '
          '(lateral movement).', 'Remove peer or restrict to specific minion ids and read-only functions (e.g. network.ip_addrs).', 'master'),
    _rule('OSX-017', 'acl', 'medium', 'peer publishing enabled', 'CWE-284', 'T1570',
          'peer is configured; minions can execute functions on other minions through the master.',
          'Limit peer to explicit minion ids and non-mutating functions; document the need.', 'master'),
    _rule('OSX-018', 'acl', 'critical', 'peer_run: minions may run any runner', 'CWE-284', 'T1072',
          'peer_run wildcards allow minions to execute master-side runners (state.orchestrate, salt.cmd, manage.*) on the master itself.',
          'Remove peer_run wildcards; allow only specific runners (e.g. manage.up).', 'master'),
    _rule('OSX-019', 'acl', 'medium', 'peer_run enabled', 'CWE-284', 'T1072',
          'peer_run is configured; minions can trigger runners on the master.', 'Restrict peer_run to explicit minion ids and specific harmless runners.', 'master'),
    _rule('OSX-020', 'acl', 'medium', 'Reactor bound to a wildcard event tag', 'CWE-20', 'T1546',
          'A reactor on `*` / `salt/*` style tags runs for events that minions can fire themselves (event.send), so a compromised minion can trigger master-side '
          'orchestration.', 'Bind reactors to specific tags and validate data["id"] / data["data"] inside the reactor SLS.', 'master'),
    # ── network & transport ──────────────────────────────────
    _rule('OSX-021', 'network', 'medium', 'Master publish / ret ports bound to all interfaces', 'CWE-1327', 'T1046',
          'interface is 0.0.0.0 / :: (the default), exposing the ZeroMQ publisher (4505) and request server (4506) on every interface. CVE-2020-11651/11652 were '
          'exploited en masse against exposed 4506.', 'Bind interface to the management network address and firewall 4505/4506 to minion subnets only.', 'master'),
    _rule('OSX-022', 'network', 'high', 'Master bound to a public IP address', 'CWE-668', 'T1190',
          'The master listens on a publicly routable address; its request server is reachable from the internet.',
          'Use a private management address / VPN and restrict 4505-4506 with a firewall.', 'master'),
    _rule('OSX-023', 'network', 'medium', 'TCP transport without TLS (ssl: None)', 'CWE-319', 'T1040',
          'transport: tcp is configured without an ssl block. Only Salt application-level AES protects payloads; metadata, timing and authentication handshakes are '
          'exposed and there is no channel authentication.', 'Add ssl: {certfile: ..., keyfile: ..., ssl_version: PROTOCOL_TLSv1_2, cert_reqs: CERT_REQUIRED}.'),
    _rule('OSX-024', 'network', 'high', 'Transport TLS does not verify certificates (CERT_NONE)', 'CWE-295', 'T1557',
          'ssl.cert_reqs is CERT_NONE / CERT_OPTIONAL so the TLS channel is open to man-in-the-middle.',
          'Set cert_reqs: CERT_REQUIRED with ca_certs pointing to your internal CA.'),
    _rule('OSX-025', 'network', 'medium', 'Transport TLS allows legacy protocol versions', 'CWE-327', 'T1557',
          'ssl.ssl_version permits SSLv3 / TLS 1.0 / TLS 1.1 (or the negotiating PROTOCOL_SSLv23 alias).', 'Use ssl_version: PROTOCOL_TLS_CLIENT / TLSv1_2 or newer.'),
    _rule('OSX-026', 'network', 'medium', 'Master runs as root (user: root)', 'CWE-250', 'T1068',
          'salt-master runs as root. Since the master mostly needs to read config and talk to minions, a non-root user limits the impact of master-side vulnerabilities '
          '(CVE-2020-11651 gave root RCE).',
          'Create a salt user, set user: salt and chown /etc/salt /var/cache/salt /var/log/salt /var/run/salt. Keep root only if master-side states require it.', 'master'),
    _rule('OSX-027', 'network', 'high', 'file_recv: True — minions may push files to the master', 'CWE-434', 'T1105',
          'file_recv lets any accepted minion upload files into the master cache via cp.push; a compromised minion can fill the disk or stage payloads (path-traversal '
          'history: CVE-2020-11652).', 'Set file_recv: False unless cp.push is required; then set file_recv_max_size low.', 'master'),
    # ── salt-api ─────────────────────────────────────────────
    _rule('OSX-028', 'api', 'high', 'rest_cherrypy disable_ssl: True', 'CWE-319', 'T1040',
          'salt-api serves over plain HTTP. eauth passwords and X-Auth-Tokens (which grant command execution) traverse the network in clear text.',
          'Remove disable_ssl and configure ssl_crt / ssl_key.', 'api'),
    _rule('OSX-029', 'api', 'high', 'rest_cherrypy without ssl_crt / ssl_key', 'CWE-319', 'T1040',
          'rest_cherrypy has no certificate configured; salt-api will fail to start with TLS or be run with disable_ssl, exposing credentials.',
          'Set ssl_crt and ssl_key (0600) for rest_cherrypy.', 'api'),
    _rule('OSX-030', 'api', 'medium', 'salt-api listens on all interfaces', 'CWE-1327', 'T1190',
          'rest_cherrypy / rest_tornado host is 0.0.0.0 (default) — the command API is reachable on every interface.',
          'Set host: 127.0.0.1 behind a reverse proxy, or a management address with firewalling.', 'api'),
    _rule('OSX-031', 'api', 'critical', 'salt-api webhook_disable_auth: True', 'CWE-306', 'T1190',
          'Unauthenticated POSTs to /hook fire events on the master event bus; reactors bound to those tags then run with master privileges.',
          'Remove webhook_disable_auth; authenticate webhooks or validate a shared secret in the reactor.', 'api'),
    _rule('OSX-032', 'api', 'high', 'rest_tornado disable_ssl: True', 'CWE-319', 'T1040',
          'rest_tornado serves the API without TLS.', 'Configure ssl_crt / ssl_key and remove disable_ssl.', 'api'),
    _rule('OSX-033', 'api', 'medium', 'netapi_enable_clients includes ssh / wildcard clients', 'CWE-78', 'T1059',
          'The ssh client was the vector of CVE-2020-16846 (shell injection via salt-api ssh client). Exposing many clients widens the API attack surface.',
          'Enable only the clients you use (usually local, runner); drop ssh / local_async / wheel if unused.', 'api'),
    _rule('OSX-034', 'api', 'medium', 'eauth token lifetime too long', 'CWE-613', 'T1550.001',
          'token_expire is longer than the configured maximum; stolen tokens stay valid for a long time.',
          'Set token_expire to 43200 (12h) or less; consider eauth_tokens: localfs with cleanup.', 'master'),
    # ── fileserver / gitfs / ext_pillar ──────────────────────
    _rule('OSX-035', 'fileserver', 'high', 'gitfs / git_pillar remote over insecure transport', 'CWE-319', 'T1195.002',
          'A gitfs or git_pillar remote uses http:// or git:// — states / pillar fetched over the network can be modified in transit and are then executed as root on '
          'minions.', 'Use https:// with certificate verification or ssh:// with pinned host keys.', 'master'),
    _rule('OSX-036', 'fileserver', 'high', 'gitfs / git_pillar TLS verification disabled', 'CWE-295', 'T1557',
          'gitfs_ssl_verify / git_pillar_ssl_verify (or a per-remote ssl_verify) is False.', 'Set ssl_verify: True and trust your Git server CA.', 'master'),
    _rule('OSX-037', 'fileserver', 'high', 'Credentials embedded in gitfs / git_pillar URL', 'CWE-798', 'T1552.001',
          'The remote URL contains user:password@ — the credential is readable by anyone with config access.',
          'Use per-remote user / password from a 0600 file, or ssh keys (privkey / pubkey).', 'master'),
    _rule('OSX-038', 'fileserver', 'high', 'gitfs / git_pillar insecure_auth: True', 'CWE-523', 'T1040',
          'insecure_auth allows HTTP basic authentication over plain http.', 'Remove insecure_auth; use https.', 'master'),
    _rule('OSX-039', 'fileserver', 'high', 'file_roots / pillar_roots expose system directories', 'CWE-552', 'T1005',
          'A fileserver or pillar root points at /, /etc, /root or /home; every minion can fetch arbitrary master files (e.g. /etc/salt/pki/master/master.pem) with '
          'cp.get_file salt://…', 'Point roots at dedicated directories such as /srv/salt and /srv/pillar.', 'master'),
    _rule('OSX-040', 'fileserver', 'medium', 'ext_pillar executes commands (cmd_yaml / cmd_json / cmd_str)', 'CWE-78', 'T1059.004',
          'cmd_* ext_pillars run a shell command for every pillar render with the minion id interpolated.',
          'Replace with a vetted ext_pillar module or a static data source.', 'master'),
    _rule('OSX-041', 'pillar', 'high', 'pillar_opts: True — master config leaked to minions', 'CWE-200', 'T1552.001',
          'pillar_opts copies the full master configuration (including external_auth, ext_pillar credentials, gitfs passwords, mysql.pass …) into every minion pillar.',
          'Set pillar_opts: False (default).', 'master'),
    # ── pillar data ──────────────────────────────────────────
    _rule('OSX-042', 'pillar', 'high', 'Plaintext secret in pillar (no gpg renderer)', 'CWE-312', 'T1552.001',
          'A password / token / key is stored in clear text in pillar SLS. Pillar trees usually live in Git and backups; the secret is readable by every operator with '
          'repo access.', 'Encrypt with the gpg renderer (#!yaml|gpg + `gpg --armor --encrypt`) or use sdb / Vault ext_pillar.', 'pillar'),
    _rule('OSX-043', 'pillar', 'critical', 'Private key material in pillar / config', 'CWE-321', 'T1552.004',
          'A PEM private key block is stored inline in plaintext.', 'Move the key to an encrypted pillar (gpg) or a secrets backend and rotate the key.'),
    _rule('OSX-044', 'pillar', 'high', 'Cloud / API token pattern in plaintext', 'CWE-798', 'T1552.001',
          'A value matches a well-known credential format (AWS access key, GitHub / Slack token…).', 'Revoke and rotate the credential; store it encrypted.'),
    _rule('OSX-045', 'pillar', 'medium', 'Secret pillar assigned to all minions in top.sls', 'CWE-200', 'T1552.001',
          'A pillar SLS whose name suggests secrets is targeted at `*`, so every minion (including untrusted ones) receives it.',
          'Target secret pillars at the specific minions that need them.', 'pillar'),
    _rule('OSX-046', 'pillar', 'pass', 'GPG-encrypted pillar values present', 'CWE-312', 'T1552.001',
          'Encrypted PGP blocks are used for pillar secrets.', 'Keep using #!yaml|gpg; rotate the master GPG key periodically.', 'pillar'),
    # ── states ───────────────────────────────────────────────
    _rule('OSX-047', 'state', 'critical', 'cmd.* uses minion-controlled data unquoted (grains / event data)', 'CWE-78', 'T1059.004',
          'A cmd.run / cmd.script / cmd.wait name interpolates grains, data[...] (reactor event payload) or salt["grains.get"] without | quote. Minions control these '
          'values, so a compromised minion can inject shell commands — on the master when used in orchestration / reactors.',
          'Validate the value and use the | quote filter (or args lists), e.g. {{ grains["id"] | quote }}.', 'state'),
    _rule('OSX-048', 'state', 'high', 'cmd.* interpolates Jinja / pillar values unquoted', 'CWE-78', 'T1059.004',
          'A shell command is built from {{ … }} expressions (pillar, salt[...] calls, variables) without the | quote filter. Quotes, $() or ; in the data become shell '
          'syntax.', 'Apply | quote to every interpolated value or pass arguments via a script with args.', 'state'),
    _rule('OSX-049', 'state', 'medium', 'cmd.* pipes a remote download into a shell', 'CWE-494', 'T1105',
          'curl | sh / wget -O- | bash executes unverified remote code.', 'Download with file.managed + source_hash, then run the verified file.', 'state'),
    _rule('OSX-050', 'state', 'high', 'Remote source over plain http://', 'CWE-494', 'T1195.002',
          'file.managed / archive.extracted / cmd.script / pkg sources fetched over http can be replaced in transit.',
          'Use https:// or salt:// sources and pin source_hash.', 'state'),
    _rule('OSX-051', 'state', 'medium', 'Remote source without source_hash / skip_verify: True', 'CWE-354', 'T1195.002',
          'Integrity of a downloaded artefact is not verified (no source_hash or skip_verify: True).', 'Add source_hash: sha256=<digest> and remove skip_verify.', 'state'),
    _rule('OSX-052', 'state', 'medium', 'State sets world-writable file mode', 'CWE-732', 'T1222.002',
          'A file / directory is managed with mode 0777 / 0666 or other world-writable bits.', 'Use 0644 / 0640 for files and 0755 / 0750 for directories.', 'state'),
    _rule('OSX-053', 'state', 'high', 'pkgrepo.managed with gpgcheck disabled', 'CWE-347', 'T1195.002',
          'Packages from this repository are installed without signature verification.', 'Set gpgcheck: 1 and provide gpgkey / key_url (or signed-by).', 'state'),
    _rule('OSX-054', 'state', 'high', 'user.present with plaintext password', 'CWE-256', 'T1552.001',
          'A clear-text password is set in a state (hash_password or literal non-hash value).',
          'Store a SHA-512 crypt hash in encrypted pillar and reference it with pillar.get.', 'state'),
    _rule('OSX-055', 'state', 'medium', 'Literal secret in state arguments', 'CWE-798', 'T1552.001',
          'A password / token argument is hard-coded in a state file.', 'Reference an encrypted pillar value instead.', 'state'),
    _rule('OSX-056', 'state', 'medium', 'Jinja executes shell commands at render time', 'CWE-78', 'T1059.004',
          "salt['cmd.run'] / cmd.shell inside Jinja runs on every render (including test=True and highstate dry runs) and its arguments are frequently templated.",
          'Move command execution into cmd.run states with onlyif/unless, or use custom grains.', 'state'),
    # ── minion trust ─────────────────────────────────────────
    _rule('OSX-057', 'minion', 'high', 'master_finger not pinned on minion', 'CWE-295', 'T1557',
          'Without master_finger a minion trusts the first master public key it receives (TOFU). An attacker who controls DNS / the network on first contact becomes the '
          'master and gets root on the minion.', 'Set master_finger to the master.pub fingerprint (`salt-key -F master`).', 'minion'),
    _rule('OSX-058', 'minion', 'medium', 'verify_master_pubkey_sign disabled', 'CWE-347', 'T1557',
          'The minion does not verify the master public-key signature, so master key replacement goes unnoticed.',
          'Enable master_sign_pubkey on the master and verify_master_pubkey_sign: True on minions.', 'minion'),
    _rule('OSX-059', 'minion', 'medium', 'Minion master is a bare IP with no fingerprint', 'CWE-295', 'T1557',
          'The minion connects to an IP address and nothing pins the master key; ARP / route hijack on first contact yields minion takeover.',
          'Pin master_finger; prefer a DNS name inside a protected zone.', 'minion'),
    _rule('OSX-060', 'minion', 'critical', 'Minion open_mode: True', 'CWE-287', 'T1557',
          'The minion accepts any master key, including a rogue master on the network.', 'Set open_mode: False on the minion.', 'minion'),
    _rule('OSX-061', 'minion', 'medium', 'mine_functions publishes command output', 'CWE-200', 'T1005',
          'Mine data is readable by every minion via mine.get; cmd.run output is shared fleet-wide.',
          'Publish only non-sensitive functions (network.ip_addrs) and restrict mine_get on the master.', 'minion'),
    _rule('OSX-062', 'minion', 'medium', 'autosign_grains uses spoofable grains', 'CWE-290', 'T1078',
          'autosign_grains sends grains like id, os, fqdn or host — values any host can claim — for autosigning.',
          'Use a secret, per-host provisioned grain (e.g. uuid written at build time).', 'minion'),
    # ── secrets in configuration ─────────────────────────────
    _rule('OSX-063', 'secrets', 'high', 'Plaintext secret in master / minion configuration', 'CWE-260', 'T1552.001',
          'A credential (mysql.pass, ext_pillar / returner password, vault token, eauth secret) is stored in clear text in the Salt configuration.',
          'Move it to a 0600 include file or sdb:// / Vault, and rotate it.'),
    _rule('OSX-064', 'secrets', 'high', 'salt-ssh roster contains plaintext passwords', 'CWE-256', 'T1552.001',
          'Roster entries carry passwd / sudo passwords in clear text.', 'Use ssh keys (priv: /etc/salt/pki/master/ssh/salt-ssh.rsa) and remove passwd entries.', 'roster'),
    _rule('OSX-065', 'secrets', 'medium', 'salt-ssh host key checking disabled', 'CWE-295', 'T1557',
          'ignore_host_keys / no_host_keys disables SSH host key verification for salt-ssh.', 'Remove ignore_host_keys / no_host_keys and pre-seed known_hosts.'),
    # ── logging ──────────────────────────────────────────────
    _rule('OSX-066', 'logging', 'high', 'log_level trace / garbage / all — secrets in logs', 'CWE-532', 'T1552',
          'At trace / garbage / all Salt logs decrypted payloads, pillar data and eauth credentials.', 'Use log_level: warning (default) or info.'),
    _rule('OSX-067', 'logging', 'medium', 'log_level debug', 'CWE-532', 'T1552',
          'Debug logging records job arguments (often containing secrets) and rendered data.', 'Use log_level: warning or info in production.'),
    # ── PKI / permissions ────────────────────────────────────
    _rule('OSX-068', 'pki', 'high', 'pki_dir permissions are not 0700', 'CWE-732', 'T1552.004',
          'The PKI directory is accessible to group / other users.', 'chmod 0700 the pki_dir (owner = salt user).', 'pki'),
    _rule('OSX-069', 'pki', 'critical', 'Private key file is world-readable', 'CWE-732', 'T1552.004',
          'master.pem / minion.pem / master_sign.pem (or a TLS key) can be read by every local user. With master.pem an attacker can impersonate the master and command '
          'every minion.', 'chmod 0400 the key and rotate it (salt-key --gen-keys / re-accept minions).', 'pki'),
    _rule('OSX-070', 'pki', 'medium', 'Private key file is group-readable', 'CWE-732', 'T1552.004',
          'A Salt private key is readable by its group.', 'chmod 0400 the key.', 'pki'),
    _rule('OSX-071', 'pki', 'high', 'Minion key directory writable by group / other', 'CWE-732', 'T1098.004',
          'minions/ or minions_pre/ is writable by non-owners: a local user can drop a public key and enrol a rogue minion (accepted keys are trusted).',
          'chmod 0700 the directory; chown to the master user.', 'pki'),
    _rule('OSX-072', 'pki', 'critical', 'autosign_file writable by group / other', 'CWE-732', 'T1098',
          'Anyone who can write the autosign file can whitelist arbitrary minion ids.', 'chmod 0600 the autosign file (owner salt / root).', 'master'),
    _rule('OSX-073', 'pki', 'medium', 'Config file with secrets is world-readable', 'CWE-732', 'T1552.001',
          'A configuration / pillar file holding inline secrets is readable by every local user.', 'chmod 0640 (root:salt) or 0600.'),
    _rule('OSX-074', 'pki', 'high', 'Config / SLS file writable by group / other', 'CWE-732', 'T1222.002',
          'A Salt configuration, state or pillar file is writable by non-owners; states run as root on minions.', 'chmod go-w the file and its directory.'),
    # ── version / CVE ────────────────────────────────────────
    _rule('OSX-075', 'version', 'info', 'Version vulnerable to CVE-2020-11651 / CVE-2020-11652', 'CWE-287', 'T1190',
          'Salt < 2019.2.4 and 3000 < 3000.2: the ClearFuncs class exposes _send_pub / _prep_auth_info (authentication bypass, root RCE on master and all minions) and '
          'path traversal in the wheel / fileserver (CVE-2020-11652). Actively exploited since May 2020.',
          'Upgrade to a supported release (3006.x LTS / 3007.x) and rotate master + minion keys.', 'install'),
    _rule('OSX-076', 'version', 'info', 'Version vulnerable to CVE-2020-16846 / 25592 (salt-api)', 'CWE-78', 'T1190',
          'Salt < 3000.5, 3001 < 3001.3, 3002 < 3002.1: shell injection via the salt-api ssh client and eauth validation bypass.',
          'Upgrade; disable the ssh netapi client.', 'install'),
    _rule('OSX-077', 'version', 'info', 'Version vulnerable to CVE-2021-25281 / 25282 / 25283', 'CWE-20', 'T1190',
          'Salt < 3000.8, 3001 < 3001.6, 3002 < 3002.5: wheel_async eauth bypass, directory traversal and Jinja SSTI in the salt-api.',
          'Upgrade to a supported release.', 'install'),
    _rule('OSX-078', 'version', 'low', 'End-of-life Salt release', 'CWE-1104', 'T1190',
          'Releases older than 3006 no longer receive security fixes.', 'Upgrade to the current LTS (3006.x) or STS (3007.x) release.', 'install'),
    _rule('OSX-079', 'version', 'info', 'Salt version detected', 'CWE-1104', 'T1592.002',
          'Version information gathered from banners, installation metadata or --salt-version.', 'Keep Salt on a supported release and re-run OSaltX after upgrades.', 'install'),
    # ── hygiene ──────────────────────────────────────────────
    _rule('OSX-080', 'parser', 'info', 'Jinja templating in file (lines skipped)', 'CWE-1286', 'T1562',
          'Jinja statements ({% … %}) cannot be evaluated offline; those lines were skipped and the effective configuration may differ.',
          'Review the rendered output with `salt-call slsutil.renderer`.'),
    _rule('OSX-081', 'parser', 'low', 'Unparsable or mis-indented line', 'CWE-1286', 'T1562',
          'A line could not be parsed by the YAML subset parser and was ignored. Salt may also reject or misinterpret it.',
          'Validate the YAML (python3 -c "import yaml,sys;yaml.safe_load(open(sys.argv[1]))").'),
    _rule('OSX-082', 'parser', 'medium', 'Duplicate key (later value silently wins)', 'CWE-1286', 'T1562',
          'A key appears twice in the same mapping or across master.d / minion.d files; only one value is used.', 'Keep one definition per key.'),
    _rule('OSX-083', 'parser', 'info', 'Configuration summary', 'CWE-1059', 'T1592.004',
          'Parsed configuration overview.', 'Review the effective settings listed in the summary.'),
    _rule('OSX-084', 'parser', 'info', 'Internal check error', 'CWE-755', 'T1562',
          'A check raised an unexpected exception.', 'Report this to owlsec.org.'),
    _rule('OSX-085', 'parser', 'info', 'File could not be read', 'CWE-552', 'T1562',
          'I/O error reading a configuration file.', 'Check path and permissions.'),
    _rule('OSX-086', 'minion', 'pass', 'Master key pinned (master_finger + signed pubkey)', 'CWE-295', 'T1557',
          'The minion pins and verifies the master public key.', 'Keep master_finger in sync after master key rotation.', 'minion'),
    _rule('OSX-087', 'auth', 'pass', 'Manual key acceptance enforced', 'CWE-306', 'T1078',
          'auto_accept / open_mode are off and no autosign wildcards were found.', 'Keep verifying key fingerprints before salt-key -a.', 'master'),
])

def finding(rule_id: str, detail: str = "", evidence: str = "", file: str = "",
            line: int = 0, severity: Optional[str] = None, title: Optional[str] = None
            ) -> Dict[str, Any]:
    r = RULES.get(rule_id, {"category": "parser", "severity": "info", "title": rule_id,
                            "cwe": "", "mitre": "", "remediation": "", "description": ""})
    sev = severity or r["severity"]
    if sev not in _SEV_PENALTY:
        sev = "info"
    return {
        "rule": rule_id, "category": r["category"], "severity": sev,
        "title": title or r["title"], "detail": detail or r["description"],
        "fix": r["remediation"], "cwe": r["cwe"], "mitre": r["mitre"],
        "evidence": evidence, "file": file, "line": int(line or 0),
    }
