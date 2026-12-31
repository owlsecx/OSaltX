<h1 align="center">🦉 OSaltX</h1>

<p align="center"><b>SaltStack Configuration-Hardening Auditor</b><br/>
salt-master · salt-minion · salt-api · pillar · states · key acceptance · eAuth/ACL · peer · gitfs · PKI · CVEs</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OCore-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OSaltX/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **OFFLINE & READ-ONLY.** OSaltX only reads SaltStack configuration on disk —
> it never connects to a master or minion. Audit only systems you own or are
> authorised to assess.

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems and data you own or have
> explicit written permission to assess. Unauthorised use is illegal.

## 📌 Overview

OSaltX is an **offline, read-only hardening auditor** for SaltStack. It parses
`salt-master`, `salt-minion`, `salt-api`, **pillar** and **state** trees and
**roster/PKI** with a built-in **stdlib YAML-subset parser** (block maps,
sequences, flow `[]`/`{}`, quoted and block scalars; Jinja lines are skipped and
flagged). It then flags insecure configuration: `auto_accept` / autosign,
`open_mode`, `publisher_acl` / `external_auth` / `client_acl` wildcards, broad
eAuth PAM groups, `peer` / `peer_run`, `file_recv`, gitfs / git_pillar
transport, reactor wildcards, minion master-key verification, salt-api TLS and
token lifetime, **plaintext pillar secrets** (GPG-renderer aware, masked),
state `cmd.run` Jinja injection, **PKI directory and key-file permissions**, and
the running **version against CVE-2020-11651 / 11652** and later advisories.

Findings map to **CWE** and **MITRE ATT&CK** with severity and remediation, and
export to **HTML / TXT / Markdown / JSON / CSV / SARIF 2.1.0** with scoring, a severity
filter and a `--fail-on` CI gate.

## 💭 Why I built this

SaltStack runs as root almost everywhere it's deployed, which makes a sloppy
master config a direct path to fleet-wide compromise — `auto_accept`, an
over-broad `external_auth`, `peer_run` left open, a pillar with a plaintext
secret. Those are configuration facts, visible on disk, long before anything
touches the wire. I wanted an auditor that reads salt's own files the way salt
does, knows which settings are dangerous and why, and never has to authenticate
to anything to tell me.

## ✨ Features

- **Parsers** — stdlib YAML-subset for master/minion/api/pillar/state, Jinja-aware
- **Master** — auto_accept, autosign, open_mode, ACL/eAuth/peer wildcards, gitfs, reactor
- **Minion** — master_finger, verify_master_pubkey_sign, mine cmd.run, autosign_grains
- **salt-api** — rest_cherrypy/tornado TLS, webhook auth, netapi clients, token lifetime
- **Pillar / State** — plaintext secrets (GPG-aware, masked), cmd.run Jinja injection, insecure sources
- **PKI** — pki_dir 0700 and key-file permission audit; transport TLS
- **CVEs** — version check vs CVE-2020-11651/11652 and later
- **Output** — HTML / TXT / MD / JSON / CSV / SARIF 2.1.0, scoring, `--min-severity`, `--fail-on`
- Hardened reference templates, `--demo` self-test, interactive menu and full CLI
- **Accepted findings** — a JSON list with reason and end date keeps known exceptions out of the score
- **Comparison** — what is new and what was resolved since an earlier report
- **No false A** — a file without any Salt setting is refused instead of graded

## ⚙️ Requirements

- **OS:** Linux (Debian / Owl OS / Ubuntu / Kali / Arch)
- **Python:** 3.8+
- **Dependencies:** Python standard library only (no external pip packages required)

## 📥 Install

```bash
git clone https://github.com/owlsecx/OSaltX.git
cd OSaltX
pip install .           # installs the `OSaltX` command
# or: python3 -m osaltx
```

Pure standard library — no third-party dependencies.

## 🚀 Usage

```bash
OSaltX                                  # interactive menu
OSaltX --root /                          # discover & audit salt config under /
OSaltX --master /etc/salt/master --format sarif -o salt.sarif
OSaltX --demo                            # built-in self-test (weak + hardened)
OSaltX --fail-on high                    # CI gate
OSaltX --version
OSaltX --root ./image -o report.html            # the file name decides the format
OSaltX --root ./image --accept accepted.json    # known exceptions, see below
OSaltX --root ./image --baseline old.json       # new and resolved findings
OSaltX --compare old.json new.json -o diff.html # two saved reports
```

Exit codes: `0` done, `1` error or a file that is not a Salt configuration, `2` the
`--fail-on` level was reached (with a comparison: by a new finding), `3` the self-test failed.

### Accepted findings

```json
[
  {"rule": "OSX-057", "where": "*", "reason": "decided by the team", "expires": "2027-06-30"}
]
```

`where` is compared with the file, `file:line`, the target and the evidence of a finding and may
use `*` and `?`; `expires` is optional. Accepted findings leave the score but stay listed.

## 🗂️ Project layout

A Python package (`osaltx/`): `identity`, `colours`, `ui`, `config`,
`findings`, `rules`, `knowledge`, `paths`, `yaml_parser`, `value_helpers`,
`doc_model`, the `checks_*` engines (shared / master / minion / pillar / state /
roster_pki), `discovery`, `scoring`, `render`, `exports`, `save`, `demo`,
`templates`, `modules`, `menu`, `accepted`, `compare`, `html_report`, `htmlkit`, `interrupt`, `presence`, `recognise`, `cli` and `entry_point`.

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OSaltX/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
