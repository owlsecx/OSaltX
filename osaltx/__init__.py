# OSaltX — SaltStack Configuration-Hardening Auditor
# Offline, read-only hardening auditor for SaltStack: salt-master, salt-minion,
# salt-api, pillar and state trees, roster/PKI. Includes a stdlib YAML-subset
# parser and checks for key acceptance, eAuth/ACL wildcards, peer/peer_run,
# gitfs/git_pillar transport, plaintext pillar secrets, state cmd.run injection,
# PKI permissions and version-vs-CVE (CVE-2020-11651/11652 and later). Rules map
# to CWE + MITRE ATT&CK; exports TXT/MD/JSON/CSV/SARIF.

__version__ = "2.0.0"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"
