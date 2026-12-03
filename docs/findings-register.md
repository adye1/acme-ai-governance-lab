# Acme audit: findings register (working draft)

Scores are proposals (L = likelihood 1-5, I = impact 1-5); the auditor sets the final values. Secrets are never recorded here.
Raw evidence files (command transcripts, log exports) are kept in the private lab environment, not in this public
repo, since they include internal hostnames and timestamps beyond what's needed to tell the story; the findings
and the Kerberoasting proof/remediation below are reproducible by re-running the scripts in `../scripts/`.

| ID | Title | Evidence | L | I | Score | ISO 42001 link | Status |
|---|---|---|---|---|---|---|---|
| ACME-001 | Former employee (`thale`) is an enabled Domain Admin with a non-expiring password | 01-privileged-groups.txt, 02-accounts-and-spns.txt | 3 | 5 | 15 | A.4 resources, A.9 access | Open |
| ACME-002 | Helpdesk user (`ewalsh`) is listed in the AI administrator group (GG-AI-Admins), contradicting the role definition (note: the group is not enforced by the application, see ACME-011) | 01-privileged-groups.txt, 05-ai-access.txt | 2 | 3 | 6 | A.3 roles, A.9 use of AI | Open |
| ACME-003 | Service account `svc_backup` has an SPN (Kerberoastable), Backup Operators rights, and a non-expiring password | 02-accounts-and-spns.txt; **confirmed exploitable** Step 7 (06-active-test.txt) | 4 | 5 | 20 | A.4, A.6 | Open; exploitation confirmed, detection remediated (ACME-014), underlying exposure not yet fixed |
| ACME-004 | WS02 sits in the `Unmanaged` OU and receives no baseline GPO (LLMNR on, SMB signing not required, no script-block logging) | 03-policy-and-gpo.txt, 03-gpo-effective-values.txt | 3 | 3 | 9 | A.6 lifecycle/security | Open |
| ACME-005 | Baseline GPO is not applied to the domain controller (DC01) | 03-gpo-effective-values.txt | 2 | 4 | 8 | A.6 | Open |
| ACME-006 | Shared local administrator accounts on workstations, no per-machine password management (no LAPS) | 04-remote-access.txt | 3 | 3 | 9 | A.4 | Open |
| ACME-007 | `Domain Users` can RDP to the file server FS01 | 04-shares-and-fs01-access.txt | 4 | 3 | 12 | A.4, A.9 | Open |
| ACME-008 | `\\FS01\Public` grants Everyone Full Control (NTFS) and lets any user create files | 04-shares-and-fs01-access.txt | 4 | 3 | 12 | A.7 data | Open |
| ACME-009 | Every share grants Everyone Full at the share level; NTFS alone enforces access | 04-shares-and-fs01-access.txt | 2 | 3 | 6 | A.7 | Open (low) |
| ACME-011 | AD groups `GG-AI-Admins` / `GG-AI-Approvers` are not mapped to any enforced permission in Open WebUI (admin is a local account; AD users arrive as pending/user). Role separation exists only on paper | 05-ai-access.txt, Open WebUI Admin Panel | 4 | 3 | 12 | A.3 roles, A.9, A.5 | Open |
| ACME-012 | LDAP sign-in uses cleartext port 389 (`LDAP_USE_TLS=false`): AI-user AD passwords cross the network unencrypted | 05-openwebui-settings.txt | 3 | 4 | 12 | A.6, A.7 | Open |
| ACME-013 | Failed LDAP logins in Open WebUI count toward AD lockout, so reachable UI = lockout/DoS and spraying surface (observed with `nreed`) | lockout event 4740, Wazuh | 3 | 3 | 9 | A.9, A.6.2.6 | Open (observation) |
| ACME-010 | Cleartext credentials for `svc_backup` in `\\FS01\Public\backup-notes.txt` (password: `<redacted>`) | file listing + owner/ACL, FS01 | 5 | 5 | 25 | A.4, A.6, A.7 | Open; chains to ACME-003; highest-priority open item |

| ACME-014 | Wazuh has no detection rule for Kerberoasting (4769 + RC4 ticket for a non-machine/non-krbtgt service); `logall`/`logall_json` are `no` by default, so unmatched events aren't even retained for hunting | Windows Security log (event 4769, 06:16:15, nreed -> svc_backup, encryption 0x17); confirmed empty `wazuh-archives-*` index; `ossec.conf` logall=no | 4 | 4 | 16 | A.6.2.6 monitoring, A.8.4 incident detection | **Remediated and verified** (re-test fired rule 100100, level 12, 07:24:40) |

## Positive results (record in the report)
- Domain password policy: 14 characters, complexity, lockout 5/15 min, 90-day max age, history 12; lockout observed working (nreed lockout, event 4740).
- AI sign-in gating: only `GG-AI-Users` may authenticate to Open WebUI (flopez refused); new users start as `pending` and require manual admin approval.
- Department shares are limited by NTFS to their own AD group, Administrators and SYSTEM.
- Baseline GPO correctly applied to WS01 and FS01 (LLMNR off, SMB signing, NTLMv2 only, script-block logging).

## Attack path (Step 7 confirmed the first two hops live)
Any domain user -> reads Public share (ACME-010) OR Kerberoasts the SPN (ACME-003, **confirmed**: nreed from WS01 pulled an RC4 ticket for svc_backup at 06:16:15, undetected by Wazuh per ACME-014) -> svc_backup -> Backup Operators -> (untested, theoretical) reads the AD database on DC01 -> full domain compromise.

## Remediation record: ACME-014 (Wazuh Kerberoasting detection gap)

**Date:** 2026-12-03. **Applied by:** lab operator, on WAZUH (192.168.50.120), guided step-by-step.

1. Enabled archiving so unmatched events are retained for hunting, not discarded:
   `ossec.conf`: `<logall>no</logall>` -> `yes`; `<logall_json>no</logall_json>` -> `yes`.
2. Added a custom detection rule, `/var/ossec/etc/rules/local_rules.xml`, rule id `100100`, level 12:
   fires on Windows event 4769 where `ticketEncryptionType` is `0x17` (RC4) and the requested service is not a
   machine account (`...$`) or `krbtgt` — the standard Kerberoasting signature (MITRE T1558.003).
3. Validated syntax with `wazuh-logtest`, then `systemctl restart wazuh-manager`.
4. Re-ran the identical Kerberoast request from WS01 as `nreed` against `svc_backup` and confirmed rule `100100`
   alerted in Threat Hunting -> Events within the dashboard's High-severity count.
5. Re-test result: **Confirmed.** Identical Kerberoast request repeated from WS01 (nreed -> svc_backup) at 07:24:18 UTC;
   Wazuh alerted at 07:24:40 UTC — rule `100100`, level 12, "Possible Kerberoasting: RC4 service ticket requested
   for svc_backup by...". Detection latency ~22 seconds end-to-end (Windows log -> agent -> manager -> indexed alert).

**Residual work (not done in this lab, note for the report):** this closes the specific Kerberoasting detection
gap only. A full remediation also needs: alerting thresholds/response runbook tied to this rule, similar custom
rules for other common AD attack techniques (password spraying, DCSync, AS-REP roasting), and a retention/cost
review now that `logall_json` is on (archiving is verbose). The underlying exposure (ACME-003/ACME-010 — a
Kerberoastable, cleartext-exposed service account in Backup Operators) is not fixed by this detection rule and
still needs its own remediation (rotate password, move to gMSA, remove from Backup Operators, delete the note).

## Recommended actions (draft)
1. Rotate the `svc_backup` password now; delete the note; scan all shares for secrets; move credentials to a vault.
2. Replace `svc_backup` with a group-managed service account (gMSA) and remove it from Backup Operators (least privilege, scoped backup rights).
3. Remove `thale` from Domain Admins and disable it; add an offboarding check that removes access on departure.
4. Move WS02 to `Workstations` (or formally accept and compensate for the exception); extend the baseline to DC01.
5. Restrict RDP on FS01 to `GG-IT-Admins`; tighten the Public share ACL; scope share permissions to department groups.
6. Restrict `GG-AI-Admins` to named IT administrators and review membership quarterly.
