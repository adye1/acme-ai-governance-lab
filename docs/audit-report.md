# Internal Audit Report: Acme Corp IT Environment and AI System (AcmeBot)

**Scope:** Active Directory (acme.local: DC01, FS01, WS01, WS02), file shares, the Wazuh SIEM, and AcmeBot
(Open WebUI with AD/LDAP sign-in). **Period:** 2026-12-03. **Auditor:** lab operator, partnered with Claude.
**Method:** configuration review (read-only), log and registry inspection, and one controlled active test
(Kerberoasting) with remediation and re-test. **Standard:** ISO/IEC 42001:2023, mapped per finding.
**Evidence:** `audit-evidence/*.txt`, `findings.md`. Secrets are never recorded in this report or the register.

## 1. Summary

14 findings were raised across identity, endpoint hardening, file shares, and the AI access-control chain.
One (**ACME-014**, a detection gap in the SIEM) was remediated and verified during the audit. One chain of
findings (**ACME-010 -> ACME-003**) was shown to be practically exploitable, not just theoretical: an ordinary
employee account was used to retrieve a crackable credential for a privileged service account, live, from an
ordinary workstation. This is the audit's headline risk and should be the organization's first remediation
priority, ahead of all lower-scored items.

Positive results are also recorded: the password/lockout policy, the baseline GPO (where applied), NTFS share
restriction by department group, and the two-step AI access gate (AD group + manual admin approval) are all
real, working controls, not paper policy.

## 2. Findings by theme

**Identity and privilege (A.4, A.9)**
- ACME-001 — stale, privileged leaver account (`thale`, Domain Admin)
- ACME-003 — Kerberoastable, over-privileged service account (`svc_backup`), **exploitation confirmed**
- ACME-006 — shared local admin accounts, no LAPS

**Endpoint and network hardening (A.6)**
- ACME-004 — WS02 outside the security baseline (Unmanaged OU)
- ACME-005 — baseline GPO not applied to the domain controller

**Data and file shares (A.7)**
- ACME-007 — Domain Users can RDP to the file server
- ACME-008 — Public share: Everyone Full Control, user-writable
- ACME-009 — Everyone-Full at the share layer domain-wide (defense-in-depth gap)
- ACME-010 — cleartext credentials stored in the open share — **highest-priority open item**

**AI system access control (A.3, A.5, A.9)**
- ACME-002 — Helpdesk user listed in the AI admin AD group
- ACME-011 — AD AI-role groups not enforced by the application (role separation is procedural only)
- ACME-012 — LDAP sign-in unencrypted (port 389)
- ACME-013 — AI sign-in failures consume AD lockout budget (DoS/spray surface)

**Monitoring (A.6.2.6, A.8.4)**
- ACME-014 — no Kerberoasting detection; non-alerting events discarded by default — **remediated and verified in this audit**

Full detail, evidence paths, and likelihood/impact scores: `findings.md`.

## 3. Confirmed attack path

```
nreed (ordinary Support employee, no admin rights)
  -> reads \\FS01\Public (ACME-008/009, no access restriction)
  -> finds backup-notes.txt containing svc_backup credentials (ACME-010)
     [confirmed by file read; independently, Kerberoasting the SPN gives the same account:]
  -> OR requests a Kerberos service ticket for svc_backup from WS01 (ACME-003)
     -> ticket uses RC4 encryption (0x17) -> crackable offline, no further domain contact needed
     -> this step was INVISIBLE to the SIEM until ACME-014 was remediated during this audit
  -> svc_backup is a member of Backup Operators
     -> (not executed in this lab) Backup Operators can access the AD database on DC01 directly
        -> full domain credential compromise
```

Steps through "requests a Kerberos service ticket" were executed live and confirmed (timestamped Windows
event 4769, 192.168.50.111 -> DC01, encryption 0x17). The final hop (Backup Operators -> NTDS.dit) was assessed
by group membership only and not executed, to avoid disrupting the only domain controller in the environment;
it should be treated as a credible, not yet empirically verified, escalation path.

## 4. Remediation completed during this audit

**ACME-014** was fixed and re-tested within the audit itself:
1. Enabled Wazuh archive logging (`logall`/`logall_json`) so non-alerting events are retained.
2. Added a custom rule (id 100100) detecting event 4769 with RC4 encryption against a non-machine, non-krbtgt
   service — the Kerberoasting signature (MITRE ATT&CK T1558.003).
3. Re-ran the identical attack step from Section 3 and confirmed the rule fired within ~22 seconds, verified in
   the Wazuh dashboard.

Full remediation record, including residual work not completed (response runbook, similar rules for other
techniques, retention review): `findings.md`, "Remediation record: ACME-014".

## 5. Recommended actions, in priority order

1. **Immediate:** rotate the `svc_backup` password, delete `backup-notes.txt`, and sweep all shares for other
   exposed secrets (ACME-010). This is the finding with the highest combined likelihood and impact (25/25) and
   the one shown to be practically exploitable.
2. Replace `svc_backup` with a gMSA and remove it from Backup Operators; scope backup rights narrowly (ACME-003).
3. Remove `thale` from Domain Admins and disable the account; add an offboarding checklist item for access
   removal (ACME-001).
4. Move WS02 into the managed `Workstations` OU, or document and compensate for the exception; extend the
   baseline GPO to the domain controller (ACME-004, ACME-005).
5. Restrict FS01 RDP access to `GG-IT-Admins`; tighten the `Public` share's NTFS ACL; move all shares off
   Everyone at the share layer in favor of department-group scoping (ACME-007, ACME-008, ACME-009).
6. Enforce AI role separation in the application itself, not just in AD group membership; move LDAP sign-in to
   LDAPS; add UI-level rate limiting ahead of the AD lockout threshold (ACME-002, ACME-011, ACME-012, ACME-013).
7. Build out the SIEM detection library beyond Kerberoasting — password spraying, AS-REP roasting, DCSync — and
   define a retention/cost plan now that archiving is enabled (residual work under ACME-014).

## 6. Conclusion

The environment has genuine, working baseline controls (password policy, GPO hardening where applied, NTFS
share scoping, AI sign-in gating), which is worth stating plainly rather than only cataloguing gaps. Against
that baseline, this audit found and live-confirmed a credential-exposure-to-privilege-escalation chain
(ACME-010/ACME-003) that an ordinary user account can traverse today, and found — then closed — a structural
blind spot in the monitoring pipeline (ACME-014) that would otherwise have let that exact technique go
undetected. The remaining findings are lower-severity hygiene and configuration-consistency issues that should
be tracked to closure on the timeline in Section 5.

---
*Comparison against the lab's planted-weakness list (`../SPOILERS.md`) is recorded separately, after this report
was drafted, to keep the audit itself blind.*
