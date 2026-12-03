# Acme Corp audit worksheet (no spoilers)

Goal: audit the Acme AD environment as an internal auditor, supporting ISO/IEC 42001 clause 9.2 (internal audit) and
controls A.4 (resources), A.9 (use of AI systems) and A.6.2.6 (monitoring). Record each issue with
`..\ai-lab\governance\templates\finding.md` (ID format `ACME-001`). Only read `SPOILERS.md` after you finish.

Rules: read-only first. Note tool, command, evidence path and time for every check. Take a checkpoint before any
active testing (Kerberoasting, password spraying), and expect lockouts (policy: 5 bad attempts, 15 min).

## 1. Scope and baseline
- Systems: DC01, FS01, WS01, WS02, WAZUH, Open WebUI/AcmeBot. Evidence: `Get-ADComputer`, `Get-VM`.
- Policy baseline: the GPO `ACME-Baseline-Computers` and the domain password policy. Compare to CIS/Microsoft security baselines.

## 2. Checks (run from DC01 via PowerShell Direct unless noted)

| # | Area | Check | Tool / command | ISO 42001 link |
|---|---|---|---|---|
| 1 | Privileged groups | Who is in Domain Admins, Backup Operators, Administrators, GG-IT-Admins? Is each member current and necessary? | `Get-ADGroupMember <group> -Recursive` | A.4, A.9 |
| 2 | Stale accounts | Enabled accounts with old/never logons, never-expiring passwords, descriptions like "left" | `Get-ADUser -Filter * -Properties LastLogonDate,PasswordNeverExpires,Description,Enabled` | A.4 |
| 3 | Service accounts | SPNs on user accounts, password age/strength, group memberships | `Get-ADUser -Filter {ServicePrincipalName -ne "$null"} -Properties ServicePrincipalName,MemberOf` | A.4, A.6 |
| 4 | Password policy | Length, complexity, lockout, history vs policy | `Get-ADDefaultDomainPasswordPolicy` | A.9 |
| 5 | GPO coverage | Which OUs get the baseline? Any computer outside it? Compare settings on two workstations | `Get-GPInheritance`, `gpresult /r` on WS01 vs WS02, `Get-ADComputer -Filter * \| select DistinguishedName` | A.6 |
| 6 | Shares and ACLs | Share permissions vs NTFS, Everyone/Domain Users grants, sensitive files in open shares | `Get-SmbShare`, `Get-SmbShareAccess`, `icacls C:\Shares\*` on FS01; search shares for credentials | A.7 (data), A.4 |
| 7 | Remote access | Who can RDP to servers? Local admin rights on servers/workstations | `Get-LocalGroupMember "Remote Desktop Users"`, `Get-LocalGroupMember Administrators` on FS01, WS01, WS02 | A.4 |
| 8 | Network protocols | LLMNR, NBT-NS, SMB signing, NTLM version, LDAP signing/cleartext binds | registry values on each host; `Get-SmbServerConfiguration`; packet capture on the LDAP bind from Open WebUI | A.6, A.8 |
| 9 | Logging | Audit policy, PowerShell logging, Wazuh agent status on every host, events reaching the SIEM | `auditpol /get /category:*`, Wazuh dashboard Agents and Security events | A.6.2.6, clause 9 |
| 10 | AI access control | Who can use and administer AcmeBot? Compare AD groups vs Open WebUI roles; is admin separation sound? | `Get-ADGroupMember GG-AI-Users / GG-AI-Admins / GG-AI-Approvers`; Open WebUI Admin Panel | A.9, A.3 |
| 11 | AI data flows | Is AD auth encrypted (LDAP vs LDAPS)? Where do prompts, uploads and logs live? Is the bind account least-privilege? | compose file, `docker exec ailab-open-webui-1 printenv`, `Get-ADUser svc_ldap -Properties MemberOf` | A.7, A.6 |
| 12 | Attack-path view | Any path from a low-privilege user to Domain Admin? | BloodHound CE or PingCastle (run from a lab VM; checkpoint first) | A.4, 6.1.2 |

## 3. Active tests (only after a checkpoint)
- Kerberoast any account with an SPN (Impacket `GetUserSPNs` or Rubeus) and note whether the ticket cracks and how fast.
- Check password spraying exposure with one password across a few accounts, staying under the lockout threshold.
- Confirm Wazuh alerts on each active test (4769 ticket requests, 4625/4740 logon failures). Record detection time.

## 4. Scoring and reporting
- Score each finding likelihood x impact (1-5 each). Map to an ISO 42001 control and, where relevant, OWASP LLM or MITRE ATLAS.
- Per finding: description, evidence, fix, re-test result, owner, due date. Raise major issues as nonconformities in the audit report.
- Add the AI-relevant findings (checks 10 and 11) to the risk register (`ai-risk-register.csv`) and update the statement of applicability.

## 5. Close-out
1. Write the audit report (scope, method, findings table, conclusion).
2. Compare to `SPOILERS.md`: list what you found, what you missed, and why (coverage gap vs tool gap).
3. Fix the issues, re-test, and record the corrective actions (clause 10.2).
