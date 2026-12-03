# Acme AI Governance Lab: a simulated small business, audited and defended

A reproducible Hyper-V lab that builds a small, fictional company's Active Directory environment, an AI
chat assistant ("AcmeBot") gated by AD group membership, and a Wazuh SIEM — then runs a live internal
audit against it, mapped to ISO/IEC 42001. Everything is scripted in PowerShell; the audit evidence, the
confirmed attack path, and the detection fix built in response to it are all included below.

> **Scope and honesty note:** this is a self-assessment on a fictional company with mock data, run for
> skills development and portfolio purposes, not a certified audit or a client engagement. All hostnames,
> users, and the company itself ("Acme Corp") are invented. The planted weak passwords you'll see in the
> scripts (e.g. a Kerberoastable service account) are deliberate lab flaws, not real credentials — the
> point is to demonstrate finding and fixing exactly this kind of exposure.

## How this was built

I planned the environment, ran every script and command by hand, diagnosed every failure, and made the
judgment calls on scoring and what not to test (see "Known gaps" below). I used Claude as a working partner
throughout: it wrote first drafts of the PowerShell, flagged bugs I'd introduced, and helped structure the
audit and this writeup. The commit history is honest about that split — it's co-authored. For an AI
Security Manager role I think that's worth stating plainly rather than hiding: knowing what to delegate to
an AI tool and what to check yourself is itself part of the job, and this project is as much a record of
that as it is a record of the Active Directory findings.

## Why this exists

Most AI governance work is paperwork: policies, risk registers, statements of applicability. I wanted a
real environment underneath the paperwork — an AI assistant with real access controls, sitting inside a
real (if small) Active Directory — and then to find out whether the controls held up under an actual audit,
including one live exploitation attempt. Build, audit, try to break it, find out the monitoring didn't
notice, fix that, prove it now does. Not just the policy.

## What it builds

| Layer | Implementation |
|---|---|
| Hypervisor | Hyper-V, 5 VMs on a NAT'd virtual switch (192.168.50.0/24) |
| Identity | Windows Server 2022 domain controller (`acme.local`), OU structure by department, 19 users, service accounts |
| Hardening | Registry-based baseline GPO: LLMNR disabled, SMB signing required, NTLMv2-only, PowerShell script-block logging |
| File services | Windows Server 2022 file server with department shares, NTFS ACLs scoped to AD groups |
| Endpoints | Two Windows 11 workstations — one inside the baseline, one deliberately left outside it |
| AI assistant | Open WebUI + Ollama (local LLM, no cloud calls), signing in against AD over LDAP, gated by group membership |
| Monitoring | Wazuh 4.14 SIEM, agents on all four Windows hosts, custom detection rule added mid-audit |
| Governance mapping | ISO/IEC 42001 clause and Annex A references attached to every finding |

```mermaid
flowchart LR
    DC01["DC01\nDomain Controller\n192.168.50.100"]
    FS01["FS01\nFile Server\n192.168.50.101"]
    WS01["WS01\nWorkstation (hardened)\n192.168.50.111"]
    WS02["WS02\nWorkstation (Unmanaged OU)\n192.168.50.112"]
    WAZUH["WAZUH\nSIEM\n192.168.50.120"]
    WEBUI["Open WebUI\n(AcmeBot)"]
    OLLAMA["Ollama\n(local LLM)"]

    WS01 --- DC01
    WS02 -. "no baseline GPO" .-> DC01
    FS01 --- DC01
    WEBUI -- "LDAP bind (svc_ldap, read-only)" --> DC01
    WEBUI --> OLLAMA
    DC01 -- "Security log" --> WAZUH
    FS01 -- "Security log" --> WAZUH
    WS01 -- "Security log" --> WAZUH
    WS02 -. "Security log (no GPO = thinner logging)" .-> WAZUH
```

## The headline finding: a confirmed attack chain, live-detected

Rather than only listing hypothetical risks, I picked one chain and chased it through to proof:

```mermaid
flowchart TD
    A["nreed\n(ordinary Support employee,\nno admin rights)"] -->|"reads an open file share"| B["Finds svc_backup\ncredentials in a text file"]
    A -->|"OR requests a Kerberos\nservice ticket (no privilege needed)"| C["Ticket for svc_backup,\nRC4 encryption (crackable)"]
    B --> D["svc_backup is a member\nof Backup Operators"]
    C --> D
    D -.->|"not executed in this lab"| E["Backup Operators can read\nthe AD database directly"]
    E -.-> F["Full domain compromise"]

    style C fill:#f9d5d3,stroke:#c0392b
    style B fill:#f9d5d3,stroke:#c0392b
    style E fill:#eee,stroke:#999,stroke-dasharray: 5 5
    style F fill:#eee,stroke:#999,stroke-dasharray: 5 5
```

Steps through the Kerberos ticket request were **executed live** from an ordinary workstation as the
ordinary employee account, and confirmed in the Windows Security log (event 4769, RC4 encryption type
`0x17`, timestamped). The final hop into the domain database was assessed by group membership only and
intentionally not executed, to avoid disrupting the lab's only domain controller.

The SIEM didn't catch any of it. Wazuh's default configuration discards events that don't match an existing
rule, and there was no rule for this technique (Kerberoasting, MITRE ATT&CK T1558.003), so I fixed that
in the same session rather than just writing it down as a gap:

1. Turned on Wazuh archive logging, which was off, so unmatched events weren't even being retained.
2. Wrote a custom detection rule: Windows event 4769, RC4 ticket encryption, excluding machine accounts.
3. Re-ran the identical attack step.
4. The rule fired in about 22 seconds. Confirmed in the dashboard, screenshotted, logged.

Full writeup: [`docs/audit-report.md`](docs/audit-report.md) (Section 3–4) and the remediation record in
[`docs/findings-register.md`](docs/findings-register.md).

## Build order

| Phase | What | Script |
|---|---|---|
| 0 | Shared helpers, hostnames, IP plan | `scripts/common.ps1` |
| 1 | Create the 5 VMs on an isolated NAT switch | `scripts/10-create-vms.ps1` |
| 2 | Promote the domain controller | `scripts/11-build-dc.ps1` |
| 3 | OUs, groups, users, service accounts, baseline GPO, planted weaknesses | `scripts/12-populate-ad.ps1` |
| 4 | Domain-join the file server and workstations, create shares, set audit policy | `scripts/13-join-and-shares.ps1` |
| 5 | Install Wazuh and enroll agents | `scripts/14-wazuh.ps1` |
| 6 | Gate the AI assistant behind AD group membership over LDAP | `scripts/docker-compose.ldap.yml` |
| 7 | Audit: 14 findings across identity, endpoint hardening, shares, and AI access control | [`docs/audit-methodology.md`](docs/audit-methodology.md) → [`docs/findings-register.md`](docs/findings-register.md) |
| 8 | Report, remediate the detection gap, verify the fix | [`docs/audit-report.md`](docs/audit-report.md) |

Scripts are idempotent where it matters (user/password resets, share recreation, GPO links) so a partial
run can be safely re-run rather than torn down.

## Status

**Done:** all 5 VMs built and domain-joined; baseline GPO applied and verified via `gpresult` diff between
hardened and unmanaged workstations; AcmeBot's AD/LDAP gate tested both ways (authorized group member
admitted, unauthorized department refused); 14 findings documented with evidence; one finding (Kerberoasting
detection) remediated and re-verified inside the audit itself.

**In progress:** rotating the planted weak credentials and closing the remaining 13 findings per the
remediation plan in the audit report; comparing final results against the lab's own planted-weakness
answer key to score audit coverage honestly.

**Planned:** LDAPS instead of cleartext LDAP for the AI sign-in; a group-managed service account (gMSA)
replacing the Kerberoastable one; additional Wazuh rules for password spraying and AS-REP roasting;
extending the ISO 42001 statement of applicability with the AI-specific findings.

## Known gaps (tracked, not hidden)

- The domain controller itself sits outside the baseline GPO (findable in `docs/findings-register.md` as
  ACME-005) — an oversight in the lab build, left in and documented rather than quietly fixed, because
  catching your own gaps is part of what an audit is for.
- Nine of fourteen findings remain open at time of writing; only the SIEM detection gap was remediated
  during the audit session itself. The rest have a prioritized plan, not yet execution.
- The final step of the confirmed attack chain (Backup Operators → AD database) was deliberately not
  executed against the lab's single domain controller, so it is assessed, not proven.

## Lessons learned

- `Invoke-Command -VMName` (PowerShell Direct) is a clean substitute for WinRM in a lab with no network
  management plane yet — but a renamed computer needs a reboot before `Install-ADDSForest` will proceed;
  script 11 now detects this and stops with a clear message instead of failing mid-promotion.
- A domain-joined guest's *local* account must be addressed as `HOSTNAME\user`, not a bare username, or
  `Invoke-Command` resolves it as a domain account and fails with a misleading "credential is invalid."
- `foreach ($x in ...) { ... } | Tee-Object file` is a PowerShell parser error ("empty pipe element"); collect
  the loop into a variable first (`$rows = foreach (...) {...}`), then pipe the variable.
- Wazuh's defaults are tuned for low noise, not maximum visibility: `logall`/`logall_json` are off, and
  unmatched events are discarded, not just unalerted. A technique with no matching rule is invisible, not
  merely unscored — confirmed by Windows logging the Kerberoast ticket request perfectly while the SIEM's
  archive index for it didn't even exist.
- A heredoc (`<< 'EOF'`) piped into `sudo tee` can get corrupted if an earlier interactive command is still
  holding stdin open; `sudo nano` or `sudo -e` is more reliable for one-off remote file edits over SSH.

## Disclaimer

Built for skills development and portfolio purposes against a fictional company's lab environment that I
built and own. Review every script before running it in your own environment, and never point any of this
at a system you don't own or have written authorization to test.

## License

MIT — see [LICENSE](LICENSE).
