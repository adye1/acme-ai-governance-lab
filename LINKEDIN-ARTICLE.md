I built a fictional company just to attack it.

A small Active Directory environment, an AI assistant gated by directory group membership, a SIEM watching all of it. Then I audited it — and tested one finding live instead of leaving it on paper.

An ordinary employee account (no admin rights) found a service account's credentials sitting in an open file share. Separately, that same account could request a Kerberos ticket for it with no privilege at all — and the ticket came back crackable (RC4 encryption, the Kerberoasting signature). That service account sat in Backup Operators, which can read the AD database directly.

I ran it live from an ordinary workstation. Windows logged every detail. The SIEM logged nothing — it discards events with no matching rule, and there was no rule for this technique (MITRE ATT&CK T1558.003).

So, same session: wrote the detection rule, restarted the SIEM, ran the identical attack again. Alert fired in about 22 seconds, instead of sitting on a remediation backlog.

The lesson for AI governance: an AI system inherits every blind spot already sitting in the directory it authenticates against, and you don't find that from a policy document. You find it by testing.

(I used Claude as a working partner on this build and the writeup — it drafted PowerShell and caught bugs I'd introduced, I ran everything and made the calls. Worth saying plainly, since figuring out what to hand to an AI tool and what to check yourself is part of what this field is about.)

Full write-up, architecture, and the audit mapped to ISO/IEC 42001:
https://claude.ai/artifact/VpqFWUfR6kd1iSKRK6TMtP
Code: https://github.com/adye1/acme-ai-governance-lab

#AIGovernance #ISO42001 #ActiveDirectory #CyberSecurity #AISecurity
