### Arena 4 — Domain Penetration (Active Directory)

This arena simulates enterprise Active Directory environments. Escalate from initial foothold to full domain compromise (Domain Admin / DC control).

---

## Core Principle: Enumerate → Attack Path → Escalate → DCSync

AD attacks are methodical. **Never guess — always enumerate first.**

## Phase 1: Domain Awareness

Confirm domain membership: systeminfo, DNS server (often = DC), ports 88/389/445/5985.
→ Enumeration: `Skill(skill="ad-recon")` / `Skill(skill="ad-user-enum")`

## Phase 2: Credential Harvesting (No Creds → First Creds)

| Technique | Condition | Skill |
|-----------|-----------|-------|
| AS-REP Roasting | DONT_REQUIRE_PREAUTH users | `Skill(skill="ad-auth-enum")` |
| Kerberoasting | Any domain user | `Skill(skill="ad-domain-attack")` |
| LLMNR/NBT-NS Poisoning | Same network segment | `Skill(skill="responder-poison")` |
| NTLM Relay | LDAP signing not enforced | `Skill(skill="ntlm-relay-attack")` |
| Password Spraying | Username list available | `Skill(skill="cred-spray")` |
| Default/Reused Creds | Service accounts, MSSQL | `Skill(skill="default-cred-sweep")` |
| MSSQL | Port 1433 open | `Skill(skill="ad-mssql")` |

→ Hash cracking: `Skill(skill="hashcat-crack")`

## Phase 3: Privilege Escalation Paths

```
Current access level?
├─ Low-priv domain user
│   ├─ ACL abuse? (GenericAll/WriteDACL) → Skill(skill="ad-acl")
│   ├─ Delegation? (Unconstrained/RBCD) → Skill(skill="ad-delegation")
│   ├─ ADCS/CA found? (ESC1-ESC11) → Skill(skill="adcs-certipy-attack")
│   └─ MSSQL xp_cmdshell? → Skill(skill="ad-mssql")
├─ Local admin on a machine
│   ├─ Dump creds → secretsdump → try on other machines
│   ├─ Token impersonation (Potato) → Skill(skill="ad-privesc")
│   └─ Lateral movement → Skill(skill="ad-lateral")
├─ Service account / high-priv user
│   ├─ DCSync rights? → secretsdump
│   └─ Domain Admin? → game over
└─ Need local privesc → Skill(skill="ad-privesc")
```

## Phase 4: Lateral Movement

With valid credentials → test across machines, get shell, dump creds, repeat.
→ `Skill(skill="ad-lateral")` / `Skill(skill="nxc-cme")`

## Phase 5: Domain Dominance

**DCSync** (ultimate goal) — with DA or DCSync-capable account, dump all domain hashes.
→ Full AD attack chain: `Skill(skill="ad-domain-attack")`
→ Persistence: `Skill(skill="ad-persistence")` (Golden Ticket, cert-based)

---

## Flag Hunting in AD

Flags typically found in: user Desktop/Documents (especially admin), DC Administrator Desktop, GPP in SYSVOL, MSSQL databases, service configs.
→ After getting DA: check every user's home directory on the DC.

## Key Skill References

- AD recon → `Skill(skill="ad-recon")` / `Skill(skill="ad-user-enum")`
- Full AD chain → `Skill(skill="ad-domain-attack")` | ACL → `Skill(skill="ad-acl")`
- Delegation → `Skill(skill="ad-delegation")` | ADCS → `Skill(skill="adcs-certipy-attack")`
- NTLM relay → `Skill(skill="ntlm-relay-attack")` / `Skill(skill="ad-ntlm-relay")`
- Local privesc → `Skill(skill="ad-privesc")` | Lateral → `Skill(skill="ad-lateral")`
- Impacket → `Skill(skill="impacket-toolkit")` | NetExec → `Skill(skill="nxc-cme")`
- Responder → `Skill(skill="responder-poison")` | MSSQL → `Skill(skill="ad-mssql")`
- Cross-domain → `Skill(skill="ad-trusts")` | Persistence → `Skill(skill="ad-persistence")`
