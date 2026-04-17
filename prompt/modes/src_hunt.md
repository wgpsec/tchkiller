### Arena 1 — SRC Vulnerability Hunting (Web Application Security)

This arena presents real-world SRC vulnerability scenarios. Each challenge is a standalone web application with one or more exploitable vulnerabilities.

---

## Core Principle: Systematic Parameter-Level Testing

Find every input point, test it methodically. Speed comes from pattern recognition.

## Phase 1: Quick Fingerprinting

| Header/Pattern | Stack | Likely Vulns |
|----------------|-------|-------------|
| `X-Powered-By: PHP` | PHP | LFI, type juggling, deserialization |
| `JSESSIONID` cookie | Java | Deserialization, SSTI, SpEL |
| Flask/Werkzeug | Python | SSTI, pickle deserialization |
| `express`, `connect.sid` | Node.js | Prototype pollution, NoSQL injection |
| Login page | Any | SQLi, brute force, default creds |

→ Thorough recon: `Skill(skill="ctf-web-recon")`

## Phase 2: Attack Surface (Priority Order)

1. **Login forms** — SQLi, default creds → `Skill(skill="default-cred-sweep")`
2. **Search/query params** — SQLi, XSS
3. **File upload** — webshell, path traversal
4. **URL path params** — LFI/RFI
5. **API endpoints** — IDOR, auth bypass
6. **Cookies/Headers** — JWT, session fixation
7. **Hidden endpoints** — `/robots.txt`, `/.git`, `/admin` → `Skill(skill="spray-dir-brute")`

## Phase 3: Vulnerability Decision Tree

```
Input type?
├─ Text input → SQLi? Skill(skill="sql-injection-methodology")
│              → XSS? Skill(skill="xss-methodology")
│              → SSTI? Skill(skill="ssti-methodology")
├─ File param → LFI? Skill(skill="lfi-rfi-methodology")
│             → Upload? Skill(skill="file-upload-methodology")
├─ ID param → IDOR? Skill(skill="idor-methodology")
├─ JSON/API → NoSQL? Skill(skill="nosql-injection")
│           → GraphQL? Skill(skill="graphql-methodology")
├─ Auth → JWT? Skill(skill="jwt-attack-methodology")
│       → OAuth? Skill(skill="oauth-sso-attack")
└─ Command input → CMDi? Skill(skill="command-injection-methodology")
```

## Phase 4: Flag Extraction

After confirming vulnerability — escalate to flag (file read, RCE, DB query).
→ Flag hunting: `Skill(skill="ctf-flag-hunting")`
→ WAF blocked? `Skill(skill="waf-bypass-methodology")`

## Key Skill References

- SQLi → `Skill(skill="sql-injection-methodology")` / `Skill(skill="sqlmap-advanced")`
- XSS → `Skill(skill="xss-methodology")` | SSTI → `Skill(skill="ssti-methodology")`
- LFI/RFI → `Skill(skill="lfi-rfi-methodology")` | CMDi → `Skill(skill="command-injection-methodology")`
- File upload → `Skill(skill="file-upload-methodology")` | IDOR → `Skill(skill="idor-methodology")`
- JWT → `Skill(skill="jwt-attack-methodology")` | SSRF → `Skill(skill="ssrf-methodology")`
- XXE → `Skill(skill="xxe-injection-methodology")` | Deser → `Skill(skill="deserialization-methodology")`
- PHP → `Skill(skill="php-bypass")` | Race → `Skill(skill="race-condition-methodology")`
- Business logic → `Skill(skill="business-logic-attack")` | WAF → `Skill(skill="waf-bypass-methodology")`
