# Importing from Articles and Advisories

> For the full vulndb architecture (directory structure, index schema, MCP tool interfaces),
> see `VULNDB.md` in the tchkiller project root.

When the user shares a vulnerability analysis article, blog post, security advisory, PoC writeup,
or any unstructured vulnerability information, follow this process to convert it into a vulndb entry.

## Supported Source Types

| Source | What you'll typically get | What you need to extract |
|--------|-------------------------|------------------------|
| Blog post / 漏洞分析文章 | Detailed analysis, code walkthrough, screenshots | Root cause → 漏洞描述, PoC code → Payload |
| NVD / CVE entry | CVSS, affected versions, CWE, references | severity, version_affected, tags |
| Vendor advisory | Patch details, affected products | version_affected |
| GitHub PoC repo | Exploit script, usage instructions | Payload (convert script to curl when possible) |
| Security conference slides/talk | High-level technique, demo snippets | 利用步骤, Payload concepts |
| vulhub / other lab repos | Docker setup + README with PoC steps | Payload (strip all Docker/lab content) |
| Tweet / short disclosure | Minimal info, maybe a one-liner | Starting point — research the rest |

## Conversion Workflow

1. **Identify the vulnerability** — Extract CVE/CNVD ID, product name, vendor, affected versions.
   If the article doesn't mention a CVE, check NVD/CNVD by searching the product + vulnerability type.

2. **Determine placement** — Figure out `{category}/{product}/{VULN_ID}`:
   - Check if the product directory already exists: `ls vulndb/*/{product}/`
   - If not, decide category (`web` for web apps, `middleware` for servers/frameworks/databases, `network` for infra/protocols)
   - Create the directory if needed: `mkdir -p vulndb/{category}/{product}/`

3. **Check for duplicates** — Before writing, verify this vuln doesn't already exist:
   ```bash
   grep -rl "CVE-XXXX-XXXXX" vulndb/ 2>/dev/null
   find vulndb -name "*VULN_ID*" 2>/dev/null
   ```

4. **Extract and transform** — Pull information from the source into the 6 mandatory sections.
   You are NOT copying the article — you are distilling an attack manual from it.

5. **Fill gaps from your knowledge** — Articles often miss things the agent needs:
   - Article has code analysis but no curl payload? → Write the curl command yourself
   - Article shows exploitation in a lab? → Convert to remote-attack-compatible payload
   - Article doesn't mention versions? → Check NVD, vendor changelog, or git commit history
   - Article only shows one payload variant? → Add alternatives if you know them

6. **Write the entry** — Create the `.md` file following the Entry Format in SKILL.md

7. **Self-check** — Run through the quality checklist in SKILL.md

## Source-Specific Extraction Tips

**From Chinese blog posts (漏洞分析文章):**
- Often have excellent code-level analysis — distill the root cause for 漏洞描述
- PoC sections usually include curl or Python requests — extract and normalize
- Ignore: environment setup, source code walkthrough, debugging screenshots
- Keep: final payload, exploitation chain, version info

**From English advisories (NVD, vendor, HackerOne):**
- CVSS score → map to severity (9.0+ = CRITICAL, 7.0+ = HIGH, 4.0+ = MEDIUM, else LOW)
- CPE strings → parse into version_affected ranges
- CWE → map to tags (CWE-89 → sqli, CWE-79 → xss, CWE-502 → deserialization, etc.)
- References section often links to PoC repos — check them for payloads

**From PoC repositories (GitHub exploit code):**
- Python scripts → extract the HTTP request parts and convert to curl when possible
- If the script does something complex (binary serialization, crypto), keep it as inline Python
  but add clear usage instructions
- Always strip hardcoded IPs/ports and replace with `target` / `ATTACKER_IP`

**From vulhub / Docker-based labs:**
- Strip ALL docker-compose, Dockerfile, environment setup content
- The README's "Proof of Concept" section is your source for Payload
- Replace `localhost:8080` with `target:8080` (as the target address)
- Replace `docker exec` verification with curl-based or callback-based verification

## Handling Incomplete Sources

| Missing | How to fill |
|---------|------------|
| CVE ID | Search NVD by product + vuln type + date. If truly no CVE, use `{PRODUCT}-{TYPE}` format (e.g., `FASTJSON-DESERIALIZATION`) |
| Affected versions | Check NVD CPE data, vendor changelogs, or git blame on the fix commit |
| Payload | If you know this vuln type well, write the payload yourself. If not, note it as incomplete and tell the user |
| Verification method | Apply the Verification Method Decision Tree in SKILL.md |
| Severity | Use CVSS from NVD if available. Otherwise estimate: RCE without auth = CRITICAL, auth bypass = HIGH, info leak = MEDIUM, DoS = LOW |
| Fingerprint strings | Check common HTTP response headers, default pages, or error messages for the product |

## Multi-Vuln Articles

If an article covers multiple vulnerabilities (e.g., "5 ways to exploit Apache Tomcat"):
- Create one separate `.md` file per vulnerability
- Each file must be self-contained with its own complete sections
- Don't cross-reference between entries — the agent reads them independently
- Even for the same product, each attack surface / exploit chain gets its own file
  (e.g., `TONGDA-LOGIN-BYPASS.md` and `TONGDA-V119-GETDATA-RCE.md` are separate)
