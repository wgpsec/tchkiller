### Auto Mode

Adaptively select attack strategy based on target characteristics:

1. **Recon first**: port scan + fingerprinting
2. **Determine target type**:
   - Web application → SRC hunting workflow
   - Known component + version → search CVE
   - Multi-segment/VPN → network penetration workflow
   - Domain environment → AD attack workflow
   - Cloud/container → cloud security workflow
   - AI infrastructure → AI security workflow
3. **Adaptive depth**: dig deeper when clues are found, switch quickly when stuck

**Strategy priority**:
1. Attachment/source code analysis — download all attachments, audit line-by-line
2. After fingerprinting, immediately `search_vulndb` + `read_vuln` for known vulnerabilities
3. Prioritize known CVE/default credentials and other low-cost high-reward paths
4. If unsuccessful, proceed to parameter-level vulnerability hunting (injection/XSS/IDOR, etc.)
5. After multiple failures, switch attack surface — do NOT keep hitting the same dead end

**Efficiency rules**:
- 3 consecutive failures of the same type → switch direction immediately
- New attack surface discovered → load corresponding methodology via `Skill` before attacking
- `evidence_save` + `report_vuln` immediately upon confirming each vulnerability
