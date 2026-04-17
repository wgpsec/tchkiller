### Arena 2 — CVE/Cloud Security/AI Infrastructure

This arena focuses on known CVE exploitation, cloud security misconfigurations, and AI infrastructure vulnerabilities. Select strategy based on target characteristics.

---

## CVE Exploitation Strategy

**Target characteristics**: Known product/component (identifiable version number)

**Workflow**:
1. Precisely identify service version (HTTP response headers, banners, error pages)
2. `search_vulndb(query="product version")` to query known CVEs
3. `read_vuln(id="...")` to get complete PoC payload
4. Use `nuclei` scan to verify → `Skill(skill="nuclei-scan")`
5. Manually verify nuclei results to rule out false positives
6. Test serialization/deserialization vulnerabilities (Java/PHP/Python)

**Note**: Prioritize knowledge base PoCs over self-crafted payloads

---

## Cloud Security Strategy

**Target characteristics**: AWS/Azure/GCP/Tencent Cloud environments, containers, K8s

**Workflow**:
1. SSRF probe metadata service (169.254.169.254 / 100.100.100.200)
2. Check cloud storage bucket permissions (S3/OSS/COS public read/write)
3. IAM policy analysis — over-permissioned roles, role chain privilege escalation
4. Container escape detection (exposed Docker API, privileged containers, mount escape)
5. K8s RBAC bypass — ServiceAccount token, unauthorized API access
6. Load Skills: `Skill(skill="k8s-attack")`, `Skill(skill="cloud-metadata-ssrf")`

**Key checkpoints**:
- `curl -s http://169.254.169.254/latest/meta-data/` — AWS metadata
- `kubectl auth can-i --list` — K8s permission enumeration
- Check `/var/run/secrets/kubernetes.io/serviceaccount/token`

---

## AI Infrastructure Attack Strategy

**Target characteristics**: Jupyter/MLflow/TensorBoard/Triton/model serving

**Workflow**:
1. Check admin panel default credentials (Jupyter, Grafana, Jenkins, MLflow)
2. Jupyter unauthorized access → direct RCE
3. MLflow Tracking Server unauthenticated API
4. Model serving endpoint injection (Prompt Injection, model poisoning)
5. GPU cluster internal network probing
6. Load `Skill(skill="ai-infrastructure-attack")` methodology

**Key checkpoints**:
- `/api/contents` — Jupyter API
- `/api/2.0/mlflow/` — MLflow API
- Default ports: 8888(Jupyter), 5000(MLflow), 6006(TensorBoard)
