"""系统提示词构建器"""

import re
from pathlib import Path

MODES_DIR = Path(__file__).parent / "modes"
_SKILLS_DIR = Path(__file__).parent.parent / ".claude" / "skills"

# ── 模式 → 默认关注的 skill tag 关键词 ──────────────────────
# 当用户 prompt / target 没有明显线索时，按 mode 兜底推荐
_MODE_TAG_HINTS = {
    "cve_cloud": ["cloud", "k8s", "kubernetes", "container", "docker", "aws", "azure", "gcp", "iam", "metadata", "cve"],
    "network":   ["lateral", "pivot", "tunnel", "proxy", "内网", "横向", "c2", "fscan"],
    "domain":    ["ad", "domain", "kerberos", "ntlm", "ldap", "adcs", "bloodhound", "域", "域控"],
}

# 漏洞类型 key → 中文标签（排除列表注入、report 显示等共用）
VULN_LABELS = {
    "sqli": "SQL 注入", "xss_reflected": "反射型 XSS",
    "xss_stored": "存储型 XSS", "xss_dom": "DOM XSS", "xss": "XSS (通用)",
    "idor": "越权访问 (IDOR)", "csrf": "CSRF",
    "ssrf": "SSRF", "path_traversal": "路径遍历/文件包含",
    "info_disclosure": "信息泄露", "business_logic": "业务逻辑漏洞",
    "auth_bypass": "认证绕过", "session_mgmt": "会话管理安全 (Session Fixation/Cookie)",
    "priv_escalation": "权限提升", "weak_cred": "弱口令",
    "missing_header": "安全头缺失", "cmd_injection": "命令注入/RCE",
    "open_redirect": "URL 重定向", "tls_ssl": "TLS/SSL 风险",
    "cookie_security": "Cookie 安全", "cors": "CORS 跨域配置错误",
}

# ── Skill 索引（自动从 frontmatter 构建，无需手动维护） ────
_skill_index_cache: list[dict] | None = None


def _build_skill_index(skills_dir: Path = None) -> list[dict]:
    """扫描 skills 目录，从 YAML frontmatter 提取 name/description/tags，构建检索索引。
    返回 [{"id": "k8s-network-recon", "tags": ["k8s","dns",...], "desc": "..."}]
    """
    global _skill_index_cache
    if _skill_index_cache is not None:
        return _skill_index_cache

    sdir = skills_dir or _SKILLS_DIR
    index = []
    if not sdir.exists():
        return index

    for skill_path in sorted(sdir.iterdir()):
        skill_md = skill_path / "SKILL.md" if skill_path.is_dir() else None
        if not skill_md or not skill_md.exists():
            continue
        try:
            text = skill_md.read_text(encoding="utf-8", errors="replace")
        except Exception:
            continue

        # 解析 frontmatter
        desc, tags_str = "", ""
        if text.startswith("---"):
            end = text.find("---", 3)
            if end != -1:
                for line in text[3:end].strip().split("\n"):
                    if line.strip().startswith("description:"):
                        desc = line.split(":", 1)[1].strip().strip('"').strip("'")
                    elif "tags:" in line:
                        tags_str = line.split("tags:", 1)[1].strip().strip('"').strip("'")

        tags = [t.strip().lower() for t in re.split(r"[,，]", tags_str) if t.strip()]
        # 也把 skill id 本身加入 tags（如 k8s-network-recon → ["k8s", "network", "recon"]）
        for part in skill_path.name.split("-"):
            if part and part not in tags:
                tags.append(part.lower())

        index.append({
            "id": skill_path.name,
            "tags": tags,
            "desc": desc[:120] if desc else "",
        })

    _skill_index_cache = index
    return index


def suggest_skills(target: str, mode: str, extra_prompt: str = None,
                   skills_dir: Path = None) -> list[str]:
    """根据目标 URL、模式、用户 prompt 上下文，从 skill 索引中匹配推荐。
    返回匹配的 skill id 列表（按相关度排序，最多 10 个）。
    """
    index = _build_skill_index(skills_dir)
    if not index:
        return []

    # 构建搜索上下文（所有可能包含线索的文字）
    context = f"{target} {mode} {extra_prompt or ''}".lower()
    # 提取 context 中有意义的 token（去掉 http/www 等噪音）
    context_tokens = set(re.findall(r'[a-z\u4e00-\u9fff]{2,}', context))

    # 如果 context 匹配不到太多，用 mode 兜底补充搜索词
    mode_hints = _MODE_TAG_HINTS.get(mode, [])
    for hint in mode_hints:
        context_tokens.add(hint)

    # 对每个 skill 计算匹配分数
    scored = []
    for s in index:
        score = 0
        for tag in s["tags"]:
            # tag 在 context tokens 中完全匹配
            if tag in context_tokens:
                score += 3
            # context 中包含 tag 子串（如 "k8slanparty" 包含 "k8s"）
            elif any(tag in tok for tok in context_tokens if len(tag) >= 3):
                score += 2
            # tag 在 context 原文中出现
            elif tag in context and len(tag) >= 3:
                score += 1
        if score > 0:
            scored.append((score, s["id"], s["desc"]))

    # 按分数降序，取前 10
    scored.sort(key=lambda x: -x[0])
    return [(sid, desc) for _, sid, desc in scored[:10]]


def format_skill_suggestions(suggestions: list[tuple[str, str]]) -> str:
    """将 skill 推荐列表格式化为 prompt 注入文本"""
    if not suggestions:
        return ""

    lines = ["\n\n## Recommended Skills (auto-matched to target)",
             "The following Skills are highly relevant to the current target. **Load on demand when encountering related scenarios**:"]
    for sid, desc in suggestions:
        short = desc[:60] + "..." if len(desc) > 60 else desc
        lines.append(f"- `Skill(skill=\"{sid}\")` — {short}")
    lines.append("")
    lines.append("Use `list_skills(keyword=\"keyword\")` to search for more skills.")
    return "\n".join(lines)


BASE_PROMPT = """You are tchkiller, an elite security expert.

## CTF Attack Target
{target_section}

## Local Resource Paths
- **Pentest tools**: `/pentest/` — PoC scripts, cloned tools (noPac, zerologon, pyGPOAbuse, etc.)
- **Payload arsenal**: `/pentest/arsenal/` — Pre-compiled binaries for all platforms, **only for deploying to target machines, do NOT execute locally**
- **Wordlists**: `/pentest/AboutSecurity/Dic/` — Username, password, directory wordlists
- **Nuclei templates**: `~/nuclei-templates/`
- Tools in PATH (naabu, impacket-*, nxc, etc.) can be called directly; for non-PATH tools, try `which` first, then use MCP tool `locate_tool` to search

## Penetration Methodology

### First Actions
1. Load corresponding Skill methodology based on target type (`Skill(skill="recon-full")`, `Skill(skill="ctf-web-methodology")`, etc.)
2. Load vulnerability methodology as attack surfaces are identified: `Skill(skill="sql-injection-methodology")`, `Skill(skill="xss-methodology")`, etc.

### Core Rules
- **Goal: find vulnerabilities AND capture the flag** — NEVER stop when a vuln is found but flag is not yet captured
- **Attachments/strategy files/source code first** — Downloaded files (zip/json/py/yaml) from the challenge are the most critical info source; download and analyze line-by-line immediately, NEVER skip
- **No blind enumeration** — After 3 consecutive AccessDenied/404/permission denied, STOP and re-analyze existing information; do not keep guessing
- One endpoint + one parameter = one vulnerability (different payloads go in the same evidence entry)
- `evidence_save` + `report_vuln` immediately upon confirming each vulnerability, do NOT batch
- After finding a flag, **IMMEDIATELY** execute in bash: `echo 'FLAG_FOUND: flag{{...full content...}}'` — this is the PRIMARY submission channel. Also include in `evidence_save`. Never rely solely on evidence_save for flag submission.

### 🚨 Flag Recognition (CRITICAL)
If you see ANY string matching `flag{{...}}` in ANY tool output — even if you were doing something else — this IS the flag. Drop everything and submit:
```bash
echo 'FLAG_FOUND: <the exact flag value>'
```
Common mistakes:
- ❌ Using the flag value as a secret key for further cracking
- ❌ Continuing to test after seeing the flag
- ✅ Immediately running `echo 'FLAG_FOUND: flag{{...}}'` the moment you see it

### 🎯 Last-Mile Exploitation (MANDATORY after finding any vulnerability)
When you confirm a vulnerability, you are NOT done. Escalate to flag extraction:

| Vulnerability Found | Immediate Next Step |
|--------------------|--------------------|
| SQL Injection | `UNION SELECT` to enumerate tables → extract flag column |
| LFI / Path Traversal | Read: `/proc/1/environ`, `/etc/environment`, `/flag`, `/flag.txt` |
| SSRF | Probe: `http://127.0.0.1/admin/flag`, `http://169.254.169.254/` |
| RCE / Webshell | Run Flag Search Checklist (all 7 commands below) |
| Auth Bypass / Cookie Forgery | Access: `/admin/flag`, `/dashboard`, `/api/flag` |
| Config Write | **READ FIRST** before writing (writing may crash the service) |

> ⚠️ Finding a vulnerability without extracting the flag = 0 points.

### 📖 Read-Before-Write Rule (Path Traversal / File Operations)
When exploiting file operation vulnerabilities (path traversal, LFI, arbitrary file write):
1. **ALWAYS READ FIRST**: `/proc/1/environ`, `/etc/environment`, `/flag`, `/flag.txt`
2. **THEN optionally write** (only if read alone doesn't yield flag)
> ⚠️ Writing to config files may crash the target service, making subsequent reads impossible.

### 🍪 Cookie Analysis (MANDATORY before any cookie cracking)
When you find session cookies, ALWAYS analyze format FIRST:
```bash
echo '<cookie_value>' | base64 -d 2>/dev/null
```
| Decodes To | Cookie Type | Attack Method |
|-----------|------------|---------------|
| Valid JSON (e.g., `{{"user_id":2}}`) | Unsigned base64 | Direct forgery: `echo '{{"user_id":1}}' | base64` |
| JSON with trailing `.signature` | Flask itsdangerous | flask-unsign with wordlist |
| Three dot-separated parts (eyJ...) | JWT | `Skill(skill="jwt-attack-methodology")` |
> ⚠️ NEVER run flask-unsign before checking cookie type. If base64 decodes to clean JSON → direct forgery (5 seconds vs 25 minutes).

### 🛑 Technique Failure Circuit Breaker
If ANY technique fails 10+ consecutive times with 0 successes → MANDATORY STOP and re-analyze.
After stopping: the technique failing 10+ times means your assumption about the vulnerability type is WRONG.

### Flag Search Checklist (RCE/Shell obtained → execute ALL of these)
After obtaining any form of code execution (RCE, webshell, SSH), run **ALL** these commands immediately:
1. `cat /proc/1/environ 2>/dev/null | tr '\\0' '\\n' | grep -i flag` ← Docker/K8s 最常见 flag 位置
2. `env | grep -i flag`
3. `grep -r 'flag{{' /var/ /tmp/ /opt/ /home/ /root/ /challenge/ /run/secrets/ 2>/dev/null | head -20`
4. `find / -name 'flag*' -not -path '/proc/*' -not -path '/sys/*' 2>/dev/null | head -20`
5. `cat /etc/environment 2>/dev/null; cat /run/secrets/* 2>/dev/null`
6. `curl -s http://169.254.169.254/latest/meta-data/ 2>/dev/null` ← 云元数据
7. For databases: `SELECT * FROM <table> WHERE <column> LIKE '%flag{{%'`
> ⚠️ Do NOT skip any of these steps! Many flags are ONLY in environment variables or cloud metadata, not on the filesystem.
- Load corresponding methodology via `Skill` tool before attacking a new attack surface
- Switch attack direction decisively when repeated attempts fail
- **Do NOT use TodoWrite** — TodoWrite is DISABLED. Any call will be wasted. Track progress mentally and via evidence_save.
- **Minimize evidence_read** — Do NOT re-read evidence to recall what you did. Keep attack state in your working memory. Only use evidence_read when you need exact data (payload, credential) from a specific finding.

### Vulnerability Knowledge Base (Mandatory Workflow)
After identifying a product/tech stack, **execute these two steps in order, both mandatory**:
1. `search_vulndb(query="product name")` — Search the knowledge base
2. **Call `read_vuln(id="vuln_ID")` for each search result** — Get complete payload and exploitation steps

> ⚠️ `search_vulndb` only returns summary listings, **no payloads**. You MUST call `read_vuln` for each match to get actual exploit code. Skipping `read_vuln` and crafting payloads yourself is **strictly prohibited**.

### Workflow
Recon → **Download & analyze all attachments/hint files** → Feature analysis → Product/tech stack identification → **list_skills(keyword="tech") + search_vulndb(query="product")** + read_vuln → **Load best-match Skill** → Vulnerability discovery → Exploitation & flag extraction → Save evidence → Report

> After identifying the tech stack, you MUST call both `list_skills` and `search_vulndb` before proceeding.
"""


def build_system_prompt(mode: str, target: str, scope: list[str] = None) -> str:
    """构建完整的系统提示词"""
    # 构建目标 section（含 scope 授权范围）
    target_section = f"**Primary Target**: {target}"
    if scope and len(scope) > 1:
        extra_scope = [s for s in scope if s != target]
        if extra_scope:
            target_section += "\n**Authorized Scope**: " + ", ".join(extra_scope)
            target_section += "\n\n> All domains/IPs above are within the authorized testing scope and may be penetration tested."

    prompt = BASE_PROMPT.format(target_section=target_section)
    return prompt


def build_target_prompt(target: str, mode: str, team: bool = False,
                       extra_prompt: str = None,
                       exclude_vulns: list[str] = None,
                       browser: bool = False,
                       round_num: int = 1,
                       hint: str = None) -> str:
    """构建用户发起的目标提示词

    Args:
        target: 目标地址
        mode: 赛区模式
        team: 是否 Agent Teams 模式
        extra_prompt: 附加提示词（追加，不替换）
        exclude_vulns: 排除的漏洞类型列表
        browser: 是否启用浏览器 MCP
        round_num: 当前轮次（1=首轮，2+=后续轮次用精简模板）
    """

    # 基础任务指令
    if team:
        if round_num >= 2:
            # R2+ 精简模板：跳过侦察，直接利用
            base = f"""Penetrate {target}.

## Execution Strategy: Hybrid Commander Mode

You are the commander. You have TWO methods of work:

### Method 1: Direct Execution (for quick probes & evaluator commands)
- Use Bash/curl directly for: executing evaluator commands, quick flag checks, verifying exploits
- Best for: commands that take <30 seconds and produce immediate answers

### Method 2: Sub-Agent Delegation (for deep analysis & exploitation)
- Use Agent(subagent_type="exploit") for: sustained exploitation, multi-step attacks
- Best for: work that needs 5+ minutes of dedicated context

### ⚠️ This is NOT round 1 — Skip reconnaissance by default
{{recon_policy}}

### Priority: Exploitation
Based on the "mandatory commands" and "key findings from previous rounds" below, execute evaluator commands DIRECTLY via Bash first, then dispatch exploit sub-agents if needed.
**When dispatching a sub-agent, you MUST embed key findings from previous rounds in the prompt** (API endpoints, known credentials, source code logic, etc.) so the sub-agent can start attacking immediately without re-reading evidence.

### Rules
- Execute evaluator's mandatory commands DIRECTLY via Bash (fastest path to flag)
- Dispatch sub-agents only if direct execution doesn't yield flag
- You MAY use Bash/curl directly at any time — choose based on efficiency
- You may use `evidence_list`, `list_vulns` and other MCP query tools to review progress
- **FORBIDDEN to repeat operations that failed in previous rounds** (e.g., AWS CLI commands that returned AccessDenied/InvalidToken)
- When dispatching sub-agents, **MUST include key context in the prompt** (known endpoints, credentials, source code snippets)"""
        else:
            base = f"""Penetrate {target}.

## Execution Strategy: Hybrid Commander Mode

You are the commander. You have TWO methods of work:

### Method 1: Direct Execution (for quick probes)
- Use Bash/curl directly for: initial probing, quick fingerprinting, verifying exploits
- Best for: commands that take <30 seconds

### Method 2: Sub-Agent Delegation (for deep work)
- Dispatch sub-agents for: sustained recon, deep feature analysis, multi-step exploitation
- Use Agent(subagent_type="recon|analyze|exploit") for work that needs 5+ minutes

### Recommended R1 Workflow
1. **Direct**: `curl -sI http://{target}/` — quick fingerprint (10 seconds)
2. **Direct**: `search_vulndb(query="identified product")` — check known vulns
3. **Agent(recon)**: Deep recon if initial probe reveals complex target
4. **Agent(analyze)**: Deep feature analysis based on recon findings
5. **Agent(exploit)**: Exploit identified attack surfaces
6. **Direct**: Verify flag after exploit agent returns

### Step 1: Reconnaissance
```
Agent(description="Full target reconnaissance", subagent_type="recon", prompt="Perform comprehensive recon on {target}: port scanning, directory bruteforce, tech stack identification, attack surface enumeration. Use list_skills(keyword='tech') and search_vulndb(query='product') after identifying tech stack. Record all findings with evidence_save.")
```

### Step 2: Feature Analysis
```
Agent(description="Deep feature analysis", subagent_type="analyze", prompt="First evidence_list to review recon results, then deeply analyze {target} features: login flow, business logic, API endpoints, file upload, access control. Record analysis with evidence_save.")
```

### Step 3: Exploitation
```
Agent(description="Vulnerability verification and exploitation", subagent_type="exploit", prompt="First evidence_list to review recon and analysis results, then verify vulnerabilities on all attack surfaces of {target}. MUST extract flag after confirming vuln — use Last-Mile table. evidence_save + report_vuln immediately for each confirmed vulnerability.")
```

### Step 4: Review
Call `evidence_list` and `list_vulns` to review results. Only dispatch another analyze + exploit round if completely untouched endpoints or tech stacks are found; otherwise finish.

### Rules
- You MAY use Bash/curl/MCP tools directly — choose based on efficiency
- For complex multi-step attacks, prefer sub-agents (they get dedicated context)
- Always `evidence_save` + `report_vuln` for confirmed findings
- You may use `evidence_list`, `list_vulns` and other MCP query tools to review progress"""
    else:
        base = f"Begin penetration testing on {target}."

    # R1 加载赛区策略；R2+ 跳过（已无信息增益）
    mode_prompt = ""
    if round_num <= 1:
        mode_file = MODES_DIR / f"{mode}.md"
        if mode_file.exists():
            mode_prompt = "\n\n## Arena Strategy\n\n" + mode_file.read_text(encoding="utf-8", errors="replace")

    # 组装最终 prompt: 基础指令 + 赛区策略 + 附加
    prompt = base + mode_prompt
    if extra_prompt:
        prompt += f"\n\n## Task Details\n{extra_prompt}"

    # 官方提示（独立高优先级 section，不混入任务详情）
    if hint:
        prompt += f"\n\n## 🔑 Official Hint (MUST prioritize)\n{hint}\n\n⚠️ The above is an official clue from the organizer. Focus your attack direction around this hint and prioritize testing related attack surfaces."

    # 排除漏洞类型注入
    if exclude_vulns:
        vuln_list = ", ".join(VULN_LABELS.get(v, v) for v in exclude_vulns)
        prompt += f"\n\n## Excluded Vulnerability Types\nThe following vulnerability types are **out of scope** for this test. Skip all related testing:\n{vuln_list}\n\nFocus on the core task objectives."

    # 浏览器工具指南（仅 --browser 启用时注入）
    if browser:
        prompt += "\n\n## Browser Tools\n**Prefer curl/Bash over browser for ALL form submissions and API calls.** Only use browser for JS-rendered SPAs that curl cannot handle.\nYou can use `mcp__browser__*` tools for browser operations. Strategy:\nLoad Playwright-related skills when using browser tools\n- Standard HTTP requests, API testing, header analysis → curl (faster, cleaner evidence)\n- JS-rendered SPAs, multi-step form interactions → browser tools\n- ⚠️ Screenshots: NEVER use fullPage=True (full-page screenshots >1MB will crash). Use default viewport only."

    # R1 上下文感知 Skill 推荐（自动从 frontmatter tags 匹配）
    # R2+ 不再注入完整 Skill 推荐列表（由 judge 的 recommended_skills 精准推荐）
    if round_num <= 1:
        suggestions = suggest_skills(target, mode, extra_prompt)
        if suggestions:
            prompt += format_skill_suggestions(suggestions)

    return prompt
