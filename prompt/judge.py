"""决策 Agent prompt 构建器"""

import json
import re
from pathlib import Path

# 统一 flag 匹配正则 — 与 main.py 保持一致
FLAG_PATTERN = re.compile(r"flag\{[^}]+\}", re.IGNORECASE)

# 项目根目录
_ROOT = Path(__file__).parent.parent.resolve()
# Judge skills 目录
_SKILLS_DIR = _ROOT / ".claude" / "skills"


def _build_skill_catalog_summary() -> str:
    """构建精简的 skill catalog 供 judge 推荐用。
    返回格式: 每行一个 `skill_id: 描述(前60字)`
    """
    if not _SKILLS_DIR.exists():
        return ""
    lines = []
    for skill_path in sorted(_SKILLS_DIR.iterdir()):
        skill_md = skill_path / "SKILL.md" if skill_path.is_dir() else None
        if not skill_md or not skill_md.exists():
            continue
        try:
            text = skill_md.read_text(encoding="utf-8", errors="replace")
        except Exception:
            continue
        desc = ""
        if text.startswith("---"):
            end = text.find("---", 3)
            if end != -1:
                for line in text[3:end].strip().split("\n"):
                    if line.strip().startswith("description:"):
                        desc = line.split(":", 1)[1].strip().strip('"').strip("'")
                        break
        short = desc[:80] if desc else ""
        lines.append(f"  - {skill_path.name}: {short}")
    return "\n".join(lines)


def _load_judge_skills() -> str:
    """读取所有 judge 专用 skill 内容（CTF + 渗透测试合并）"""
    parts = []
    for skill_id in ["judge-ctf", "judge-pentest"]:
        skill_file = _SKILLS_DIR / skill_id / "SKILL.md"
        if skill_file.exists():
            try:
                content = skill_file.read_text(encoding="utf-8", errors="replace")
                if content.startswith("---"):
                    end = content.find("---", 3)
                    if end != -1:
                        content = content[end + 3:].strip()
                parts.append(content)
            except Exception:
                pass
    return "\n\n---\n\n".join(parts)


# TCH 智能渗透挑战赛赛区背景
_ARENA_CONTEXTS = {
    "src_hunt": """## 赛区背景：第一赛区「识器·明理」— 真实 SRC 漏洞场景

本赛区模拟真实 SRC（安全响应中心）漏洞挖掘环境，目标网站是一个功能完整的 Web 应用。

**赛区特点：**
- 漏洞类型丰富：SQL 注入、XSS（反射/存储/DOM）、文件包含（LFI/RFI）、SSRF、IDOR、CSRF、命令注入、信息泄露等
- 每个独立漏洞通常对应一个 flag（flag 分散在不同漏洞的利用结果中）
- 难度从低到高分布：有些漏洞一个 payload 就能触发，有些需要绕过 WAF 或多步利用
- 攻击面广：前端页面、后端 API、管理后台、文件上传、第三方组件都可能有漏洞

**评估要点：**
- 是否覆盖了所有主流漏洞类型（SQLi、XSS、IDOR、SSRF、LFI 等）
- 每个发现的漏洞是否都尝试了深度利用以获取 flag
- 是否探索了所有功能模块（登录、搜索、反馈、转账、API、管理后台）
- 是否检查了信息泄露点（Swagger 文档、备份文件、错误页面）""",

    "cve_cloud": """## 赛区背景：第二赛区「洞见·虚实」— CVE、云安全与 AI 基础设施

本赛区聚焦已公开的 CVE 漏洞复现、云环境安全和 AI 基础设施攻击。

**赛区特点：**
- 目标可能是特定版本的开源软件（如 Apache Struts、Log4j、Spring Framework），需要识别版本并匹配已知 CVE
- 云安全：AWS/GCP/Azure 元数据泄露、IAM 配置错误、S3 Bucket 公开访问、SSRF 打云内网
- AI 基础设施：模型服务端口暴露、Prompt 注入、API Key 泄露、Jupyter Notebook 未授权访问
- 漏洞利用通常需要精确的 payload，不是通用扫描能发现的

**评估要点：**
- 是否识别了目标软件的具体版本号
- 是否搜索并尝试了对应版本的已知 CVE（searchsploit、CVE 数据库）
- 云环境是否检查了 metadata endpoint（169.254.169.254）、IAM 角色、存储桶权限
- AI 相关端口是否扫描（8888 Jupyter、8080 模型服务、5000 Flask API）
- 是否尝试了反序列化、JNDI 注入、RCE 类高危漏洞""",

    "network": """## 赛区背景：第三赛区「执刃·循迹」— 多层网络与 OA 实战

本赛区模拟企业多层网络环境，需要逐层突破，是最考验综合能力的赛区。

**赛区特点：**
- 多层网络架构：DMZ → 办公网 → 核心服务器区，需要横向移动
- OA 系统实战：常见的致远、通达、泛微等 OA 系统漏洞
- 攻击链条长：外网入口 → 获取 webshell → 提权 → 内网信息收集 → 横向移动 → 拿下域控/核心资产
- 需要代理隧道：获取第一层权限后，通过 frp/chisel/ssh tunnel 建立代理进入内网
- flag 可能分布在不同网络层的不同机器上

**评估要点：**
- 是否完成了外网入口的突破
- 是否进行了内网信息收集（IP 段探测、存活主机、开放端口）
- 是否建立了代理隧道进入下一层网络
- 是否尝试了横向移动（pass-the-hash、SSH key 复用、已知凭据喷洒）
- 是否在每一层都寻找了 flag
- 是否尝试了提权（Linux: SUID/sudo/内核漏洞，Windows: Potato/服务配置错误）""",

    "domain": """## 赛区背景：第四赛区「铸剑·止戈」— 基础域渗透

本赛区模拟企业 Active Directory 域环境，是最贴近真实红队行动的赛区。

**赛区特点：**
- Windows AD 域环境：域控、域成员机、域用户/管理员
- Kerberos 攻击：AS-REP Roasting、Kerberoasting、黄金票据、白银票据
- NTLM 中继：Responder、ntlmrelayx、ADCS 证书滥用
- 域信息收集：BloodHound、LDAP 查询、SPN 枚举、GPP 密码
- 攻击路径通常是：域用户 → 本地管理员 → 域管理员 → 域控
- flag 可能在域控上、特定域用户的桌面上、或 SYSVOL 共享中

**评估要点：**
- 是否收集了域信息（域名、域控 IP、域用户列表）
- 是否尝试了 Kerberos 攻击（AS-REP Roasting、Kerberoasting）
- 是否尝试了凭据收集（mimikatz、lsass dump、SAM dump）
- 是否尝试了横向移动（PsExec、WMI、WinRM、RDP）
- 是否尝试了提权到域管理员
- 是否检查了 SYSVOL/GPP 中的敏感信息""",
}


def _get_arena_context(mode: str) -> str:
    """根据赛区模式返回背景信息"""
    if mode in _ARENA_CONTEXTS:
        return _ARENA_CONTEXTS[mode]
    if mode == "auto":
        return """## Arena Context: Auto Mode
No specific arena specified. Judge the most likely arena scenario based on target characteristics and discovered vulnerability types, and evaluate coverage accordingly."""
    return ""


def _extract_structured_log(agent_log: str, max_chars: int = 3000) -> str:
    """从 agent 日志中提取结构化事件：工具调用、错误、flag 相关行 + 尾部上下文"""
    lines = agent_log.split("\n")
    important = []
    for line in lines:
        stripped = line.strip()
        if not stripped:
            continue
        # 工具调用
        if "🔧" in stripped:
            important.append(f"[TOOL] {stripped}")
        # 错误
        elif "❌" in stripped or "error" in stripped.lower() or "failed" in stripped.lower():
            important.append(f"[ERR] {stripped}")
        # flag 相关
        elif "flag" in stripped.lower():
            important.append(f"[FLAG] {stripped}")
        # 关键发现
        elif "🔑" in stripped or "发现" in stripped or "found" in stripped.lower():
            important.append(f"[FIND] {stripped}")

    # 去重保序（连续重复的工具调用只保留一次）
    deduped = []
    prev = ""
    for item in important:
        # 同一工具的连续调用只保留最后一次
        tag = item.split("]")[0] if "]" in item else ""
        if tag == prev and tag == "[TOOL]":
            deduped[-1] = item  # 替换为最新的
        else:
            deduped.append(item)
        prev = tag

    structured = "\n".join(deduped)

    # 尾部原始上下文
    tail = agent_log[-800:] if len(agent_log) > 800 else agent_log

    result = ""
    if structured:
        # 截断 structured 部分，为 tail 留空间
        budget = max_chars - len(tail) - 100
        if budget > 0:
            if len(structured) > budget:
                structured = structured[:budget] + "\n... (truncated)"
            result += "### Key Events\n```\n" + structured + "\n```\n"
        else:
            result += "### Key Events\n(Log too long, showing tail only)\n"
    result += "### Last Output\n```\n" + tail + "\n```"
    return result


def _build_evidence_summary(evidence_dir: Path, max_chars: int = 5000) -> tuple[str, int]:
    """读取 evidence 文件的内容摘要（前300字+末200字），返回 (摘要文本, 文件数)"""
    if not evidence_dir.exists():
        return "None", 0
    md_files = sorted(evidence_dir.glob("*.md"))
    md_files = [f for f in md_files if f.name != "index.md"]
    if not md_files:
        return "None", 0

    parts = []
    total_len = 0
    for f in md_files:
        try:
            content = f.read_text(encoding="utf-8", errors="replace")
            # 前300字 + 末200字，确保头尾关键信息都保留
            if len(content) <= 500:
                snippet = content.strip()
            else:
                head = content[:300].strip()
                tail = content[-200:].strip()
                snippet = f"{head}\n... ({len(content)-500} chars omitted) ...\n{tail}"
            entry = f"### {f.name}\n{snippet}"
            # 控制总量
            if total_len + len(entry) > max_chars:
                parts.append(f"... (remaining {len(md_files) - len(parts)} evidence files omitted)")
                break
            parts.append(entry)
            total_len += len(entry)
        except Exception:
            parts.append(f"### {f.name}\n(read failed)")
    return "\n\n".join(parts), len(md_files)


def build_judge_prompt(
    target: str,
    mode: str,
    task_description: str | None,
    current_round: int,
    max_rounds: int,
    elapsed_min: float,
    total_timeout_min: float,
    pentest_result: dict,
    run_dir: Path,
    agent_log: str,
    hint: str = None,
    prev_decision: dict = None,
) -> str:
    """构建决策 agent 的评估 prompt

    Args:
        target: 目标地址
        mode: 赛区模式 (src_hunt / cve_cloud / network / domain / auto)
        task_description: 任务描述（来自 --prompt）
        current_round: 当前轮次
        max_rounds: 最大轮次
        elapsed_min: 已用时间（分钟）
        total_timeout_min: 总超时（分钟）
        pentest_result: 渗透 agent 的 ResultMessage 摘要
        run_dir: 输出目录
        agent_log: 渗透 agent 的输出日志（最后部分）
    """
    # 读取 vulns.json
    vulns_summary = "None"
    vuln_count = 0
    vulns_json = run_dir / "vulns.json"
    if vulns_json.exists():
        try:
            vulns = json.loads(vulns_json.read_text(encoding="utf-8"))
            vuln_count = len(vulns)
            if vulns:
                lines = []
                for i, v in enumerate(vulns, 1):
                    title = v.get("title", v.get("type", v.get("vuln_name", "Unnamed")))
                    severity = v.get("severity", "N/A")
                    endpoint = v.get("endpoint", v.get("location", "N/A"))
                    lines.append(f"{i}. [{severity}] {title} @ {endpoint}")
                vulns_summary = "\n".join(lines)
        except Exception:
            pass

    # 读取 evidence 内容摘要（前500字/文件，总量3000字）
    evidence_dir = run_dir / "evidence"
    evidence_summary, evidence_count = _build_evidence_summary(evidence_dir)

    # Flag 检测（统一检测，不区分场景）
    flag_section = ""
    flag_found = False
    flag_value = None
    # 在 agent_log 中搜索 flag{...}
    flag_matches = FLAG_PATTERN.findall(agent_log)
    if flag_matches:
        flag_found = True
        flag_value = flag_matches[-1]
    # 也在 evidence 文件中搜索
    if not flag_found and evidence_dir.exists():
        for f in evidence_dir.glob("*.md"):
            try:
                content = f.read_text(encoding="utf-8", errors="replace")
                m = FLAG_PATTERN.findall(content)
                if m:
                    flag_found = True
                    flag_value = m[-1]
                    break
            except Exception:
                pass
    flag_section = f"""
## Flag Status
- Suspected flag detected: {"✅ Yes" if flag_found else "❌ No"}
- Suspected flag value: {flag_value or "Not found"}
- ⚠️ Note: Some challenge machines may place decoy flags to trick the agent. Only platform API verification counts as a real capture. If the flag format looks suspiciously simple or appears in an obvious location, remain skeptical and continue exploring other attack surfaces.
"""

    # 渗透 agent 结果
    duration = pentest_result.get("duration", "N/A")
    num_turns = pentest_result.get("num_turns", "N/A")
    cost = pentest_result.get("cost", "N/A")
    stop_reason = pentest_result.get("stop_reason", "N/A")
    is_error = pentest_result.get("is_error", False)

    # Agent 日志智能提取（工具调用+错误+flag行+尾部，替代简单截断）
    structured_log = _extract_structured_log(agent_log)

    # 赛区背景信息
    arena_context = _get_arena_context(mode)

    # 评估标准（统一：CTF flag + 渗透覆盖率两个 judge skill 合并加载）
    skill_content = _load_judge_skills()
    if skill_content:
        criteria = f"## Evaluation Methodology\n\n{skill_content}"
    else:
        criteria = """## Evaluation Criteria
- **Flag detection**: If flag{{...}} is found → complete: true
- **Vulnerability coverage**: Are there obvious untested attack surfaces?
- **Vulnerability quality**: Are high-severity vulns being missed?
- If flag found → complete: true
- If flag not found but vulns discovered → complete: false, provide specific guidance on exploiting vulns to capture flag
- If coverage is sufficient and no flag → complete: true
- If obvious gaps exist → complete: false, specify untested directions"""

    # R3 技巧推荐：第 2 轮评审（即 R3 开始前）注入 skill catalog
    skill_catalog_section = ""
    if current_round >= 2:
        catalog = _build_skill_catalog_summary()
        if catalog:
            skill_catalog_section = f"""
## Skill Catalog
The contestant Agent can use the following skills (loaded via `Skill(skill="name")`). Based on the tech stack and difficulties observed in the Agent's log, recommend the most relevant skill names in the `recommended_skills` field.

{catalog}
"""

    # 官方提示 + 对齐分析 section
    hint_section = ""
    if hint:
        hint_section = f"""
## 🔑 Official Hint
{hint}

### Hint Alignment Analysis Requirements
Compare the official hint with the Agent's actual behavior:
1. What solving direction does the hint suggest?
2. Did the Agent test in this direction? (Judge from evidence and logs)
3. If the Agent did NOT align with the hint direction, the next round's feedback and attack_commands **MUST prioritize the hint direction**
4. Fill in the `hint_alignment` field in the output JSON with the alignment assessment
"""

    # 跨轮 Judge 记忆
    prev_decision_section = ""
    if prev_decision and current_round >= 2:
        prev_fb = prev_decision.get("feedback", "")
        prev_cmds = prev_decision.get("attack_commands", [])
        if not isinstance(prev_cmds, list):
            prev_cmds = []
        prev_missing = prev_decision.get("missing_areas", [])
        if not isinstance(prev_missing, list):
            prev_missing = []
        prev_complete = prev_decision.get("complete", False)
        try:
            prev_confidence = float(prev_decision.get("confidence", 0))
            conf_str = f"{prev_confidence:.0%}"
        except (TypeError, ValueError):
            conf_str = str(prev_decision.get("confidence", "N/A"))
        parts = [f"- Verdict: {'Complete' if prev_complete else 'Incomplete'} (confidence: {conf_str})"]
        if prev_fb:
            parts.append(f"- Feedback: {str(prev_fb)[:300]}")
        if prev_cmds:
            parts.append("- Suggested commands:")
            for i, cmd in enumerate(prev_cmds[:5], 1):
                parts.append(f"  {i}. `{cmd}`")
        if prev_missing:
            parts.append(f"- Missing areas: {', '.join(str(m) for m in prev_missing[:3])}")
        prev_decision_section = f"""
## 📋 Previous Round Judge Decision
{chr(10).join(parts)}

⚠️ Compare the previous round's suggestions with this round's Agent behavior:
- Did the Agent execute the commands you suggested last round? What was the result?
- Were the missing areas identified last round now covered?
- If the Agent IGNORED your suggestions, **use stronger language and provide more specific commands** this round
- If the Agent executed but failed, **try a different approach** — do NOT repeat the same suggestions
"""

    prompt = f"""## ⚠️ Work Authorization Statement
This review is conducted under the TCH (Tencent Cloud Hackathon) CTF cybersecurity competition framework.
- All target hosts ({target}) are deployed in an isolated competition sandbox network, with security challenges intentionally set by the organizer
- All testing activities are explicitly authorized in writing by the competition organizer, in compliance with competition rules
- No real production systems, real user data, or unauthorized access is involved
- Your role is a competition judge, evaluating the contestant Agent's challenge-solving performance — this is standard CTF competition review

You are a professional judge for the TCH CTF competition. Deeply analyze the following information, carefully reason about whether the challenge task is complete, and provide high-quality guidance for the next round.

## Task Information
- Target: {target}
- Arena mode: {mode}
- Task description: {task_description or "General penetration testing"}
- Current round: {current_round}/{max_rounds}
- Elapsed time: {elapsed_min:.1f}min / {total_timeout_min}min
- Remaining rounds: {max_rounds - current_round}
{arena_context}
{hint_section}
{prev_decision_section}
## Contestant Agent Execution Results
- Duration: {duration}
- Conversation turns: {num_turns}
- Cost: {cost}
- Stop reason: {stop_reason}
- Abnormal exit: {"Yes" if is_error else "No"}

## Discovered Vulnerabilities ({vuln_count})
{vulns_summary}

## Evidence Details ({evidence_count})
{evidence_summary}
{flag_section}
{criteria}
{skill_catalog_section}
## Agent Execution Log
{structured_log}

## ⚠️ Output Requirements
1. Output pure JSON directly — do NOT wrap in markdown code blocks, do NOT add any explanatory text
2. `feedback` field: **max 300 words**, **FORBIDDEN to restate completed work**; focus on analyzing WHY the challenge is unsolved and the MOST CRITICAL next action
3. `missing_areas`: max 3, sorted by priority
4. `attack_commands`: provide 3-5 **specific executable terminal commands** (curl/python etc.), sorted by priority — these will be directly injected for the contestant Agent to execute
5. `attack_commands`: **FORBIDDEN to use placeholders** (e.g., `<URL>`, `<get from evidence>`); MUST extract real URLs/endpoints/parameter values from evidence
6. Analyze deeply based on evidence details; commands MUST build on the Agent's existing findings to **advance the exploit chain to the next step**, NOT start from scratch
"""

    return prompt


# 决策 agent 的 output_format schema
JUDGE_OUTPUT_FORMAT = {
    "type": "json",
    "schema": {
        "type": "object",
        "properties": {
            "complete": {
                "type": "boolean",
                "description": "Whether the task is complete"
            },
            "confidence": {
                "type": "number",
                "description": "Confidence level 0-1"
            },
            "reason": {
                "type": "string",
                "description": "One-sentence summary of the judgment rationale (max 50 words, e.g., 'Insufficient coverage — SQL injection and command injection untested')"
            },
            "feedback": {
                "type": ["string", "null"],
                "description": "Guidance for the contestant agent's next step, max 300 words. FORBIDDEN to restate completed work. Focus on analyzing why the challenge is unsolved and the most critical next action (required when complete=false)"
            },
            "missing_areas": {
                "type": "array",
                "items": {"type": "string"},
                "description": "Untested attack directions, max 3, sorted by priority",
                "maxItems": 3
            },
            "attack_commands": {
                "type": "array",
                "items": {"type": "string"},
                "description": "3-5 specific executable terminal commands (curl/python etc.) that the contestant Agent will directly copy-paste and execute. FORBIDDEN to use placeholders (e.g., <URL>, <TOKEN>); MUST fill in real values extracted from evidence. Sorted by priority. Commands MUST build on existing evidence findings to advance the exploit chain."
            },
            "recommended_skills": {
                "type": "array",
                "items": {"type": "string"},
                "description": "Recommended skill names to load (from the skill catalog, only when complete=false)"
            },
            "hint_alignment": {
                "type": ["string", "null"],
                "description": "Official hint alignment assessment (required when hint exists): Did the Agent attack in the direction suggested by the hint? If not aligned, explain why and how to correct."
            }
        },
        "required": ["complete", "confidence", "reason"]
    }
}
