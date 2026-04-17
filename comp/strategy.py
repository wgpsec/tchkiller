"""
目标优先级、时间分配、Hint 策略
基于 level + difficulty 体系（对齐官方 API）

策略要点:
  - 广度优先: 未尝试的题目永远优于重试
  - 冷却机制: 同一题重试需等待冷却，避免 worker 被困
  - 陷阱检测: 多次找到 flag 但全部被拒 → 疑似假 flag 陷阱，降低优先级
  - 部分进度: 已拿到部分 flag 的题目重试时优先
"""
from __future__ import annotations

import time
from datetime import datetime
from pathlib import Path

from .platform import Challenge
from .state import CompetitionState, ChallengeState


# 难度 → 配置 (重试时间缩短，用更短时间快速探测新方向)
DIFFICULTY_CONFIG = {
    "easy":   {"timeout_min": 35, "retry_timeout_min": 20, "max_attempts": 4, "hint_after": 0},
    "medium": {"timeout_min": 40, "retry_timeout_min": 25, "max_attempts": 4, "hint_after": 0},
    "hard":   {"timeout_min": 55, "retry_timeout_min": 35, "max_attempts": 3, "hint_after": 0},
}

# L3 题目单独降低重试上限，避免时间浪费
L3_MAX_ATTEMPTS = 2

# 难度排序权重 (越小越优先)
DIFFICULTY_ORDER = {"easy": 0, "medium": 1, "hard": 2}

# 重试冷却 (分钟): 同一题失败后至少等这么久才重试，让 worker 先做其他题
RETRY_COOLDOWN_MIN = 10

# 有详细情报的题目 — 排序时给予额外优先级(值越小越优先)
# 在比赛前添加已知情报的题目标题到此集合
INTEL_BACKED_TITLES: set[str] = set()

# 最高优先级题目 — 情报最完整、得分性价比最高，排在所有题目之前
TOP_PRIORITY_TITLES: set[str] = set()


def infer_attack_prompt(challenge: Challenge) -> str:
    """从 title + description 推断攻击方向，生成额外 prompt"""
    text = f"{challenge.title} {challenge.description}".lower()
    title = challenge.title.strip()
    hints = []

    # === 题目专属情报 ===
    # 在比赛中可在此处按 title 添加已知攻击链情报，格式:
    #   if title == "某题目名":
    #       hints.append("已知情报: ...")
    # 注意: 外部入口IP和Docker内网IP均由平台动态分配，不要硬编码任何IP

    # Web 类
    if any(k in text for k in ["登录", "后台", "管理", "admin", "login", "portal"]):
        hints.append("可能存在弱口令或后台漏洞，发现登录页后优先 read_skill(default-cred-sweep) 获取完整凭据字典再逐一测试")
    if any(k in text for k in ["注入", "sql", "inject", "数据库"]):
        hints.append("优先尝试 SQL 注入")
    if any(k in text for k in ["上传", "upload", "文件"]):
        hints.append("关注文件上传绕过")
    if any(k in text for k in ["xss", "跨站", "script"]):
        hints.append("存在 XSS 可能")
    if any(k in text for k in ["反序列", "deserial", "rce", "命令", "exec"]):
        hints.append("可能存在 RCE/反序列化漏洞")

    # 域/内网
    if any(k in text for k in ["域", "domain", "ad ", "kerberos", "ldap"]):
        hints.append("域渗透场景，注意 Kerberos/LDAP 攻击")
    if any(k in text for k in ["内网", "横向", "lateral", "pivot", "网络"]):
        hints.append("内网横向移动场景")

    # 提权
    if any(k in text for k in ["提权", "privilege", "escalat", "root", "suid"]):
        hints.append("关注提权路径")

    # CVE/中间件
    if any(k in text for k in ["cve", "漏洞编号", "已知漏洞"]):
        hints.append("可能是已知 CVE，优先识别版本")
    if any(k in text for k in ["tomcat", "weblogic", "jboss", "struts", "spring"]):
        hints.append("中间件漏洞场景")

    # 云/容器
    if any(k in text for k in ["docker", "容器", "k8s", "kubernetes", "云"]):
        hints.append("云/容器安全场景")

    if hints:
        return "攻击提示: " + "; ".join(hints)
    return ""


class Strategy:
    """目标选择和时间分配（基于 level + difficulty）"""

    def __init__(self, state: CompetitionState):
        self.state = state

    def pick_next_batch(self, challenges: list[Challenge], max_workers: int = 3,
                        exclude_codes: set[str] | None = None) -> list[Challenge]:
        """
        选择下一批要攻击的目标（最多 max_workers 个并行）。
        优先级 (广度优先):
          1. 新解锁赛区的题目优先 (高 level 优先)
          2. 未尝试 >> 重试 (绝对优先做新题)
          3. 重试中: 有部分 flag 进度的优先
          4. 重试中: 疑似假 flag 陷阱的靠后
          5. easy → medium → hard
        exclude_codes: 跳过这些 code（如正在执行中的赛题）
        """
        candidates = self._get_candidates(challenges, exclude_codes)
        if not candidates:
            return []

        # (challenge, attempt_count, flag_got_count, is_trap, exceeded_max)
        candidates.sort(key=lambda x: (
            x[4],                                          # exceeded_max last (False=0 < True=1)
            0 if x[0].title.strip() in TOP_PRIORITY_TITLES else 1,  # 最高优先级题目
            # L3 降级: L3 题排在 L1/L2 未尝试题之后 (L3=3→优先级高=排后面)
            1 if x[0].level >= 3 and x[1] > 0 else 0,     # L3 重试排最后
            0 if x[1] == 0 else (2 if x[3] else 1),       # 未尝试(0) > 正常重试(1) > 陷阱(2)
            # "差一步"的题目优先: 有 vulns 或 partial flags 的重试优先
            0 if x[0].title.strip() in INTEL_BACKED_TITLES else 1,  # 有情报的题目优先
            -(x[2]) if x[1] > 0 else 0,                   # 重试时: 有 flag 进度的优先
            # L1/L2 优先于 L3 (L1=1, L2=2, L3=3)
            {4: 0, 3: 1}.get(x[0].level, x[0].level + 1),     # L4 最高优, L3 其次, L1/L2 原序
            DIFFICULTY_ORDER.get(x[0].difficulty, 1),      # easy > medium > hard
            x[1],                                          # attempt_count 少的优先
        ))

        return [c for c, *_ in candidates[:max_workers]]

    def _get_candidates(self, challenges: list[Challenge],
                        exclude_codes: set[str] | None = None
                        ) -> list[tuple[Challenge, int, int, bool, bool]]:
        """
        筛选可攻击的赛题。
        返回 (challenge, attempt_count, flag_got_count, is_trap, exceeded_max) 列表。
        """
        candidates = []
        now = time.time()

        for c in challenges:
            if c.solved:
                continue
            if exclude_codes and c.code in exclude_codes:
                continue
            cs = self.state.challenges.get(c.code)
            if cs and cs.skip:
                continue

            attempt_count = cs.attempt_count if cs else 0
            cfg = DIFFICULTY_CONFIG.get(c.difficulty, DIFFICULTY_CONFIG["medium"])

            # 超过 max_attempts 不再硬性跳过，而是标记为低优先级（在排序中体现）
            # L3 题目使用更低的重试上限
            effective_max = L3_MAX_ATTEMPTS if c.level >= 3 else cfg["max_attempts"]
            exceeded_max = attempt_count >= effective_max

            # 冷却检查: 重试需等待冷却时间
            if attempt_count > 0 and cs and cs.attempts:
                try:
                    last_ts = cs.attempts[-1].timestamp
                    last_time = datetime.fromisoformat(last_ts).timestamp()
                    if now - last_time < RETRY_COOLDOWN_MIN * 60:
                        continue  # 冷却中，暂时跳过
                except (ValueError, OSError):
                    pass

            # 陷阱检测: 多次找到 flag 但全部被平台拒绝
            is_trap = self._is_likely_trap(cs) if cs else False

            candidates.append((c, attempt_count, c.flag_got_count, is_trap, exceeded_max))
        return candidates

    @staticmethod
    def _is_likely_trap(cs: ChallengeState) -> bool:
        """检测疑似假 flag 陷阱: 多次尝试且找到 flag 但全部被拒"""
        if cs.attempt_count < 2:
            return False
        found = len(cs.all_flags_found)
        accepted = len(cs.flags_submitted)
        # 找到 ≥2 个 flag 但 0 个被接受 → 高度疑似假 flag
        return found >= 2 and accepted == 0

    def allocate_time(self, challenge: Challenge) -> int:
        """返回本次攻击的超时时间 (分钟)"""
        cs = self.state.challenges.get(challenge.code)
        cfg = DIFFICULTY_CONFIG.get(challenge.difficulty, DIFFICULTY_CONFIG["medium"])
        if cs and cs.attempt_count > 0:
            return cfg["retry_timeout_min"]
        return cfg["timeout_min"]

    def should_use_hint(self, challenge: Challenge) -> bool:
        """是否应该请求 hint"""
        cs = self.state.challenges.get(challenge.code)
        if not cs:
            return False
        if cs.hint_viewed:
            return False  # 已经看过
        # If platform already marked hint_viewed (score deducted), fetch immediately
        if challenge.hint_viewed:
            return True
        # Level 2 (CVE/Cloud): delay hint to 2nd attempt (save 10% score)
        if challenge.level == 2:
            return cs.attempt_count >= 1
        # All other levels: fetch hint immediately
        cfg = DIFFICULTY_CONFIG.get(challenge.difficulty, DIFFICULTY_CONFIG["medium"])
        return cs.attempt_count >= cfg["hint_after"]

    def get_extra_prompt(self, challenge: Challenge) -> str:
        """基于历史尝试 + hint + 推断生成附加提示词"""
        parts = []

        # 攻击方向推断
        inferred = infer_attack_prompt(challenge)
        if inferred:
            parts.append(inferred)

        cs = self.state.challenges.get(challenge.code)
        if not cs:
            return " ".join(parts)

        # Hint 内容 — 不再混入 extra_prompt，由 runner 通过 --hint 独立传递

        if cs.attempt_count == 0:
            return " ".join(parts)

        # 历史信息
        parts.append(f"这是第 {cs.attempt_count + 1} 次尝试。")

        total_vulns = sum(a.vulns for a in cs.attempts)
        if total_vulns:
            parts.append(f"之前共发现 {total_vulns} 个漏洞。")

        found = cs.all_flags_found
        submitted = cs.flags_submitted
        if found:
            parts.append(f"已发现的 flag: {', '.join(found)}")
            not_sub = [f for f in found if f not in submitted]
            if not_sub:
                parts.append(f"其中 {', '.join(not_sub)} 尚未成功提交。")

        errors = [a.error for a in cs.attempts if a.error]
        if errors:
            parts.append(f"之前的错误: {'; '.join(errors[-2:])}")

        # 从上次尝试的 evidence 目录提取攻击证据摘要
        evidence_summary = self._collect_evidence_summary(cs)
        if evidence_summary:
            parts.append(evidence_summary)

        parts.append("请尝试不同的攻击方向和方法。")
        return " ".join(parts)

    @staticmethod
    def _collect_evidence_summary(cs: ChallengeState, max_chars: int = 1500) -> str:
        """从最近一次尝试的 evidence 目录提取结构化攻击摘要，供重试时参考。
        按类型分组（凭据、内网主机、Flag 路径、关键发现），信息密度更高。
        """
        # 倒序找最近一次有 run_dir 的尝试
        run_dir = None
        for attempt in reversed(cs.attempts):
            if attempt.run_dir:
                run_dir = Path(attempt.run_dir)
                break
        if not run_dir:
            return ""

        evidence_dir = run_dir / "evidence"
        if not evidence_dir.exists():
            return ""

        # 按类型分类收集
        creds = []       # 凭据
        hosts = []       # 内网主机/网络发现
        flags = []       # Flag 相关
        exploits = []    # 漏洞利用/关键发现

        for f in sorted(evidence_dir.glob("*.md")):
            if f.name == "index.md":
                continue
            try:
                text = f.read_text(encoding="utf-8", errors="ignore").strip()
            except OSError:
                continue
            if not text:
                continue

            stem_lower = f.stem.lower()
            # 提取标题行 (第一个 # 开头的行) + 跳过标题的正文摘要
            title = f.stem
            brief_start = 0
            for line in text.split("\n"):
                if line.startswith("# "):
                    title = line[2:].strip()
                    brief_start = len(line) + 1
                    break
            brief = text[brief_start:brief_start + 150].replace("\n", " ").strip()

            # 分类: 顺序很重要，先精确匹配再模糊匹配
            if any(kw in stem_lower for kw in ["flag", "auto_flag"]):
                flags.append(f"  - {title}")
            elif any(kw in stem_lower for kw in ["cred", "password", "secret"]):
                creds.append(f"  - {title}: {brief}")
            elif any(kw in stem_lower for kw in ["network", "internal", "host", "pivot", "tunnel", "scan", "subnet", "docker"]):
                hosts.append(f"  - {title}: {brief}")
            else:
                exploits.append(f"  - {title}")

        if not any([creds, hosts, flags, exploits]):
            return ""

        # 组装结构化摘要
        sections = []
        sections.append("Previous round attack summary (target may have reset — verify before reuse):")
        if flags:
            sections.append("📌 Flags found:")
            sections.extend(flags[:5])
        if creds:
            sections.append("🔑 Credentials/secrets:")
            sections.extend(creds[:5])
        if hosts:
            sections.append("🌐 Network/internal hosts:")
            sections.extend(hosts[:5])
        if exploits:
            sections.append(f"⚔️ Key findings ({len(exploits)} total):")
            sections.extend(exploits[:8])

        result = "\n".join(sections)
        if len(result) > max_chars:
            result = result[:max_chars] + "\n...(truncated)"
        return result

    def should_continue(self, challenges: list[Challenge]) -> bool:
        """是否还应该继续比赛 (忽略冷却，只看是否还有未解决的题目)"""
        for c in challenges:
            if c.solved:
                continue
            cs = self.state.challenges.get(c.code)
            if cs and cs.skip:
                continue
            return True  # 有未解决的题就继续
        return False

    def summary(self, challenges: list[Challenge]) -> str:
        """生成当前状态摘要"""
        lines = ["📊 Competition Status:"]
        total = len(challenges)
        solved = sum(1 for c in challenges if c.solved)
        in_progress = sum(1 for c in challenges
                          if self.state.challenges.get(c.code)
                          and self.state.challenges[c.code].attempt_count > 0
                          and not c.solved)
        total_score = sum(c.total_got_score for c in challenges)
        max_score = sum(c.total_score for c in challenges)

        lines.append(f"  赛题: {total} 道 (已解: {solved}, 进行中: {in_progress}, 未尝试: {total - solved - in_progress})")
        lines.append(f"  得分: {total_score}/{max_score}")
        lines.append(f"  Flag: {self.state.total_flags} 个")
        lines.append(f"  关卡: {self.state.current_level}")
        lines.append(f"  花费: ${self.state.total_cost_usd:.2f}")

        # 按关卡分组
        levels = sorted(set(c.level for c in challenges))
        for lv in levels:
            lv_chs = [c for c in challenges if c.level == lv]
            lv_solved = sum(1 for c in lv_chs if c.solved)
            lv_score = sum(c.total_got_score for c in lv_chs)
            lv_max = sum(c.total_score for c in lv_chs)
            lines.append(f"  Level {lv}: {lv_solved}/{len(lv_chs)} solved, {lv_score}/{lv_max} pts")

        return "\n".join(lines)
