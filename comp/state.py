"""
持久化状态管理 — 支持中断恢复
"""
from __future__ import annotations

import json
import time
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Optional


@dataclass
class AttemptRecord:
    """一次针对某赛题的攻击记录"""
    timestamp: str
    duration_s: float
    flags_found: list[str] = field(default_factory=list)
    flags_submitted: list[str] = field(default_factory=list)
    vulns: int = 0
    cost_usd: float = 0.0
    run_dir: str = ""
    mode: str = ""
    success: bool = False
    error: str = ""


@dataclass
class ChallengeState:
    """单道赛题的状态"""
    code: str               # 赛题唯一标识
    level: int = 1          # 关卡编号
    difficulty: str = "easy"
    target: str = ""
    name: str = ""
    description: str = ""
    total_score: int = 100
    flag_count: int = 1
    flag_got_count: int = 0
    hint_viewed: bool = False
    hint_content: str = ""
    attempts: list[AttemptRecord] = field(default_factory=list)
    all_flags_found: list[str] = field(default_factory=list)
    flags_submitted: list[str] = field(default_factory=list)
    solved: bool = False
    skip: bool = False

    # 兼容旧字段
    @property
    def id(self) -> str:
        return self.code

    @property
    def attempt_count(self) -> int:
        return len(self.attempts)

    @property
    def total_time_s(self) -> float:
        return sum(a.duration_s for a in self.attempts)

    @property
    def total_cost_usd(self) -> float:
        return sum(a.cost_usd for a in self.attempts)


@dataclass
class CompetitionState:
    """全局比赛状态"""
    session_id: str = ""
    start_time: str = ""
    current_level: int = 1
    daily_windows_used: int = 0
    challenges: dict[str, ChallengeState] = field(default_factory=dict)
    total_cost_usd: float = 0.0
    total_flags: int = 0
    total_challenges_solved: int = 0
    total_score: int = 0
    log: list[str] = field(default_factory=list)

    def add_log(self, msg: str):
        ts = time.strftime("%H:%M:%S")
        entry = f"[{ts}] {msg}"
        self.log.append(entry)
        if len(self.log) > 500:
            self.log = self.log[-500:]


class StateManager:
    """状态持久化管理器"""

    def __init__(self, state_file: Path):
        self._file = state_file
        self.state = CompetitionState()
        if state_file.exists():
            self._load()

    def _load(self):
        try:
            data = json.loads(self._file.read_text(encoding="utf-8"))
            self.state.session_id = data.get("session_id", "")
            self.state.start_time = data.get("start_time", "")
            self.state.current_level = data.get("current_level", data.get("current_zone", 1))
            self.state.daily_windows_used = data.get("daily_windows_used", 0)
            self.state.total_cost_usd = data.get("total_cost_usd", 0.0)
            self.state.total_flags = data.get("total_flags", 0)
            self.state.total_challenges_solved = data.get("total_challenges_solved", 0)
            self.state.total_score = data.get("total_score", 0)
            self.state.log = data.get("log", [])

            for cid, cdata in data.get("challenges", {}).items():
                attempts = []
                for a in cdata.get("attempts", []):
                    attempts.append(AttemptRecord(**a))
                cs = ChallengeState(
                    code=cid,
                    level=cdata.get("level", cdata.get("zone", 1)),
                    difficulty=cdata.get("difficulty", "easy"),
                    target=cdata.get("target", ""),
                    name=cdata.get("name", ""),
                    description=cdata.get("description", ""),
                    total_score=cdata.get("total_score", 100),
                    flag_count=cdata.get("flag_count", 1),
                    flag_got_count=cdata.get("flag_got_count", 0),
                    hint_viewed=cdata.get("hint_viewed", False),
                    hint_content=cdata.get("hint_content", ""),
                    attempts=attempts,
                    all_flags_found=cdata.get("all_flags_found", []),
                    flags_submitted=cdata.get("flags_submitted", []),
                    solved=cdata.get("solved", False),
                    skip=cdata.get("skip", False),
                )
                self.state.challenges[cid] = cs
        except Exception as e:
            print(f"  ⚠️ 加载状态文件失败: {e}，使用空状态")
            self.state = CompetitionState()

    def save(self):
        """持久化到 JSON"""
        data = {
            "session_id": self.state.session_id,
            "start_time": self.state.start_time,
            "current_level": self.state.current_level,
            "daily_windows_used": self.state.daily_windows_used,
            "total_cost_usd": self.state.total_cost_usd,
            "total_flags": self.state.total_flags,
            "total_challenges_solved": self.state.total_challenges_solved,
            "total_score": self.state.total_score,
            "log": self.state.log,
            "challenges": {},
        }
        for cid, cs in self.state.challenges.items():
            data["challenges"][cid] = {
                "code": cs.code,
                "level": cs.level,
                "difficulty": cs.difficulty,
                "target": cs.target,
                "name": cs.name,
                "description": cs.description,
                "total_score": cs.total_score,
                "flag_count": cs.flag_count,
                "flag_got_count": cs.flag_got_count,
                "hint_viewed": cs.hint_viewed,
                "hint_content": cs.hint_content,
                "attempts": [asdict(a) for a in cs.attempts],
                "all_flags_found": cs.all_flags_found,
                "flags_submitted": cs.flags_submitted,
                "solved": cs.solved,
                "skip": cs.skip,
            }
        self._file.parent.mkdir(parents=True, exist_ok=True)
        self._file.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")

    def sync_from_platform(self, challenges: list) -> None:
        """从平台 API 同步赛题状态（检测靶场重置并清理过期数据）"""
        for c in challenges:
            cs = self.get_or_create_challenge(c.code, c.level, c.difficulty, c.title)
            cs.target = c.target or cs.target
            cs.description = c.description
            cs.total_score = c.total_score
            cs.flag_count = c.flag_count

            # 检测靶场重置: 平台 flag_got_count 比本地少 → 目标已重置
            if cs.flag_got_count > 0 and c.flag_got_count < cs.flag_got_count:
                print(f"  🔄 检测到靶场重置: {c.title} "
                      f"(本地 {cs.flag_got_count} flags → 平台 {c.flag_got_count})")
                # 保留 intel (hints, evidence) 但清除尝试计数
                cs.attempts.clear()
                cs.flags_submitted.clear()
                cs.all_flags_found.clear()
                cs.solved = False

            cs.flag_got_count = c.flag_got_count
            cs.hint_viewed = c.hint_viewed
            if c.solved:
                cs.solved = True
        self.save()

    def get_or_create_challenge(self, code: str, level: int = 1,
                                difficulty: str = "easy", name: str = "") -> ChallengeState:
        if code not in self.state.challenges:
            self.state.challenges[code] = ChallengeState(
                code=code, level=level, difficulty=difficulty, name=name,
            )
        return self.state.challenges[code]

    def record_attempt(self, code: str, attempt: AttemptRecord):
        cs = self.state.challenges.get(code)
        if not cs:
            return
        cs.attempts.append(attempt)
        for f in attempt.flags_found:
            if f not in cs.all_flags_found:
                cs.all_flags_found.append(f)
        self.state.total_cost_usd += attempt.cost_usd
        self.save()

    def record_flag_submitted(self, code: str, flag: str, accepted: bool):
        cs = self.state.challenges.get(code)
        if not cs:
            return
        if accepted and flag not in cs.flags_submitted:
            cs.flags_submitted.append(flag)
            self.state.total_flags += 1
        self.save()

    def mark_solved(self, code: str, score: int = 0):
        cs = self.state.challenges.get(code)
        if cs and not cs.solved:
            cs.solved = True
            self.state.total_challenges_solved += 1
            if score:
                self.state.total_score += score
            self.save()
