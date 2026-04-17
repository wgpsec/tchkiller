"""
比赛平台适配器 — 抽象接口 + MockPlatform + TCHPlatform
"""
from __future__ import annotations

import json
import random
import re
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

import requests


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------

@dataclass
class Challenge:
    """一道赛题（对齐官方 API 字段）"""
    code: str               # 赛题唯一标识
    title: str
    difficulty: str         # easy / medium / hard
    description: str = ""
    level: int = 1          # 关卡编号
    total_score: int = 100
    total_got_score: int = 0
    flag_count: int = 1
    flag_got_count: int = 0
    hint_viewed: bool = False
    instance_status: str = "stopped"   # stopped / pending / running
    entrypoint: list[str] = field(default_factory=list)

    # 兼容旧字段
    @property
    def id(self) -> str:
        return self.code

    @property
    def target(self) -> str:
        return self.entrypoint[0] if self.entrypoint else ""

    @property
    def name(self) -> str:
        return self.title

    @property
    def solved(self) -> bool:
        return self.flag_got_count >= self.flag_count


@dataclass
class SubmitResult:
    """Flag 提交结果"""
    correct: bool
    message: str = ""
    flag_count: int = 0
    flag_got_count: int = 0
    level_unlocked: bool = False


@dataclass
class PlatformStatus:
    """平台整体状态"""
    current_level: int = 1
    total_challenges: int = 0
    solved_challenges: int = 0
    challenges: list[Challenge] = field(default_factory=list)


class Platform(ABC):
    """比赛平台抽象接口"""

    @abstractmethod
    def get_challenges(self) -> PlatformStatus:
        """获取赛题列表和当前进度"""
        ...

    @abstractmethod
    def start_challenge(self, code: str) -> list[str]:
        """启动赛题实例，返回 entrypoint 列表"""
        ...

    @abstractmethod
    def stop_challenge(self, code: str) -> bool:
        """停止赛题实例"""
        ...

    @abstractmethod
    def submit_flag(self, code: str, flag: str) -> SubmitResult:
        """提交 flag"""
        ...

    @abstractmethod
    def view_hint(self, code: str) -> str:
        """查看提示（-10% 分数）"""
        ...

    @abstractmethod
    def stop_all(self) -> int:
        """停止所有运行中的实例，返回停止数量"""
        ...

    def reset_range(self) -> bool:
        """重置靶场状态（仅测试用，官方平台无此接口）"""
        return False


# ---------------------------------------------------------------------------
# TCHPlatform — 官方比赛平台 HTTP API 客户端
# ---------------------------------------------------------------------------

class TCHPlatform(Platform):
    """
    TCH 官方比赛平台适配器。
    基于 HTTP API: http://<SERVER_HOST>/api
    认证: Agent-Token header
    限频: 3 次/秒 (所有接口共享)
    """

    def __init__(self, server_host: str, agent_token: str, rate_limit: float = 0.4):
        self._base = f"http://{server_host}/api"
        self._token = agent_token
        self._rate_limit = rate_limit  # 请求间隔秒数 (0.4s = 2.5 req/s < 3 req/s)
        self._last_request_time: float = 0
        self._session = requests.Session()
        self._session.headers.update({"Agent-Token": self._token})
        # 比赛环境不走代理
        self._session.trust_env = False
        # API 调试日志
        self._log_file = Path(__file__).parent.parent / "api_debug.log"
        with open(self._log_file, "a", encoding="utf-8") as f:
            f.write(f"\n=== TCHPlatform session started ===\nServer: {self._base}\nStarted: {time.strftime('%Y-%m-%d %H:%M:%S')}\n\n")

    def _log(self, direction: str, method: str, path: str, status: int = 0,
             payload: dict = None, body: dict = None, error: str = None):
        """记录 API 请求/响应到 debug 日志"""
        ts = time.strftime('%H:%M:%S')
        lines = [f"[{ts}] {direction} {method} {path}"]
        if payload:
            lines.append(f"  REQ: {json.dumps(payload, ensure_ascii=False)[:500]}")
        if status:
            lines.append(f"  HTTP: {status}")
        if body is not None:
            lines.append(f"  RESP: {json.dumps(body, ensure_ascii=False)[:1000]}")
        if error:
            lines.append(f"  ERROR: {error}")
        with open(self._log_file, "a", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n\n")

    def _throttle(self):
        """限频控制"""
        elapsed = time.time() - self._last_request_time
        if elapsed < self._rate_limit:
            time.sleep(self._rate_limit - elapsed)
        self._last_request_time = time.time()

    def _get(self, path: str, _retry: int = 0) -> dict:
        self._throttle()
        try:
            resp = self._session.get(f"{self._base}{path}", timeout=30)
            if resp.status_code == 429:
                if _retry >= 5:
                    raise RuntimeError(f"GET {path}: rate limited after {_retry} retries")
                self._log("⚠️", "GET", path, status=429, error=f"Rate limited, retry {_retry+1}/5...")
                time.sleep(1.5 + _retry)
                return self._get(path, _retry + 1)
            body = resp.json()
            self._log("←", "GET", path, status=resp.status_code, body=body)
            resp.raise_for_status()
            if body.get("code") != 0:
                raise RuntimeError(f"API error: {body.get('message', 'unknown')}")
            return body.get("data") or {}
        except requests.ConnectionError as e:
            if _retry < 2:
                self._log("⚠️", "GET", path, error=f"Connection failed, retry {_retry+1}/2: {e}")
                time.sleep(2)
                return self._get(path, _retry + 1)
            self._log("❌", "GET", path, error=str(e))
            raise
        except requests.RequestException as e:
            self._log("❌", "GET", path, error=str(e))
            raise

    def _post(self, path: str, payload: dict, _retry: int = 0) -> dict:
        self._throttle()
        try:
            resp = self._session.post(
                f"{self._base}{path}", json=payload,
                headers={"Content-Type": "application/json"}, timeout=30,
            )
            if resp.status_code == 429:
                if _retry >= 5:
                    raise RuntimeError(f"POST {path}: rate limited after {_retry} retries")
                self._log("⚠️", "POST", path, status=429, payload=payload, error=f"Rate limited, retry {_retry+1}/5...")
                time.sleep(1.5 + _retry)
                return self._post(path, payload, _retry + 1)
            body = resp.json()
            self._log("←", "POST", path, status=resp.status_code, payload=payload, body=body)
            resp.raise_for_status()
            if body.get("code") != 0:
                raise RuntimeError(f"API error: {body.get('message', 'unknown')}")
            return body.get("data") or {}
        except requests.ConnectionError as e:
            if _retry < 2:
                self._log("⚠️", "POST", path, payload=payload, error=f"Connection failed, retry {_retry+1}/2: {e}")
                time.sleep(2)
                return self._post(path, payload, _retry + 1)
            self._log("❌", "POST", path, payload=payload, error=str(e))
            raise
        except requests.RequestException as e:
            self._log("❌", "POST", path, payload=payload, error=str(e))
            raise

    def get_challenges(self) -> PlatformStatus:
        data = self._get("/challenges")
        challenges = []
        for c in data.get("challenges", []):
            challenges.append(Challenge(
                code=c["code"],
                title=c["title"],
                difficulty=c.get("difficulty", "medium"),
                description=c.get("description", ""),
                level=c.get("level", 1),
                total_score=c.get("total_score", 100),
                total_got_score=c.get("total_got_score", 0),
                flag_count=c.get("flag_count", 1),
                flag_got_count=c.get("flag_got_count", 0),
                hint_viewed=c.get("hint_viewed", False),
                instance_status=c.get("instance_status", "stopped"),
                entrypoint=c.get("entrypoint") or [],
            ))
        return PlatformStatus(
            current_level=data.get("current_level", 1),
            total_challenges=data.get("total_challenges", 0),
            solved_challenges=data.get("solved_challenges", 0),
            challenges=challenges,
        )

    def start_challenge(self, code: str) -> list[str]:
        data = self._post("/start_challenge", {"code": code})
        if isinstance(data, dict) and data.get("already_completed"):
            return []
        if isinstance(data, list):
            return data
        return []

    def stop_challenge(self, code: str) -> bool:
        try:
            self._post("/stop_challenge", {"code": code})
            return True
        except Exception as e:
            print(f"  ⚠️ stop_challenge({code}) 失败: {e}")
            return False

    def submit_flag(self, code: str, flag: str) -> SubmitResult:
        data = self._post("/submit", {"code": code, "flag": flag})
        level_unlocked = "解锁新的关卡" in data.get("message", "")
        return SubmitResult(
            correct=data.get("correct", False),
            message=data.get("message", ""),
            flag_count=data.get("flag_count", 0),
            flag_got_count=data.get("flag_got_count", 0),
            level_unlocked=level_unlocked,
        )

    def view_hint(self, code: str) -> str:
        data = self._post("/hint", {"code": code})
        if isinstance(data, str):
            return data
        return data.get("hint_content", str(data))

    def stop_all(self) -> int:
        """停止所有运行中的实例"""
        status = self.get_challenges()
        count = 0
        for c in status.challenges:
            if c.instance_status == "running":
                if self.stop_challenge(c.code):
                    count += 1
                    print(f"  🛑 已停止: {c.title} ({c.code})")
        return count

    def reset_range(self) -> bool:
        """重置靶场（仅 test_range 支持）"""
        try:
            self._post("/reset", {})
            print("  🔄 靶场已远程重置")
            return True
        except Exception as e:
            print(f"  ⚠️ 靶场重置失败 (可能不支持此接口): {e}")
            return False


# ---------------------------------------------------------------------------
# MockPlatform — 本地测试用
# ---------------------------------------------------------------------------

class MockPlatform(Platform):
    """
    本地模拟平台，模拟官方 API 行为用于离线测试。
    支持关卡解锁、实例启停、flag 提交、hint 查看。
    """

    def __init__(self, challenges_file: Optional[str] = None,
                 targets: Optional[list[str]] = None):
        self._challenges: list[Challenge] = []
        self._current_level = 1
        self._submitted: dict[str, list[str]] = {}  # code -> [accepted flags]
        self._hints: dict[str, str] = {}
        self._accepted_flags: dict[str, list[str]] = {}  # code -> expected flags

        if challenges_file:
            self._load_from_file(Path(challenges_file))
        elif targets:
            self._generate_from_targets(targets)
        else:
            self._generate_defaults()

    def _load_from_file(self, path: Path):
        data = json.loads(path.read_text(encoding="utf-8"))
        self._current_level = data.get("current_level", 1)
        for c in data.get("challenges", []):
            ep = c.get("entrypoint", [])
            if isinstance(ep, str):
                ep = [ep]
            ch = Challenge(
                code=c["code"],
                title=c.get("title", c["code"]),
                difficulty=c.get("difficulty", "easy"),
                description=c.get("description", ""),
                level=c.get("level", 1),
                total_score=c.get("total_score", 100),
                flag_count=c.get("flag_count", 1),
                entrypoint=ep,
            )
            self._challenges.append(ch)
            if "hint" in c:
                self._hints[c["code"]] = c["hint"]
            if "flags" in c:
                self._accepted_flags[c["code"]] = c["flags"]

    def _generate_from_targets(self, targets: list[str]):
        for i, t in enumerate(targets, 1):
            self._challenges.append(Challenge(
                code=f"mock-{i:03d}",
                title=f"Target {i}",
                difficulty="easy",
                level=1,
                total_score=100,
                flag_count=1,
                entrypoint=[t.strip()],
            ))

    def _generate_defaults(self):
        """生成默认测试赛题 (模拟 2 个关卡)"""
        defaults = [
            ("mock-001", "DVWA Login", "easy", 1, "127.0.0.1:8080", 100, 1,
             "尝试弱口令", ["flag{dvwa_login_success}"]),
            ("mock-002", "SQL Injection", "easy", 1, "127.0.0.1:8080", 100, 1,
             "注意 SQL 注入", ["flag{sqli_flag_here}"]),
            ("mock-003", "File Upload", "medium", 1, "127.0.0.1:8080", 150, 1,
             "上传点可绕过", ["flag{upload_bypass}"]),
            ("mock-004", "Privilege Escalation", "medium", 2, "127.0.0.1:9090", 200, 2,
             "SUID 提权", ["flag{privesc_user}", "flag{privesc_root}"]),
            ("mock-005", "Internal Network", "hard", 2, "127.0.0.1:9091", 300, 2,
             "内网横向移动", ["flag{lateral_pivot}", "flag{domain_admin}"]),
        ]
        for code, title, diff, level, ep, score, nflags, hint, flags in defaults:
            self._challenges.append(Challenge(
                code=code, title=title, difficulty=diff, level=level,
                total_score=score, flag_count=nflags, entrypoint=[ep],
            ))
            self._hints[code] = hint
            self._accepted_flags[code] = flags

    def get_challenges(self) -> PlatformStatus:
        visible = [c for c in self._challenges if c.level <= self._current_level]
        solved = sum(1 for c in visible if c.solved)
        return PlatformStatus(
            current_level=self._current_level,
            total_challenges=len(visible),
            solved_challenges=solved,
            challenges=visible,
        )

    def start_challenge(self, code: str) -> list[str]:
        ch = self._find(code)
        if not ch:
            raise ValueError(f"赛题不存在: {code}")
        if ch.level > self._current_level:
            raise RuntimeError(f"关卡 {ch.level} 尚未解锁 (当前: {self._current_level})")
        if ch.solved:
            return []

        running = sum(1 for c in self._challenges if c.instance_status == "running")
        if running >= 3:
            raise RuntimeError("同时运行实例数已达上限 (3)")

        ch.instance_status = "running"
        print(f"  🟢 [Mock] 启动: {ch.title} → {ch.entrypoint}")
        return list(ch.entrypoint)

    def stop_challenge(self, code: str) -> bool:
        ch = self._find(code)
        if ch:
            ch.instance_status = "stopped"
            print(f"  🔴 [Mock] 停止: {ch.title}")
            return True
        return False

    def submit_flag(self, code: str, flag: str) -> SubmitResult:
        ch = self._find(code)
        if not ch:
            return SubmitResult(correct=False, message="赛题不存在")

        # 检查 flag 格式
        if not re.match(r'flag\{.+\}', flag, re.IGNORECASE):
            return SubmitResult(correct=False, message="Flag 格式错误",
                                flag_count=ch.flag_count, flag_got_count=ch.flag_got_count)

        # 检查是否已提交
        if code not in self._submitted:
            self._submitted[code] = []
        if flag in self._submitted[code]:
            return SubmitResult(correct=False, message="重复提交",
                                flag_count=ch.flag_count, flag_got_count=ch.flag_got_count)

        # Mock: 接受预设 flags 或任何 flag{} 格式
        expected = self._accepted_flags.get(code, [])
        correct = flag in expected if expected else True

        if correct:
            self._submitted[code].append(flag)
            ch.flag_got_count += 1
            per_flag = ch.total_score // ch.flag_count
            ch.total_got_score += per_flag
            msg = f"恭喜！答案正确（{ch.flag_got_count}/{ch.flag_count}），获得{per_flag}分"

            # 检查关卡解锁
            level_unlocked = False
            if self._check_level_unlock():
                msg += "【您已成功解锁新的关卡】"
                level_unlocked = True

            print(f"  ✅ [Mock] Flag accepted: {flag} ({code}) {msg}")
            return SubmitResult(
                correct=True, message=msg,
                flag_count=ch.flag_count, flag_got_count=ch.flag_got_count,
                level_unlocked=level_unlocked,
            )
        else:
            return SubmitResult(
                correct=False, message="答案错误，请继续尝试",
                flag_count=ch.flag_count, flag_got_count=ch.flag_got_count,
            )

    def view_hint(self, code: str) -> str:
        ch = self._find(code)
        if ch:
            ch.hint_viewed = True
            hint = self._hints.get(code, "暂无提示")
            print(f"  💡 [Mock] Hint viewed: {ch.title} → {hint}")
            return hint
        return "赛题不存在"

    def stop_all(self) -> int:
        count = 0
        for c in self._challenges:
            if c.instance_status == "running":
                c.instance_status = "stopped"
                count += 1
                print(f"  🛑 [Mock] 已停止: {c.title}")
        return count

    def _find(self, code: str) -> Optional[Challenge]:
        return next((c for c in self._challenges if c.code == code), None)

    def _check_level_unlock(self) -> bool:
        """当前关卡的 easy 题全解 → 解锁下一关"""
        current = [c for c in self._challenges if c.level == self._current_level]
        easy = [c for c in current if c.difficulty == "easy"]
        if easy and all(c.solved for c in easy):
            self._current_level += 1
            print(f"  🔓 [Mock] 关卡 {self._current_level} 已解锁!")
            return True
        return False
