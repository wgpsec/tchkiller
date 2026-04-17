"""API Provider 冗余管理 — 多 provider failover 支持"""

import json
import os
import re
import time
from pathlib import Path
from typing import Optional


_PROVIDERS_FILE = Path(__file__).parent / "providers.json"

# 确定性错误 → 立即 failover，不重试（余额/鉴权/配额问题，重试无意义）
_PERMANENT_ERROR_PATTERNS = [
    "insufficient_balance", "insufficient balance",
    "authentication_error", "invalid.*api.*key", "401", "403",
    "billing", "quota", "credit",
]

# 以下模式虽含 403/401 等永久码，但实际是临时性的，应从永久错误中豁免
_PERMANENT_EXEMPTIONS = [
    "channel.*disabled", "has been disabled",  # key_proxy 并发过载临时禁用
]

# 临时性错误 → 同一 provider 先重试，全部失败才 failover
_TRANSIENT_ERROR_PATTERNS = [
    "rate_limit", "rate limit", "429",
    "overloaded", "529",
    "402",  # 中转渠道商可能偶发 402，重试确认后再 failover
    "timeout", "timed out", "超时", "无响应",
    "connect.*reset", "connection.*refused",
    "econnrefused", "econnreset", "epipe", "enetunreach",
    "server.*error", "500", "502", "503", "504",
    "temporarily.*unavailable", "service.*unavailable",
    "check stderr", "exit code 1",
    "channel.*disabled", "has been disabled",  # key_proxy 临时禁用
]

# 合并（兼容旧逻辑：should_failover 匹配任一即认为需要处理）
_FAILOVER_PATTERNS = _PERMANENT_ERROR_PATTERNS + _TRANSIENT_ERROR_PATTERNS


class Provider:
    """单个 API provider 配置"""
    __slots__ = ("name", "base_url", "api_key", "models", "enabled")

    def __init__(self, name: str, base_url: str, api_key: str, models: dict, enabled: bool = True):
        self.name = name
        self.base_url = base_url
        self.api_key = api_key
        self.models = models  # {sonnet: ..., haiku: ..., opus: ..., judge: ...}
        self.enabled = enabled

    def to_env(self) -> dict:
        """生成注入到 claude-agent-sdk 的环境变量"""
        env = {
            "ANTHROPIC_AUTH_TOKEN": self.api_key,
            "ANTHROPIC_BASE_URL": self.base_url,
        }
        if "sonnet" in self.models:
            env["ANTHROPIC_DEFAULT_SONNET_MODEL"] = self.models["sonnet"]
        if "haiku" in self.models:
            env["ANTHROPIC_DEFAULT_HAIKU_MODEL"] = self.models["haiku"]
        if "opus" in self.models:
            env["ANTHROPIC_DEFAULT_OPUS_MODEL"] = self.models["opus"]
        if self.models.get("sonnet"):
            env["ANTHROPIC_MODEL"] = self.models["sonnet"]
            env["ANTHROPIC_REASONING_MODEL"] = self.models["sonnet"]
        return env

    def __repr__(self):
        return f"Provider({self.name}, {self.base_url})"


class ProviderManager:
    """管理多个 API provider，支持自动 failover"""

    def __init__(self, config_path: str | Path | None = None):
        self._providers: list[Provider] = []
        self._current_idx: int = 0
        self._failover_count: int = 0
        self._load(config_path or _PROVIDERS_FILE)

    def _load(self, path: str | Path):
        path = Path(path)
        if not path.exists():
            return
        try:
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
            for p in data.get("providers", []):
                if not p.get("enabled", True):
                    continue
                self._providers.append(Provider(
                    name=p["name"],
                    base_url=p["base_url"],
                    api_key=p["api_key"],
                    models=p.get("models", {}),
                    enabled=True,
                ))
        except Exception as e:
            print(f"  ⚠️ 加载 providers.json 失败: {e}")

    @property
    def available(self) -> bool:
        """是否有可用 provider"""
        return len(self._providers) > 0

    @property
    def count(self) -> int:
        return len(self._providers)

    @property
    def current(self) -> Optional[Provider]:
        if not self._providers:
            return None
        return self._providers[self._current_idx]

    @property
    def failover_count(self) -> int:
        return self._failover_count

    def select(self, name: str) -> bool:
        """手动选择 provider（--provider 参数）"""
        for i, p in enumerate(self._providers):
            if p.name == name:
                self._current_idx = i
                return True
        return False

    def get_env(self) -> dict:
        """获取当前 provider 的环境变量"""
        if not self._providers:
            return {}
        return self.current.to_env()

    def get_judge_model(self) -> str | None:
        """获取当前 provider 配置的 judge 模型名"""
        if not self._providers:
            return None
        return self.current.models.get("judge")

    def failover(self, error_msg: str = "") -> bool:
        """尝试切换到下一个 provider。返回 True 如果切换成功，False 如果已无可用 provider。"""
        if len(self._providers) <= 1:
            return False

        old = self.current
        # 轮转到下一个
        self._current_idx = (self._current_idx + 1) % len(self._providers)
        self._failover_count += 1

        # 初始 provider 已失败，再 failover N-1 次即尝试完全部
        if self._failover_count >= len(self._providers) - 1:
            print(f"  ❌ 所有 provider 已尝试，无可用 API")
            return False

        new = self.current
        print(f"  🔄 API Failover: {old.name} → {new.name} (原因: {error_msg[:80]})")
        return True

    def reset_failover_count(self):
        """每轮开始时重置，允许新一轮重新尝试所有 provider"""
        self._failover_count = 0

    @staticmethod
    def is_permanent_error(error_msg: str) -> bool:
        """判断是否为确定性错误（余额/鉴权），应立即 failover 不重试"""
        error_lower = error_msg.lower()
        # 先检查豁免：channel disabled 虽然 403 但是临时性的
        for pattern in _PERMANENT_EXEMPTIONS:
            if re.search(pattern, error_lower):
                return False
        for pattern in _PERMANENT_ERROR_PATTERNS:
            if re.search(pattern, error_lower):
                return True
        return False

    @staticmethod
    def should_failover(error_msg: str) -> bool:
        """判断错误信息是否应触发 failover（临时性或确定性）"""
        error_lower = error_msg.lower()
        for pattern in _FAILOVER_PATTERNS:
            if re.search(pattern, error_lower):
                return True
        return False

    @staticmethod
    def should_retry(error_msg: str) -> bool:
        """判断是否应在同一 provider 上重试（临时性错误且非确定性错误）"""
        if ProviderManager.is_permanent_error(error_msg):
            return False
        error_lower = error_msg.lower()
        for pattern in _TRANSIENT_ERROR_PATTERNS:
            if re.search(pattern, error_lower):
                return True
        return False

    @staticmethod
    def retry_delay(attempt: int, error_msg: str = "") -> float:
        """指数退避延迟。channel disabled / 402 用更长退避"""
        error_lower = error_msg.lower() if error_msg else ""
        if re.search(r"channel.*disabled|has been disabled", error_lower):
            return min(15 * (2 ** attempt), 60)  # 15s, 30s, 60s
        if "402" in error_lower:
            return 10  # 402 固定等 10s 再确认
        return min(3 * (2 ** attempt), 10)  # 3s, 6s, 10s

    def list_providers(self) -> str:
        """打印 provider 列表"""
        if not self._providers:
            return "无 (使用环境变量/settings.json)"
        lines = []
        for i, p in enumerate(self._providers):
            marker = "→" if i == self._current_idx else " "
            key_preview = p.api_key[:12] + "..." if len(p.api_key) > 12 else p.api_key
            lines.append(f"  {marker} [{i+1}] {p.name} ({p.base_url}) key={key_preview}")
        return "\n".join(lines)
