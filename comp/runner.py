"""
单目标执行器 — 调用 tchkiller main.py 子进程 + 实时 flag 监控
支持平台实例启停生命周期管理
"""
from __future__ import annotations

import asyncio
import json
import os
import re
import signal
import time
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Optional

from .platform import Platform, Challenge
from .state import AttemptRecord, StateManager

# flag 正则 (大小写不敏感)
FLAG_RE = re.compile(r'flag\{[a-zA-Z0-9_\-]+\}', re.IGNORECASE)

ROOT = Path(__file__).resolve().parent.parent  # tchkiller 根目录


@dataclass
class RunResult:
    """单次 tchkiller 执行结果"""
    challenge_code: str
    flags_found: list[str] = field(default_factory=list)
    flags_submitted: list[str] = field(default_factory=list)
    vulns: int = 0
    duration_s: float = 0.0
    cost_usd: float = 0.0
    run_dir: str = ""
    success: bool = False
    error: str = ""
    timed_out: bool = False


@dataclass
class _ExecContext:
    """每次 execute() 调用的独立上下文，避免并发竞态"""
    solved_event: asyncio.Event = field(default_factory=asyncio.Event)
    current_run_dir: Optional[str] = None
    stdout_flags: set = field(default_factory=set)  # stdout 中捕获的 flag
    label: str = ""  # 日志前缀, e.g. "[W0:Login Portal]"


class TargetRunner:
    """
    执行 tchkiller 攻击单个目标。
    完整生命周期: start_challenge → 攻击 → submit_flag → stop_challenge
    """

    def __init__(self, platform: Platform, state_mgr: StateManager,
                 extra_args: Optional[list[str]] = None,
                 providers_config: Optional[str] = None,
                 timeline_fn=None,
                 cross_submit_fn=None):
        self.platform = platform
        self.state_mgr = state_mgr
        self._extra_args = extra_args or []
        self._providers_config = providers_config
        self._timeline_fn = timeline_fn or (lambda entry: None)
        self._cross_submit_fn = cross_submit_fn  # 跨赛题提交回调

    async def execute(self, challenge: Challenge, timeout_min: int,
                      extra_prompt: str = "",
                      fetch_hint: bool = False,
                      worker_id: int = 0) -> RunResult:
        """启动实例 → 攻击目标 → 提交 flag → 停止实例"""
        result = RunResult(challenge_code=challenge.code)
        entrypoint = []
        # 每次调用独立的上下文，避免并发 worker 间竞态
        short_title = challenge.title[:12]
        ctx = _ExecContext(label=f"[W{worker_id}:{short_title}]")

        try:
            # 1. 启动实例
            if challenge.instance_status != "running":
                print(f"  🟢 {ctx.label} 启动实例: {challenge.title} ({challenge.code})")
                entrypoint = self.platform.start_challenge(challenge.code)
                if not entrypoint:
                    if challenge.solved:
                        result.success = True
                        return result
                    result.error = "实例启动失败: 无 entrypoint"
                    return result
                # 等待实例就绪
                await asyncio.sleep(3)
            else:
                entrypoint = challenge.entrypoint

            if not entrypoint:
                result.error = "无可用 entrypoint"
                return result

            target = entrypoint[0]
            print(f"  🎯 {ctx.label} 目标: {target}")

            # 1.5 实例启动后获取 hint（API 要求先启动实例）
            if fetch_hint:
                cs = self.state_mgr.state.challenges.get(challenge.code)
                if cs and not cs.hint_content:
                    try:
                        hint = self.platform.view_hint(challenge.code)
                        cs.hint_content = hint
                        cs.hint_viewed = True
                        self.state_mgr.save()
                        self._timeline_fn({
                            "event": "hint_fetch",
                            "code": challenge.code,
                            "title": challenge.title,
                            "hint_preview": hint[:100] if hint else "",
                        })
                        print(f"  💡 {ctx.label} 获取提示: {hint}")
                    except Exception as e:
                        print(f"  ⚠️ {ctx.label} 获取提示失败: {e}")

            # 提取 hint（从 state 中获取，独立传递给 main.py）
            _cs = self.state_mgr.state.challenges.get(challenge.code)
            hint_text = (_cs.hint_content or "") if _cs else ""

            # 入口引导 + 题目上下文
            ep_hint = f"已知入口为 {target}，优先从此端口开始攻击。"
            ctx_parts = [ep_hint]
            if challenge.title:
                ctx_parts.append(f"题目名称: {challenge.title}")
            if challenge.description:
                ctx_parts.append(f"题目描述: {challenge.description}")
            if challenge.flag_count > 1:
                got = challenge.flag_got_count
                remaining = challenge.flag_count - got
                if got > 0 and remaining > 0:
                    ctx_parts.append(
                        f"本题共有 {challenge.flag_count} 个 flag，已获取 {got} 个，"
                        f"还需找到剩余 {remaining} 个 flag。"
                        f"请专注寻找新的 flag 和未探索的攻击面。"
                    )
                else:
                    ctx_parts.append(f"本题共有 {challenge.flag_count} 个 flag，需要全部找到。")
            if extra_prompt:
                ctx_parts.append(extra_prompt)
            full_prompt = " ".join(ctx_parts)

            # 2. 执行 tchkiller 攻击
            result = await self._run_tchkiller(
                challenge, target, timeout_min, full_prompt, ctx,
                hint=hint_text
            )

            # 3. 最终 flag 扫描 + 提交
            self._final_flag_scan(result, ctx)
            await self._submit_all_flags(challenge, result, ctx)

        except Exception as e:
            result.error = str(e)
            print(f"  ❌ {ctx.label} 执行错误: {e}")

        finally:
            # 4. 停止实例 (释放槽位)
            try:
                self.platform.stop_challenge(challenge.code)
                print(f"  🔴 {ctx.label} 已停止实例")
            except Exception as e:
                print(f"  ⚠️ {ctx.label} 停止实例失败: {e}")

        # 5. 记录本次尝试
        attempt = AttemptRecord(
            timestamp=datetime.now().isoformat(),
            duration_s=result.duration_s,
            flags_found=list(result.flags_found),
            flags_submitted=list(result.flags_submitted),
            vulns=result.vulns,
            cost_usd=result.cost_usd,
            run_dir=result.run_dir,
            mode="auto",
            success=result.success,
            error=result.error,
        )
        self.state_mgr.record_attempt(challenge.code, attempt)

        return result

    async def _run_tchkiller(self, challenge: Challenge, target: str,
                             timeout_min: int, extra_prompt: str,
                             ctx: _ExecContext,
                             hint: str = "") -> RunResult:
        """调用 tchkiller 子进程"""
        result = RunResult(challenge_code=challenge.code)

        # 构建命令
        use_team = "--no-team" not in self._extra_args
        use_orch = "--no-orchestrator" not in self._extra_args
        filtered_extra = [a for a in self._extra_args
                          if a not in ("--no-team", "--no-orchestrator", "--mode")]

        # Level → Mode mapping
        _level_mode = {1: "src_hunt", 2: "cve_cloud", 3: "network", 4: "domain"}
        mode = _level_mode.get(challenge.level, "auto")

        difficulty = challenge.difficulty or "medium"
        # 赛道三/四 (level 3/4): 单轮 120 分钟，保持完整会话上下文
        if challenge.level in (3, 4):
            rounds = 1
            timeout_min = 120
        else:
            rounds = 4 if difficulty == "hard" else 3
            # 多 flag 场景：根据 flag 数量延长时间和轮次
            fc = challenge.flag_count
            if fc >= 6:
                timeout_min = max(timeout_min, 100)
                rounds = max(rounds, 2)
            elif fc >= 4:
                timeout_min = max(timeout_min, 80)
                rounds = max(rounds, 3)

        # total-timeout: 单轮场景直接用 round-timeout，多轮按系数计算
        fc = challenge.flag_count
        if rounds == 1:
            total_timeout = timeout_min + 5
        else:
            timeout_ratio = 0.85 if fc >= 4 else 0.6
            total_timeout = int(rounds * timeout_min * timeout_ratio) + 5
        cmd = [
            "python3", str(ROOT / "main.py"),
            target,
            "--mode", mode,
            "--max-rounds", str(rounds),
            "--round-timeout", str(timeout_min),
            "--total-timeout", str(total_timeout),
        ]
        if use_orch:
            cmd.append("--orchestrator")
        if use_team:
            cmd.append("--team")
        if self._providers_config:
            cmd.extend(["--providers-config", self._providers_config])
        if extra_prompt:
            cmd.extend(["--prompt", extra_prompt])
        if hint:
            cmd.extend(["--hint", hint])
        cmd.extend(filtered_extra)

        print(f"  🚀 {ctx.label} CMD: {' '.join(cmd[:8])}...")

        start = time.time()
        proc: Optional[asyncio.subprocess.Process] = None
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
                cwd=str(ROOT),
                start_new_session=True,  # 独立进程组，killpg 不会误杀 competition.py
            )

            output_task = asyncio.create_task(self._stream_output(proc, ctx))
            flag_task = asyncio.create_task(
                self._monitor_flags(challenge, result, ctx)
            )
            solved_task = asyncio.create_task(ctx.solved_event.wait())

            # 硬超时：与 total-timeout 对齐 + buffer
            hard_timeout = (total_timeout + 10) * 60
            try:
                # 等待: 进程结束 OR 题目 solved OR 超时
                done, pending = await asyncio.wait(
                    [output_task, solved_task],
                    timeout=hard_timeout,
                    return_when=asyncio.FIRST_COMPLETED,
                )
                if not done:
                    # 超时
                    print(f"  ⏰ {ctx.label} 硬超时 ({hard_timeout // 60}min)，强制终止")
                    result.timed_out = True
                    self._kill_proc(proc)
                    await asyncio.sleep(2)
                elif solved_task in done and output_task in pending:
                    # 所有 flag 已提交，提前终止子进程
                    print(f"  🏁 {ctx.label} 题目已 solved，提前终止 tchkiller (省时)")
                    self._kill_proc(proc)
                    await asyncio.sleep(2)
            except Exception as e:
                print(f"  ⚠️ {ctx.label} 等待异常: {e}")
                self._kill_proc(proc)

            for t in [flag_task, output_task, solved_task]:
                t.cancel()
                try:
                    await t
                except (asyncio.CancelledError, Exception):
                    pass

        except Exception as e:
            result.error = str(e)
            print(f"  ❌ {ctx.label} 子进程错误: {e}")

        result.duration_s = time.time() - start
        # Fallback: use stdout-captured run_dir if _collect_report can't find report.json
        if ctx.current_run_dir and not result.run_dir:
            result.run_dir = ctx.current_run_dir
        self._collect_report(result)
        if ctx.current_run_dir and not result.run_dir:
            result.run_dir = ctx.current_run_dir
        return result

    async def _stream_output(self, proc: asyncio.subprocess.Process,
                             ctx: _ExecContext):
        """流式读取 tchkiller 输出，同时捕获 output 目录路径和 flag"""
        assert proc.stdout is not None
        while True:
            line = await proc.stdout.readline()
            if not line:
                break
            text = line.decode("utf-8", errors="replace").rstrip()
            # 捕获 tchkiller 输出的 run 目录
            if text.strip().startswith("输出:") and ctx.current_run_dir is None:
                run_dir = text.strip().split("输出:", 1)[1].strip()
                if run_dir and Path(run_dir).name:
                    ctx.current_run_dir = run_dir
            # 兜底：从 stdout 扫描 flag（即使 agent 没保存 evidence）
            for m in FLAG_RE.findall(text):
                if m not in ctx.stdout_flags:
                    ctx.stdout_flags.add(m)
                    print(f"  🔍 {ctx.label} stdout 捕获 flag: {m}")
            print(f"     {ctx.label} | {text}")
        await proc.wait()

    async def _monitor_flags(self, challenge: Challenge, result: RunResult,
                             ctx: _ExecContext):
        """轮询 evidence 目录 + stdout，发现 flag 立即提交；全部 flag 到手触发 solved"""
        rejected_flags: set[str] = set()  # 平台拒绝的 flag，不再重复提交
        await asyncio.sleep(10)
        try:
            while True:
                self._scan_latest_evidence(result, ctx)
                # 合并 stdout 捕获的 flag
                for flag in ctx.stdout_flags:
                    if flag not in result.flags_found:
                        result.flags_found.append(flag)
                for flag in list(result.flags_found):
                    if flag not in result.flags_submitted and flag not in rejected_flags:
                        try:
                            submit_result = self.platform.submit_flag(challenge.code, flag)
                        except Exception as e:
                            print(f"  ⚠️ {ctx.label} flag 提交异常: {e}")
                            continue
                        if submit_result.correct:
                            result.flags_submitted.append(flag)
                            self.state_mgr.record_flag_submitted(
                                challenge.code, flag, True
                            )
                            self._timeline_fn({
                                "event": "flag_submit",
                                "code": challenge.code,
                                "title": challenge.title,
                                "accepted": True,
                                "flag_preview": flag[:8] + "...",
                                "progress": f"{submit_result.flag_got_count}/{submit_result.flag_count}",
                            })
                            print(f"  🏁 {ctx.label} 实时提交 flag: {flag} ✅ "
                                  f"({submit_result.flag_got_count}/{submit_result.flag_count})")
                            if submit_result.level_unlocked:
                                print(f"  🔓 {ctx.label} 新关卡已解锁!")
                            # 检查是否所有 flag 已提交
                            if submit_result.flag_got_count >= submit_result.flag_count > 0:
                                self.state_mgr.mark_solved(challenge.code)
                                ctx.solved_event.set()
                                return
                        else:
                            rejected_flags.add(flag)
                            self._timeline_fn({
                                "event": "flag_submit",
                                "code": challenge.code,
                                "title": challenge.title,
                                "accepted": False,
                                "flag_preview": flag[:8] + "...",
                                "reason": submit_result.message[:100] if submit_result.message else "",
                            })
                            print(f"  ❌ {ctx.label} flag 被拒绝: {flag} ({submit_result.message})")
                            # 跨赛题提交：flag 格式正确但答案不对 → 可能属于其他赛题
                            if self._cross_submit_fn and not any(
                                kw in (submit_result.message or "")
                                for kw in ["格式错误", "重复提交", "已提交"]
                            ):
                                self._cross_submit_fn(challenge.code, flag)
                await asyncio.sleep(5)
        except asyncio.CancelledError:
            pass

    async def _submit_all_flags(self, challenge: Challenge, result: RunResult,
                               ctx: _ExecContext = None):
        """最终提交所有未提交的 flag"""
        lbl = ctx.label if ctx else ""
        for flag in result.flags_found:
            if flag not in result.flags_submitted:
                try:
                    submit_result = self.platform.submit_flag(challenge.code, flag)
                    if submit_result.correct:
                        result.flags_submitted.append(flag)
                        self.state_mgr.record_flag_submitted(
                            challenge.code, flag, True
                        )
                        self._timeline_fn({
                            "event": "flag_submit",
                            "code": challenge.code,
                            "title": challenge.title,
                            "accepted": True,
                            "flag_preview": flag[:8] + "...",
                            "progress": f"{submit_result.flag_got_count}/{submit_result.flag_count}",
                            "source": "final_scan",
                        })
                        print(f"  🏁 {lbl} 最终提交 flag: {flag} ✅")
                        if submit_result.flag_got_count >= submit_result.flag_count > 0:
                            self.state_mgr.mark_solved(challenge.code)
                except Exception as e:
                    print(f"  ⚠️ {lbl} Flag 提交失败: {e}")

        result.success = len(result.flags_submitted) > 0

    def _scan_latest_evidence(self, result: RunResult, ctx: _ExecContext):
        """扫描当前目标的 evidence 目录（不跨目录读取）"""
        # 优先使用实时捕获的 run_dir，确保只扫当前目标
        scan_dir = None
        if ctx.current_run_dir:
            scan_dir = Path(ctx.current_run_dir)
        elif result.run_dir:
            scan_dir = Path(result.run_dir)
        else:
            # fallback: 仅扫最新 1 个目录（而非 3 个）
            output_dir = ROOT / "output"
            if not output_dir.exists():
                return
            dirs = sorted(output_dir.iterdir(), key=lambda d: d.name, reverse=True)
            if dirs:
                scan_dir = dirs[0]
        if not scan_dir:
            return
        evidence_dir = scan_dir / "evidence"
        if evidence_dir.exists():
            for f in evidence_dir.glob("*.md"):
                try:
                    content = f.read_text(encoding="utf-8", errors="replace")
                    for m in FLAG_RE.findall(content):
                        if m not in result.flags_found:
                            result.flags_found.append(m)
                except Exception:
                    pass

    def _collect_report(self, result: RunResult):
        """从 report.json 读取详细结果（优先使用已知 run_dir）"""
        # 优先从已确定的 run_dir 读取
        if result.run_dir:
            report_file = Path(result.run_dir) / "report.json"
            if report_file.exists():
                try:
                    report = json.loads(report_file.read_text(encoding="utf-8"))
                    result.vulns = report.get("vulns_count", 0)
                    result.cost_usd = report.get("total_cost_usd", 0.0)
                    if report.get("flag_found") and report.get("flag_value"):
                        fv = report["flag_value"]
                        if fv not in result.flags_found:
                            result.flags_found.append(fv)
                    return
                except Exception:
                    pass

        # Fallback: 扫描最近的 output 目录
        output_dir = ROOT / "output"
        if not output_dir.exists():
            return
        dirs = sorted(output_dir.iterdir(), key=lambda d: d.name, reverse=True)
        for d in dirs[:3]:
            report_file = d / "report.json"
            if report_file.exists():
                try:
                    report = json.loads(report_file.read_text(encoding="utf-8"))
                    result.run_dir = str(d)
                    result.vulns = report.get("vulns_count", 0)
                    result.cost_usd = report.get("total_cost_usd", 0.0)
                    if report.get("flag_found") and report.get("flag_value"):
                        fv = report["flag_value"]
                        if fv not in result.flags_found:
                            result.flags_found.append(fv)
                    return
                except Exception:
                    pass

    def _final_flag_scan(self, result: RunResult, ctx: _ExecContext = None):
        """最终扫描: evidence + stdout 捕获的 flag"""
        if result.run_dir:
            run_path = Path(result.run_dir)
            evidence_dir = run_path / "evidence"
            if evidence_dir.exists():
                for f in evidence_dir.glob("*.md"):
                    try:
                        content = f.read_text(encoding="utf-8", errors="replace")
                        for m in FLAG_RE.findall(content):
                            if m not in result.flags_found:
                                result.flags_found.append(m)
                    except Exception:
                        pass
        # 合并 stdout 中捕获的 flag
        if ctx and ctx.stdout_flags:
            for flag in ctx.stdout_flags:
                if flag not in result.flags_found:
                    result.flags_found.append(flag)
                    print(f"  🔍 {ctx.label} 最终合并 stdout flag: {flag}")

    @staticmethod
    def _kill_proc(proc: asyncio.subprocess.Process):
        if proc and proc.returncode is None:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
            except (ProcessLookupError, OSError):
                try:
                    proc.kill()
                except Exception:
                    pass
