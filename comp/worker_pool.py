"""
流式并发 Worker 池 — 最多 N 个 tchkiller 实例并行
Worker 完成一个任务后立即领取下一个，无需等待整批完成。
消除 batch-gather 模式中的 worker 空闲等待。
"""
from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from typing import Optional

from .platform import Platform, Challenge
from .runner import TargetRunner, RunResult
from .state import StateManager
from .strategy import Strategy


@dataclass
class WorkerTask:
    """一个 worker 正在执行的任务"""
    challenge: Challenge
    start_time: float = 0.0
    worker_id: int = 0


@dataclass
class PoolStats:
    """池统计"""
    total_executed: int = 0
    total_success: int = 0
    total_failed: int = 0
    total_timeout: int = 0
    total_duration_s: float = 0.0


class WorkerPool:
    """
    流式并发 worker 池。
    核心改进: Worker 完成后立即领取下一个目标，不等整批完成。

    调度流程:
      1. 启动 N 个 worker 协程
      2. 每个 worker 循环: 领取 → 执行 → 提交结果 → 领取下一个
      3. 领取时刷新赛题列表（检测关卡解锁）
      4. 无可用目标时等待其他 worker 完成（可能触发解锁）
      5. 全部完成或停止信号 → 退出
    """

    def __init__(self, platform: Platform, state_mgr: StateManager,
                 strategy: Strategy, max_workers: int = 3,
                 extra_args: Optional[list[str]] = None,
                 timeline_fn=None):
        self.platform = platform
        self.state_mgr = state_mgr
        self.strategy = strategy
        self.max_workers = min(max(max_workers, 1), 3)  # 夹紧到 1-3
        self._extra_args = extra_args or []
        self._active_tasks: dict[int, WorkerTask] = {}
        self.stats = PoolStats()
        self._stop_event = asyncio.Event()
        self._timeline_fn = timeline_fn or (lambda entry: None)

        # 为每个 worker 分配独立的 providers 配置文件
        # Worker 0 → providers.json, Worker 1 → providers2.json, Worker 2 → providers3.json
        # 如果对应文件不存在，fallback 到 providers.json
        self._runners: dict[int, TargetRunner] = {}
        from pathlib import Path
        root = Path(__file__).resolve().parent.parent
        for i in range(self.max_workers):
            if i == 0:
                cfg = "providers.json"
            else:
                cfg_name = f"providers{i + 1}.json"
                cfg = cfg_name if (root / cfg_name).exists() else "providers.json"
            self._runners[i] = TargetRunner(
                platform, state_mgr,
                extra_args=self._extra_args,
                providers_config=cfg,
                timeline_fn=self._timeline_fn,
                cross_submit_fn=self._cross_submit_flag,
            )
            if i > 0 and cfg != "providers.json":
                print(f"  📦 Worker {i} 使用独立 provider: {cfg}")
            elif i > 0:
                print(f"  ⚠️ Worker {i} 共享 providers.json（{f'providers{i+1}.json'} 不存在）")

        # 流式调度状态
        self._dispatch_lock = asyncio.Lock()
        self._in_progress: set[str] = set()       # 正在执行的赛题 code
        self._work_signal = asyncio.Event()        # worker 完成时发信号

    async def run(self, dry_run: bool = False) -> PoolStats:
        """主入口: 流式调度直到所有赛题完成或手动停止"""
        if dry_run:
            return await self._dry_run()

        # 打印初始状态
        try:
            status = self.platform.get_challenges()
            self.state_mgr.state.current_level = status.current_level
            self.state_mgr.sync_from_platform(status.challenges)
            print(self.strategy.summary(status.challenges))
        except Exception as e:
            print(f"  ⚠️ 初始状态获取失败: {e}")

        # 启动 worker 协程（错开 30s 避免同时请求 LLM API）
        workers = []
        for i in range(self.max_workers):
            workers.append(asyncio.create_task(self._worker_loop(i)))
            if i < self.max_workers - 1:
                print(f"  ⏳ Worker {i} 已启动，等待 30s 后启动下一个...")
                await asyncio.sleep(30)

        results = await asyncio.gather(*workers, return_exceptions=True)
        for r in results:
            if isinstance(r, Exception):
                print(f"  ❌ Worker 异常退出: {r}")

        return self.stats

    async def _dry_run(self) -> PoolStats:
        """Dry run: 只显示调度计划"""
        try:
            status = self.platform.get_challenges()
        except Exception as e:
            print(f"  ❌ 获取赛题失败: {e}")
            return self.stats

        self.state_mgr.state.current_level = status.current_level
        self.state_mgr.sync_from_platform(status.challenges)

        batch = self.strategy.pick_next_batch(status.challenges, self.max_workers)
        print(f"\n📋 [DRY RUN] Level {status.current_level} | "
              f"Solved {status.solved_challenges}/{status.total_challenges}")
        for c in batch:
            cs = self.state_mgr.state.challenges.get(c.code)
            att = cs.attempt_count if cs else 0
            timeout = self.strategy.allocate_time(c)
            flag_info = f"🚩{c.flag_got_count}/{c.flag_count}"
            score_info = f"💰{c.total_got_score}/{c.total_score}pts"
            print(f"  [DRY] {c.title} ({c.difficulty}, L{c.level}) "
                  f"| {flag_info} | {score_info} "
                  f"| Attempt #{att + 1} | Timeout: {timeout}min")
            if c.description:
                print(f"         📝 {c.description}")

        return self.stats

    async def _worker_loop(self, worker_id: int):
        """Worker 主循环: 领取 → 执行 → 结果 → 重复"""
        while not self._stop_event.is_set():
            challenge = await self._claim_next(worker_id)
            if challenge is None:
                return

            wt = WorkerTask(challenge=challenge, start_time=time.time(),
                            worker_id=worker_id)
            self._active_tasks[worker_id] = wt

            try:
                result = await self._execute_challenge(challenge, worker_id)
                self._process_result(challenge, result)

                # solved 后输出全局状态，方便实时监控
                if result.success:
                    await self._print_full_status()
            except Exception as e:
                print(f"  ❌ [W{worker_id}] 执行异常: {e}")
                self.stats.total_failed += 1
            finally:
                self._active_tasks.pop(worker_id, None)
                async with self._dispatch_lock:
                    self._in_progress.discard(challenge.code)
                self.state_mgr.save()
                # 通知: worker 完成，可能有新赛题可领取（关卡解锁）
                self._work_signal.set()

    async def _claim_next(self, worker_id: int) -> Optional[Challenge]:
        """领取下一个可用赛题。无可用时等待，全部完成返回 None。"""
        retries = 0
        max_idle_s = 300  # 最多等 5 分钟

        while not self._stop_event.is_set():
            # 刷新赛题列表
            try:
                status = self.platform.get_challenges()
            except Exception as e:
                print(f"  ⚠️ [W{worker_id}] 刷新赛题失败: {e}")
                await asyncio.sleep(10)
                continue

            async with self._dispatch_lock:
                prev_level = self.state_mgr.state.current_level
                self.state_mgr.state.current_level = status.current_level
                self.state_mgr.sync_from_platform(status.challenges)

                # 关卡解锁通知
                if status.current_level > prev_level:
                    print(f"\n  🔓 关卡解锁! Level {prev_level} → {status.current_level}")
                    self._timeline_fn({
                        "event": "level_unlock",
                        "from_level": prev_level,
                        "to_level": status.current_level,
                    })

                # 选取一个最优目标（排除正在执行的）
                batch = self.strategy.pick_next_batch(
                    status.challenges, max_workers=1,
                    exclude_codes=self._in_progress
                )
                if batch:
                    candidate = batch[0]
                    self._in_progress.add(candidate.code)
                    retries = 0
                    return candidate

                # 无可用目标
                if not self._in_progress:
                    # 没有任务在执行，也没有可领取的 → 检查是否结束
                    if not self.strategy.should_continue(status.challenges):
                        # 诊断：列出未解决的题目（已降低优先级，非永久跳过）
                        unsolved = [c for c in status.challenges if not c.solved]
                        if unsolved:
                            print(f"\n⚠️  {len(unsolved)} 道题未解:")
                            for c in unsolved:
                                cs = self.state_mgr.state.challenges.get(c.code)
                                att = cs.attempt_count if cs else 0
                                print(f"    • {c.title} ({c.difficulty}) — {att} 次尝试")
                        print("\n✅ 所有可攻击目标已处理完毕！")
                        self._stop_event.set()
                        return None

            # 等待其他 worker 完成（可能触发关卡解锁带来新目标）
            self._work_signal.clear()
            try:
                await asyncio.wait_for(self._work_signal.wait(), timeout=15)
            except asyncio.TimeoutError:
                retries += 1
                if retries * 15 >= max_idle_s:
                    print(f"  ⚠️ [W{worker_id}] 等待超时 ({max_idle_s}s)，退出")
                    return None

        return None

    async def _execute_challenge(self, challenge: Challenge,
                                  worker_id: int) -> RunResult:
        """执行单个赛题攻击"""
        fetch_hint = self.strategy.should_use_hint(challenge)

        timeout = self.strategy.allocate_time(challenge)
        extra_prompt = self.strategy.get_extra_prompt(challenge)

        cs = self.state_mgr.state.challenges.get(challenge.code)
        att_num = (cs.attempt_count if cs else 0) + 1

        flag_info = f"🚩{challenge.flag_got_count}/{challenge.flag_count}"
        score_info = f"💰{challenge.total_got_score}/{challenge.total_score}pts"
        print(f"\n  🎯 [W{worker_id}] {challenge.title} "
              f"({challenge.difficulty}, L{challenge.level}) "
              f"| {flag_info} | {score_info} "
              f"| Attempt #{att_num} | Timeout: {timeout}min")
        if challenge.description:
            print(f"  📝 {challenge.description}")
        cs_hint = self.state_mgr.state.challenges.get(challenge.code)
        if cs_hint and cs_hint.hint_content:
            print(f"  💡 Hint: {cs_hint.hint_content}")

        self.state_mgr.state.add_log(
            f"开始攻击 {challenge.title} (L{challenge.level}, "
            f"attempt={att_num}, worker={worker_id})"
        )
        self._timeline_fn({
            "event": "challenge_start",
            "code": challenge.code,
            "title": challenge.title,
            "level": challenge.level,
            "difficulty": challenge.difficulty,
            "attempt": att_num,
            "worker": worker_id,
            "timeout_min": timeout,
            "flags": f"{challenge.flag_got_count}/{challenge.flag_count}",
            "hint": bool(cs_hint and cs_hint.hint_content),
        })

        runner = self._runners[worker_id]
        result = await runner.execute(challenge, timeout, extra_prompt,
                                      fetch_hint=fetch_hint,
                                      worker_id=worker_id)
        return result

    def _process_result(self, challenge: Challenge, result: RunResult):
        """处理单个执行结果"""
        self.stats.total_executed += 1
        self.stats.total_duration_s += result.duration_s

        if result.success:
            self.stats.total_success += 1
            self.state_mgr.state.add_log(
                f"✅ {challenge.title} 解题成功! flags={result.flags_submitted}"
            )
        else:
            self.stats.total_failed += 1
            self.state_mgr.state.add_log(
                f"❌ {challenge.title} 未成功 (vulns={result.vulns}, "
                f"flags={len(result.flags_found)})"
            )

        if result.timed_out:
            self.stats.total_timeout += 1

        # 打印结果
        status = "✅" if result.success else "❌"
        print(f"\n  {status} {challenge.title}: "
              f"{result.duration_s / 60:.1f}min | "
              f"vulns={result.vulns} | "
              f"flags={len(result.flags_submitted)}/{len(result.flags_found)} | "
              f"${result.cost_usd:.2f}")
        if result.error:
            print(f"     错误: {result.error}")

        self._timeline_fn({
            "event": "challenge_end",
            "code": challenge.code,
            "title": challenge.title,
            "success": result.success,
            "timed_out": result.timed_out,
            "duration_min": round(result.duration_s / 60, 1),
            "vulns": result.vulns,
            "flags_found": len(result.flags_found),
            "flags_submitted": len(result.flags_submitted),
            "cost_usd": round(result.cost_usd, 2),
            "error": result.error[:200] if result.error else "",
            "run_dir": result.run_dir,
        })

    async def _print_full_status(self):
        """Solved 后刷新平台状态并输出全量赛题信息（含 hint）"""
        try:
            status = self.platform.get_challenges()
            self.state_mgr.sync_from_platform(status.challenges)

            print(f"\n{'='*60}")
            print(self.strategy.summary(status.challenges))

            # 按 level 分组输出所有题目详情
            levels = sorted(set(c.level for c in status.challenges))
            for lv in levels:
                lv_chs = [c for c in status.challenges if c.level == lv]
                print(f"\n  --- Level {lv} ---")
                for c in lv_chs:
                    flag_str = f"🚩{c.flag_got_count}/{c.flag_count}"
                    score_str = f"💰{c.total_got_score}/{c.total_score}"
                    mark = "✅" if c.solved else "🔄"
                    cs = self.state_mgr.state.challenges.get(c.code)
                    att = cs.attempt_count if cs else 0
                    print(f"    {mark} {c.title} ({c.difficulty}) "
                          f"| {flag_str} | {score_str} | att={att}")
                    # 输出 hint
                    if cs and cs.hint_content:
                        hint_preview = cs.hint_content[:200]
                        print(f"       💡 Hint: {hint_preview}")
            print(f"{'='*60}\n")
        except Exception as e:
            print(f"  ⚠️ 状态刷新失败: {e}")

    def request_stop(self):
        """请求停止调度（当前正在执行的任务会完成）"""
        self._stop_event.set()

    def get_active_info(self) -> list[dict]:
        """获取当前活跃 worker 信息"""
        now = time.time()
        return [
            {
                "worker_id": wt.worker_id,
                "challenge": wt.challenge.title,
                "code": wt.challenge.code,
                "elapsed_min": (now - wt.start_time) / 60,
            }
            for wt in self._active_tasks.values()
        ]

    def _cross_submit_flag(self, source_code: str, flag: str):
        """尝试将 flag 提交到所有其他正在进行的赛题（跨赛题 flag 复用）"""
        # 收集所有活跃赛题（排除 flag 来源赛题）
        other_codes = set()
        for wt in self._active_tasks.values():
            if wt.challenge.code != source_code:
                other_codes.add((wt.challenge.code, wt.challenge.title))
        # 也检查 in_progress 中的（可能不在 _active_tasks 里）
        for code in self._in_progress:
            if code != source_code and code not in {c for c, _ in other_codes}:
                other_codes.add((code, code))

        if not other_codes:
            return

        print(f"  🔄 跨赛题提交: {flag[:12]}... → {len(other_codes)} 个其他赛题")
        for code, title in other_codes:
            try:
                sr = self.platform.submit_flag(code, flag)
                if sr.correct:
                    self.state_mgr.record_flag_submitted(code, flag, True)
                    self._timeline_fn({
                        "event": "flag_submit",
                        "code": code,
                        "title": title,
                        "accepted": True,
                        "flag_preview": flag[:8] + "...",
                        "progress": f"{sr.flag_got_count}/{sr.flag_count}",
                        "source": "cross_challenge",
                    })
                    print(f"  🎯 跨赛题命中! {flag[:12]}... → {title} ✅ "
                          f"({sr.flag_got_count}/{sr.flag_count})")
                    if sr.flag_got_count >= sr.flag_count > 0:
                        self.state_mgr.mark_solved(code)
            except Exception as e:
                print(f"  ⚠️ 跨赛题提交失败 ({code}): {e}")
