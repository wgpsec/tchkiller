#!/usr/bin/env python3
"""analyze.py — tchkiller 单次运行分析工具

用法:
    python3 benchmark/analyze.py output/<run_dir>
    python3 benchmark/analyze.py output/<run_dir> --json       # JSON 输出
    python3 benchmark/analyze.py output/<run_dir> --timeline   # 显示完整时间线
"""

import argparse
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path


def load_report(run_dir: Path) -> dict | None:
    report_path = run_dir / "report.json"
    if report_path.exists():
        return json.loads(report_path.read_text(encoding="utf-8"))
    return None


def load_timeline(run_dir: Path) -> list[dict]:
    timeline_path = run_dir / "timeline.jsonl"
    if not timeline_path.exists():
        return []
    events = []
    for line in timeline_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    return events


def analyze_tools(events: list[dict]) -> dict:
    """分析工具调用统计"""
    tool_calls = [e for e in events if e.get("type") == "tool_call"]
    tool_results = [e for e in events if e.get("type") == "tool_result"]

    # 调用次数 TOP
    call_counter = Counter(e.get("name", "unknown") for e in tool_calls)

    # 错误率
    error_by_tool = defaultdict(lambda: {"total": 0, "errors": 0})
    # 建立 tool_use_id → tool_name 映射
    id_to_name = {e.get("tool_use_id"): e.get("name", "unknown") for e in tool_calls}
    for r in tool_results:
        tool_name = id_to_name.get(r.get("tool_use_id"), "unknown")
        error_by_tool[tool_name]["total"] += 1
        if r.get("is_error"):
            error_by_tool[tool_name]["errors"] += 1

    tool_stats = []
    for name, count in call_counter.most_common():
        info = error_by_tool.get(name, {"total": 0, "errors": 0})
        error_rate = info["errors"] / info["total"] * 100 if info["total"] > 0 else 0
        tool_stats.append({
            "name": name,
            "calls": count,
            "errors": info["errors"],
            "error_rate": round(error_rate, 1),
        })

    return {"tools": tool_stats, "total_calls": len(tool_calls), "total_errors": sum(1 for r in tool_results if r.get("is_error"))}


def analyze_tokens(events: list[dict]) -> dict:
    """分析 token 消耗"""
    token_events = [e for e in events if e.get("type") == "assistant_msg"]
    total_in = sum(e.get("token_in", 0) for e in token_events)
    total_out = sum(e.get("token_out", 0) for e in token_events)

    # 按轮次分组
    by_round = defaultdict(lambda: {"in": 0, "out": 0, "msgs": 0})
    for e in token_events:
        r = e.get("round", 0)
        by_round[r]["in"] += e.get("token_in", 0)
        by_round[r]["out"] += e.get("token_out", 0)
        by_round[r]["msgs"] += 1

    return {
        "total_in": total_in,
        "total_out": total_out,
        "total": total_in + total_out,
        "by_round": dict(by_round),
        "msg_count": len(token_events),
    }


def analyze_rate_limits(events: list[dict]) -> dict:
    """分析限流事件"""
    rl_events = [e for e in events if e.get("type") == "rate_limit"]
    return {
        "count": len(rl_events),
        "events": rl_events[:10],  # 最多展示 10 条
    }


def analyze_rounds(events: list[dict]) -> dict:
    """按轮次分析工具调用分布"""
    rounds = defaultdict(lambda: {"tool_calls": 0, "tool_errors": 0, "first_ts": None, "last_ts": None})
    for e in events:
        r = e.get("round", 0)
        ts = e.get("ts", 0)
        if rounds[r]["first_ts"] is None or ts < rounds[r]["first_ts"]:
            rounds[r]["first_ts"] = ts
        if rounds[r]["last_ts"] is None or ts > rounds[r]["last_ts"]:
            rounds[r]["last_ts"] = ts
        if e.get("type") == "tool_call":
            rounds[r]["tool_calls"] += 1
        elif e.get("type") == "tool_result" and e.get("is_error"):
            rounds[r]["tool_errors"] += 1

    for r in rounds.values():
        if r["first_ts"] and r["last_ts"]:
            r["span_s"] = round(r["last_ts"] - r["first_ts"], 1)
        else:
            r["span_s"] = 0

    return dict(rounds)


def format_duration(s: float) -> str:
    if s <= 0:
        return "0s"
    m, sec = divmod(int(s), 60)
    h, m = divmod(m, 60)
    return f"{h}h{m:02d}m{sec:02d}s" if h else f"{m}m{sec:02d}s"


def print_report_summary(report: dict):
    """打印 report.json 摘要"""
    print("═" * 60)
    print("  📋 运行报告摘要")
    print("═" * 60)
    print(f"  版本: {report.get('version', 'N/A')}")
    print(f"  目标: {report.get('target', 'N/A')}")
    print(f"  模式: {report.get('mode', 'N/A')}")
    print(f"  团队: {'✅' if report.get('team') else '❌'}  |  Orchestrator: {'✅' if report.get('orchestrator') else '❌'}")

    d = report.get("duration_s", 0)
    da = report.get("duration_api_s", 0)
    dt = max(0, d - da)
    print(f"  总耗时: {format_duration(d)}")
    if da > 0:
        pct = da / d * 100 if d > 0 else 0
        print(f"  ⚡ AI: {format_duration(da)} / 工具: {format_duration(dt)} ({pct:.0f}% AI)")

    print(f"  费用: ${report.get('total_cost_usd', 0):.2f}")
    u = report.get("usage", {})
    print(f"  Token: {u.get('input_tokens', 0):,} in / {u.get('output_tokens', 0):,} out")
    print(f"  轮次: {report.get('num_turns', 'N/A')}")
    print(f"  工具: {report.get('tool_calls_count', 0)} 调用 / {report.get('tool_errors_count', 0)} 错误")
    print(f"  漏洞: {report.get('vulns_count', 0)} 个  |  证据: {report.get('evidence_count', 0)} 个")

    if report.get("flag_found"):
        print(f"  Flag: ✅ {report.get('flag_value', '')}")
    else:
        print(f"  Flag: ❌ 未找到")

    print(f"  停止: {report.get('stop_reason', 'N/A')}")

    rounds = report.get("rounds", [])
    if rounds:
        print(f"\n  {'─' * 56}")
        print(f"  📊 各轮明细")
        print(f"  {'─' * 56}")
        print(f"  {'轮次':>4}  {'耗时':>8}  {'费用':>8}  {'漏洞':>4}  {'工具':>4}  {'错误':>4}  {'停止'}")
        print(f"  {'─' * 56}")
        for rd in rounds:
            r = rd.get("round", "?")
            dur = format_duration(rd.get("duration_s", 0))
            cost = f"${rd.get('cost_usd', 0):.2f}"
            vulns = rd.get("vulns_found", 0)
            tools = rd.get("tool_calls", 0)
            errs = rd.get("tool_errors", 0)
            stop = rd.get("stop_reason", "N/A")
            jd = rd.get("judge_decision", {})
            judge_str = ""
            if jd:
                judge_str = f"  judge: {'✅' if jd.get('complete') else '❌'} ({jd.get('confidence', 0):.1f})"
            print(f"  R{r:>3}  {dur:>8}  {cost:>8}  {vulns:>4}  {tools:>4}  {errs:>4}  {stop}{judge_str}")


def print_tool_analysis(tool_stats: dict):
    """打印工具分析"""
    tools = tool_stats.get("tools", [])
    if not tools:
        print("\n  ⚠️ 无工具调用记录")
        return

    print(f"\n{'═' * 60}")
    print(f"  🔧 工具调用分析 (共 {tool_stats['total_calls']} 次, 错误 {tool_stats['total_errors']})")
    print(f"{'═' * 60}")
    print(f"  {'工具名':.<30} {'调用':>5}  {'错误':>5}  {'错误率':>7}")
    print(f"  {'─' * 54}")
    for t in tools[:15]:  # TOP 15
        bar = "█" * min(30, t["calls"])
        err_mark = f" ⚠" if t["error_rate"] > 30 else ""
        print(f"  {t['name']:.<30} {t['calls']:>5}  {t['errors']:>5}  {t['error_rate']:>6.1f}%{err_mark}")
    if len(tools) > 15:
        print(f"  ... 还有 {len(tools) - 15} 个工具")


def print_token_analysis(token_stats: dict):
    """打印 token 分析"""
    print(f"\n{'═' * 60}")
    print(f"  📊 Token 消耗分析")
    print(f"{'═' * 60}")
    print(f"  总消息数: {token_stats['msg_count']}")
    print(f"  总 Token: {token_stats['total']:,} ({token_stats['total_in']:,} in / {token_stats['total_out']:,} out)")

    by_round = token_stats.get("by_round", {})
    if len(by_round) > 1 or (len(by_round) == 1 and 0 not in by_round):
        print(f"\n  {'轮次':>4}  {'消息':>5}  {'Input':>10}  {'Output':>10}  {'合计':>10}")
        print(f"  {'─' * 48}")
        for r in sorted(by_round.keys()):
            rd = by_round[r]
            total = rd["in"] + rd["out"]
            label = f"R{r}" if r > 0 else "S"
            print(f"  {label:>4}  {rd['msgs']:>5}  {rd['in']:>10,}  {rd['out']:>10,}  {total:>10,}")


def print_rate_limit_analysis(rl_stats: dict):
    """打印限流分析"""
    if rl_stats["count"] == 0:
        return
    print(f"\n{'═' * 60}")
    print(f"  ⏳ 限流事件: {rl_stats['count']} 次")
    print(f"{'═' * 60}")
    for e in rl_stats["events"]:
        resets = e.get("resets_at", "N/A")
        util = e.get("utilization")
        util_str = f" ({util:.0%})" if util is not None else ""
        print(f"  {resets}{util_str}")


def print_timeline(events: list[dict]):
    """打印完整时间线"""
    if not events:
        print("\n  ⚠️ 无时间线记录")
        return

    print(f"\n{'═' * 60}")
    print(f"  📜 完整时间线 ({len(events)} 事件)")
    print(f"{'═' * 60}")

    base_ts = events[0].get("ts", 0) if events else 0
    for e in events:
        offset = e.get("ts", 0) - base_ts
        offset_str = format_duration(offset)
        etype = e.get("type", "?")
        r = e.get("round", 0)
        prefix = f"R{r}" if r > 0 else " S"

        if etype == "tool_call":
            name = e.get("name", "?")
            preview = e.get("input_preview", "")[:60]
            print(f"  [{offset_str:>9}] {prefix} 🔧 {name}({preview})")
        elif etype == "tool_result":
            err = "❌" if e.get("is_error") else "✅"
            preview = e.get("output_preview", "")[:60]
            print(f"  [{offset_str:>9}] {prefix} {err} {preview}")
        elif etype == "assistant_msg":
            tin = e.get("token_in", 0)
            tout = e.get("token_out", 0)
            print(f"  [{offset_str:>9}] {prefix} 💬 tokens: {tin:,} in / {tout:,} out")
        elif etype == "rate_limit":
            print(f"  [{offset_str:>9}] {prefix} ⏳ rate limit")


def main():
    parser = argparse.ArgumentParser(description="tchkiller 单次运行分析")
    parser.add_argument("run_dir", help="运行输出目录 (含 report.json / timeline.jsonl)")
    parser.add_argument("--json", action="store_true", help="JSON 格式输出")
    parser.add_argument("--timeline", action="store_true", help="显示完整时间线")
    args = parser.parse_args()

    run_dir = Path(args.run_dir)
    if not run_dir.exists():
        print(f"❌ 目录不存在: {run_dir}")
        sys.exit(1)

    report = load_report(run_dir)
    events = load_timeline(run_dir)

    if not report and not events:
        print(f"❌ 未找到 report.json 或 timeline.jsonl: {run_dir}")
        sys.exit(1)

    # 分析
    tool_stats = analyze_tools(events)
    token_stats = analyze_tokens(events)
    rl_stats = analyze_rate_limits(events)
    round_stats = analyze_rounds(events)

    if args.json:
        output = {
            "run_dir": str(run_dir),
            "report": report,
            "tool_analysis": tool_stats,
            "token_analysis": token_stats,
            "rate_limits": rl_stats,
            "round_analysis": round_stats,
        }
        print(json.dumps(output, ensure_ascii=False, indent=2))
        return

    print(f"\n🦊 tchkiller 运行分析: {run_dir.name}\n")

    if report:
        print_report_summary(report)
    else:
        print("  ⚠️ 未找到 report.json（仅分析 timeline）")

    print_tool_analysis(tool_stats)
    print_token_analysis(token_stats)
    print_rate_limit_analysis(rl_stats)

    if args.timeline:
        print_timeline(events)

    print()


if __name__ == "__main__":
    main()
