#!/usr/bin/env python3
"""compare.py — tchkiller 多次运行对比工具

用法:
    python3 benchmark/compare.py output/run1 output/run2 output/run3
    python3 benchmark/compare.py output/run*                         # 通配符
    python3 benchmark/compare.py output/run1 output/run2 --json      # JSON 输出
    python3 benchmark/compare.py output/run1 output/run2 --sort cost # 按费用排序
"""

import argparse
import json
import sys
from pathlib import Path


def load_report(run_dir: Path) -> dict | None:
    report_path = run_dir / "report.json"
    if report_path.exists():
        try:
            return json.loads(report_path.read_text(encoding="utf-8"))
        except Exception:
            return None
    return None


def format_duration(s: float) -> str:
    if s <= 0:
        return "0s"
    m, sec = divmod(int(s), 60)
    h, m = divmod(m, 60)
    return f"{h}h{m:02d}m{sec:02d}s" if h else f"{m}m{sec:02d}s"


def compute_efficiency(report: dict) -> dict:
    """计算效率指标"""
    d = report.get("duration_s", 0)
    cost = report.get("total_cost_usd", 0)
    vulns = report.get("vulns_count", 0)
    tools = report.get("tool_calls_count", 0)
    errors = report.get("tool_errors_count", 0)
    da = report.get("duration_api_s", 0)

    return {
        "vulns_per_min": round(vulns / (d / 60), 2) if d > 0 else 0,
        "vulns_per_dollar": round(vulns / cost, 2) if cost > 0 else 0,
        "cost_per_vuln": round(cost / vulns, 2) if vulns > 0 else float("inf"),
        "tool_error_rate": round(errors / tools * 100, 1) if tools > 0 else 0,
        "ai_time_pct": round(da / d * 100, 1) if d > 0 else 0,
    }


def print_comparison_table(runs: list[tuple[str, dict]]):
    """打印对比表格"""
    if not runs:
        print("❌ 无有效运行数据")
        return

    # 表头
    label_width = max(len(name) for name, _ in runs)
    label_width = max(label_width, 8)

    print("═" * (label_width + 95))
    print(f"  🦊 tchkiller 运行对比 ({len(runs)} 次)")
    print("═" * (label_width + 95))

    # 基本信息
    header = f"  {'运行':<{label_width}}  {'耗时':>9}  {'费用':>8}  {'Token':>12}  {'轮次':>5}  {'漏洞':>4}  {'证据':>4}  {'工具':>5}  {'错误':>4}  {'Flag':>5}"
    print(header)
    print(f"  {'─' * (label_width + 90)}")

    best = {"vulns": 0, "cost": float("inf"), "duration": float("inf")}
    for name, r in runs:
        if r.get("vulns_count", 0) > best["vulns"]:
            best["vulns"] = r["vulns_count"]
        if r.get("total_cost_usd", 0) < best["cost"] and r.get("total_cost_usd", 0) > 0:
            best["cost"] = r["total_cost_usd"]
        if r.get("duration_s", 0) < best["duration"] and r.get("duration_s", 0) > 0:
            best["duration"] = r["duration_s"]

    for name, r in runs:
        dur = format_duration(r.get("duration_s", 0))
        cost = f"${r.get('total_cost_usd', 0):.2f}"
        u = r.get("usage", {})
        tokens = f"{(u.get('input_tokens', 0) + u.get('output_tokens', 0)) // 1000}k"
        turns = r.get("num_turns", "N/A")
        vulns = r.get("vulns_count", 0)
        evidence = r.get("evidence_count", 0)
        tools = r.get("tool_calls_count", 0)
        errors = r.get("tool_errors_count", 0)
        flag = "✅" if r.get("flag_found") else "❌"

        # 标记最佳
        markers = []
        if vulns == best["vulns"] and vulns > 0:
            markers.append("🏆漏洞")
        if r.get("total_cost_usd", 0) == best["cost"] and best["cost"] < float("inf"):
            markers.append("💰低价")
        if r.get("duration_s", 0) == best["duration"] and best["duration"] < float("inf"):
            markers.append("⚡快速")
        marker_str = f"  {'  '.join(markers)}" if markers else ""

        print(f"  {name:<{label_width}}  {dur:>9}  {cost:>8}  {tokens:>12}  {turns:>5}  {vulns:>4}  {evidence:>4}  {tools:>5}  {errors:>4}  {flag:>5}{marker_str}")

    # 效率指标
    print(f"\n  {'─' * (label_width + 90)}")
    print(f"  📊 效率指标")
    print(f"  {'─' * (label_width + 90)}")
    eff_header = f"  {'运行':<{label_width}}  {'漏洞/分钟':>10}  {'漏洞/$':>8}  {'$/漏洞':>8}  {'错误率':>7}  {'AI占比':>7}"
    print(eff_header)
    print(f"  {'─' * (label_width + 55)}")

    for name, r in runs:
        eff = compute_efficiency(r)
        cpm = f"{eff['vulns_per_min']:.2f}" if eff["vulns_per_min"] > 0 else "—"
        vpd = f"{eff['vulns_per_dollar']:.1f}" if eff["vulns_per_dollar"] > 0 else "—"
        cpv = f"${eff['cost_per_vuln']:.2f}" if eff["cost_per_vuln"] < float("inf") else "—"
        err = f"{eff['tool_error_rate']:.1f}%"
        ai = f"{eff['ai_time_pct']:.0f}%" if eff["ai_time_pct"] > 0 else "N/A"
        print(f"  {name:<{label_width}}  {cpm:>10}  {vpd:>8}  {cpv:>8}  {err:>7}  {ai:>7}")

    # Orchestrator 轮次对比
    has_rounds = any(r.get("rounds") for _, r in runs)
    if has_rounds:
        print(f"\n  {'─' * (label_width + 90)}")
        print(f"  🔄 Orchestrator 轮次对比")
        print(f"  {'─' * (label_width + 90)}")
        for name, r in runs:
            rounds = r.get("rounds", [])
            if not rounds:
                continue
            print(f"  {name}:")
            for rd in rounds:
                rn = rd.get("round", "?")
                dur = format_duration(rd.get("duration_s", 0))
                cost = f"${rd.get('cost_usd', 0):.2f}"
                vulns = rd.get("vulns_found", 0)
                tools = rd.get("tool_calls", 0)
                jd = rd.get("judge_decision", {})
                judge = ""
                if jd:
                    judge = f"  judge: {'✅' if jd.get('complete') else '❌'}"
                print(f"    R{rn}: {dur}  {cost}  {vulns} vulns  {tools} tools{judge}")


def main():
    parser = argparse.ArgumentParser(description="tchkiller 多次运行对比")
    parser.add_argument("run_dirs", nargs="+", help="运行输出目录列表")
    parser.add_argument("--json", action="store_true", help="JSON 格式输出")
    parser.add_argument(
        "--sort",
        choices=["time", "cost", "vulns", "efficiency"],
        default=None,
        help="排序方式",
    )
    args = parser.parse_args()

    runs = []
    for d in args.run_dirs:
        p = Path(d)
        if not p.exists():
            print(f"⚠️ 跳过不存在的目录: {d}", file=sys.stderr)
            continue
        report = load_report(p)
        if report is None:
            print(f"⚠️ 跳过无 report.json 的目录: {d}", file=sys.stderr)
            continue
        # 用目录名作为标签，截取时间戳部分
        label = p.name
        if len(label) > 40:
            label = label[:37] + "..."
        runs.append((label, report))

    if not runs:
        print("❌ 未找到任何有效的 report.json")
        sys.exit(1)

    # 排序
    if args.sort == "time":
        runs.sort(key=lambda x: x[1].get("duration_s", 0))
    elif args.sort == "cost":
        runs.sort(key=lambda x: x[1].get("total_cost_usd", 0))
    elif args.sort == "vulns":
        runs.sort(key=lambda x: x[1].get("vulns_count", 0), reverse=True)
    elif args.sort == "efficiency":
        runs.sort(key=lambda x: compute_efficiency(x[1]).get("vulns_per_dollar", 0), reverse=True)

    if args.json:
        output = []
        for name, r in runs:
            output.append({
                "name": name,
                "report": r,
                "efficiency": compute_efficiency(r),
            })
        print(json.dumps(output, ensure_ascii=False, indent=2))
        return

    print()
    print_comparison_table(runs)
    print()


if __name__ == "__main__":
    main()
