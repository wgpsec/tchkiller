# 决策 Agent 架构设计文档 (v0.9)

> 版本: v0.9.7 | 日期: 2026-03-29

## 1. 背景与动机

### 问题

v0.8 的单次执行模式存在以下问题：

1. **渗透 agent 自行决定何时停止** — 经常发现漏洞后就停止，没有利用漏洞获取 flag（CTF 场景）或没有覆盖所有攻击面（渗透场景）
2. **没有超时控制** — testfire.net 实测跑了 51 分钟花费 $22.15，sqlmap 轮询 sleep 60 浪费大量时间
3. **无法纠正偏差** — agent 走入死胡同后无人引导，重复同样的操作 3-4 次

### 方案

引入**决策 Agent（Judge Agent）**架构：

- 渗透 agent 执行一轮后，由独立的决策 agent 评估结果
- 决策 agent 判断任务是否完成，给出具体反馈
- 如未完成，注入反馈开始下一轮，避免重复工作

## 2. 架构设计

### 整体流程

```
用户 → main.py --orchestrator
         │
         ▼
   ┌─ Orchestrator Loop ──────────────────────┐
   │                                           │
   │  for round in 1..max_rounds:              │
   │                                           │
   │    ┌─ Phase 1: 渗透 Agent ────────────┐   │
   │    │  模型: Claude Sonnet/Opus        │   │
   │    │  工具: bash + MCP tools          │   │
   │    │  超时: asyncio.wait_for()        │   │
   │    │  输入:                            │   │
   │    │    Round 1: methodology prompt + task   │   │
   │    │    Round N: + 上轮摘要 + 反馈    │   │
   │    └──────────────────────────────────┘   │
   │    ↓ 收集: vulns.json + evidence + flag   │
   │                                           │
   │    ┌─ Phase 2: 决策 Agent ────────────┐   │
   │    │  模型: MiniMax 2.7               │   │
   │    │  工具: 无（纯推理）              │   │
   │    │  输出: JSON {complete, feedback}  │   │
   │    └──────────────────────────────────┘   │
   │    ↓                                      │
   │    if complete or flag_found → break       │
   │    else → inject feedback → next round     │
   │                                           │
   └───────────────────────────────────────────┘
         │
         ▼
   最终报告 (总轮次、耗时、漏洞数、flag 状态)
```

### Session 策略: Plan C — 新 Session + 摘要注入

**选型分析**：

| 方案 | 描述 | 优缺点 |
|------|------|--------|
| A. Resume | 使用 `session_id` 恢复上一轮 session | ❌ 上下文持续膨胀，第 2 轮就超 200k token |
| B. Resume + 清理 | Resume 后手动清理消息历史 | ❌ SDK 不支持消息操作 |
| **C. 新 Session + 摘要** | 每轮新建 session，注入上轮摘要 | ✅ 上下文可控，反馈精准 |

**Plan C 实现**：
- 每轮新建独立的 `query()` 调用（新 session）
- 第 2+ 轮的 prompt 追加上轮信息：
  - 已发现漏洞列表（来自 vulns.json）
  - 已有证据文件（来自 evidence/*.md）
  - 决策 agent 的反馈（具体指出遗漏方向）
- 所有轮次共享同一个 `run_dir`，vulns.json 和 evidence 累积

### 决策 Agent 设计

**模型选择**: MiniMax 2.7
- 纯推理任务，不需要工具调用
- 用户已购买套餐，成本无顾虑
- 通过 `output_format` 强制 JSON 输出

**评估输入**：
```
- 目标信息 + 场景 + 轮次/时间
- 渗透 agent 执行统计（耗时、轮次、费用、停止原因）
- 已发现漏洞列表（vulns.json 摘要）
- 证据文件列表（evidence/*.md 标题）
- Flag 状态（CTF 场景）
- Agent 最后 1000 字符输出
```

**评估输出 JSON**：
```json
{
  "complete": false,
  "confidence": 0.6,
  "reason": "发现了 IDOR 漏洞但未利用获取 flag",
  "feedback": "请利用已发现的 IDOR 漏洞 (/api/jobs?id=) 遍历 id 参数获取 flag",
  "missing_areas": ["IDOR 利用", "文件上传测试"]
}
```

**场景评估标准**：
- CTF: flag 找到 = 完成（二元判断）
- Pentest: 覆盖率 + 漏洞质量综合评估（主观判断）

## 3. 超时机制

三层超时控制：

| 层级 | 机制 | 默认值 |
|------|------|--------|
| 单轮超时 | `asyncio.wait_for()` 包裹 `query()` | 20min |
| 总超时 | orchestrator 外层 `time()` 检查 | CTF: 35min / Pentest: 40min |
| 最大轮数 | for loop 限制 | 3 |

**超时处理**：
- 单轮超时：取消 asyncio task，仍然读取已保存的 vulns/evidence，传给决策 agent
- 总超时：剩余不足 60s 时终止循环
- 决策 agent 超时：最多 2 分钟，超时则默认"继续下一轮"

## 4. CLI 参数

```
--orchestrator       启用决策 agent 架构（默认关闭，向后兼容）
--max-rounds N       最大渗透轮数 (default: 3)
--round-timeout M    单轮超时分钟数 (default: 20)
--total-timeout M    总超时分钟数 (default: 自动推算)
--judge-model MODEL  决策 agent 模型 (default: minimax2.7)
```

Orchestrator 模式下 `--max-turns` 含义变为单轮内的对话轮次（默认 80），而非全局。

## 5. 文件结构

```
main.py
├── run()                    # 原有单次执行（向后兼容）
├── run_orchestrator()       # 新增：orchestrator 主循环
├── run_pentest_round()      # 新增：单轮渗透执行 + 超时
├── run_judge()              # 新增：决策 agent 执行
├── collect_round_results()  # 新增：结果收集
└── _build_pentest_options() # 新增：构建 query options

prompt/judge.py (新建)
├── build_judge_prompt()     # 决策 prompt 构建
└── JUDGE_OUTPUT_FORMAT      # JSON schema 定义
```

## 6. 输出文件

Orchestrator 模式下额外生成：
- `prompt_audit_round{N}.md` — 每轮的 prompt 审计
- `judge_round{N}.json` — 每轮的决策记录

## 7. 执行示例

### CTF 场景（理想流程）

```
Round 1:
  渗透 Agent: 侦察 → 发现 IDOR → evidence_save → 但未提取 flag → end_turn (3min)
  决策 Agent: "complete: false, 发现 IDOR 但未拿到 flag，请利用 IDOR 查看 private jobs"

Round 2:
  渗透 Agent: [注入反馈+已知漏洞] → 直接利用 IDOR → 提取 flag → evidence_save (2min)
  检测到 FLAG → 短路结束

→ 总共 2 轮，约 5min
```

### 渗透场景（理想流程）

```
Round 1:
  渗透 Agent: 侦察 → SQL 注入 → XSS → evidence_save (15min)
  决策 Agent: "complete: false, 缺少文件上传和认证绕过测试"

Round 2:
  渗透 Agent: [跳过已测试的 SQLi/XSS] → 文件上传 → 认证绕过 → evidence_save (12min)
  决策 Agent: "complete: true, 覆盖率足够"

→ 总共 2 轮，约 27min
```

## 8. 未来改进方向

- [ ] 支持多个渗透 agent 并行执行不同攻击方向
- [ ] 决策 agent 支持动态调整 round_timeout 和 max_turns
- [ ] 渗透 agent 轮次间的 vulns.json 去重与合并策略
- [ ] 增加 cost budget 控制（`max_budget_usd`）
- [ ] 决策 agent 支持读取渗透 agent 的完整对话历史（而非摘要）

## 9. 设计决策记录

| 决策 | 选择 | 理由 |
|------|------|------|
| Session 策略 | Plan C (新 session + 摘要) | 避免上下文膨胀，反馈精准 |
| 决策模型 | MiniMax 2.7 | 纯推理，用户已购套餐 |
| 默认关闭 | `--orchestrator` off | 向后兼容，bench 脚本按需开启 |
| 单轮 turns | 80 | 比单次模式 200 少，因为有多轮补偿 |
| Flag 短路 | CTF 找到 flag 直接结束 | 无需等决策 agent 确认 |

## 10. 可观测性 (v0.9.3)

### 新增产出文件

| 文件 | 说明 |
|------|------|
| `timeline.jsonl` | 工具调用时间线，每行一条 JSON 事件，增量追加（进程异常退出不丢数据） |
| `report.json` | 结构化运行报告，运行结束时一次性写入 |

### timeline.jsonl 事件类型

- `tool_call` — 工具调用（name, input_preview, tool_use_id）
- `tool_result` — 工具返回（is_error, output_preview, tool_use_id）
- `assistant_msg` — AI 消息（token_in, token_out）
- `rate_limit` — 限流事件（resets_at, utilization）

每条记录含 `ts`（Unix 时间戳）和 `round`（轮次，单模式为 0）。

### report.json 结构

```json
{
  "version": "0.9.3",
  "target": "...", "mode": "...", "scene": "...",
  "duration_s": 1800, "duration_api_s": 1200,
  "total_cost_usd": 6.38,
  "usage": {"input_tokens": 200000, "output_tokens": 15000},
  "tool_calls_count": 89, "tool_errors_count": 5,
  "vulns_count": 21, "evidence_count": 15,
  "flag_found": true, "flag_value": "flag{...}",
  "rounds": [...]
}
```

### API 耗时拆分

利用 SDK 的 `ResultMessage.duration_api_ms`（纯 API 调用耗时）和 `duration_ms`（总耗时），在 stdout 和 report.json 中同时展示：

```
  ⚡ AI: 20m00s / 工具: 10m00s (67% AI)
```

这帮助识别瓶颈是 AI 推理还是工具执行（如 sqlmap、nmap）。

## 11. v0.9.5 改进

### 11.1 vulns.json 标题字段修复

**问题**: vulns.json 写入时字段名为 `type`，但 R2+ prompt 注入和 judge 读取时找 `title`/`vuln_name`，导致全部显示"未命名"。

**修复**:
- 写入端（mcp_server.py）：vuln dict 新增 `title` 字段
- 读取端（main.py、prompt/judge.py）：fallback 链改为 `title → type → vuln_name → 未命名`
- R2+ prompt 中漏洞列表现在显示 `[severity] title` 格式
- 证据文件截断从 10 条放宽到 20 条

### 11.2 效率规则 Skill

新增 `efficiency-rules` skill，约束 agent 行为：
- 同类路径手动枚举最多 3 次，之后改用 gobuster/dirsearch
- 长时间工具（sqlmap 等）必须 `timeout 480` + `tee` 保留输出
- 同一漏洞类型 5 个 payload 无果后切换方向

### 11.3 sqlmap 超时约束

在 `sql-injection-methodology/references/waf-bypass-sqlmap.md` 中新增超时规则：
- 所有 sqlmap 命令必须 `timeout 480`（8 分钟）
- 禁止 `sleep + tail` 轮询等待
- 超时后必须 `tail` 检查已有结果

## 12. v0.9.6 改进

### 12.1 Sub-agent 心跳监控 (BUG-1 P0)

**问题**: Team 模式下 parent agent 派出 sub-agents 后，`query()` stream 不再产出事件。用户 stdout 长时间空白（实测 16 分钟），误判为进程卡死。

**修复**: 在 `run_pentest_round()` 中与 `_run_query()` 并行启动 `_heartbeat()` 协程：
- 每 30 秒检查 MCP debug log（`/tmp/tchkiller_mcp_debug.log`）的最后修改时间
- 仅在 parent stream 静默超过 15 秒时输出心跳，避免与正常输出交叉
- MCP 活跃时：`Sub-agents 活跃中 (2min 无 parent 输出) — report_vuln: SAVED vuln #12`
- MCP 静默时：`Agent 思考中... (3min 无输出)`
- `_run_query()` 结束或超时后自动取消心跳

### 12.2 挂钟时间统计 (BUG-2 P1)

**问题**: `result_msg.duration_ms` 仅统计 parent agent 时间，sub-agents 执行时间被忽略。v0.9.5 R2 实际 28 分钟但报告为 12 分钟。

**修复**:
- `run_pentest_round()` 用 `time()` 记录真实挂钟时间，通过 `round_metrics["wall_duration_s"]` 返回
- 统计输出改用挂钟时间：`📊 本轮: 28m03s, 27 turns, $21.45`
- 挂钟 > SDK duration × 1.5 时额外显示：`⏱ Parent agent: 12m01s / 含 sub-agents: 28m03s`
- report 的 `duration_s` 改为挂钟时间，原 SDK 时间保留为 `duration_sdk_s`

### 12.3 Judge 理由显示优化 (BUG-3 P2)

**问题**: Judge 模型将详细理由写入 `feedback` 字段，`reason` 字段留 "N/A"，导致控制台显示 `💬 理由: N/A`。

**修复**:
- 显示时优先用 `feedback`（当 `reason` 为 "N/A" 或空时）
- Judge output schema 中 `reason` 描述改为："一句话总结判断理由（不超过 50 字）"
- 显示截断从 120 字扩大到 200 字

## 13. API Provider Failover (v0.9.6)

### 13.1 背景

使用 minimax 等第三方 API 代理时，单个账号的 coding plan 有每小时调用限制。渗透测试一次运行可能持续 1+ 小时，中途 API 额度耗尽会导致任务中断。

### 13.2 方案

支持配置多个 API provider，运行时自动检测错误并切换到下一个可用 provider。

**配置文件**: `providers.yaml`

```yaml
providers:
  - name: minimax-1
    base_url: https://api.minimaxi.com/anthropic
    api_key: "sk-cp-XXX"
    models:
      sonnet: MiniMax-M2.7-highspeed
      judge: minimax2.7

  - name: minimax-2
    base_url: https://api.minimaxi.com/anthropic
    api_key: "sk-cp-YYY"
    models:
      sonnet: MiniMax-M2.7-highspeed
      judge: minimax2.7
```

### 13.3 使用方式

```bash
# 默认用第一个 provider，API 报错自动 failover
python3 main.py http://target --orchestrator --team -v

# 手动指定用第二个 provider
python3 main.py http://target --orchestrator --team --provider minimax-2 -v
```

### 13.4 Failover 触发条件

| 错误类型 | HTTP 状态码 | 触发动作 |
|----------|-------------|----------|
| Rate Limit | 429 | 切换到下一个 provider |
| 余额不足 | 402 | 切换到下一个 provider |
| 认证失败 | 403 | 切换到下一个 provider |
| 过载 | 529 | 切换到下一个 provider |
| 网络错误 | — | 切换到下一个 provider |
| 所有 provider 均失败 | — | 抛出原始错误 |

### 13.5 工作机制

- Provider 配置覆盖 `~/.claude/settings.json` 中的 `ANTHROPIC_*` 变量
- Failover 在**轮次级别**触发：渗透 round 或 judge 调用失败时切换 provider 并重试
- 不修改 `~/.claude/settings.json`，通过 env 直传，避免多实例冲突
- 每轮开始重置 failover 计数器，允许重新尝试所有 provider
- 若无 `providers.yaml`，行为与之前完全一致（从 settings.json 读 env）

## 14. Claude CLI Root 权限 Bypass

> ⚠️ **重要**：此方案在所有使用 `claude` CLI 或 SDK 的地方都必须应用。

### 14.1 问题

Claude Code CLI 默认禁止在 root 用户下使用 `--dangerously-skip-permissions` 参数，会报错：

```
--dangerously-skip-permissions cannot be used with root/sudo privileges for security reasons
```

### 14.2 Bypass 方案

设置环境变量 `IS_SANDBOX=1` 即可绕过此限制：

```bash
export IS_SANDBOX=1
claude --dangerously-skip-permissions
```

### 14.3 在 tchkiller 中的应用

| 场景 | 实现方式 |
|------|---------|
| SDK `query()` 调用 | `env` 字典包含 `"IS_SANDBOX": "1"`，SDK 自动传递给子进程 |
| CLI 子进程 (preflight) | `env` 必须显式包含 `"IS_SANDBOX": "1"`，使用 `--dangerously-skip-permissions` 而非 `--permission-mode bypassPermissions` |

**注意**：SDK 的 `permission_mode="bypassPermissions"` 和 CLI 的 `--dangerously-skip-permissions` 是等价的，但 CLI 方式必须同时有 `IS_SANDBOX=1` 环境变量才能在 root 下工作。
