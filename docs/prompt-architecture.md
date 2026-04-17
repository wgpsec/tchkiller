# tchkiller Prompt 注入全景图

> 版本: v1.0.2 | 更新日期: 2026-04-09

本文档描述 tchkiller 的完整 Prompt 注入架构。当需要修改提示词逻辑时，务必参考此文档定位注入点。

## 架构总览

```
┌─────────────────────────────────────────────────────────────┐
│                 Claude Code SDK Runtime                      │
│                                                              │
│  ┌────────────────────────────────────────────────────────┐  │
│  │ Layer 1: Claude Code 内置 Preset（不可修改）            │  │
│  │  → SDK 内置的基础能力指令                               │  │
│  └────────────────────────────────────────────────────────┘  │
│                           ↓                                  │
│  ┌────────────────────────────────────────────────────────┐  │
│  │ Layer 2: CLAUDE.md（自动加载）                          │  │
│  │  → MCP 工具列表 + Skills 用法 + VulnDB 用法             │  │
│  │  文件: CLAUDE.md                                        │  │
│  └────────────────────────────────────────────────────────┘  │
│                           ↓                                  │
│  ┌────────────────────────────────────────────────────────┐  │
│  │ Layer 3: System Prompt（append_system_prompt）          │  │
│  │  → 角色 + 授权范围 + 资源路径 + 渗透方法论               │  │
│  │  构建: prompt/system.py → build_system_prompt()         │  │
│  └────────────────────────────────────────────────────────┘  │
│                           ↓                                  │
│  ┌────────────────────────────────────────────────────────┐  │
│  │ Layer 4: User Prompt（首条用户消息）                     │  │
│  │  → 任务指令 + 赛区策略 + 附加提示 + Skill 推荐           │  │
│  │  构建: prompt/system.py → build_target_prompt()         │  │
│  └────────────────────────────────────────────────────────┘  │
│                           ↓                                  │
│  ┌────────────────────────────────────────────────────────┐  │
│  │ Layer 5: Orchestrator R2+ 注入（仅 --orchestrator）     │  │
│  │  → 上轮漏洞摘要 + Judge 反馈 + 遗漏方向 + 推荐 Skill    │  │
│  │  构建: main.py → run_orchestrator() 内 injection 拼接    │  │
│  └────────────────────────────────────────────────────────┘  │
│                                                              │
└─────────────────────────────────────────────────────────────┘
```

## Layer 详解

### Layer 1: Claude Code 内置 Preset

- **来源**: `claude-agent-sdk` 内置，不可修改
- **内容**: Claude Code 的基础工具使用指令（Bash、Read、Write、Agent 等）
- **维护**: 无需维护

### Layer 2: CLAUDE.md

- **文件**: `CLAUDE.md`（项目根目录）
- **加载方式**: Claude Code 自动检测并加载
- **内容**:
  - MCP 工具清单（`mcp__tchkiller__*` 前缀的所有工具）
  - Skills 渗透技巧库使用方法
  - VulnDB 漏洞知识库使用方法
- **设计原则**: 只放「工具索引」，不放「行为规则」。规则已合并到 Layer 3 System Prompt

### Layer 3: System Prompt

- **构建函数**: `prompt/system.py` → `build_system_prompt(mode, target, scope)`
- **注入方式**: `ClaudeCodeAgent(append_system_prompt=...)`
- **内容组成**:

```
BASE_PROMPT
├── 角色定义: "你是 tchkiller，一个顶级安全专家"
├── 授权范围: 主目标 + 授权 scope 列表
├── 本地资源路径: /pentest/, /pentest/arsenal/, Dic/, nuclei-templates/
└── 渗透方法论（统一，不区分 CTF/渗透）
    ├── 首要行动: 加载 Skill 方法论
    ├── 核心规则: 漏洞记录、flag 提取、evidence_save、VulnDB 强制流程
    └── 工作流: 侦察 → 分析 → 识别 → VulnDB → 漏洞 → 利用 → flag → 证据 → 报告
```

- **关键变更 (v1.0.2)**: 移除了赛区策略注入（原 `modes/{mode}.md`），移至 Layer 4。合并了原 `scenes/ctf.md` 和 `scenes/pentest.md` 的核心规则到 BASE_PROMPT

### Layer 4: User Prompt

- **构建函数**: `prompt/system.py` → `build_target_prompt(target, mode, team, extra_prompt, exclude_vulns, browser)`
- **注入方式**: 作为首条用户消息发送
- **内容组成**:

```
User Prompt
├── 基础任务指令
│   ├── 单 Agent 模式: "开始对 {target} 进行渗透测试"
│   └── Team 模式: 指挥官规则 + 4 步工作流（recon → analyze → exploit → 复盘）
├── 赛区策略（可选）
│   └── modes/{mode}.md 内容注入为 "## 赛区策略"
│       ├── src_hunt.md  — SRC 漏洞猎杀策略
│       ├── cve_cloud.md — CVE + 云安全策略
│       ├── network.md   — 多层网络渗透策略
│       ├── domain.md    — AD 域渗透策略
│       └── auto.md      — 自适应策略
├── 任务详情（可选）
│   └── --prompt 参数内容
├── 排除漏洞类型（可选）
│   └── --profile / --exclude 参数
├── 浏览器工具指南（可选）
│   └── --browser 启用时注入 Playwright 使用策略
└── 推荐 Skill（自动）
    └── suggest_skills() 根据 target + mode + prompt 从 skill frontmatter tags 匹配
        → 格式化为 "## 推荐技巧（根据目标自动匹配）"
```

### Layer 5: Orchestrator R2+ 注入

- **构建位置**: `main.py` → `run_orchestrator()` 函数内，第 2 轮及之后动态拼接
- **注入方式**: 追加到 Layer 4 User Prompt 末尾
- **内容组成**:

```
Orchestrator Injection (R2+)
├── "## ⚠️ 这是第 N 轮渗透"
├── 已发现漏洞（去重后）
│   └── endpoint + vuln_type 维度去重，列出所有已确认漏洞
│       → "不要重复测试这些端点的相同漏洞类型"
├── 决策 Agent 反馈（Judge feedback）
│   └── complete=false 时的反馈文本
├── 遗漏的测试方向（missing_areas）
│   └── "必须优先测试" 的方向列表
└── 评审推荐技巧（R3+, recommended_skills）
    └── Judge 从 Skill Catalog 中推荐的技巧名称
        → "请优先加载"
```

## Judge Agent Prompt

Judge Agent 独立于主 Agent，在 Orchestrator 模式的每轮结束后运行。

- **构建函数**: `prompt/judge.py` → `build_judge_prompt(...)`
- **内容组成**:

```
Judge Prompt
├── 角色: "TCH 智能渗透挑战赛的专业评审官"
├── 任务信息: target, mode, 轮次, 超时
├── 赛区背景（_ARENA_CONTEXTS）
│   └── 按 mode 注入赛区特点 + 评估要点
├── 渗透 Agent 执行结果: 耗时, 轮次, 费用, 停止原因
├── 已发现漏洞列表（从 vulns.json 读取）
├── 证据文件列表（从 evidence/ 目录读取）
├── Flag 状态（统一检测，始终运行）
│   └── 搜索 agent_log + evidence 文件中的 flag{...}
├── 评估方法论（从 judge-ctf + judge-pentest Skill 合并加载）
│   ├── CTF 评估: flag 是否找到 + 未找到时的诊断步骤
│   └── 渗透评估: 攻击面覆盖率检查清单
├── 技巧库（R2+, Skill Catalog 注入）
│   └── 供 Judge 在 recommended_skills 中推荐
└── Agent 最后输出（截取最后 1000 字符）
```

- **输出格式**: JSON (`JUDGE_OUTPUT_FORMAT`)
  ```json
  {
    "complete": bool,
    "confidence": 0-1,
    "reason": "一句话判断理由",
    "feedback": "给渗透 agent 的反馈",
    "missing_areas": ["遗漏方向1", "..."],
    "recommended_skills": ["skill-name-1", "..."]
  }
  ```

## Agent Teams 子 Agent Prompt

当 `--team` 启用时，主 Agent 作为指挥官通过 `Agent()` 工具派发子 agent。

- **子 Agent 类型定义**: `prompt/agents/*.md`
  - `recon.md` — 侦察 agent
  - `analyze.md` — 分析 agent  
  - `exploit.md` — 利用 agent
- **注入方式**: 子 agent 的 system prompt 继承主 Agent 的 CLAUDE.md + Layer 3，任务由指挥官在 `prompt` 参数中描述

## 文件索引

| 文件 | 层级 | 作用 |
|------|------|------|
| `CLAUDE.md` | L2 | MCP 工具 + Skills + VulnDB 索引 |
| `prompt/system.py` | L3+L4 | `build_system_prompt()` + `build_target_prompt()` + Skill 推荐引擎 |
| `prompt/judge.py` | Judge | `build_judge_prompt()` + `_ARENA_CONTEXTS` + `JUDGE_OUTPUT_FORMAT` |
| `prompt/modes/*.md` | L4 | 赛区策略（5 个：auto, src_hunt, cve_cloud, network, domain） |
| `prompt/agents/*.md` | Team | 子 agent 角色定义（3 个：recon, analyze, exploit） |
| `.claude/skills/judge-ctf/` | Judge | CTF 评估方法论 Skill |
| `.claude/skills/judge-pentest/` | Judge | 渗透测试评估方法论 Skill |
| `main.py` | L5 | Orchestrator R2+ 注入逻辑（`run_orchestrator()` 内） |

## Skill 推荐机制

```
R1 (首轮):
  build_target_prompt() → suggest_skills(target, mode, extra_prompt)
    → 从 .claude/skills/*/SKILL.md frontmatter 提取 tags
    → 与 target URL + mode + prompt 上下文 token 匹配
    → 按分数排序，取 top 10，注入到 User Prompt 末尾

R2 (第 2 轮):
  Orchestrator injection → judge 的 missing_areas 注入
    → Agent 根据反馈方向自行加载 Skill

R3+ (第 3 轮起):
  Judge prompt → 注入完整 Skill Catalog
    → Judge 在 recommended_skills 中推荐
    → Orchestrator injection → "评审推荐技巧（必须加载）"
```

## 决策逻辑（Orchestrator）

```
每轮结束后:
  1. 如果 flag_found → 立即结束（complete=true, 不经过 Judge）
  2. 如果达到 max_rounds 或 total_timeout → 结束
  3. 否则 → 运行 Judge Agent 评估
     - Judge complete=true + 有 flag → 结束
     - Judge complete=true + 无 flag → 打印提示，继续深挖
     - Judge complete=false → 继续下一轮，注入 feedback + missing_areas
```

## v1.0.2 变更摘要

| 变更 | 之前 (v1.0.1) | 之后 (v1.0.2) |
|------|---------------|---------------|
| Scene 参数 | `--scene ctf/pentest` CLI 参数 | **移除** — 统一为渗透CTF |
| 渗透方法论 | `scenes/ctf.md` + `scenes/pentest.md` 分别注入 User Prompt | **合并**到 System Prompt `BASE_PROMPT` |
| 赛区策略 | `modes/{mode}.md` 注入 System Prompt | **移至** User Prompt `## 赛区策略` |
| Flag 检测 | 仅 `scene=ctf` 时在 Judge 中检测 | **始终检测** — 不区分场景 |
| Flag 快捷退出 | 仅 `scene=ctf` 时 flag_found → break | **始终生效** — flag_found → 立即结束 |
| Judge complete 逻辑 | CTF→break, pentest→忽略 | **统一** — 有 flag 则 break，无 flag 则继续 |
| CLAUDE.md | 6 条行为规则 + 工具索引 | **仅保留**工具索引（规则已合并到 System Prompt） |
| Judge Skill | `_load_judge_skill(scene)` 按 scene 加载单个 | `_load_judge_skills()` **合并加载**两个 |
