#!/bin/bash
#
# watchdog.sh — 比赛保活脚本
# 监控 competition.py 是否存活，死了就重启。
# 设计为 5×24h 不间断运行。
#
# Usage:
#   # 基本用法 (后台运行)
#   nohup ./watchdog.sh --server 10.0.0.1:8080 --token <TOKEN> &
#
#   # 指定 worker 数和额外参数
#   ./watchdog.sh --server 10.0.0.1:8080 --token <TOKEN> --workers 3 &
#
#   # 停止 watchdog
#   kill $(cat /tmp/tchkiller-watchdog.pid)
#
#   # 查看实时输出 (tmux)
#   tmux attach -t tch-comp
#

set -uo pipefail
# 注意：不用 set -e，避免子进程非零退出导致 watchdog 自身退出

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PID_FILE="/tmp/tchkiller-watchdog.pid"
LOG_FILE="${SCRIPT_DIR}/watchdog.log"
COMP_PID_FILE="/tmp/tchkiller-competition.pid"
TMUX_SESSION="tch-comp"

# 默认配置
CHECK_INTERVAL=30       # 检查间隔 (秒)
RESTART_DELAY=10        # 重启延迟 (秒)
MAX_RESTART_COUNT=100   # 最大重启次数 (超过后等待更长时间)
RESTART_COOLDOWN=300    # 频繁重启时的冷却时间 (秒)

# 记录 PID
echo $$ > "$PID_FILE"

# 从参数中剥离 --reset / --reset-range（仅首次生效，重启时不应重复清状态）
ORIGINAL_ARGS="$@"
COMP_ARGS_RESTART=$(echo "$ORIGINAL_ARGS" | sed 's/--reset-range//g; s/--reset//g')

restart_count=0
last_restart_time=0
first_run=true

log() {
    local msg="[$(date '+%Y-%m-%d %H:%M:%S')] $1"
    echo "$msg"
    echo "$msg" >> "$LOG_FILE"
}

cleanup() {
    log "Watchdog 收到终止信号，正在清理..."
    if [ -f "$COMP_PID_FILE" ]; then
        local pid
        pid=$(cat "$COMP_PID_FILE" 2>/dev/null || echo "")
        if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
            log "终止 competition.py (PID: $pid)"
            kill "$pid" 2>/dev/null || true
            sleep 2
            kill -9 "$pid" 2>/dev/null || true
        fi
        rm -f "$COMP_PID_FILE"
    fi
    rm -f "$PID_FILE"
    # 保留 tmux session 以便查看最后输出
    if tmux has-session -t "$TMUX_SESSION" 2>/dev/null; then
        log "💡 tmux 会话已保留: tmux attach -t $TMUX_SESSION"
    fi
    log "Watchdog 已退出"
    exit 0
}

trap cleanup SIGTERM SIGINT SIGHUP

is_competition_running() {
    # Method 1: PID 文件
    if [ -f "$COMP_PID_FILE" ]; then
        local pid
        pid=$(cat "$COMP_PID_FILE" 2>/dev/null || echo "")
        if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
            return 0
        fi
    fi
    # Method 2: 检查 tmux pane 内是否有 python3 子进程
    if tmux has-session -t "$TMUX_SESSION" 2>/dev/null; then
        local shell_pid
        shell_pid=$(tmux list-panes -t "$TMUX_SESSION" -F '#{pane_pid}' 2>/dev/null | head -1)
        if [ -n "$shell_pid" ] && pgrep -P "$shell_pid" python3 >/dev/null 2>&1; then
            return 0
        fi
    fi
    return 1
}

interruptible_sleep() {
    # sleep 拆成 1s 小段，使 trap 能及时响应
    local remaining=$1
    while [ "$remaining" -gt 0 ]; do
        sleep 1
        remaining=$((remaining - 1))
    done
}

start_competition() {
    local now
    now=$(date +%s)

    # 频繁重启保护
    if [ $restart_count -gt 5 ]; then
        local elapsed=$((now - last_restart_time))
        if [ $elapsed -lt 60 ]; then
            log "⚠️ 频繁重启 (${restart_count}次)，冷却 ${RESTART_COOLDOWN}s..."
            interruptible_sleep $RESTART_COOLDOWN
        fi
    fi

    if [ $restart_count -ge $MAX_RESTART_COUNT ]; then
        log "❌ 已达最大重启次数 ($MAX_RESTART_COUNT)，进入长时间等待..."
        interruptible_sleep 3600
        restart_count=0
    fi

    # 首次运行用原始参数（可能含 --reset），后续重启用剥离版 + --resume
    local args
    if [ "$first_run" = true ]; then
        args="$ORIGINAL_ARGS"
        # 如果用户没传 --resume 也没传 --reset，首次也加 --resume
        if [[ ! "$args" =~ "--resume" ]] && [[ ! "$args" =~ "--reset" ]]; then
            args="$args --resume"
        fi
        first_run=false
    else
        args="$COMP_ARGS_RESTART"
        if [[ ! "$args" =~ "--resume" ]]; then
            args="$args --resume"
        fi
    fi

    log "🚀 启动 competition.py (第 $((restart_count + 1)) 次)..."
    log "   参数: $args"

    # 创建或复用 tmux session
    if tmux has-session -t "$TMUX_SESSION" 2>/dev/null; then
        # 复用现有 session — 先发 Ctrl-C 停掉残留进程
        tmux send-keys -t "$TMUX_SESSION" C-c "" 2>/dev/null || true
        sleep 1
    else
        tmux new-session -d -s "$TMUX_SESSION" -x 220 -y 50
        # 激活 Python 虚拟环境
        tmux send-keys -t "$TMUX_SESSION" \
            "source /root/.local/share/pipx/venvs/claude-agent-sdk/bin/activate" Enter
        sleep 1
    fi

    # 在 tmux 内添加重启分隔线并执行
    tmux send-keys -t "$TMUX_SESSION" "" Enter
    tmux send-keys -t "$TMUX_SESSION" \
        "echo '====== 🚀 RUN #$((restart_count + 1)) | $(date \"+%Y-%m-%d %H:%M:%S\") ======'" Enter
    tmux send-keys -t "$TMUX_SESSION" \
        "cd $SCRIPT_DIR && python3 competition.py $args" Enter

    # 等待进程启动，获取 PID
    sleep 3
    local shell_pid
    shell_pid=$(tmux list-panes -t "$TMUX_SESSION" -F '#{pane_pid}' 2>/dev/null | head -1)
    local pid=""
    if [ -n "$shell_pid" ]; then
        pid=$(pgrep -P "$shell_pid" python3 2>/dev/null | head -1)
    fi

    if [ -n "$pid" ]; then
        echo "$pid" > "$COMP_PID_FILE"
        log "   PID: $pid (tmux: $TMUX_SESSION)"
    else
        log "   ⚠️ 无法获取PID，将通过 tmux 会话状态检测"
    fi

    restart_count=$((restart_count + 1))
    last_restart_time=$now
}

# ---------------------------------------------------------------------------
# Main loop
# ---------------------------------------------------------------------------

log "="
log "🐕 TCH Watchdog 启动"
log "   PID: $$"
log "   参数: $ORIGINAL_ARGS"
log "   检查间隔: ${CHECK_INTERVAL}s"
log "   tmux 会话: $TMUX_SESSION (tmux attach -t $TMUX_SESSION)"
log "="

# 首次启动
start_competition

while true; do
    interruptible_sleep "$CHECK_INTERVAL"

    if ! is_competition_running; then
        log "⚠️ competition.py 已停止，${RESTART_DELAY}s 后重启..."
        interruptible_sleep "$RESTART_DELAY"

        # 再确认一次
        if ! is_competition_running; then
            start_competition
        fi
    fi
done
