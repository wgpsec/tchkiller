#!/bin/bash
#
# stop_watchdog.sh — 停止 watchdog 及 competition.py
# 被 crontab 每日 18:59 调用，平台维护前自动关停
#

WATCHDOG_PID_FILE="/tmp/tchkiller-watchdog.pid"
COMP_PID_FILE="/tmp/tchkiller-competition.pid"
TMUX_SESSION="tch-comp"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

log() {
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] [stop] $1" >> "${SCRIPT_DIR}/autostart.log"
}

log "========== 定时关停触发 =========="

# 1. 杀 watchdog
if [ -f "$WATCHDOG_PID_FILE" ]; then
    pid=$(cat "$WATCHDOG_PID_FILE" 2>/dev/null)
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
        kill "$pid" 2>/dev/null
        log "已停止 watchdog (PID: $pid)"
    fi
fi

# 2. 等 watchdog cleanup 杀 competition，兜底再杀一次
sleep 3
if [ -f "$COMP_PID_FILE" ]; then
    pid=$(cat "$COMP_PID_FILE" 2>/dev/null)
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
        kill "$pid" 2>/dev/null
        sleep 2
        kill -9 "$pid" 2>/dev/null
        log "已强制停止 competition.py (PID: $pid)"
    fi
fi

# 3. 向 tmux 发 Ctrl-C 兜底
if tmux has-session -t "$TMUX_SESSION" 2>/dev/null; then
    tmux send-keys -t "$TMUX_SESSION" C-c 2>/dev/null
    log "已向 tmux 发送 Ctrl-C"
fi

log "✅ 关停完成，等待明日 08:55 自动启动"
