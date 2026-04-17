#!/bin/bash
#
# autostart.sh — 幂等启动器
# 被 crontab / systemd / @reboot 调用，安全地启动 watchdog.sh。
# 多次调用不会重复启动（幂等）。
#
# 使用前: 修改下面的 COMP_SERVER / COMP_TOKEN / COMP_WORKERS 配置
#

set -uo pipefail

# ========================= 比赛配置 (赛前修改) =========================
COMP_SERVER="YOUR_SERVER:8000"
COMP_TOKEN="YOUR_TOKEN_HERE"
COMP_WORKERS=3
COMP_EXTRA_ARGS="--browser"  # 额外参数，留空则不加
# ======================================================================

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
WATCHDOG_PID_FILE="/tmp/tchkiller-watchdog.pid"
LOG_FILE="${SCRIPT_DIR}/autostart.log"

log() {
    local msg="[$(date '+%Y-%m-%d %H:%M:%S')] [autostart] $1"
    echo "$msg" >> "$LOG_FILE"
}

# 检查 watchdog 是否已在运行
is_watchdog_running() {
    if [ -f "$WATCHDOG_PID_FILE" ]; then
        local pid
        pid=$(cat "$WATCHDOG_PID_FILE" 2>/dev/null || echo "")
        if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
            return 0
        fi
    fi
    # 备选：通过进程名检查
    if pgrep -f "watchdog.sh.*--server" >/dev/null 2>&1; then
        return 0
    fi
    return 1
}

main() {
    log "========== autostart 触发 =========="

    # 幂等检查
    if is_watchdog_running; then
        log "✅ watchdog 已在运行，跳过启动"
        exit 0
    fi

    log "watchdog 未运行，准备启动..."

    # 构建参数
    local args="--server $COMP_SERVER --token $COMP_TOKEN --workers $COMP_WORKERS"
    if [ -n "${COMP_EXTRA_ARGS:-}" ]; then
        args="$args $COMP_EXTRA_ARGS"
    fi

    # 启动 watchdog（nohup 后台运行）
    cd "$SCRIPT_DIR"
    nohup ./watchdog.sh $args >> "$LOG_FILE" 2>&1 &
    local pid=$!

    log "🚀 watchdog 已启动 (PID: $pid)"
    log "   参数: $args"
    log "   查看输出: tmux attach -t tch-comp"

    # 验证启动成功
    sleep 3
    if kill -0 "$pid" 2>/dev/null; then
        log "✅ 启动确认成功"
    else
        log "❌ 启动可能失败，请检查日志"
        exit 1
    fi
}

main "$@"
