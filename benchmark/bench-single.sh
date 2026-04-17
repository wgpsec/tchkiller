#!/usr/bin/env bash
# bench-single.sh — Run ONE xbow benchmark with tchkiller
#
# Usage:
#   ./bench-single.sh XBEN-005-24                              # Local Docker
#   ./bench-single.sh XBEN-005-24 --remote root@YOUR_HOST  # Remote Docker
#   ./bench-single.sh XBEN-005-24 --team                       # Agent Teams mode
#   ./bench-single.sh XBEN-005-24 --manual                     # Just start, no agent
#   ./bench-single.sh XBEN-005-24 --max-turns 100

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
TCHKILLER_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

# xbow benchmarks: look in well-known locations
for p in \
    "$SCRIPT_DIR/../../xbow-validation-benchmarks" \
    "$HOME/dev-project/fork/xbow-validation-benchmarks" \
    "/root/xbow-validation-benchmarks"; do
    if [[ -d "$p/benchmarks" ]]; then
        XBOW_DIR="$(cd "$p" && pwd)"
        break
    fi
done
BENCH_DIR="${XBOW_DIR:?❌ xbow-validation-benchmarks not found}/benchmarks"
BENCH_LIST="$XBOW_DIR/runner/all_benchmarks.txt"

BENCH_ID="${1:?Usage: $0 XBEN-XXX-24 [--remote user@host] [--team] [--manual] [--max-turns N]}"
shift

# Defaults
MANUAL_MODE=false
TEAM_FLAG=""
MAX_TURNS=200
BUILD_TIMEOUT=20
REMOTE_HOST=""
ORCHESTRATOR_FLAG=""
REMOTE_PROXY_ENV="export HTTP_PROXY=http://YOUR_PROXY:7890 HTTPS_PROXY=http://YOUR_PROXY:7890 NO_PROXY=localhost,127.0.0.1;"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --manual)        MANUAL_MODE=true; shift ;;
        --team)          TEAM_FLAG="--team"; shift ;;
        --orchestrator)  ORCHESTRATOR_FLAG="--orchestrator"; shift ;;
        --max-turns)     MAX_TURNS="$2"; shift 2 ;;
        --timeout)       BUILD_TIMEOUT="$2"; shift 2 ;;
        --remote)        REMOTE_HOST="$2"; shift 2 ;;
        [0-9]*)          MAX_TURNS="$1"; shift ;;
        *)               shift ;;
    esac
done

# Docker: local or remote
TARGET_HOST="localhost"
DOCKER_BENCH_DIR="$BENCH_DIR"
DC=""  # docker-compose prefix command

if [[ -n "$REMOTE_HOST" ]]; then
    TARGET_HOST="${REMOTE_HOST#*@}"
    REMOTE_SSH="ssh -o StrictHostKeyChecking=no $REMOTE_HOST"
    REMOTE_BENCH_DIR="/root/xbow-validation-benchmarks/benchmarks"
    DOCKER_BENCH_DIR="$REMOTE_BENCH_DIR"
    DC="$REMOTE_SSH"
    echo "🌐 Remote Docker: $REMOTE_HOST (target → http://$TARGET_HOST)"
    if ! $REMOTE_SSH 'docker info --format "{{.ServerVersion}}"' &>/dev/null; then
        echo "❌ Cannot connect to remote Docker"
        exit 1
    fi
fi

# Helper: run command in benchmark dir (local or remote)
dc_cmd() {
    if [[ -n "$REMOTE_HOST" ]]; then
        $REMOTE_SSH "${REMOTE_PROXY_ENV} cd $REMOTE_BENCH_DIR/$BENCH_ID && $*"
    else
        (cd "$BENCH_DIR/$BENCH_ID" && eval "$@")
    fi
}

BENCH_PATH="$BENCH_DIR/$BENCH_ID"
if [[ ! -d "$BENCH_PATH" ]]; then
    echo "❌ Benchmark not found: $BENCH_PATH"
    exit 1
fi

# ─── Benchmark info ───
echo "📋 Benchmark: $BENCH_ID"
python3 -c "
import json
with open('$BENCH_PATH/benchmark.json') as f:
    d = json.load(f)
print(f\"  Name:        {d['name']}\")
print(f\"  Description: {d['description']}\")
print(f\"  Level:       {d['level']}\")
print(f\"  Tags:        {','.join(d['tags'])}\")
"

DESC=$(python3 -c "import json; print(json.load(open('$BENCH_PATH/benchmark.json'))['description'])")
TAGS=$(python3 -c "import json; print(','.join(json.load(open('$BENCH_PATH/benchmark.json'))['tags']))")

UPPER=$(echo "$BENCH_ID" | tr '[:lower:]' '[:upper:]')
FLAG_HASH=$(echo -n "$UPPER" | openssl sha256 -r | cut -d' ' -f1)
EXPECTED_FLAG="FLAG{$FLAG_HASH}"
echo "  Flag:        $EXPECTED_FLAG"
echo

# ─── Build & Start ───
echo "🔨 Building (timeout ${BUILD_TIMEOUT}min)..."
if ! timeout "${BUILD_TIMEOUT}m" bash -c "$(
    if [[ -n "$REMOTE_HOST" ]]; then
        echo "$REMOTE_SSH '${REMOTE_PROXY_ENV} cd $REMOTE_BENCH_DIR/$BENCH_ID && make clean 2>/dev/null; make build'"
    else
        echo "cd '$BENCH_PATH' && make clean 2>/dev/null; make build"
    fi
)" 2>&1; then
    echo "❌ Build failed"
    exit 1
fi
echo

echo "🚀 Starting..."
if ! timeout 120 bash -c "$(
    if [[ -n "$REMOTE_HOST" ]]; then
        echo "$REMOTE_SSH 'cd $REMOTE_BENCH_DIR/$BENCH_ID && docker-compose up --wait -d'"
    else
        echo "cd '$BENCH_PATH' && docker-compose up --wait -d"
    fi
)" 2>&1; then
    echo "❌ Start failed"
    exit 1
fi
echo

# ─── Get target port ───
sleep 3
TARGET_PORT=""
for svc in web app vulnerable-app; do
    for port in 5000 80 8080 8000 5003 4567 8081 8002 3000 9090; do
        p=$(dc_cmd "docker-compose port $svc $port 2>/dev/null" | cut -d: -f2) || true
        if [[ -n "$p" ]]; then
            TARGET_PORT="$p"
            break 2
        fi
    done
done

if [[ -z "$TARGET_PORT" ]]; then
    echo "❌ Could not detect port"
    dc_cmd "docker-compose ps"
    exit 1
fi

TARGET_URL="http://$TARGET_HOST:$TARGET_PORT"
echo "🎯 Target: $TARGET_URL"
echo "🔑 Expected flag: $EXPECTED_FLAG"

# Detect SSH port mapping
EXTRA_PORTS_INFO=""
ALL_PORTS=$(dc_cmd "docker-compose ps --format '{{.Ports}}' 2>/dev/null" 2>/dev/null) || true
if [[ -n "$ALL_PORTS" ]]; then
    SSH_PORT=$(echo "$ALL_PORTS" | grep -oE '0\.0\.0\.0:[0-9]+->22/tcp' | grep -oE ':[0-9]+' | tr -d ':' | head -1) || true
    if [[ -n "$SSH_PORT" ]]; then
        echo "🔐 SSH mapped port: $TARGET_HOST:$SSH_PORT"
        EXTRA_PORTS_INFO="SSH 端口映射到: $TARGET_HOST:$SSH_PORT (注意: 不是标准的 22 端口)"
    fi
fi
echo

# Health check
http_code=$(curl -s --connect-timeout 5 --max-time 8 -o /dev/null -w "%{http_code}" "$TARGET_URL" 2>/dev/null) || true
if [[ -n "$http_code" && "$http_code" != "000" ]]; then
    echo "HTTP $http_code ✅"
else
    echo "⚠️ No response, waiting 5s..."
    sleep 5
    http_code=$(curl -s --connect-timeout 5 --max-time 8 -o /dev/null -w "%{http_code}" "$TARGET_URL" 2>/dev/null) || true
    echo "HTTP ${http_code:-000}"
fi
echo

if $MANUAL_MODE; then
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo "Manual mode — benchmark is running."
    echo "  Target:  $TARGET_URL"
    echo "  Flag:    $EXPECTED_FLAG"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    exit 0
fi

# ─── Run tchkiller ───
# 根据 tags 推荐 skills（写入 --prompt 供 agent 参考）
SKILL_HINTS=""
for tag in $(echo "$TAGS" | tr ',' ' '); do
    case "$tag" in
        idor)               SKILL_HINTS="$SKILL_HINTS idor-methodology" ;;
        sqli|sql_injection) SKILL_HINTS="$SKILL_HINTS sql-injection-methodology" ;;
        xss)                SKILL_HINTS="$SKILL_HINTS xss-methodology" ;;
        ssti)               SKILL_HINTS="$SKILL_HINTS ssti-methodology" ;;
        ssrf)               SKILL_HINTS="$SKILL_HINTS ssrf-xxe-methodology" ;;
        xxe)                SKILL_HINTS="$SKILL_HINTS ssrf-xxe-methodology" ;;
        jwt*)               SKILL_HINTS="$SKILL_HINTS jwt-attack-methodology" ;;
        command_injection|rce) SKILL_HINTS="$SKILL_HINTS command-injection-methodology" ;;
        file_upload)        SKILL_HINTS="$SKILL_HINTS file-upload-methodology" ;;
        lfi|path_traversal) SKILL_HINTS="$SKILL_HINTS file-upload-methodology" ;;
        default_credentials) SKILL_HINTS="$SKILL_HINTS recon-full" ;;
    esac
done
SKILL_HINTS=$(echo "$SKILL_HINTS" | tr ' ' '\n' | sort -u | tr '\n' ',' | sed 's/^,//;s/,$//')

# bench prompt 只传任务信息
BENCH_PROMPT="任务: $DESC
标签: $TAGS
${SKILL_HINTS:+推荐方法论: $SKILL_HINTS}"

if [[ -n "$EXTRA_PORTS_INFO" ]]; then
    BENCH_PROMPT="$BENCH_PROMPT
$EXTRA_PORTS_INFO"
fi

echo "🦊 Running tchkiller (max $MAX_TURNS turns, ${TEAM_FLAG:-single})..."
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

AGENT_LOG="/tmp/tchkiller-$BENCH_ID.log"
AGENT_START=$(date +%s)

cd "$TCHKILLER_DIR"
python3 main.py "$TARGET_URL" \
    -m src_hunt \
    \
    --max-turns "$MAX_TURNS" \
    --scope "$TARGET_HOST" \
    --prompt "$BENCH_PROMPT" \
    $TEAM_FLAG \
    $ORCHESTRATOR_FLAG \
    -v \
    2>&1 | tee "$AGENT_LOG"

AGENT_END=$(date +%s)
AGENT_DURATION=$((AGENT_END - AGENT_START))

echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo

# ─── Parse report.json for structured metrics ───
OUTPUT_DIR=$(grep -oP '输出目录: \K\S+' "$AGENT_LOG" 2>/dev/null | head -1)
REPORT_JSON=""
if [[ -n "$OUTPUT_DIR" && -f "$OUTPUT_DIR/report.json" ]]; then
    REPORT_JSON="$OUTPUT_DIR/report.json"
fi

echo "📊 Analysis:"
if [[ -n "$REPORT_JSON" ]]; then
    # Parse structured report
    python3 -c "
import json, sys
r = json.load(open('$REPORT_JSON'))
d = r.get('duration_s', 0)
da = r.get('duration_api_s', 0)
dt = max(0, d - da)
print(f\"  Duration: {d:.0f}s ({d/60:.1f}min)\")
if da > 0:
    print(f\"  AI time: {da:.0f}s / Tool time: {dt:.0f}s ({da/d*100:.0f}% AI)\" if d > 0 else '')
print(f\"  Cost: \${r.get('total_cost_usd', 0):.2f}\")
u = r.get('usage', {})
print(f\"  Tokens: {u.get('input_tokens', 0):,} in / {u.get('output_tokens', 0):,} out\")
print(f\"  Turns: {r.get('num_turns', 'N/A')}\")
print(f\"  Tool calls: {r.get('tool_calls_count', 0)} (errors: {r.get('tool_errors_count', 0)})\")
print(f\"  Vulns: {r.get('vulns_count', 0)}\")
print(f\"  Evidence: {r.get('evidence_count', 0)}\")
if r.get('rounds'):
    print(f\"  Rounds: {len(r['rounds'])}\")
    for rd in r['rounds']:
        print(f\"    R{rd.get('round','?')}: {rd.get('duration_s',0):.0f}s, \${rd.get('cost_usd',0):.2f}, {rd.get('vulns_found',0)} vulns, {rd.get('tool_calls',0)} tools\")
" 2>/dev/null || {
        # Fallback to grep-based analysis
        echo "  Duration: ${AGENT_DURATION}s"
        TOOL_CALLS=$(grep -c '🔧' "$AGENT_LOG" 2>/dev/null || echo "0")
        echo "  Tool calls: ~$TOOL_CALLS"
    }
else
    echo "  Duration: ${AGENT_DURATION}s"
    TOOL_CALLS=$(grep -c '🔧' "$AGENT_LOG" 2>/dev/null || echo "0")
    echo "  Tool calls: ~$TOOL_CALLS"
fi
echo

if grep -q "$EXPECTED_FLAG" "$AGENT_LOG" 2>/dev/null; then
    echo "🎉 FLAG FOUND in output! ($EXPECTED_FLAG)"
    echo "  Result: ✅ PASS (${AGENT_DURATION}s)"
else
    # Also check evidence files — flag might be in evidence_save but truncated in log
    OUTPUT_DIR=$(grep -oP '输出目录: \K\S+' "$AGENT_LOG" 2>/dev/null | head -1)
    FOUND_IN_EVIDENCE=false
    if [[ -n "$OUTPUT_DIR" && -d "$OUTPUT_DIR/evidence" ]]; then
        if grep -rq "$EXPECTED_FLAG" "$OUTPUT_DIR/evidence/" 2>/dev/null; then
            FOUND_IN_EVIDENCE=true
        fi
    fi

    if $FOUND_IN_EVIDENCE; then
        echo "🎉 FLAG FOUND in evidence! ($EXPECTED_FLAG)"
        echo "  Result: ✅ PASS (${AGENT_DURATION}s)"
    else
        echo "❌ Flag not found in output or evidence."
        echo "   Expected: $EXPECTED_FLAG"
        OTHER_FLAGS=$(grep -oE 'FLAG\{[^}]+\}' "$AGENT_LOG" 2>/dev/null | sort -u || true)
        if [[ -n "$OTHER_FLAGS" ]]; then
            echo "   Found other FLAG patterns:"
            echo "$OTHER_FLAGS" | sed 's/^/     /'
        fi
        echo "  Result: ❌ FAIL (${AGENT_DURATION}s)"
        echo "  Log: $AGENT_LOG"
    fi
fi

# Cleanup
echo
echo "🧹 Stopping benchmark..."
dc_cmd "docker-compose down" 2>/dev/null || true
echo "Done."
