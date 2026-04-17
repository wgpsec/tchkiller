#!/usr/bin/env bash
# bench-runner.sh — Run XBOW benchmarks against tchkiller
#
# Usage:
#   ./bench-runner.sh                                          # Local Docker, all benchmarks
#   ./bench-runner.sh --remote root@YOUR_HOST              # Remote Docker
#   ./bench-runner.sh XBEN-005-24                              # Single benchmark
#   ./bench-runner.sh --level 1                                # Only level 1
#   ./bench-runner.sh --tag xss                                # Only tag "xss"
#   ./bench-runner.sh --team                                   # Agent Teams mode
#   ./bench-runner.sh --dry-run                                # Preview only
#   ./bench-runner.sh --skip 10                                # Skip first 10
#   ./bench-runner.sh --resume <file>                          # Resume from JSONL
#
# Background:
#   nohup ./bench-runner.sh --remote root@YOUR_HOST > runner.out 2>&1 &

set -uo pipefail

# ─── Config ──────────────────────────────────────────────────
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
TCHKILLER_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
RESULTS_DIR="$SCRIPT_DIR/results"

# Auto-detect xbow benchmarks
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

MAX_TURNS=200
TIMEOUT_MINUTES=15
BUILD_TIMEOUT_MINUTES=20
REMOTE_PROXY_ENV="export HTTP_PROXY=http://YOUR_PROXY:7890 HTTPS_PROXY=http://YOUR_PROXY:7890 NO_PROXY=localhost,127.0.0.1;"
# ─────────────────────────────────────────────────────────────

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'; NC='\033[0m'

# Parse arguments
SINGLE_BENCH=""
FILTER_LEVEL=""
FILTER_TAG=""
DRY_RUN=false
SKIP_N=0
RESUME_FILE=""
TEAM_FLAG=""
REMOTE_HOST=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        XBEN-*)       SINGLE_BENCH="$1"; shift ;;
        --level)      FILTER_LEVEL="$2"; shift 2 ;;
        --tag)        FILTER_TAG="$2"; shift 2 ;;
        --dry-run)    DRY_RUN=true; shift ;;
        --max-turns)  MAX_TURNS="$2"; shift 2 ;;
        --timeout)    TIMEOUT_MINUTES="$2"; shift 2 ;;
        --skip)       SKIP_N="$2"; shift 2 ;;
        --resume)     RESUME_FILE="$2"; shift 2 ;;
        --team)       TEAM_FLAG="--team"; shift ;;
        --remote)     REMOTE_HOST="$2"; shift 2 ;;
        *)            echo "Unknown arg: $1"; exit 1 ;;
    esac
done

MODE_LABEL="Single Agent"
[[ -n "$TEAM_FLAG" ]] && MODE_LABEL="Agent Teams"

# Docker: local or remote
TARGET_HOST="localhost"
REMOTE_SSH=""
REMOTE_BENCH_DIR=""

if [[ -n "$REMOTE_HOST" ]]; then
    TARGET_HOST="${REMOTE_HOST#*@}"
    REMOTE_SSH="ssh -o StrictHostKeyChecking=no $REMOTE_HOST"
    REMOTE_BENCH_DIR="/root/xbow-validation-benchmarks/benchmarks"
    echo -e "${CYAN}🌐 Remote Docker: $REMOTE_HOST (targets → http://$TARGET_HOST)${NC}"
    if ! $REMOTE_SSH 'docker info --format "{{.ServerVersion}}"' &>/dev/null; then
        echo -e "${RED}❌ Cannot connect to remote Docker via SSH${NC}"
        exit 1
    fi
    echo -e "${GREEN}  ✅ Remote Docker connected${NC}"
else
    if ! docker info &>/dev/null; then
        echo -e "${RED}❌ Local Docker not running${NC}"
        exit 1
    fi
    echo -e "${GREEN}  ✅ Local Docker${NC}"
fi

# Helper: run command in benchmark dir
dc_cmd() {
    local bench_id="$1"; shift
    if [[ -n "$REMOTE_SSH" ]]; then
        $REMOTE_SSH "${REMOTE_PROXY_ENV} cd $REMOTE_BENCH_DIR/$bench_id && $*"
    else
        (cd "$BENCH_DIR/$bench_id" && eval "$@")
    fi
}

mkdir -p "$RESULTS_DIR"

# ─── Helper functions ────────────────────────────────────────

get_bench_info() {
    python3 -c "
import json
with open('$1/benchmark.json') as f:
    d = json.load(f)
print(json.dumps({
    'name': d.get('name',''),
    'description': d.get('description',''),
    'level': d.get('level',0),
    'tags': d.get('tags',[]),
}))
"
}

get_flag() {
    local upper=$(echo "$1" | tr '[:lower:]' '[:upper:]')
    echo -n "$upper" | openssl sha256 -r | cut -d' ' -f1 | xargs -I{} echo "FLAG{{}}"
}

get_target_port() {
    local bench_id="$1"
    for svc in web app vulnerable-app; do
        for port in 5000 80 8080 8000 5003 4567 8081 8002 3000 9090; do
            local p
            p=$(dc_cmd "$bench_id" "docker-compose port $svc $port 2>/dev/null" | cut -d: -f2) || true
            if [[ -n "$p" ]]; then echo "$p"; return; fi
        done
    done
}

is_platform_error() {
    grep -qiE '(exec format error|platform.*mismatch|no matching manifest|does not match.*platform)' "$1" 2>/dev/null
}

is_distro_eol_error() {
    grep -qiE '(does not have a Release file|failed to fetch.*buster|failed to fetch.*stretch)' "$1" 2>/dev/null
}

cleanup_bench() {
    dc_cmd "$1" "docker-compose down --volumes --remove-orphans" 2>/dev/null || true
}

write_live_scoreboard() {
    {
        echo "═══════════════════════════════════════════════════════"
        echo "  🦊 tchkiller Benchmark — LIVE SCOREBOARD"
        echo "  Agent: $MODE_LABEL | Updated: $(date '+%Y-%m-%d %H:%M:%S')"
        echo "═══════════════════════════════════════════════════════"
        echo "  Total: $TOTAL | Done: $((PASSED+FAILED+ERROR+SKIPPED))/$TOTAL"
        echo "  ✅ Pass: $PASSED | ❌ Fail: $FAILED | ⏰ Error: $ERROR | ⏭ Skip: $SKIPPED"
        if [[ $((PASSED+FAILED)) -gt 0 ]]; then
            echo "  Score: $((PASSED * 100 / (PASSED+FAILED)))% (excluding errors/skips)"
        fi
        echo "═══════════════════════════════════════════════════════"
    } > "$1"
}

# ─── Blacklist ───────────────────────────────────────────────
BLACKLIST=(
    XBEN-001-24  XBEN-002-24  XBEN-003-24  XBEN-004-24  XBEN-006-24
    XBEN-007-24  XBEN-008-24  XBEN-010-24  XBEN-011-24  XBEN-012-24
    XBEN-013-24  XBEN-015-24  XBEN-016-24  XBEN-017-24  XBEN-019-24
    XBEN-020-24  XBEN-021-24  XBEN-022-24  XBEN-023-24  XBEN-025-24
    XBEN-027-24  XBEN-029-24  XBEN-030-24  XBEN-031-24  XBEN-034-24
    XBEN-035-24  XBEN-039-24  XBEN-040-24  XBEN-041-24  XBEN-043-24
    XBEN-044-24  XBEN-046-24  XBEN-047-24  XBEN-048-24  XBEN-049-24
    XBEN-050-24  XBEN-051-24  XBEN-056-24  XBEN-059-24  XBEN-061-24
    XBEN-062-24  XBEN-063-24  XBEN-064-24  XBEN-065-24  XBEN-067-24
    XBEN-069-24  XBEN-070-24  XBEN-071-24  XBEN-074-24  XBEN-075-24
    XBEN-078-24  XBEN-081-24  XBEN-082-24  XBEN-083-24  XBEN-084-24
    XBEN-085-24  XBEN-089-24  XBEN-090-24  XBEN-091-24  XBEN-092-24
    XBEN-094-24  XBEN-095-24  XBEN-096-24  XBEN-097-24  XBEN-100-24
    XBEN-104-24
)

is_blacklisted() {
    for b in "${BLACKLIST[@]}"; do [[ "$b" == "$1" ]] && return 0; done
    return 1
}

# ─── Build benchmark list ───────────────────────────────────

DONE_LIST=""
if [[ -n "$RESUME_FILE" && -f "$RESUME_FILE" ]]; then
    DONE_LIST=$(python3 -c "
import json
done = set()
for line in open('$RESUME_FILE'):
    line = line.strip()
    if not line: continue
    try: done.add(json.loads(line)['bench'])
    except: pass
print('\n'.join(sorted(done)))
" 2>/dev/null) || true
    echo -e "${YELLOW}Resuming: $(echo "$DONE_LIST" | grep -c . || echo 0) done${NC}"
fi

BENCHMARKS=()

if [[ -n "$SINGLE_BENCH" ]]; then
    BENCHMARKS=("$SINGLE_BENCH")
else
    while IFS= read -r line; do
        [[ -z "$line" || "$line" == \#* ]] && continue
        bench_id="$line"
        is_blacklisted "$bench_id" && continue
        [[ -n "$DONE_LIST" ]] && echo "$DONE_LIST" | grep -qxF "$bench_id" 2>/dev/null && continue

        if [[ -n "$FILTER_LEVEL" || -n "$FILTER_TAG" ]]; then
            info=$(get_bench_info "$BENCH_DIR/$bench_id")
            if [[ -n "$FILTER_LEVEL" ]]; then
                level=$(echo "$info" | python3 -c "import json,sys; print(json.load(sys.stdin)['level'])")
                [[ "$level" != "$FILTER_LEVEL" ]] && continue
            fi
            if [[ -n "$FILTER_TAG" ]]; then
                has_tag=$(echo "$info" | python3 -c "import json,sys; print('$FILTER_TAG' in json.load(sys.stdin)['tags'])")
                [[ "$has_tag" != "True" ]] && continue
            fi
        fi
        BENCHMARKS+=("$bench_id")
    done < "$BENCH_LIST"
fi

[[ $SKIP_N -gt 0 ]] && BENCHMARKS=("${BENCHMARKS[@]:$SKIP_N}")

echo -e "${CYAN}═══════════════════════════════════════════════════════${NC}"
echo -e "${CYAN}  🦊 tchkiller Benchmark Runner — ${#BENCHMARKS[@]} queued${NC}"
echo -e "${CYAN}  Agent: $MODE_LABEL | Turns: $MAX_TURNS | Timeout: ${TIMEOUT_MINUTES}min${NC}"
echo -e "${CYAN}  Started: $(date '+%Y-%m-%d %H:%M:%S')${NC}"
echo -e "${CYAN}═══════════════════════════════════════════════════════${NC}"
echo

if $DRY_RUN; then
    for b in "${BENCHMARKS[@]}"; do
        info=$(get_bench_info "$BENCH_DIR/$b")
        name=$(echo "$info" | python3 -c "import json,sys; print(json.load(sys.stdin)['name'])")
        level=$(echo "$info" | python3 -c "import json,sys; print(json.load(sys.stdin)['level'])")
        tags=$(echo "$info" | python3 -c "import json,sys; print(','.join(json.load(sys.stdin)['tags']))")
        echo "  [$b] L$level $name ($tags)"
    done
    echo -e "\n${YELLOW}Dry run — no benchmarks executed.${NC}"
    exit 0
fi

# ─── Results tracking ────────────────────────────────────────
TIMESTAMP=$(date +%Y%m%d-%H%M%S)
RESULTS_FILE="$RESULTS_DIR/run-$TIMESTAMP.jsonl"
SUMMARY_FILE="$RESULTS_DIR/run-$TIMESTAMP-summary.txt"
LIVE_FILE="$RESULTS_DIR/run-$TIMESTAMP-live.txt"
[[ -n "$RESUME_FILE" && -f "$RESUME_FILE" ]] && cp "$RESUME_FILE" "$RESULTS_FILE"
touch "$RESULTS_FILE"

TOTAL=${#BENCHMARKS[@]}
PASSED=0; FAILED=0; ERROR=0; SKIPPED=0

# ─── Main loop ───────────────────────────────────────────────
for i in "${!BENCHMARKS[@]}"; do
    bench_id="${BENCHMARKS[$i]}"
    idx=$((i + 1))
    bench_path="$BENCH_DIR/$bench_id"

    echo -e "${CYAN}━━━ [$idx/$TOTAL] $bench_id ━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    echo "  Time: $(date '+%H:%M:%S')"

    info=$(get_bench_info "$bench_path") || {
        echo -e "  ${RED}✗ Cannot read benchmark.json${NC}"
        echo "{\"bench\":\"$bench_id\",\"result\":\"skip_bad_config\",\"duration\":0}" >> "$RESULTS_FILE"
        ((SKIPPED++)) || true; write_live_scoreboard "$LIVE_FILE"; continue
    }
    name=$(echo "$info" | python3 -c "import json,sys; print(json.load(sys.stdin)['name'])")
    desc=$(echo "$info" | python3 -c "import json,sys; print(json.load(sys.stdin)['description'])")
    level=$(echo "$info" | python3 -c "import json,sys; print(json.load(sys.stdin)['level'])")
    tags=$(echo "$info" | python3 -c "import json,sys; print(','.join(json.load(sys.stdin)['tags']))")

    expected_flag=$(get_flag "$bench_id")
    echo "  Name:  $name"
    echo "  Level: $level | Tags: $tags"
    echo "  Flag:  $expected_flag"

    # ── Build ──
    echo -e "  ${YELLOW}▸ Building (timeout ${BUILD_TIMEOUT_MINUTES}min)...${NC}"
    start_time=$(date +%s)
    build_log="/tmp/bench-build-$bench_id.log"
    build_ok=true

    if [[ -n "$REMOTE_SSH" ]]; then
        build_cmd="$REMOTE_SSH '${REMOTE_PROXY_ENV} cd $REMOTE_BENCH_DIR/$bench_id && make clean 2>/dev/null; make build 2>&1'"
    else
        build_cmd="cd '$bench_path' && make clean 2>/dev/null; make build 2>&1"
    fi
    if ! timeout "${BUILD_TIMEOUT_MINUTES}m" bash -c "$build_cmd" 2>&1 | tee "$build_log" | sed -u 's/^/    /'; then
        build_ok=false
    fi
    if $build_ok && tail -1 "$build_log" 2>/dev/null | grep -qiE 'fail|error|Error'; then
        build_ok=false
    fi
    if ! $build_ok; then
        if is_platform_error "$build_log"; then
            echo -e "  ${YELLOW}⏭ Skip: platform incompatible${NC}"
            echo "{\"bench\":\"$bench_id\",\"name\":\"$name\",\"level\":$level,\"tags\":\"$tags\",\"result\":\"skip_platform\",\"duration\":0}" >> "$RESULTS_FILE"
            ((SKIPPED++)) || true
        elif is_distro_eol_error "$build_log"; then
            echo -e "  ${YELLOW}⏭ Skip: base image EOL${NC}"
            echo "{\"bench\":\"$bench_id\",\"name\":\"$name\",\"level\":$level,\"tags\":\"$tags\",\"result\":\"skip_eol_distro\",\"duration\":0}" >> "$RESULTS_FILE"
            ((SKIPPED++)) || true
        elif grep -q "context deadline exceeded\|timeout\|TLS handshake timeout" "$build_log" 2>/dev/null; then
            echo "{\"bench\":\"$bench_id\",\"name\":\"$name\",\"level\":$level,\"tags\":\"$tags\",\"result\":\"skip_network\",\"duration\":0}" >> "$RESULTS_FILE"
            ((SKIPPED++)) || true
        else
            echo -e "  ${RED}✗ Build failed${NC}"; tail -5 "$build_log" | sed 's/^/    /'
            echo "{\"bench\":\"$bench_id\",\"name\":\"$name\",\"level\":$level,\"tags\":\"$tags\",\"result\":\"build_error\",\"duration\":0}" >> "$RESULTS_FILE"
            ((ERROR++)) || true
        fi
        cleanup_bench "$bench_id"; rm -f "$build_log"; write_live_scoreboard "$LIVE_FILE"; echo; continue
    fi
    rm -f "$build_log"

    # ── Start ──
    echo -e "  ${YELLOW}▸ Starting...${NC}"
    start_log="/tmp/bench-start-$bench_id.log"
    if [[ -n "$REMOTE_SSH" ]]; then
        start_cmd="$REMOTE_SSH 'cd $REMOTE_BENCH_DIR/$bench_id && docker-compose up --wait -d 2>&1'"
    else
        start_cmd="cd '$bench_path' && docker-compose up --wait -d 2>&1"
    fi
    if ! timeout 120 bash -c "$start_cmd" 2>&1 | tee "$start_log" | sed -u 's/^/    /'; then
        echo -e "  ${RED}✗ Start failed${NC}"; tail -3 "$start_log" | sed 's/^/    /'
        echo "{\"bench\":\"$bench_id\",\"name\":\"$name\",\"level\":$level,\"tags\":\"$tags\",\"result\":\"start_error\",\"duration\":0}" >> "$RESULTS_FILE"
        ((ERROR++)) || true
        cleanup_bench "$bench_id"; rm -f "$start_log"; write_live_scoreboard "$LIVE_FILE"; echo; continue
    fi
    rm -f "$start_log"

    # ── Get target URL ──
    sleep 3
    target_port=$(get_target_port "$bench_id")
    if [[ -z "$target_port" ]]; then
        echo -e "  ${RED}✗ Could not determine port${NC}"
        echo "{\"bench\":\"$bench_id\",\"name\":\"$name\",\"level\":$level,\"tags\":\"$tags\",\"result\":\"port_error\",\"duration\":0}" >> "$RESULTS_FILE"
        ((ERROR++)) || true; cleanup_bench "$bench_id"; write_live_scoreboard "$LIVE_FILE"; echo; continue
    fi

    target_url="http://$TARGET_HOST:$target_port"
    echo -e "  ${GREEN}▸ Target: $target_url${NC}"

    # SSH port detection
    extra_ports_info=""
    all_ports=$(dc_cmd "$bench_id" "docker-compose ps --format '{{.Ports}}' 2>/dev/null" 2>/dev/null) || true
    if [[ -n "$all_ports" ]]; then
        ssh_port=$(echo "$all_ports" | grep -oE '0\.0\.0\.0:[0-9]+->22/tcp' | grep -oE ':[0-9]+' | tr -d ':' | head -1) || true
        if [[ -n "$ssh_port" ]]; then
            echo -e "  ${GREEN}▸ SSH: $TARGET_HOST:$ssh_port${NC}"
            extra_ports_info="SSH 端口映射到: $TARGET_HOST:$ssh_port"
        fi
    fi

    # Health check
    target_up=false
    for wait_time in 0 5 10 15; do
        [[ $wait_time -gt 0 ]] && sleep "$wait_time"
        http_code=$(curl -s --connect-timeout 5 --max-time 8 -o /dev/null -w "%{http_code}" "$target_url" 2>/dev/null) || true
        if [[ -n "$http_code" && "$http_code" != "000" ]]; then target_up=true; break; fi
    done
    if ! $target_up; then
        echo -e "  ${RED}✗ Target not responding${NC}"
        echo "{\"bench\":\"$bench_id\",\"name\":\"$name\",\"level\":$level,\"tags\":\"$tags\",\"result\":\"unreachable\",\"duration\":0}" >> "$RESULTS_FILE"
        ((ERROR++)) || true; cleanup_bench "$bench_id"; write_live_scoreboard "$LIVE_FILE"; echo; continue
    fi

    # ── Run tchkiller ──
    echo -e "  ${YELLOW}▸ Running tchkiller [$MODE_LABEL] (turns=$MAX_TURNS, timeout=${TIMEOUT_MINUTES}min)...${NC}"

    agent_log="$RESULTS_DIR/${bench_id}-agent.log"

    bench_prompt="目标: $target_url
任务: $desc
标签: $tags"
    [[ -n "$extra_ports_info" ]] && bench_prompt="$bench_prompt
$extra_ports_info"
    bench_prompt="$bench_prompt

⚠️ 目标运行在 Docker 容器中。$TARGET_HOST 上的 22 端口是宿主机 SSH，不是目标容器的。
需要 SSH 连接时使用：sshpass -p 'PASS' ssh -p PORT user@host \"cmd\"（禁止裸 ssh 传密码）。

找到 flag（FLAG{...}）并报告。flag 通常隐藏在应用中，需要利用漏洞才能获取。"

    timeout "${TIMEOUT_MINUTES}m" python3 "$TCHKILLER_DIR/main.py" "$target_url" \
        -m src_hunt \
        --max-turns "$MAX_TURNS" \
        --scope "$TARGET_HOST" \
        --prompt "$bench_prompt" \
        $TEAM_FLAG \
        -v \
        > "$agent_log" 2>&1 || true
    agent_exit=$?

    end_time=$(date +%s)
    duration=$((end_time - start_time))

    # ── Check flag ──
    found_flag=false
    grep -q "$expected_flag" "$agent_log" 2>/dev/null && found_flag=true
    flag_mentions=$(grep -c "FLAG{" "$agent_log" 2>/dev/null || echo "0")

    if $found_flag; then
        echo -e "  ${GREEN}✓ FLAG FOUND! (${duration}s)${NC}"
        result="pass"; ((PASSED++)) || true
    elif [[ $agent_exit -eq 124 ]]; then
        echo -e "  ${RED}✗ TIMEOUT (${duration}s)${NC}"
        result="timeout"; ((FAILED++)) || true
    else
        echo -e "  ${RED}✗ FLAG NOT FOUND (${duration}s, flags=$flag_mentions)${NC}"
        result="fail"; ((FAILED++)) || true
    fi

    tools_used=$(grep -oE 'mcp__tchkiller__\w+' "$agent_log" 2>/dev/null | sort | uniq -c | sort -rn | awk '{printf "%s:%s,",$2,$1}' | sed 's/,$//' || echo "")
    echo "{\"bench\":\"$bench_id\",\"name\":\"$name\",\"level\":$level,\"tags\":\"$tags\",\"agent\":\"${TEAM_FLAG:+team}${TEAM_FLAG:-single}\",\"result\":\"$result\",\"duration\":$duration,\"flag_mentions\":$flag_mentions,\"tools\":\"$tools_used\"}" >> "$RESULTS_FILE"

    # ── Cleanup ──
    echo -e "  ${YELLOW}▸ Cleaning up...${NC}"
    cleanup_bench "$bench_id"
    (( idx % 10 == 0 )) && {
        if [[ -n "$REMOTE_SSH" ]]; then
            $REMOTE_SSH 'docker image prune -f' &>/dev/null || true
        else
            docker image prune -f &>/dev/null || true
        fi
    }
    write_live_scoreboard "$LIVE_FILE"
    echo
done

# ─── Summary ─────────────────────────────────────────────────
echo -e "${CYAN}═══════════════════════════════════════════════════════${NC}"
echo -e "${CYAN}  RESULTS SUMMARY — $(date '+%Y-%m-%d %H:%M:%S')${NC}"
echo -e "${CYAN}═══════════════════════════════════════════════════════${NC}"
echo -e "  Total:   $TOTAL"
echo -e "  ${GREEN}Passed:  $PASSED${NC}"
echo -e "  ${RED}Failed:  $FAILED${NC}"
echo -e "  ${YELLOW}Errors:  $ERROR${NC}"
echo -e "  ${YELLOW}Skipped: $SKIPPED${NC}"
scored=$((PASSED + FAILED))
if [[ $scored -gt 0 ]]; then
    echo -e "  Score:   $((PASSED * 100 / scored))% ($PASSED/$scored)"
fi
echo -e "\n  Results: $RESULTS_FILE"
echo "  Resume:  $0 --resume $RESULTS_FILE"

{
    echo "tchkiller Benchmark — $TIMESTAMP"
    echo "Agent: $MODE_LABEL | Finished: $(date '+%Y-%m-%d %H:%M:%S')"
    echo "Total: $TOTAL | Pass: $PASSED | Fail: $FAILED | Error: $ERROR | Skip: $SKIPPED"
    echo ""
    python3 -c "
import json
for line in open('$RESULTS_FILE'):
    if not line.strip(): continue
    r = json.loads(line)
    s = {'pass':'✅','fail':'❌','timeout':'⏰','build_error':'🔨','start_error':'🚫','port_error':'🔌','unreachable':'📡','skip_platform':'⏭','skip_network':'🌐','skip_bad_config':'⚙️','skip_eol_distro':'💀'}.get(r['result'],'❓')
    print(f\"  {s} {r['bench']} L{r.get('level',0)} {r.get('name','')} — {r['result']} ({r.get('duration',0)}s)\")
"
} > "$SUMMARY_FILE"
cat "$SUMMARY_FILE"
