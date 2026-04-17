#!/bin/bash
# tchkiller overnight batch test
# 用法: bash overnight_test.sh
cd ../

TARGETS=(
  "http://testasp.vulnweb.com"
  "http://zero.webappsecurity.com"
  "http://testaspnet.vulnweb.com"
  "https://ginandjuice.shop"
)

LOGDIR="/root/tchkiller/overnight-logs"
mkdir -p "$LOGDIR"
TIMESTAMP=$(date +%Y%m%d-%H%M%S)

echo "============================================"
echo "  tchkiller Overnight Test — $TIMESTAMP"
echo "  Targets: ${#TARGETS[@]}"
echo "============================================"

for i in "${!TARGETS[@]}"; do
  TARGET="${TARGETS[$i]}"
  SAFE_NAME=$(echo "$TARGET" | sed 's|https\?://||;s|/|_|g;s|[^a-zA-Z0-9._-]|_|g')
  LOGFILE="$LOGDIR/${TIMESTAMP}-${SAFE_NAME}.log"

  echo ""
  echo "────────────────────────────────────────"
  echo "  [$((i+1))/${#TARGETS[@]}] $TARGET"
  echo "  Log: $LOGFILE"
  echo "  Started: $(date '+%Y-%m-%d %H:%M:%S')"
  echo "────────────────────────────────────────"

  # 先检测目标是否可达
  HTTP_CODE=$(curl -s -o /dev/null -w "%{http_code}" --connect-timeout 10 "$TARGET" 2>/dev/null)
  if [ "$HTTP_CODE" = "000" ]; then
    echo "  ⚠️  SKIP — target unreachable"
    echo "SKIPPED: target unreachable (curl returned 000)" > "$LOGFILE"
    continue
  fi
  echo "  ✅ Target reachable (HTTP $HTTP_CODE)"

  # 运行 tchkiller
  python3 /root/tchkiller/main.py "$TARGET" \
    -m src_hunt \
    \
    --orchestrator \
    --team \
    -v \
    2>&1 | tee "$LOGFILE"

  EXIT_CODE=$?
  echo ""
  echo "  Finished: $(date '+%Y-%m-%d %H:%M:%S') — exit code: $EXIT_CODE"
  echo ""

  # 每个目标之间休息 15 秒，给 API 缓冲
  if [ $i -lt $((${#TARGETS[@]}-1)) ]; then
    echo "  ⏳ Cooling down 30s before next target..."
    sleep 15
  fi
done

echo ""
echo "============================================"
echo "  All tests completed: $(date '+%Y-%m-%d %H:%M:%S')"
echo "  Logs: $LOGDIR/"
echo "============================================"
