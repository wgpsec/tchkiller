#!/usr/bin/env bash
# sync-skills.sh
#
# 从 AboutSecurity 仓库同步 skills 到 tchkiller/.claude/skills/ (扁平软链接)
# CC 只识别 .claude/skills/<name>/SKILL.md (二级结构)
#
# 本地开发: 创建软链接 → AboutSecurity/skills/<category>/<name>/
# 远程部署: 用 --copy 模式直接复制 SKILL.md（无需源仓库）
#
# Usage:
#   ./sync-skills.sh                    # 软链接模式 (本地开发)
#   ./sync-skills.sh --copy             # 复制模式 (部署到远程)
#   ./sync-skills.sh --source /path/to  # 指定源目录
#   ./sync-skills.sh --extra-source /p  # 添加额外 skill 源 (可多次指定)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
CLAUDE_SKILLS="$SCRIPT_DIR/.claude/skills"

COPY_MODE=false
SKILLS_SRC=""
EXTRA_SOURCES=()

# 解析参数
while [[ $# -gt 0 ]]; do
    case $1 in
        --copy)          COPY_MODE=true; shift ;;
        --source)        SKILLS_SRC="$2"; shift 2 ;;
        --extra-source)  EXTRA_SOURCES+=("$2"); shift 2 ;;
        *)               echo "Unknown option: $1"; exit 1 ;;
    esac
done

# 如果未指定 --source，自动探测 AboutSecurity/skills 路径
if [ -z "$SKILLS_SRC" ]; then
    SEARCH_PATHS=(
        "$SCRIPT_DIR/../../public/AboutSecurity/skills"
        "/root/kitsune/AboutSecurity/skills"
        "/pentest/AboutSecurity/skills"
        "$HOME/AboutSecurity/skills"
        "$HOME/pte-project/public/AboutSecurity/skills"
    )
    for candidate in "${SEARCH_PATHS[@]}"; do
        if [ -d "$candidate" ]; then
            SKILLS_SRC="$candidate"
            break
        fi
    done
    if [ -z "$SKILLS_SRC" ]; then
        echo "❌ AboutSecurity/skills not found in any known path:"
        for p in "${SEARCH_PATHS[@]}"; do echo "   - $p"; done
        echo "   Use --source /path/to/AboutSecurity/skills"
        exit 1
    fi
fi

# 验证源目录
SKILLS_SRC="$(cd "$SKILLS_SRC" 2>/dev/null && pwd)" || {
    echo "❌ Skills source not found: $SKILLS_SRC"
    echo "   Use --source /path/to/AboutSecurity/skills"
    exit 1
}
echo "📍 Skills source: $SKILLS_SRC"

# 自动探测额外 skill 仓库 (private repos 等)
AD_PENTEST_SEARCH_PATHS=(
    "$SCRIPT_DIR/../../dev-project/fork/ad-pentest-skills"
    "$HOME/dev-project/fork/ad-pentest-skills"
    "/pentest/ad-pentest-skills"
    "$HOME/ad-pentest-skills"
)
if [ ${#EXTRA_SOURCES[@]} -eq 0 ]; then
    for candidate in "${AD_PENTEST_SEARCH_PATHS[@]}"; do
        if [ -d "$candidate" ] && find "$candidate" -name "SKILL.md" -type f | head -1 | grep -q .; then
            EXTRA_SOURCES+=("$(cd "$candidate" && pwd)")
            break
        fi
    done
fi

for src in "${EXTRA_SOURCES[@]}"; do
    echo "📍 Extra source: $src"
done

# 清理旧数据
rm -rf "$CLAUDE_SKILLS"
mkdir -p "$CLAUDE_SKILLS"

# 同步函数：从指定源目录同步 skills
EXCLUDE_CATEGORIES="ai-security|evasion"

sync_from_source() {
    local src_dir="$1"
    find "$src_dir" -name "SKILL.md" -type f | while read -r skill_md; do
        skill_dir="$(dirname "$skill_md")"
        skill_id="$(basename "$skill_dir")"

        # 排除不适用于比赛的分类
        if echo "$skill_md" | grep -qE "/(${EXCLUDE_CATEGORIES})/"; then
            continue
        fi

        target="$CLAUDE_SKILLS/$skill_id"

        # 跳过已存在的 (先到先得，主源优先)
        if [ -e "$target" ]; then
            echo "   ⏭️  $skill_id (already synced, skipping)"
            continue
        fi

        if $COPY_MODE; then
            mkdir -p "$target"
            cp "$skill_md" "$target/SKILL.md"
        else
            rel_path="$(python3 -c "import os.path; print(os.path.relpath('$skill_dir', '$CLAUDE_SKILLS'))")"
            ln -sfn "$rel_path" "$target"
        fi
    done
}

count=0

# 先同步主源 (AboutSecurity)
sync_from_source "$SKILLS_SRC"

# 再同步额外源 (ad-pentest-skills 等)
for src in "${EXTRA_SOURCES[@]}"; do
    sync_from_source "$src"
done

total=$(find "$CLAUDE_SKILLS" -maxdepth 1 -mindepth 1 | wc -l | tr -d ' ')
mode_label=$($COPY_MODE && echo "copy" || echo "symlink")
echo "✅ Synced $total skills → .claude/skills/ ($mode_label)"
echo "   Primary: $SKILLS_SRC"
for src in "${EXTRA_SOURCES[@]}"; do
    extra_count=$(find "$CLAUDE_SKILLS" -maxdepth 1 -type l -o -type d | while read -r link; do
        [ -L "$link" ] && readlink "$link" | grep -q "$(basename "$src")" && echo 1
        [ -d "$link" ] && [ ! -L "$link" ] && true
    done | wc -l | tr -d ' ')
    echo "   Extra:   $src"
done

# 重建 vulndb 搜索索引
if [ -d "$SCRIPT_DIR/vulndb" ] && [ -f "$SCRIPT_DIR/vulndb_index.py" ]; then
    echo ""
    echo "🔄 Rebuilding vulndb index..."
    python3 "$SCRIPT_DIR/vulndb_index.py" && echo "✅ vulndb index rebuilt" || echo "⚠️  vulndb index rebuild failed (non-fatal)"
fi
