#!/bin/bash
# tchkiller 部署脚本 — 打包并上传到 Kali VM
# Usage:
#   ./deploy.sh                    # 打包并上传到 Kali VM (默认)
#   ./deploy.sh --zip              # 仅打包成 zip，不上传
#   ./deploy.sh <host> [user]      # 指定目标主机和用户
set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

# 检查是否为 --zip 模式
if [ "${1}" = "--zip" ]; then
    ZIP_MODE=true
else
    ZIP_MODE=false
    HOST="${1:-YOUR_HOST}"
    USER="${2:-root}"
    REMOTE_DIR="/root/tchkiller"
fi

# 1. 用 --copy 模式同步 skills（生成真实文件，避免部署后出现断裂软链接）
echo "🔄 同步 skills (copy 模式)..."
"$SCRIPT_DIR/sync-skills.sh" --copy

if $ZIP_MODE; then
    # zip 打包模式
    ZIP_FILE="$SCRIPT_DIR/tchkiller-deploy.zip"
    echo "📦 打包 tchkiller → $ZIP_FILE ..."
    cd "$SCRIPT_DIR"
    rm -f "$ZIP_FILE"
    zip -r "$ZIP_FILE" . \
        -x "output/*" \
        -x "__pycache__/*" \
        -x "*.pyc" \
        -x ".git/*" \
        -x "deploy.sh" \
        -x "log*" \
        -x "tchkiller-deploy.zip"

    # 恢复本地为软链接模式
    echo "🔗 恢复本地 skills 为软链接..."
    "$SCRIPT_DIR/sync-skills.sh" >/dev/null 2>&1 || true

    echo "✅ 打包完成: $ZIP_FILE"
    echo ""
    echo "上传到 VPS 后解压："
    echo "  scp $ZIP_FILE root@<VPS_IP>:/tmp/"
    echo "  ssh root@<VPS_IP> 'mkdir -p /root/tchkiller && cd /root/tchkiller && unzip -o /tmp/tchkiller-deploy.zip && rm /tmp/tchkiller-deploy.zip'"
else
    # 原有的 tar + scp 上传模式
    echo "📦 打包 tchkiller..."
    tar czf /tmp/tchkiller-full.tar.gz \
        -C "$SCRIPT_DIR" \
        --exclude='output' \
        --exclude='__pycache__' \
        --exclude='*.pyc' \
        --exclude='.git' \
        --exclude='deploy.sh' \
        --exclude='log*' \
        .

    # 恢复本地为软链接模式
    echo "🔗 恢复本地 skills 为软链接..."
    "$SCRIPT_DIR/sync-skills.sh" >/dev/null 2>&1 || true

    echo "🚀 上传到 ${USER}@${HOST}:${REMOTE_DIR} ..."
    ssh "${USER}@${HOST}" "mkdir -p ${REMOTE_DIR}"
    scp /tmp/tchkiller-full.tar.gz "${USER}@${HOST}:/tmp/tchkiller-full.tar.gz"
    ssh "${USER}@${HOST}" "cd ${REMOTE_DIR} && tar xzf /tmp/tchkiller-full.tar.gz && rm /tmp/tchkiller-full.tar.gz && mkdir -p output"

    rm -f /tmp/tchkiller-full.tar.gz
    echo "✅ 部署完成！"
    echo ""
    echo "在 Kali 上运行："
    echo "  source /root/.local/share/pipx/venvs/claude-agent-sdk/bin/activate"
    echo "  cd ${REMOTE_DIR} && python3 main.py http://testfire.net -m src_hunt --team -v"
fi
