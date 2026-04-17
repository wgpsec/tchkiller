# tchkiller Kali Docker 环境
# 用于运行 AI 渗透测试 Agent

FROM kalilinux/kali-rolling:latest

LABEL maintainer="tchkiller"
LABEL description="Kali Linux environment for tchkiller AI penetration testing agent"

# 避免交互式提示
ENV DEBIAN_FRONTEND=noninteractive
ENV TZ=Asia/Shanghai

# 切换为阿里云国内源（HTTP 协议，避免 SSL 问题）
RUN echo "deb http://mirrors.aliyun.com/kali kali-rolling main non-free contrib" > /etc/apt/sources.list \
    && echo "deb-src http://mirrors.aliyun.com/kali kali-rolling main non-free contrib" >> /etc/apt/sources.list

# ── 系统层：kali-linux-default 一把梭 ─────────────────────
# 涵盖 nmap, sqlmap, metasploit, john, hydra, hashcat, burpsuite,
# wireshark, seclists, wordlists, exploitdb, gobuster, dirb, nikto,
# ffuf, netcat, tcpdump, python3, curl, wget, git, vim 等
RUN apt-get update \
    && apt-get install -y kali-linux-default 

# ── Node.js（Claude Code CLI 需要）─────────────────────────
RUN apt-get update && apt-get install -y --no-install-recommends \
    nodejs \
    npm \
    && rm -rf /var/lib/apt/lists/*

# ── Claude Code CLI ────────────────────────────────────────
RUN npm install -g @anthropic-ai/claude-code

# ── uv（替代 pip/pipx，极速 Python 包管理）─────────────────
RUN curl -LsSf https://astral.sh/uv/install.sh | sh
ENV PATH="/root/.local/bin:${PATH}"

# ── 工作目录 ───────────────────────────────────────────────
WORKDIR /root/tchkiller

# ── Python 依赖（利用 Docker 缓存，先拷贝 pyproject.toml）──
COPY pyproject.toml .
RUN uv venv /root/tchkiller/.venv \
    && uv pip install --index-url https://mirrors.aliyun.com/pypi/simple/ -r pyproject.toml

# ── 拷贝项目源码 ───────────────────────────────────────────
COPY . .

# ── 构建 vulndb 索引 ──────────────────────────────────────
RUN .venv/bin/python vulndb_index.py

# ── 环境变量 ───────────────────────────────────────────────
ENV VIRTUAL_ENV="/root/tchkiller/.venv"
ENV PATH="/root/tchkiller/.venv/bin:${PATH}"
ENV IS_SANDBOX=1

# ── 输出目录 ───────────────────────────────────────────────
RUN mkdir -p output

# ── 入口点 ─────────────────────────────────────────────────
CMD ["tail", "-f", "/dev/null"]

