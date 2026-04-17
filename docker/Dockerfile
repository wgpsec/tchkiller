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

# 安装基础工具和渗透测试工具
RUN apt-get update && apt-get install -y --no-install-recommends \
    # 基础工具
    curl \
    wget \
    git \
    vim \
    net-tools \
    iputils-ping \
    openssh-client \
    procps \
    # Python 环境
    python3 \
    python3-pip \
    python3-venv \
    pipx \
    # 渗透测试核心工具
    nmap \
    sqlmap \
    ffuf \
    gobuster \
    dirb \
    nikto \
    hydra \
    john \
    hashcat \
    # Web 工具
    burpsuite \
    # 网络工具
    netcat-openbsd \
    tcpdump \
    wireshark-common \
    # 其他安全工具
    metasploit-framework \
    exploitdb \
    seclists \
    wordlists \
    && rm -rf /var/lib/apt/lists/*

# 安装 Node.js + npm（用于 Claude Code CLI 和 Playwright MCP）
RUN apt-get update && apt-get install -y --no-install-recommends nodejs npm && rm -rf /var/lib/apt/lists/*

# 安装 Claude Code CLI
RUN npm install -g @anthropic-ai/claude-code

# 安装 pipx 并确保 PATH
RUN pipx ensurepath

# 创建工作目录
WORKDIR /root/tchkiller

# 安装 claude-agent-sdk 和依赖（使用阿里云 PyPI 镜像）
RUN pipx install --index-url https://mirrors.aliyun.com/pypi/simple/ claude-agent-sdk --include-deps && \
    pipx inject claude-agent-sdk pyyaml requests mcp

# 构建 vulndb 索引
COPY vulndb/ vulndb/
COPY vulndb_index.py vulndb_index.py
RUN cd /root/tchkiller && python3 vulndb_index.py

# 配置环境变量
ENV PATH="/root/.local/bin:${PATH}"
ENV IS_SANDBOX=1

# 创建输出目录
RUN mkdir -p output

# 入口点：保持容器运行
CMD ["tail", "-f", "/dev/null"]
