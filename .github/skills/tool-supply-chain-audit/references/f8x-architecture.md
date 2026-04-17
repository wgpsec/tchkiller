# f8x 架构参考

f8x 是一个 ~11000+ 行的 Bash 脚本，自动化安装渗透测试工具。以下是新增工具时需要修改的 4 个位置。

## 1. 版本变量（行 40-430 区域）

在文件顶部定义版本号，便于统一更新：

```bash
# https://github.com/作者/工具/releases
xxx_Ver="v1.0.0"
```

位置约定：云安全工具放在 `k8spider_Ver` 附近，AD 工具放在 `ligolo_ng_Ver` 附近。

## 2. 安装函数

函数命名：`Pentest_xxx_Install()`，位置在文件中部（行 4000-7000 区域）。

### 模板 A：GitHub Release 二进制下载

```bash
Pentest_xxx_Install(){
    name="xxx"
    which xxx > /dev/null 2>&1
    if [ $? == 0 ]; then
        Echo_ALERT "$name installed"
    else
        case $Linux_architecture_Name in
            *"linux-x86_64"*)  xxx_arch="linux_amd64" ;;
            *"linux-arm64"*)   xxx_arch="linux_arm64" ;;
            *)                 xxx_arch="linux_amd64" ;;
        esac
        # 如果是 tar.gz 需要先解压
        $Proxy_OK wget ${GitProxy}https://github.com/AUTHOR/REPO/releases/download/${xxx_Ver}/xxx_${xxx_arch} \
            -O /usr/local/bin/xxx ${wget_option} 2>/dev/null || Echo_ERROR2
        chmod +x /usr/local/bin/xxx
        which xxx > /dev/null 2>&1 && Echo_INFOR "Successfully installed $name $xxx_Ver" || Echo_ERROR3
    fi
}
```

### 模板 B：Git Clone + Pip（Python PoC）

```bash
Pentest_xxx_Install(){
    name="xxx"
    dir="$P_Dir/xxx"    # 默认 /pentest/xxx
    if test -d $dir; then
        Echo_ALERT "$name is already installed in $dir"
    else
        $Proxy_OK git clone --depth 1 ${GitProxy}https://github.com/AUTHOR/REPO.git $dir \
            > /dev/null 2>&1 && Echo_INFOR "Downloaded $name in the $dir" || Echo_ERROR "Failed"
        cd $dir && Install_Switch7 "requirements.txt" 2>/dev/null
        chmod +x $dir/xxx.py 2>/dev/null
        ln -sf $dir/xxx.py /usr/local/bin/xxx 2>/dev/null
    fi
}
```

### 模板 C：Pip Install

```bash
Pentest_xxx_Install(){
    name="xxx"
    which xxx > /dev/null 2>&1
    if [ $? == 0 ]; then
        Echo_ALERT "$name installed"
    else
        pip3 install xxx 2>/dev/null || pip install xxx 2>/dev/null || Echo_ERROR2
        which xxx > /dev/null 2>&1 && Echo_INFOR "Successfully installed $name via pip" || Echo_ERROR3
    fi
}
```

## 3. 安装组调用

根据工具类别，在对应的安装组函数中添加调用：

| 安装组 | 函数名 | 触发选项 | 适用工具 |
|--------|--------|----------|----------|
| 云安全 | `cloud()` | `-cloud` | k8spider, kubectl, kubeletctl, tccli 等 |
| AD 域渗透 | `Ad_Tools()` | `-ad` | impacket, certipy, noPac, ligolo-ng 等 |
| 通用渗透 | （主流程） | `-p` | nmap, nuclei, fscan 等 |

格式：
```bash
echo -e "\033[1;33m\n>> Installing xxx\n\033[0m"
Pentest_xxx_Install
```

## 4. F8X_TOOL_LIST 注册（行 10706+）

让 `--list-tools` 和 `--search` 能找到此工具：

```
xxx|Pentest_xxx_Install|0
```

格式：`工具名|安装函数名|依赖级别`（0=无额外依赖, 1=需 pip, 2=需 go）

## 5. Arsenal 投递物（行 11110+）

### ARSENAL_TOOLS 列表

```
xxx|author/repo|${xxx_Ver}|xxx_{PLATFORM}
```

### Case 块

如果工具的 release 格式是标准裸二进制（如 `tool_linux_amd64`），走默认 `*)` 分支即可。

如果是非标准格式（tar.gz, zip, 特殊命名），需要在 `case "${tool_name}" in` 中添加自定义分支：

```bash
xxx)
    # 说明 release 格式
    case "$platform" in
        linux_amd64)   local archive="xxx_${ver}_linux_amd64.tar.gz" ;;
        linux_arm64)   local archive="xxx_${ver}_linux_arm64.tar.gz" ;;
        windows_amd64) local archive="xxx_${ver}_windows_amd64.zip" ;;
    esac
    dl_url="https://github.com/${repo}/releases/download/${ver}/${archive}"
    out_file="xxx_${platform}"
    # ... 下载、解压、重命名逻辑
    ;;
```

### 平台约定

Arsenal 默认下载 3 个平台：`linux_amd64 linux_arm64 windows_amd64`

Windows-only 工具（GodPotato, mimikatz, SharpHound, winPEAS）在非 windows 平台输出 `⏭️ (windows only)`。

Linux-only 工具（peirates, cdk）在 windows 平台输出 `⏭️ (no windows build)`。
