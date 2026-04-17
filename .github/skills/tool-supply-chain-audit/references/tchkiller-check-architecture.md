# tchkiller --check 架构参考

`main.py` 中的 `check_environment()` 函数（行 223）负责环境完整性检查。新增工具时需要修改 2-3 个位置。

## 1. pentest_tools 列表（行 294+）

PATH 中可直接调用的渗透工具，用 `shutil.which()` 检查：

```python
pentest_tools = [
    ("工具名",  "安装提示（URL 或命令）"),
    ("nmap",    "apt install nmap"),
    ("k8spider", "https://github.com/Esonhugh/k8spider/releases"),
    ("tccli",   "pip install tccli"),
]
```

**何时添加**：工具安装后会出现在 PATH 中（`/usr/local/bin/`, `/usr/bin/` 等）。

**不需要添加的**：
- git clone 到 `/pentest/` 的 PoC（noPac, zerologon）— 不在 PATH 中
- 系统基础工具（curl, mount）— 单独检查
- Arsenal 投递物 — 在 `_ARSENAL_TOOLS` 中检查

## 2. _ARSENAL_TOOLS 列表（行 427+）

投递物仓库完整性检查，验证 `/pentest/arsenal/工具名/` 下是否有各平台二进制：

```python
_ARSENAL_TOOLS = [
    ("工具名",  "下载URL",                                    平台列表),
    ("fscan",   "https://github.com/shadow1ng/fscan/releases", None),      # None = 默认3平台
    ("cdk",     "https://github.com/cdk-team/CDK/releases",   ["linux_amd64", "linux_arm64"]),
    ("winpeas", "https://github.com/peass-ng/PEASS-ng/releases", ["_any_"]),  # 只检查有文件
]
```

### 平台检查逻辑

```
None          → 检查 linux_amd64, linux_arm64, windows_amd64（默认3平台）
["linux_amd64", "linux_arm64"] → 只检查指定平台
["_any_"]     → 只检查目录下有任意文件（用于 Windows-only 工具，文件名不含平台标识）
```

文件匹配规则：`tool_dir.glob(f"*{plat}*")`，所以 arsenal 中的文件命名必须包含平台标识（如 `fscan_linux_amd64`）。

**特殊情况**：GodPotato（`GodPotato-NET4.exe`）、mimikatz（`mimikatz_trunk.zip`）等 Windows 工具的文件名不含 `windows_amd64`，所以用 `["_any_"]`。

## 3. mkdir 提示（行 488）

当 arsenal 目录不存在时显示的创建命令，需要包含所有工具名：

```python
f"未找到 {arsenal_dir} → mkdir -p {arsenal_dir}/{{fscan,gogo,...,新工具}} 并下载各平台二进制"
```

## 添加新工具的清单

### 情况 A：PATH 工具（如 kubeletctl）
- [ ] 加到 `pentest_tools` 列表

### 情况 B：Arsenal 投递物（如 ligolo-agent）
- [ ] 加到 `_ARSENAL_TOOLS` 列表（选择正确的平台）
- [ ] 更新 mkdir 提示

### 情况 C：两者都需要（如 k8spider）
- [ ] 加到 `pentest_tools`
- [ ] 加到 `_ARSENAL_TOOLS`
- [ ] 更新 mkdir 提示
