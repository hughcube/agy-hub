# agy-hub

[English](README.md) | 简体中文

[![CI](https://github.com/hughcube/agy-hub/actions/workflows/ci.yml/badge.svg)](https://github.com/hughcube/agy-hub/actions/workflows/ci.yml)
[![Release](https://github.com/hughcube/agy-hub/actions/workflows/release.yml/badge.svg)](https://github.com/hughcube/agy-hub/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

面向 `agy --hub` 的跨平台纯 Go 单二进制守护进程，集成高性能透明反向代理、零 Google 直连三层防线、HTTP 双向 Gzip 压缩、外部 CLI 会话增量预热、Fail-Closed 网页强接管与可选高可用 SSH 反向隧道。

## 核心特性

- **零依赖单二进制（`CGO_ENABLED=0`）**：开箱即用的跨平台静态可执行文件（Linux / macOS / Windows，`amd64` / `arm64`），内置纯 Go SQLite（`modernc.org/sqlite`）、成熟开源静态压缩器（`tdewolff/minify/v2`）、纯 Go ED25519 密钥生成与内置 SSH 后端（`golang.org/x/crypto/ssh`）及内嵌前端资源。
- **零 Google 直连三层防线**：严格 CSP、遥测响应头剥离、遥测 RPC 静默拦截、`/main.js` & `/prism_bundle.js` 补丁、防 SSRF 的 `/__agy_ext_raw/` 本地资源代理与分域名精确 MIME 白名单。
- **低延迟双向压缩**：`TCP_NODELAY`、HTTP/1.1 Keep-Alive 连接池、`gzip-9` 静态预压缩缓存、分块响应有界探测与无损流式回退、WebSocket `permessage-deflate` 透传、防 Gzip Bomb 上行请求透明解压。
- **外部 CLI 会话同步与 Fail-Closed 网页接管**：只读 SQLite 增量预热外部 CLI 对话，以及基于 OS 锁属主校验 + 进程血缘过滤 + 两阶段一次性令牌 + PID 创建时间指纹的网页端安全接管。
- **跨平台 PTY 与进程树隔离**：Windows ConPTY + Win32 Job Object（`KILL_ON_JOB_CLOSE`）与 POSIX PTY + 进程组清理，彻底杜绝孤儿进程。
- **零本机绑定的灵活路径体系**：默认根目录 `~/.config/agy/hub/`，配置文件、日志、运行态、缓存、密钥与数据库路径全部支持**配置文件内指定**、**命令行运行时覆盖**与 **`AGY_HUB_*` 环境变量覆盖**。

---

## 全局安装指引

### 方式一：下载 GitHub Releases 预编译二进制（推荐）

前往 [GitHub Releases](https://github.com/hughcube/agy-hub/releases) 下载对应平台与架构的静态二进制文件，安装到全局 `PATH` 目录即可随处运行。

#### macOS / Linux

```bash
# 自动识别系统与架构（linux/darwin, amd64/arm64）
OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m | sed -e 's/x86_64/amd64/' -e 's/aarch64/arm64/')"

# 选择已加入 PATH 的全局目录（可通过 INSTALL_DIR=/your/bin/dir 自定义）
INSTALL_DIR="${INSTALL_DIR:-/usr/local/bin}"

# 下载最新正式版二进制
curl -fsSL "https://github.com/hughcube/agy-hub/releases/latest/download/agy-hub-${OS}-${ARCH}" -o agy-hub
chmod +x agy-hub

# 安装到全局目录（若目录归属 root 请在 mv 前加 sudo）
mkdir -p "$INSTALL_DIR"
mv agy-hub "$INSTALL_DIR/agy-hub"

agy-hub version
```

#### Windows (PowerShell)

```powershell
$arch = if ([System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture -eq 'Arm64') { 'arm64' } else { 'amd64' }

# 自动选用可写安装目录（支持通过环境变量 AGY_HUB_INSTALL_DIR 或任意已有 PATH 目录自定义）
$InstallDir = if ($env:AGY_HUB_INSTALL_DIR) { $env:AGY_HUB_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA 'Programs\agy-hub' }
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

$dst = Join-Path $InstallDir 'agy-hub.exe'
Invoke-WebRequest -UseBasicParsing -Uri "https://github.com/hughcube/agy-hub/releases/latest/download/agy-hub-windows-${arch}.exe" -OutFile $dst

# 仅当目标目录尚不在用户级 PATH 中时写入持久化 PATH
$userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
if ($userPath -notlike "*$InstallDir*") {
    $newPath = if ([string]::IsNullOrWhiteSpace($userPath)) { $InstallDir } else { "$userPath;$InstallDir" }
    [Environment]::SetEnvironmentVariable('Path', $newPath, 'User')
    $env:Path = "$env:Path;$InstallDir"
}

agy-hub version
```

### 方式二：使用 Go 工具链全局安装（`Go 1.24+`）

```bash
go install github.com/hughcube/agy-hub/cmd/agy-hub@latest
agy-hub version
```

### 方式三：从源码编译并全局安装

```bash
git clone https://github.com/hughcube/agy-hub.git
cd agy-hub
make install   # 可按需指定目录：make install PREFIX=/your/bin/dir
agy-hub version
```

---

## AI Agent 一键全局安装指引

可直接将下方提示词发给你的 AI 编程助手（Antigravity / Claude Code / Cursor / Codex 等），让 AI 自动完成本机全局安装与校验：

```text
请帮我从 https://github.com/hughcube/agy-hub 全局安装 `agy-hub`：
1. 检测当前操作系统（linux / darwin / windows）与 CPU 架构（amd64 / arm64）。
2. 从 GitHub Releases 下载对应的 `agy-hub-<os>-<arch>[.exe]` 与 `SHA256SUMS.txt` 并校验 SHA-256（若本机已安装 Go 也可使用 `CGO_ENABLED=0 go install github.com/hughcube/agy-hub/cmd/agy-hub@latest`）。
3. 自动检测当前环境中已加入 `PATH` 且当前用户可写的全局可执行文件目录（不要写死某个固定路径；若 `PATH` 中无合适可写目录，则按操作系统惯例选用标准用户 bin 目录并将其持久化到用户的 `PATH`），Unix 平台赋予 `chmod +x`。
4. 依次执行 `agy-hub version`、`agy-hub init` 与 `agy-hub validate`，确认任意目录可直接调用且配置校验通过后，汇报实际安装路径与版本号。
```

---

## 快速开始

### 1. 本地模式（默认开箱即用，无需 VPS）

```bash
agy-hub init
agy-hub start
agy-hub status
```

随后浏览器打开 `http://127.0.0.1:4401/` 即可使用。

### 2. 可选 SSH 反向隧道模式（公网安全访问）

1. 编辑 `~/.config/agy/hub/config.json`：
   - 设置 `"launch_mode": "tunnel"` 与 `"public_url": "https://agy.example.com/"`。
   - 在 `"ssh"` 段开启 `"enabled": true`，填写网关 `host`、`port`、`user`、`remote_port` 以及服务器固定 `host_key`。
2. 执行 `agy-hub pubkey` 获取专用 ED25519 公钥，部署至网关受限 `tunnel` 账号的 `authorized_keys`（网关配置模板见 [`deploy/sshd-tunnel.conf.example`](deploy/sshd-tunnel.conf.example)、[`deploy/nginx.conf.example`](deploy/nginx.conf.example) 与 [`deploy/Caddyfile.example`](deploy/Caddyfile.example)）。
3. 校验并重启：

```bash
agy-hub validate
agy-hub restart
```

---

## 目录结构与路径覆盖规则

默认根目录位于 `~/.config/agy/hub/`：

```text
~/.config/agy/hub/
├── config.json          # 主配置文件（--config / AGY_HUB_CONFIG）
├── tunnel.key           # 专用 ED25519 私钥（0600 / Windows 严格 DACL）
├── tunnel.pub           # 公钥（`agy-hub pubkey`）
├── known_hosts          # 固定 SSH 网关主机指纹
├── logs/
│   ├── agy-hub.log      # 脱敏轮转主日志（--log-file / AGY_HUB_LOG_FILE）
│   └── agy-hub.err.log  # 守护进程启动阶段 stderr 日志
├── run/
│   ├── agy-hub.pid      # PID + 进程创建时间防复用指纹
│   ├── agy-hub.lock     # 操作系统级单实例互斥锁
│   ├── state.json       # 运行态摘要（绝不写入任何令牌）
│   └── takeover_events/ # 供外部 CLI 包装器消费的一次性接管回执
└── cache/
    └── assets/          # 补丁后的上游静态资源与外链代理磁盘缓存
```

- **覆盖优先级**：**命令行参数 > `AGY_HUB_*` 环境变量 > `config.json` > 默认推导路径**。
- **多实例配置隔离**：使用非默认 `--config /path/to/custom.json` 时，运行态/日志/缓存目录自动按配置文件路径哈希隔离至 `~/.config/agy/hub/profiles/<hash>/`（除非显式覆盖）。
- **相对路径语义**：`config.json` 内填写的相对路径相对于配置文件所在目录解析；命令行或环境变量传入的相对路径相对于当前工作目录解析。

完整配置模板见 [`config.example.json`](config.example.json)。

---

## 常用命令参考

```bash
agy-hub init [--force]               # 初始化 config.json 与 ED25519 隧道密钥对
agy-hub pubkey                       # 输出专用 SSH 隧道公钥
agy-hub config [--show-secrets]      # 查看当前生效配置与全部解析路径（默认脱敏）
agy-hub validate                     # 严格校验配置文件与路径合法性
agy-hub probe [--once]               # 测试启动前网络稳定拨测门禁
agy-hub start [-q|--quiet] [--json]  # 后台启动并实时展示各阶段就绪进度
agy-hub stop  [-q|--quiet] [--json]  # 优雅停止守护进程及子进程树
agy-hub restart [-q] [--json]        # 重启守护进程（在 Hub 子树内自动安全自交接）
agy-hub status [--json]              # 查看守护进程、Hub、反代、隧道与同步实时状态
agy-hub log [-n 50] [-f|--follow]    # 查看或实时跟踪脱敏日志
agy-hub register / unregister        # 注册/移除系统开机自启（注册表 / LaunchAgent / systemd）
agy-hub run [--daemon]               # 前台或静默后台运行监管循环
agy-hub upgrade [--check] [--version vX.Y.Z]  # 从 GitHub Releases 自动升级（强制 SHA-256 校验）
agy-hub version [--json]             # 输出版本号与构建信息
agy-hub completion [bash|zsh|fish|powershell]
```

## 安全与贡献

- 安全模型与漏洞反馈：[`SECURITY.md`](SECURITY.md)
- 参与贡献指南：[`CONTRIBUTING.md`](CONTRIBUTING.md)
- 开源协议：[MIT](LICENSE)
