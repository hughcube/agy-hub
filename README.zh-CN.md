# agy-hub

[English](README.md) | 简体中文

[![CI](https://github.com/hughcube/agy-hub/actions/workflows/ci.yml/badge.svg)](https://github.com/hughcube/agy-hub/actions/workflows/ci.yml)
[![Release](https://github.com/hughcube/agy-hub/actions/workflows/release.yml/badge.svg)](https://github.com/hughcube/agy-hub/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

面向 `agy --hub` 的跨平台纯 Go 单二进制守护进程，集成高性能透明反向代理、零 Google 直连三层防线、HTTP 双向 Gzip 压缩、外部 CLI 会话增量预热、Fail-Closed 网页强接管与可选高可用 SSH 反向隧道。

## 核心特性

- **零依赖单二进制（`CGO_ENABLED=0`）**：开箱即用的跨平台静态可执行文件（Linux / macOS / Windows，`amd64` / `arm64`），内置纯 Go SQLite（`modernc.org/sqlite`）、成熟开源静态压缩器（`tdewolff/minify/v2`）、纯 Go ED25519 密钥生成与内置纯 Go SSH 反向隧道（`golang.org/x/crypto/ssh`，无需外部 OpenSSH 依赖）及内嵌前端资源。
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

### 方式二：使用 Go 工具链全局安装（`Go 1.26+`）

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
   - 在 `"ssh"` 段填写网关 `host`、`port`、`user`、`remote_port`、`key_path`（如 `"tunnel.key"` 或自定义 `"~/.ssh/agy_tunnel"`）以及服务器固定 `host_key`（`"launch_mode": "tunnel"` 自动开启隧道，无需再重复写 `"enabled": true`；若需显式临时关闭可写 `"enabled": false`）。
2. 执行 `agy-hub pubkey` 获取专用 ED25519 公钥，部署至网关受限 `tunnel` 账号的 `authorized_keys`（网关配置模板见 [`deploy/sshd-tunnel.conf.example`](deploy/sshd-tunnel.conf.example)、[`deploy/nginx.conf.example`](deploy/nginx.conf.example) 与 [`deploy/Caddyfile.example`](deploy/Caddyfile.example)）。
3. 校验并重启：

```bash
agy-hub validate
agy-hub restart
```

---

## 目录结构与路径覆盖规则

`config.json` 采用**稀疏覆盖（Sparse Override）**设计：所有留空的可选字段均可省略（`agy-hub init` 会生成不含空占位符、保留各核心模块默认旋钮并显式标出 `ssh.key_path` 的规整配置；运行 `agy-hub config` 可查看合并默认值后的完整生效配置与全部解析路径）。

纯配置/凭据目录与可变运行态目录默认分离，方便换机同步与 dotfiles 管理：

```text
~/.config/agy/hub/               # 纯配置与凭据（适合备份与跨机同步）
├── config.json                  # 精简主配置文件（--config / AGY_HUB_CONFIG）
├── tunnel.key                   # 可选专用 ED25519 私钥（0600 / Windows 严格 DACL）
└── tunnel.pub                   # 公钥（`agy-hub pubkey`）

~/.cache/agy/hub/                # 运行态、日志与缓存（自动管理，无需备份）
├── logs/
│   ├── agy-hub.log              # 脱敏轮转主日志（--log-file / AGY_HUB_LOG_FILE）
│   └── agy-hub.err.log          # 守护进程启动阶段 stderr 日志
├── run/
│   ├── agy-hub.pid              # PID + 进程创建时间防复用指纹
│   ├── agy-hub.lock             # 操作系统级单实例互斥锁
│   ├── state.json               # 运行态摘要（绝不写入任何令牌）
│   ├── known_hosts              # 由 ssh.host_key 自动派生（可通过 ssh.known_hosts_path 覆盖）
│   └── takeover_events/         # 供外部 CLI 包装器消费的一次性接管回执
└── cache/
    └── assets/                  # 补丁后的上游静态资源与外链代理磁盘缓存
```

- **覆盖优先级**：**命令行参数 > `AGY_HUB_*` 环境变量 > `config.json` > 默认推导路径**。
- **单目录便携模式**：传入 `--home /custom/dir`（或设置 `AGY_HUB_HOME`）时，配置与 `run/`、`logs/`、`cache/` 会全部集中在 `/custom/dir` 内。
- **多实例配置隔离**：使用非默认 `--config /path/to/custom.json` 时，运行态/日志/缓存目录自动按配置文件路径哈希隔离至 `~/.cache/agy/hub/profiles/<hash>/`（除非显式覆盖）。
- **相对路径语义**：`config.json` 内填写的相对路径相对于配置文件所在目录解析；命令行或环境变量传入的相对路径相对于当前工作目录解析。

精简隧道配置示例见 [`config.example.json`](config.example.json)；执行 `agy-hub config` 可查看全部默认字段与最终解析路径。

---

## 低延迟四级缓存架构（浏览器 + 边缘 Nginx）

原生 `agy --hub` 面向 `localhost` 设计：只要静态资源 URL 未携带与自身 ETag 前缀匹配的 `?v=`（例如 `/audio_processor.js?v=`、`/diff_worker.js?v=`、`/workers/shiki_worker.js?v=`、`/prism/components/*`、`/symbols-icons/*` 及提示音 `.mp3`），上游一律降级返回 `Cache-Control: no-cache` + `ETag`。在「公网 HTTPS + SSH 反向隧道」链路下，纯靠 `ETag`（`304`）只省带宽不省延迟——每次请求仍需穿过隧道跑完一次完整 RTT，且 Nginx 默认拒绝将 `no-cache` 响应写入磁盘缓存。

`agy-hub` 通过 **四级缓存策略** 在保证 `agy` 升级零旧缓存风险的前提下将静态请求延迟降至最低：

| 层级 | 覆盖资源 | 缓存策略 | 为什么既快又安全 |
|---|---|---|---|
| **1. 天然带哈希核心包** | `/main.js?v=...`、`/prism_bundle.js?v=...`、`/jetbox.css?v=...`、`/compiled_tailwind.css?v=...`、`/i18n/*.json?v=...`、`/__agy_assets/*?v=...`、`/__agy_ext_raw/*` | `public, max-age=31536000, immutable`（图标/外链资源 `7d`） | 内容变哈希必变；浏览器本地 `0ms` 命中，新设备由边缘 Nginx 零隧道回源命中。 |
| **2. 与 `main.js` 耦合的 Worker 脚本** | `/audio_processor.js`、`/diff_worker.js`、`/workers/shiki_worker.js` | `PatchIndexHTML` 仅当 `window.__APP_CONFIG__.appVersion` 为空时，自动注入实时捕获的 `agy --hub` 版本号（如 `2.43.0`），让 `?v=` 自动变为 `?v=2.43.0`；反代对带非空 `?v=` 的 Worker 下发 `public, max-age=31536000, immutable` | `agy` 升级后 URL 自动换新版本号，**0% 概率撞旧缓存**；同版本内全程 `0 RTT`、不穿隧道。 |
| **3. 无版本号纯静态素材** | `/symbols-icons/*`（同时将非标 `image/svg` 规范化为 `image/svg+xml` 并补齐 SVG 沙箱头）、`/prism/components/*`、`/voices/*`、`/antigravity*.mp3` | 保留上游 `ETag` / `Last-Modified`，下发 `public, max-age=86400, stale-while-revalidate=604800` | 配合 Nginx 开启 `proxy_cache_revalidate on;` + `proxy_cache_background_update on;`（见 [`deploy/nginx.conf.example`](deploy/nginx.conf.example)）：24h 内零回源；过期后先秒回旧缓存、后台异步 `304` 校验续期，**用户侧零等待**。 |
| **4. 动态入口与私人附件（安全红线）** | `/`、`/c/*`、`/__agy_*`、`/static/artifacts/*?csrf=...` | HTML 保持 `no-store`；`/static/artifacts/` **绝不进入 Nginx 共享磁盘缓存** | 确保每次打开页面永远获取最新 `csrfToken`、`appVersion` 与资源哈希，杜绝私人对话截图跨会话泄露或落盘。 |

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

- 安全模型、漏洞反馈与代码签名策略：[`SECURITY.md`](SECURITY.md)
- 参与贡献指南：[`CONTRIBUTING.md`](CONTRIBUTING.md)
- 开源协议：[MIT](LICENSE)

Free code signing provided by [SignPath.io](https://about.signpath.io/), certificate by [SignPath Foundation](https://signpath.org/).
