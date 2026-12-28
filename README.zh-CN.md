# agy-hub

[English](README.md) | 简体中文

[![CI](https://github.com/hughcube/agy-hub/actions/workflows/ci.yml/badge.svg)](https://github.com/hughcube/agy-hub/actions/workflows/ci.yml)
[![Release](https://github.com/hughcube/agy-hub/actions/workflows/release.yml/badge.svg)](https://github.com/hughcube/agy-hub/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

面向 Google Antigravity CLI（`agy --hub`）的跨平台纯 Go 单二进制守护进程。它将本地 `agy --hub` 封装为开箱即用的后台服务，内置高性能透明反向代理、零 Google 直连三层防线、HTTP 双向 Gzip 压缩、原生 PWA 独立应用与锁屏 Web Push 推送通知、外部 CLI 会话同步与 Fail-Closed 网页接管，以及可选的高可用 SSH 反向隧道。

## 目录

- [核心特性](#核心特性)
- [完整安装指南](#完整安装指南)
  - [第一步：安装并登录 Antigravity CLI (`agy`)](#第一步安装并登录-antigravity-cli-agy)
  - [第二步：全局安装 `agy-hub`](#第二步全局安装-agy-hub)
  - [AI Agent 一键安装提示词](#ai-agent-一键安装提示词)
- [快速开始与日常使用](#快速开始与日常使用)
  - [1. 本地模式（默认，无需服务器）](#1-本地模式默认无需服务器)
  - [2. 公网 HTTPS + SSH 反向隧道模式（手机远程访问推荐）](#2-公网-https--ssh-反向隧道模式手机远程访问推荐)
  - [3. 开机自启、日志排查与自动升级](#3-开机自启日志排查与自动升级)
  - [4. 网页端内置增强功能](#4-网页端内置增强功能)
- [保存为独立 App（PWA）与开启锁屏通知](#保存为独立-apppwa与开启锁屏通知)
  - [前置条件](#前置条件)
  - [一、如何将网页保存为独立 App](#一如何将网页保存为独立-app)
  - [二、如何开启并测试推送通知](#二如何开启并测试推送通知)
  - [三、服务端推送策略配置（`push`）](#三服务端推送策略配置push)
  - [四、通知常见问题排查](#四通知常见问题排查)
- [配置、目录结构与路径覆盖规则](#配置目录结构与路径覆盖规则)
- [低延迟四级缓存架构](#低延迟四级缓存架构)
- [常用命令参考](#常用命令参考)
- [安全与贡献](#安全与贡献)

---

## 核心特性

- **零依赖单二进制（`CGO_ENABLED=0`）**：支持 Linux / macOS / Windows（`amd64` / `arm64`），内嵌纯 Go SQLite（`modernc.org/sqlite`）、静态资源压缩（`tdewolff/minify/v2`）、纯 Go ED25519 密钥生成与 SSH 反向隧道（`golang.org/x/crypto/ssh`，无需外部 OpenSSH）以及全部前端增强脚本。
- **原生 PWA 体验与锁屏推送通知**：内置标准 Web App Manifest、桌面图标与轻量 Service Worker（`/__agy_sw.js`），支持将页面保存为手机/电脑独立 App；集成纯 Go RFC 8291/8292 VAPID Web Push 引擎，在任务完成、等待审批或执行出错时自动推送系统/锁屏通知（最多支持 32 台设备），点击通知直达对应对话，同时内置自动屏幕防休眠（Screen Wake Lock）。
- **零 Google 直连三层防线**：严格 CSP、遥测响应头剥离、遥测 RPC 静默拦截、`/main.js` & `/prism_bundle.js` 补丁、防 SSRF 的 `/__agy_ext_raw/` 本地资源代理与分域名精确 MIME 白名单。
- **低延迟双向压缩与四级缓存**：`TCP_NODELAY`、HTTP/1.1 Keep-Alive 连接池、`gzip-9` 静态预压缩缓存、WebSocket `permessage-deflate` 透传、防 Gzip Bomb 上行解压，以及面向边缘 Nginx 的四级缓存策略。
- **外部 CLI 会话同步与 Fail-Closed 网页接管**：只读 SQLite 增量预热外部终端 CLI 对话，支持基于 OS 文件锁属主校验 + 两阶段一次性令牌 + PID 创建时间指纹的安全接管。
- **跨平台 PTY 与进程树隔离**：Windows ConPTY + Win32 Job Object（`KILL_ON_JOB_CLOSE`）与 POSIX PTY + 进程组清理，彻底杜绝孤儿进程。
- **灵活的无绑定路径体系**：配置与运行态默认分离（`~/.config/agy/hub/` 与 `~/.cache/agy/hub/`），全部路径支持配置文件、命令行参数与 `AGY_HUB_*` 环境变量三级覆盖。

---

## 完整安装指南

使用 `agy-hub` 分为两步：**先安装并登录 `agy` CLI**，**再安装 `agy-hub`**。

### 第一步：安装并登录 Antigravity CLI (`agy`)

`agy-hub` 负责托管和增强本机的 `agy --hub` 进程，因此需要先安装 Google Antigravity CLI（无需 Node.js 等前置依赖）：

#### macOS / Linux / ChromeOS

```bash
curl -fsSL https://antigravity.google/cli/install.sh | bash
```

> 默认安装至 `~/.local/bin/agy`。若终端提示找不到 `agy`，请将 `~/.local/bin` 加入你的 `PATH`（例如写入 `~/.bashrc` 或 `~/.zshrc`）并重新打开终端。

#### Windows (PowerShell)

```powershell
irm https://antigravity.google/cli/install.ps1 | iex
```

#### Windows (CMD)

```cmd
curl -fsSL https://antigravity.google/cli/install.cmd -o install.cmd && install.cmd && del install.cmd
```

#### 验证安装并完成首次登录

```bash
# 1. 确认 agy 命令可用
agy --help

# 2. 首次启动完成账号登录（支持 Google 账号 / Workspace / Enterprise SSO / Google Cloud）
agy
```

按终端提示在浏览器中完成登录认证后，输入 `/exit`（或连按两次 `Ctrl+D`）退出即可。之后 `agy-hub` 会自动复用该登录态启动 `agy --hub`。

> 若 `agy` 不在系统默认 `PATH` 中，后续可在 `~/.config/agy/hub/config.json` 中通过 `"agy_bin": "/你的路径/agy"` 指定，或在命令行传入 `--agy-bin` / 环境变量 `AGY_HUB_AGY_BIN`。

---

### 第二步：全局安装 `agy-hub`

#### 方式一：下载 GitHub Releases 预编译二进制（推荐）

前往 [GitHub Releases](https://github.com/hughcube/agy-hub/releases) 下载对应平台与架构的静态二进制，或直接运行下方命令：

**macOS / Linux：**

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

**Windows (PowerShell)：**

```powershell
$arch = if ([System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture -eq 'Arm64') { 'arm64' } else { 'amd64' }

# 自动选用可写安装目录（支持通过环境变量 AGY_HUB_INSTALL_DIR 自定义）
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

#### 方式二：使用 Go 工具链安装（`Go 1.26+`）

```bash
go install github.com/hughcube/agy-hub/cmd/agy-hub@latest
agy-hub version
```

#### 方式三：从源码编译安装

```bash
git clone https://github.com/hughcube/agy-hub.git
cd agy-hub
make install   # 可选自定义目录：make install PREFIX=/your/bin/dir
agy-hub version
```

---

### AI Agent 一键安装提示词

<details>
<summary>点击展开：复制下方提示词发给 AI 编程助手（Antigravity / Claude Code / Cursor / Codex 等）自动完成安装与校验</summary>

```text
请帮我从 https://github.com/hughcube/agy-hub 全局安装 `agy-hub`（并检查 `agy` CLI 是否已安装）：
1. 检查本机是否已安装 `agy` CLI；如未安装，先按当前操作系统安装 Antigravity CLI 并提示我完成首次登录。
2. 检测当前操作系统（linux / darwin / windows）与 CPU 架构（amd64 / arm64）。
3. 从 GitHub Releases 下载对应的 `agy-hub-<os>-<arch>[.exe]` 与 `SHA256SUMS.txt` 并严格校验 SHA-256（若本机已安装 Go 也可使用 `CGO_ENABLED=0 go install github.com/hughcube/agy-hub/cmd/agy-hub@latest`）。
4. 自动检测当前环境中已加入 `PATH` 且当前用户可写的全局可执行文件目录（不要写死某个固定路径；若 `PATH` 中无合适可写目录，则按操作系统惯例选用标准用户 bin 目录并将其持久化到用户的 `PATH`），Unix 平台赋予 `chmod +x`。
5. 依次执行 `agy-hub version`、`agy-hub init` 与 `agy-hub validate`，确认任意目录可直接调用且配置校验通过后，汇报实际安装路径与版本号。
```

</details>

---

## 快速开始与日常使用

### 1. 本地模式（默认，无需服务器）

```bash
# 1. 初始化默认配置（~/.config/agy/hub/config.json）与专用 ED25519 密钥对
agy-hub init

# 2. 后台启动守护进程（实时展示网络拨测、Hub 启动与反代就绪进度）
agy-hub start

# 3. 查看实时运行状态
agy-hub status
```

启动完成后，在浏览器打开 **`http://127.0.0.1:4401/`** 即可使用。

> 若本机网络访问 Google API 需要代理，确保启动前已配置标准代理环境变量（`HTTPS_PROXY` / `ALL_PROXY`），或先执行 `agy-hub probe --once` 验证连通性；本地纯调试可加 `--no-probe` 跳过拨测。

### 2. 公网 HTTPS + SSH 反向隧道模式（手机远程访问推荐）

如果你希望在手机或外出设备上随时访问本机 `agy-hub`，并开启 **iPhone / Android 锁屏推送通知**，推荐搭配一台具备公网 HTTPS 域名的网关服务器使用内置 SSH 反向隧道：

1. **编辑 `~/.config/agy/hub/config.json`**（完整示例见 [`config.example.json`](config.example.json)）：
   - 设置 `"launch_mode": "tunnel"` 与 `"public_url": "https://agy.example.com/"`（必须与实际访问的 HTTPS 域名一致，否则 DNS Rebinding 防护会拦截请求）。
   - 在 `"ssh"` 段填写 `host`、`port`、`user`、`remote_port`、`key_path`（默认 `"tunnel.key"`）及服务器公钥指纹 `host_key`（可通过 `ssh-keyscan -t ed25519 <host>` 获取）。
   - 当 `"launch_mode": "tunnel"` 时会自动启用 SSH 隧道，无需额外写 `"enabled": true`。
2. **配置网关服务器**：
   - 运行 `agy-hub pubkey` 获取本机专用 ED25519 公钥，添加到网关受限 `tunnel` 用户的 `authorized_keys`。
   - 参考 [`deploy/sshd-tunnel.conf.example`](deploy/sshd-tunnel.conf.example)、[`deploy/nginx.conf.example`](deploy/nginx.conf.example) 或 [`deploy/Caddyfile.example`](deploy/Caddyfile.example) 配置反向代理与 HTTPS 证书（**强烈建议在网关层启用认证保护**，如 Basic Auth / mTLS / Authelia / OAuth2 Proxy）。
3. **校验配置并重启生效**：

```bash
agy-hub validate
agy-hub restart
agy-hub status
```

### 3. 开机自启、日志排查与自动升级

```bash
# 注册为操作系统开机自启服务（Windows 注册表 / macOS LaunchAgent / Linux systemd）
agy-hub register

# 取消开机自启
agy-hub unregister

# 实时查看脱敏日志
agy-hub log -n 100 -f

# 检查并自动升级到最新 GitHub Release（内置 SHA-256 校验，升级后自动重启守护进程）
agy-hub upgrade --check
agy-hub upgrade

# 停止或重启后台守护进程
agy-hub stop
agy-hub restart
```

### 4. 网页端内置增强功能

打开 `agy-hub` 代理后的页面时，会自动注入前端增强能力：

- **边缘悬浮球与控制面板**：
  - **单击悬浮球**：快速刷新页面；**拖拽**：可自由吸附到屏幕左侧或右侧边缘。
  - **打开「连接与刷新」控制面板**（任选一种方式）：
    - 桌面端：**右键点击悬浮球**，或按快捷键 **`Alt + Shift + R`**；
    - 手机/触屏：**长按悬浮球（约 0.5 秒）**、**三指轻触屏幕**，或**连续三击顶部空白处**。
  - 控制面板内提供：页面刷新 / 强制刷新、连接健康检测、**CLI 会话同步与接管**、**锁屏推送通知开关与测试**、隐藏/显示悬浮球以及实时状态诊断信息。
- **外部 CLI 会话同步与 Fail-Closed 接管**：在电脑终端用 `agy` 直接运行的对话会被自动增量预热到网页端；若需在手机/网页继续操作正在被终端锁定的单会话 CLI，可在控制面板点击「同步」或「接管」（经 OS 锁属主核验与弹窗二次确认后安全释放锁并无缝接管）。
- **自动屏幕防休眠（Screen Wake Lock）**：页面处于前台可见状态时自动申请屏幕常亮，切回后台后自动释放，避免手机查看长任务输出时频繁黑屏。

---

## 保存为独立 App（PWA）与开启锁屏通知

`agy-hub` 内置标准 **PWA（渐进式 Web 应用）** 支持与 **RFC 8291/8292 VAPID Web Push 锁屏推送通知**。当 Agent 长时间运行任务完成、等待你审批工具调用、或遇到错误时，即使手机锁屏或浏览器在后台，也能第一时间收到系统原生通知，点击通知直接跳回对应对话。

### 前置条件

1. **安全上下文（Secure Context）**：
   - **桌面本机使用**：直接访问 `http://127.0.0.1:4401/` 或 `http://localhost:4401/` 即可满足浏览器安全上下文要求，可直接安装为桌面 App 并开启通知。
   - **手机端或跨设备远程访问**：**必须通过有效 HTTPS 域名访问**（例如 `https://agy.example.com/`）。局域网明文 HTTP IP（如 `http://192.168.x.x:4401`）无法注册 Service Worker 与 Web Push。
2. **iOS / iPadOS 特别要求**：
   - 需要 **iOS / iPadOS 16.4 及以上版本**；
   - Apple 限制普通 Safari 网页标签无法直接开启 Web Push，**必须先通过 Safari「添加到主屏幕」保存为独立 App，再从主屏幕图标打开**才能开启通知。
3. **服务端默认已开启**：`config.json` 中 `push.enabled` 默认为 `true`，首次启动时会自动生成 VAPID 密钥对，无需手动配置密钥。

---

### 一、如何将网页保存为独立 App

#### iPhone / iPad（Safari，iOS / iPadOS 16.4+）

1. 使用系统自带 **Safari** 浏览器打开你的 HTTPS 地址（例如 `https://agy.example.com/`）。
2. 点击底部工具栏中央的 **「分享」按钮**（带向上箭头的方框图标）。
3. 在弹出的菜单中向上滑动，点击 **「添加到主屏幕」**（Add to Home Screen）。
4. 确认应用名称（默认 `Antigravity`），点击右上角 **「添加」**。
5. 返回手机主屏幕，**点击新生成的 `Antigravity` 桌面图标**启动独立全屏 App。

#### Android（Chrome / Edge）

1. 使用 **Chrome** 或 **Edge** 打开你的 HTTPS 地址。
2. 点击地址栏右侧的 **安装图标**，或点击右上角菜单 **`⋮`** → 选择 **「安装应用」**（或 **「添加到主屏幕」**）。
3. 确认安装后，从手机桌面或应用抽屉打开独立 App。

#### Windows / macOS / Linux 桌面端（Chrome / Edge）

1. 在 Chrome 或 Edge 中打开 `http://127.0.0.1:4401/` 或你的 HTTPS 域名。
2. 点击地址栏右侧的 **「安装 Antigravity」** 图标；若未看到图标，可点击右上角菜单 **`⋮`**：
   - Chrome：**「投放、保存和分享」→「将页面作为应用安装…」**
   - Edge：**「应用」→「将此站点作为应用安装」**
3. 安装完成后，应用会以无地址栏的独立桌面窗口运行，可固定到任务栏、开始菜单或 Dock。

#### macOS（Safari，macOS Sonoma 14+）

1. 在 Safari 中打开目标地址。
2. 点击屏幕顶部菜单栏 **「文件」→「添加到程序坞…」**（File → Add to Dock），确认添加即可从 Dock 启动。

---

### 二、如何开启并测试推送通知

1. 打开已安装好的 **Antigravity App**（或桌面端受信任页面）。
2. 唤出 **「连接与刷新」控制面板**：
   - **手机端**：**长按**页面侧边悬浮球约 0.5 秒（或三指轻触屏幕 / 连点顶部空白处 3 次）；
   - **电脑端**：**右键点击**页面侧边悬浮球（或按 **`Alt + Shift + R`**）。
3. 在面板中找到 **「锁屏推送通知」** 区域，点击 **「开启通知」**。
4. 在系统/浏览器弹出的权限确认框中点击 **「允许」**。
5. 开启成功后，右侧状态会显示 **`已开启 · N 台设备`**，此时点击 **「测试推送」** 按钮。
6. 若手机锁屏/通知中心或电脑桌面弹出测试通知，说明推送通道已完全就绪！后续无需在每台设备上重复配置，可随时在同一面板中点击 **「关闭通知」** 取消当前设备订阅。

> **多设备支持**：你可以同时在 iPhone、Android、Windows 和 macOS 上各自点击「开启通知」（最多支持 32 台设备），所有已订阅设备都会同步收到提醒；点击任意通知即可直接跳转至对应对话页面。

---

### 三、服务端推送策略配置（`push`）

`push` 功能默认已开启，通常无需任何修改。如需按个人习惯微调（例如过滤短任务或在前台浏览时静默），可在 `~/.config/agy/hub/config.json` 中添加 `push` 段并执行 `agy-hub restart`：

```json
{
  "push": {
    "enabled": true,
    "min_duration_secs": 0,
    "cooldown_secs": 15,
    "notify_on_complete": true,
    "notify_on_waiting": true,
    "notify_on_error": true,
    "suppress_when_visible": false,
    "subject": ""
  }
}
```

| 配置项 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `enabled` | `true` | 是否启用服务端 Web Push 推送引擎 |
| `notify_on_complete` | `true` | Agent 任务执行完成时发送通知 |
| `notify_on_waiting` | `true` | Agent 等待用户审批或进一步输入时发送通知 |
| `notify_on_error` | `true` | 任务执行发生异常/报错时发送通知 |
| `min_duration_secs` | `0` | 仅当任务持续时间超过该秒数时才推送（例如设为 `10` 可忽略秒级短任务） |
| `cooldown_secs` | `15` | 同一对话的推送冷却时间（秒），防止短时间内重复刷屏 |
| `suppress_when_visible` | `false` | 设为 `true` 时，若你正在当前对话的前台页面查看，则自动抑制该对话的推送通知 |
| `subject` | `""` | 可选 VAPID 标识（如 `mailto:you@example.com`），留空时自动基于 `public_url` 派生 |

---

### 四、通知常见问题排查

| 现象 / 提示 | 原因与解决方法 |
| :--- | :--- |
| 提示 **「需要 HTTPS 环境才支持推送」** | 当前不是安全上下文。本机请访问 `http://127.0.0.1:4401/`，手机/远程访问请配置公网 HTTPS 域名。 |
| 提示 **「iPhone 请先在 Safari 点分享→添加到主屏幕」** | iOS 仅允许独立主屏幕 PWA 开启通知，请先通过 Safari 添加到主屏幕并从桌面图标进入。 |
| 提示 **「通知权限已被拒绝，请在系统设置中开启」** | 此前点过「不允许」。请在手机 **设置 → 通知 → Antigravity** 或浏览器站点权限中重新允许通知，然后刷新页面。 |
| 点击「测试推送」提示失败或收不到通知 | 推送由运行 `agy-hub` 的电脑直连浏览器厂商推送网关（APNs / FCM / Mozilla），请确认本机网络（及代理设置）能正常访问外部推送服务，并运行 `agy-hub log -n 50` 查看具体报错。 |
| 升级或更换配置后提示 **「推送密钥已更新，请重新开启」** | 服务端 `vapid.json` 发生变更，重新点击一次「开启通知」即可自动刷新订阅。 |

---

## 配置、目录结构与路径覆盖规则

`config.json` 采用**稀疏覆盖（Sparse Override）**设计：所有留空的可选字段均可省略（`agy-hub init` 会生成不含空占位符的规整配置；运行 `agy-hub config` 可查看合并默认值后的完整生效配置与全部解析路径）。

纯配置/凭据目录与可变运行态目录默认分离，方便换机同步与 dotfiles 管理：

```text
~/.config/agy/hub/               # 纯配置与凭据（适合备份与跨机同步）
├── config.json                  # 精简主配置文件（--config / AGY_HUB_CONFIG）
├── vapid.json                   # 自动生成的 Web Push VAPID 密钥对（默认 Profile）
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
│   ├── push_subscriptions.json  # 已订阅设备的 Web Push 端点列表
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

## 低延迟四级缓存架构

原生 `agy --hub` 面向 `localhost` 设计：只要静态资源 URL 未携带与自身 ETag 前缀匹配的 `?v=`（例如 `/audio_processor.js?v=`、`/diff_worker.js?v=`、`/workers/shiki_worker.js?v=`、`/prism/components/*`、`/symbols-icons/*` 及提示音 `.mp3`），上游一律降级返回 `Cache-Control: no-cache` + `ETag`。在「公网 HTTPS + SSH 反向隧道」链路下，纯靠 `ETag`（`304`）只省带宽不省延迟——每次请求仍需穿过隧道跑完一次完整 RTT，且 Nginx 默认拒绝将 `no-cache` 响应写入磁盘缓存。

`agy-hub` 通过 **四级缓存策略** 在保证 `agy` 升级零旧缓存风险的前提下将静态请求延迟降至最低：

| 层级 | 覆盖资源 | 缓存策略 | 为什么既快又安全 |
| :--- | :--- | :--- | :--- |
| **1. 天然带哈希核心包** | `/main.js?v=...`、`/prism_bundle.js?v=...`、`/jetbox.css?v=...`、`/compiled_tailwind.css?v=...`、`/i18n/*.json?v=...`、`/__agy_assets/*?v=...`、`/__agy_ext_raw/*` | `public, max-age=31536000, immutable`（图标/外链资源 `7d`） | 内容变哈希必变；浏览器本地 `0ms` 命中，新设备由边缘 Nginx 零隧道回源命中。 |
| **2. 与 `main.js` 耦合的 Worker 脚本** | `/audio_processor.js`、`/diff_worker.js`、`/workers/shiki_worker.js` | `PatchIndexHTML` 仅当 `window.__APP_CONFIG__.appVersion` 为空时，自动注入实时捕获的 `agy --hub` 版本号（如 `2.43.0`），让 `?v=` 自动变为 `?v=2.43.0`；反代对带非空 `?v=` 的 Worker 下发 `public, max-age=31536000, immutable` | `agy` 升级后 URL 自动换新版本号，**0% 概率撞旧缓存**；同版本内全程 `0 RTT`、不穿隧道。 |
| **3. 无版本号纯静态素材** | `/symbols-icons/*`（同时将非标 `image/svg` 规范化为 `image/svg+xml` 并补齐 SVG 沙箱头）、`/prism/components/*`、`/voices/*`、`/antigravity*.mp3` | 保留上游 `ETag` / `Last-Modified`，下发 `public, max-age=86400, stale-while-revalidate=604800` | 配合 Nginx 开启 `proxy_cache_revalidate on;` + `proxy_cache_background_update on;`（见 [`deploy/nginx.conf.example`](deploy/nginx.conf.example)）：24h 内零回源；过期后先秒回旧缓存、后台异步 `304` 校验续期，**用户侧零等待**。 |
| **4. 动态入口与私人附件（安全红线）** | `/`、`/c/*`、`/__agy_*`、`/__agy_sw.js`、`/static/artifacts/*?csrf=...` | HTML 与 `/__agy_*` API 保持 `no-store`（SW 为 `no-cache`）；`/static/artifacts/` **绝不进入 Nginx 共享磁盘缓存** | 确保每次打开页面永远获取最新 `csrfToken`、`appVersion` 与资源哈希，杜绝私人对话截图跨会话泄露或落盘。 |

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
