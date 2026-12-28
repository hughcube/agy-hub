# agy-hub

English | [简体中文](README.zh-CN.md)

[![CI](https://github.com/hughcube/agy-hub/actions/workflows/ci.yml/badge.svg)](https://github.com/hughcube/agy-hub/actions/workflows/ci.yml)
[![Release](https://github.com/hughcube/agy-hub/actions/workflows/release.yml/badge.svg)](https://github.com/hughcube/agy-hub/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

A single-binary, cross-platform Go daemon that wraps Google Antigravity CLI (`agy --hub`) with a high-performance transparent reverse proxy, zero-Google direct connection defense, bidirectional HTTP gzip compression, native PWA & lock-screen Web Push notifications, external CLI session pre-warming, fail-closed Web takeover, and an optional resilient SSH reverse tunnel.

## Table of Contents

- [Features](#features)
- [Installation](#installation)
  - [Step 1: Install & Sign In to Antigravity CLI (`agy`)](#step-1-install--sign-in-to-antigravity-cli-agy)
  - [Step 2: Install `agy-hub` Globally](#step-2-install-agy-hub-globally)
  - [AI Agent One-Shot Installation Prompt](#ai-agent-one-shot-installation-prompt)
- [Quick Start & Daily Usage](#quick-start--daily-usage)
  - [1. Local Mode (Default — Zero Server Required)](#1-local-mode-default--zero-server-required)
  - [2. Public HTTPS + SSH Reverse Tunnel Mode (Recommended for Mobile & Push)](#2-public-https--ssh-reverse-tunnel-mode-recommended-for-mobile--push)
  - [3. Autostart, Logs & Self-Upgrade](#3-autostart-logs--self-upgrade)
  - [4. Built-in Web UI Enhancements](#4-built-in-web-ui-enhancements)
- [Install as an App (PWA) & Enable Push Notifications](#install-as-an-app-pwa--enable-push-notifications)
  - [Prerequisites](#prerequisites)
  - [1. Save as a Standalone App (PWA)](#1-save-as-a-standalone-app-pwa)
  - [2. Enable & Test Push Notifications](#2-enable--test-push-notifications)
  - [3. Server-Side Push Configuration (`push`)](#3-server-side-push-configuration-push)
  - [4. Troubleshooting Notifications](#4-troubleshooting-notifications)
- [Configuration & Flexible Paths](#configuration--flexible-paths)
- [Low-Latency Caching Architecture](#low-latency-caching-architecture)
- [CLI Reference](#cli-reference)
- [Security & Contributing](#security--contributing)

---

## Features

- **Zero-Dependency Static Binary (`CGO_ENABLED=0`)**: Ships as a single self-contained executable for Linux, macOS, and Windows (`amd64` / `arm64`) with pure-Go SQLite (`modernc.org/sqlite`), static minification (`tdewolff/minify/v2`), built-in ED25519 keygen & pure-Go SSH reverse tunnel (`golang.org/x/crypto/ssh`, zero external OpenSSH dependency), and embedded frontend assets.
- **Native PWA App & Lock-Screen Web Push Notifications**: Ships with a Web App Manifest, app icons, and a lightweight Service Worker (`/__agy_sw.js`) so you can install the Hub as a standalone mobile/desktop app; includes a pure-Go RFC 8291/8292 VAPID Web Push engine that delivers lock-screen / OS alerts when tasks complete, pause for approval, or error out (up to 32 devices), with tap-to-open deep linking and automatic Screen Wake Lock.
- **Zero-Google Direct Connection Defense**: Strict CSP, telemetry header stripping, telemetry RPC blocking, `/main.js` & `/prism_bundle.js` patching, and SSRF-safe `/__agy_ext_raw/` local asset caching with per-host MIME whitelists.
- **Low-Latency Bidirectional Compression & 4-Tier Caching**: `TCP_NODELAY`, HTTP/1.1 Keep-Alive pooling, precompressed `gzip-9` static caches, WebSocket `permessage-deflate` passthrough, Gzip-Bomb-safe upstream request decompression, and edge-Nginx-friendly caching.
- **External CLI Session Sync & Fail-Closed Web Takeover**: Read-only SQLite incremental pre-warmer and 2-phase (`inspect` / `execute`) OS-lock-verified takeover of standalone CLI sessions with single-use confirmation tokens and PID creation-time pinning.
- **Cross-Platform PTY & Process Isolation**: Windows ConPTY + Win32 Job Objects (`KILL_ON_JOB_CLOSE`) and POSIX PTY + process-group cleanup.
- **Machine-Independent Flexible Paths**: Clean separation between pure config (`~/.config/agy/hub/`) and runtime state (`~/.cache/agy/hub/`), with every path configurable via `config.json`, CLI flags, or `AGY_HUB_*` environment variables.

---

## Installation

Setting up `agy-hub` takes two steps: **install & sign in to the `agy` CLI**, then **install `agy-hub`**.

### Step 1: Install & Sign In to Antigravity CLI (`agy`)

`agy-hub` supervises and enhances the local `agy --hub` process, so install the Google Antigravity CLI first (no Node.js or other runtime prerequisites required):

#### macOS / Linux / ChromeOS

```bash
curl -fsSL https://antigravity.google/cli/install.sh | bash
```

> By default, the binary is installed to `~/.local/bin/agy`. If your shell reports `agy: command not found`, add `~/.local/bin` to your `PATH` (e.g. in `~/.bashrc` or `~/.zshrc`) and open a new terminal.

#### Windows (PowerShell)

```powershell
irm https://antigravity.google/cli/install.ps1 | iex
```

#### Windows (CMD)

```cmd
curl -fsSL https://antigravity.google/cli/install.cmd -o install.cmd && install.cmd && del install.cmd
```

#### Verify & Complete First-Time Sign-In

```bash
# 1. Verify the CLI is on your PATH
agy --help

# 2. Launch once to complete authentication (Google Account / Workspace / Enterprise SSO / Google Cloud)
agy
```

Follow the browser sign-in prompt, then exit with `/exit` (or `Ctrl+D` twice). `agy-hub` will automatically reuse your authenticated session when launching `agy --hub`.

> If `agy` is installed outside your default `PATH`, set `"agy_bin": "/path/to/agy"` in `~/.config/agy/hub/config.json`, or pass `--agy-bin` / `AGY_HUB_AGY_BIN`.

---

### Step 2: Install `agy-hub` Globally

#### Option 1: Prebuilt Release Binary (Recommended)

Download the binary for your OS & architecture from [GitHub Releases](https://github.com/hughcube/agy-hub/releases), or run one of the snippets below:

**macOS / Linux:**

```bash
# Detect OS & ARCH (linux/darwin, amd64/arm64)
OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m | sed -e 's/x86_64/amd64/' -e 's/aarch64/arm64/')"

# Choose a directory already on your PATH (override with INSTALL_DIR=/your/bin/dir)
INSTALL_DIR="${INSTALL_DIR:-/usr/local/bin}"

# Download latest release binary
curl -fsSL "https://github.com/hughcube/agy-hub/releases/latest/download/agy-hub-${OS}-${ARCH}" -o agy-hub
chmod +x agy-hub

# Install globally (prefix with sudo if installing into a root-owned directory)
mkdir -p "$INSTALL_DIR"
mv agy-hub "$INSTALL_DIR/agy-hub"

agy-hub version
```

**Windows (PowerShell):**

```powershell
$arch = if ([System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture -eq 'Arm64') { 'arm64' } else { 'amd64' }

# Pick a writable bin directory (override with $env:AGY_HUB_INSTALL_DIR if desired)
$InstallDir = if ($env:AGY_HUB_INSTALL_DIR) { $env:AGY_HUB_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA 'Programs\agy-hub' }
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

$dst = Join-Path $InstallDir 'agy-hub.exe'
Invoke-WebRequest -UseBasicParsing -Uri "https://github.com/hughcube/agy-hub/releases/latest/download/agy-hub-windows-${arch}.exe" -OutFile $dst

# Persist $InstallDir to user PATH only if not already present
$userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
if ($userPath -notlike "*$InstallDir*") {
    $newPath = if ([string]::IsNullOrWhiteSpace($userPath)) { $InstallDir } else { "$userPath;$InstallDir" }
    [Environment]::SetEnvironmentVariable('Path', $newPath, 'User')
    $env:Path = "$env:Path;$InstallDir"
}

agy-hub version
```

#### Option 2: Install with Go Toolchain (`Go 1.26+`)

```bash
go install github.com/hughcube/agy-hub/cmd/agy-hub@latest
agy-hub version
```

#### Option 3: Build & Install from Source

```bash
git clone https://github.com/hughcube/agy-hub.git
cd agy-hub
make install   # optionally override: make install PREFIX=/your/bin/dir
agy-hub version
```

---

### AI Agent One-Shot Installation Prompt

<details>
<summary>Expand to copy a prompt for your AI coding assistant (Antigravity, Claude Code, Cursor, Codex, etc.)</summary>

```text
Please install `agy-hub` globally on my machine from https://github.com/hughcube/agy-hub (and verify `agy` CLI is installed):
1. Check whether `agy` CLI is already installed; if not, install the Antigravity CLI for my OS and prompt me to complete first-time sign-in.
2. Detect my OS (linux / darwin / windows) and CPU architecture (amd64 / arm64).
3. Download the latest `agy-hub-<os>-<arch>[.exe]` binary and `SHA256SUMS.txt` from GitHub Releases and verify the SHA-256 checksum (or build with `CGO_ENABLED=0 go install github.com/hughcube/agy-hub/cmd/agy-hub@latest` if Go is available).
4. Detect an appropriate writable global bin directory already on my `PATH` (do not hardcode a fixed personal path; if none is writable on `PATH`, pick a standard per-OS user bin directory, place the binary there, and persist it in my shell/user `PATH`), and set executable permissions on Unix (`chmod +x`).
5. Run `agy-hub version`, `agy-hub init`, and `agy-hub validate` to confirm the binary works from any directory and configuration is valid, then report the exact installed path and version.
```

</details>

---

## Quick Start & Daily Usage

### 1. Local Mode (Default — Zero Server Required)

```bash
# 1. Create starter ~/.config/agy/hub/config.json & dedicated ED25519 keypair
agy-hub init

# 2. Start the detached background daemon with live readiness progress
agy-hub start

# 3. Inspect live daemon, hub, proxy & tunnel state
agy-hub status
```

Open **`http://127.0.0.1:4401/`** in your browser.

> If your network requires a proxy to reach Google APIs, make sure `HTTPS_PROXY` / `ALL_PROXY` is set before starting, or test with `agy-hub probe --once`. For offline local debugging, pass `--no-probe`.

### 2. Public HTTPS + SSH Reverse Tunnel Mode (Recommended for Mobile & Push)

To access your local `agy-hub` from your phone or another device — and enable **iPhone / Android lock-screen push notifications** — pair `agy-hub` with a public HTTPS gateway over its built-in SSH reverse tunnel:

1. **Edit `~/.config/agy/hub/config.json`** (see [`config.example.json`](config.example.json) for a full template):
   - Set `"launch_mode": "tunnel"` and `"public_url": "https://agy.example.com/"` (must match your public hostname so DNS-rebinding protection allows requests).
   - Under `"ssh"`, configure `host`, `port`, `user`, `remote_port`, `key_path` (default `"tunnel.key"`), and your server's `host_key` (e.g. from `ssh-keyscan -t ed25519 <host>`).
   - Setting `"launch_mode": "tunnel"` automatically enables SSH without needing `"enabled": true`.
2. **Configure your gateway server**:
   - Run `agy-hub pubkey` and add the printed ED25519 public key to your gateway's restricted `tunnel` user `authorized_keys`.
   - Use [`deploy/sshd-tunnel.conf.example`](deploy/sshd-tunnel.conf.example), [`deploy/nginx.conf.example`](deploy/nginx.conf.example), or [`deploy/Caddyfile.example`](deploy/Caddyfile.example) to terminate TLS and reverse-proxy to the tunnel port (**strongly recommended**: protect the public endpoint with Basic Auth, mTLS, Authelia, or OAuth2 Proxy).
3. **Validate and restart**:

```bash
agy-hub validate
agy-hub restart
agy-hub status
```

### 3. Autostart, Logs & Self-Upgrade

```bash
# Register / remove OS autostart (Windows Registry / macOS LaunchAgent / Linux systemd)
agy-hub register
agy-hub unregister

# Follow secret-redacted logs in real time
agy-hub log -n 100 -f

# Check & self-upgrade to the latest GitHub Release (SHA-256 verified, auto-restarts daemon)
agy-hub upgrade --check
agy-hub upgrade

# Stop or restart the background daemon
agy-hub stop
agy-hub restart
```

### 4. Built-in Web UI Enhancements

Every page served through `agy-hub` includes lightweight UI enhancements:

- **Floating Status Orb & Control Panel**:
  - **Single-click**: refresh the page; **drag**: snap to the left or right edge of the viewport.
  - **Open the Control Panel** using any of these gestures:
    - Desktop: **right-click the floating orb**, or press **`Alt + Shift + R`**;
    - Mobile / touch: **long-press the floating orb (~0.5s)**, **three-finger tap** anywhere, or **triple-tap** the top blank area.
  - Inside the panel: reload / hard-reload, live connection health check, **CLI session sync & takeover**, **lock-screen push notification toggle & test**, hide/show orb, and diagnostic metadata.
- **External CLI Sync & Fail-Closed Takeover**: Conversations started in a standalone terminal `agy` session are incrementally pre-warmed into the Web UI. When a conversation is locked by a standalone CLI process, click **Sync** or **Takeover** in the control panel to safely release the lock (after OS-lock verification and confirmation) and continue from Web/mobile.
- **Automatic Screen Wake Lock**: Keeps your screen awake while the page is visible in the foreground and automatically releases the lock when backgrounded.

---

## Install as an App (PWA) & Enable Push Notifications

`agy-hub` includes full **PWA (Progressive Web App)** metadata and a built-in **RFC 8291/8292 VAPID Web Push** engine. Whenever an agent finishes a long-running task, pauses waiting for approval/input, or hits an error, you receive a native OS/lock-screen notification — even when your phone is locked or the browser is closed — and tapping the notification jumps straight to that conversation.

### Prerequisites

1. **Secure Context (HTTPS or Localhost)**:
   - **Local desktop**: `http://127.0.0.1:4401/` and `http://localhost:4401/` are treated as secure contexts by browsers, so you can install the desktop app and enable notifications immediately.
   - **Mobile & remote devices**: **Must be accessed over a valid HTTPS domain** (e.g. `https://agy.example.com/`). Plain HTTP LAN IPs (like `http://192.168.x.x:4401`) are blocked by browser Web Push security rules.
2. **iOS / iPadOS Requirement**:
   - Requires **iOS / iPadOS 16.4 or later**.
   - Apple only permits Web Push inside **Home Screen web apps (standalone PWAs)** — you **must** add the page to your Home Screen via Safari first, then launch it from the Home Screen icon before enabling notifications.
3. **Enabled by Default on Server**: `push.enabled` defaults to `true` and VAPID keys are generated automatically on first start.

---

### 1. Save as a Standalone App (PWA)

#### iPhone / iPad (Safari, iOS / iPadOS 16.4+)

1. Open your HTTPS URL (e.g. `https://agy.example.com/`) in **Safari**.
2. Tap the **Share** button (square with an upward arrow) in the bottom toolbar.
3. Scroll down and tap **Add to Home Screen**.
4. Confirm the app name (`Antigravity` by default) and tap **Add**.
5. Return to your Home Screen and **launch `Antigravity` from the new icon**.

#### Android (Chrome / Edge)

1. Open your HTTPS URL in **Chrome** or **Edge**.
2. Tap the **Install** icon in the address bar, or open the `⋮` menu → **Install app** (or **Add to Home screen**).
3. Launch the installed app from your Home Screen or app drawer.

#### Windows / macOS / Linux Desktop (Chrome / Edge)

1. Open `http://127.0.0.1:4401/` or your HTTPS URL in Chrome or Edge.
2. Click the **Install Antigravity** icon on the right side of the address bar, or open the `⋮` menu:
   - Chrome: **Cast, save, and share → Install page as app…**
   - Edge: **Apps → Install this site as an app**
3. Once installed, it runs in a clean standalone window that you can pin to your taskbar or Dock.

#### macOS (Safari, macOS Sonoma 14+)

1. Open the page in Safari.
2. Choose **File → Add to Dock…** from the top menu bar, then launch it from your Dock.

---

### 2. Enable & Test Push Notifications

1. Open the installed **Antigravity App** (or desktop page).
2. Open the **Control Panel**:
   - **Mobile**: **long-press** the floating edge orb (~0.5s), or **three-finger tap**, or **triple-tap** the top blank area.
   - **Desktop**: **right-click** the floating edge orb, or press **`Alt + Shift + R`**.
3. Locate the **Lock-Screen Push Notifications** section and click **Enable Notifications** (`开启通知`).
4. Click **Allow** in the browser / OS permission dialog.
5. Once the status shows active (`已开启 · N 台设备`), click **Test Push** (`测试推送`).
6. A test notification should appear on your lock screen / OS notification center right away. You can disable notifications for the current device at any time from the same panel.

> **Multi-device support**: Enable notifications on as many devices as you need (iPhone, Android, macOS, Windows — up to 32 active subscriptions). Tapping any notification opens or focuses the exact conversation.

---

### 3. Server-Side Push Configuration (`push`)

Web Push works out of the box with sensible defaults. To customize triggers, cooldowns, or foreground suppression, add a `"push"` block to `~/.config/agy/hub/config.json` and run `agy-hub restart`:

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

| Field | Default | Description |
| :--- | :--- | :--- |
| `enabled` | `true` | Master toggle for the server-side Web Push engine |
| `notify_on_complete` | `true` | Send a notification when an agent task finishes |
| `notify_on_waiting` | `true` | Send a notification when the agent pauses waiting for approval or input |
| `notify_on_error` | `true` | Send a notification when a task fails with an error |
| `min_duration_secs` | `0` | Only notify if the task ran for at least this many seconds (e.g. `10` to ignore quick turns) |
| `cooldown_secs` | `15` | Per-conversation cooldown window (seconds) to avoid duplicate alert bursts |
| `suppress_when_visible` | `false` | When `true`, suppresses push notifications while you are actively viewing that conversation in the foreground |
| `subject` | `""` | Optional VAPID contact URI (e.g. `mailto:you@example.com`); auto-derived from `public_url` if omitted |

---

### 4. Troubleshooting Notifications

| Symptom / Message | Cause & Fix |
| :--- | :--- |
| **"HTTPS required"** | Not in a secure context. Use `http://127.0.0.1:4401/` locally, or configure a valid HTTPS domain for mobile/remote access. |
| **"Add to Home Screen in Safari first"** (iOS) | iOS requires standalone PWA mode for Web Push. Add the page to your Home Screen from Safari and open it from the icon. |
| **"Notification permission denied"** | Permission was previously blocked. Re-enable notifications for `Antigravity` in your OS Settings or browser site settings, then reload. |
| **Test push fails or never arrives** | Push payloads are sent directly from the machine running `agy-hub` to the browser vendor's push gateway (APNs / FCM / Mozilla). Ensure outbound network/proxy access works and check `agy-hub log -n 50`. |
| **"Push keys updated, please re-enable"** | Server `vapid.json` changed or rotated; click **Enable Notifications** again to refresh the browser subscription. |

---

## Configuration & Flexible Paths

`config.json` uses **sparse overrides**: omit any optional field you do not need to customize (`agy-hub init` creates a clean starter config with active defaults, and `agy-hub config` prints the full effective configuration with all resolved paths).

Mutable runtime state, logs, and caches are stored separately from the pure config directory:

```text
~/.config/agy/hub/               # Pure config & keys (safe to back up / sync)
├── config.json                  # Sparse configuration (--config / AGY_HUB_CONFIG)
├── vapid.json                   # Auto-generated Web Push VAPID keypair (default profile)
├── tunnel.key                   # Optional dedicated ED25519 key (0600 / Windows DACL)
└── tunnel.pub                   # Public key (`agy-hub pubkey`)

~/.cache/agy/hub/                # Mutable runtime state, logs & caches (auto-managed)
├── logs/
│   ├── agy-hub.log              # Rotated & secret-redacted main log (--log-file / AGY_HUB_LOG_FILE)
│   └── agy-hub.err.log          # Detached daemon stderr log
├── run/
│   ├── agy-hub.pid              # PID + process creation-time fingerprint
│   ├── agy-hub.lock             # OS single-instance lock
│   ├── state.json               # Live status snapshot (zero tokens)
│   ├── push_subscriptions.json  # Persisted Web Push device subscriptions
│   ├── known_hosts              # Auto-generated from ssh.host_key (override via ssh.known_hosts_path)
│   └── takeover_events/         # One-shot takeover receipts for CLI wrappers
└── cache/
    └── assets/                  # Patched upstream JS & external asset disk cache
```

- **Precedence**: **CLI flags > `AGY_HUB_*` environment variables > `config.json` > derived defaults**.
- **Portable / Single-Directory Mode**: Passing `--home /custom/dir` (or `AGY_HUB_HOME`) keeps `config.json`, `run/`, `logs/`, and `cache/` self-contained under `/custom/dir`.
- **Profile Isolation**: Passing a non-default `--config /path/to/profile.json` automatically isolates `run/`, `logs/`, and `cache/` under `~/.cache/agy/hub/profiles/<hash>/` unless explicitly overridden.
- **Relative Paths**: Relative paths inside `config.json` resolve relative to the directory containing `config.json`; relative paths passed via CLI flags or env vars resolve relative to the current working directory.

See [`config.example.json`](config.example.json) for a concise tunnel configuration example; run `agy-hub config` to inspect all supported default fields and resolved paths.

---

## Low-Latency Caching Architecture

Upstream `agy --hub` is designed for `localhost` and falls back to `Cache-Control: no-cache` + `ETag` whenever a static file has no `?v=<etag-prefix>` query parameter (including `/audio_processor.js?v=`, `/diff_worker.js?v=`, `/workers/shiki_worker.js?v=`, `/prism/components/*`, `/symbols-icons/*`, and notification `.mp3` files). Over a public HTTPS + SSH reverse tunnel, relying solely on `ETag` (`304`) still pays a full tunnel round-trip on every request and prevents Nginx from caching those files on disk.

`agy-hub` applies a **4-tier caching strategy** that minimizes latency without risking stale assets across `agy` upgrades:

| Tier | Assets | Cache Policy | Why It Is Safe & Fast |
| :--- | :--- | :--- | :--- |
| **1. Hash-versioned bundles** | `/main.js?v=...`, `/prism_bundle.js?v=...`, `/jetbox.css?v=...`, `/compiled_tailwind.css?v=...`, `/i18n/*.json?v=...`, `/__agy_assets/*?v=...`, `/__agy_ext_raw/*` | `public, max-age=31536000, immutable` (or `7d` for icons/external assets) | Content hash changes on every update; 0ms browser hits & 0-tunnel-RTT edge Nginx hits. |
| **2. Coupled Worker scripts** | `/audio_processor.js`, `/diff_worker.js`, `/workers/shiki_worker.js` | `PatchIndexHTML` automatically injects the live `agy --hub` server version (e.g. `2.43.0`) into `window.__APP_CONFIG__.appVersion` when empty, turning `?v=` into `?v=2.43.0`; non-empty `?v=` gets `public, max-age=31536000, immutable` | Upgrading `agy` automatically changes `?v=` so old workers are never served to a new `main.js`, while staying 0-RTT within a version. |
| **3. Unversioned read-only assets** | `/symbols-icons/*` (also normalizes `image/svg` → `image/svg+xml` with CSP sandbox), `/prism/components/*`, `/voices/*`, `/antigravity*.mp3` | `public, max-age=86400, stale-while-revalidate=604800` with upstream `ETag` / `Last-Modified` preserved | Pair with Nginx `proxy_cache_revalidate on` + `proxy_cache_background_update on` (see [`deploy/nginx.conf.example`](deploy/nginx.conf.example)): 0ms hits for 24h, and expired entries serve immediately while renewing asynchronously via `304` in the background. |
| **4. Dynamic HTML & private uploads** | `/`, `/c/*`, `/__agy_*`, `/__agy_sw.js`, `/static/artifacts/*?csrf=...` | HTML & `/__agy_*` stay `no-store` (SW `no-cache`); `/static/artifacts/` is **never** edge-cached | Guarantees fresh `csrfToken` & `appVersion` on every load and prevents private conversation media from leaking into shared edge disk caches. |

---

## CLI Reference

```bash
agy-hub init [--force]               # Create config.json & ED25519 tunnel keypair
agy-hub pubkey                       # Print dedicated SSH public key
agy-hub config [--show-secrets]      # Show effective config & resolved paths
agy-hub validate                     # Validate configuration strictly
agy-hub probe [--once]               # Test pre-flight network stability probe
agy-hub start [-q|--quiet] [--json]  # Start detached background daemon
agy-hub stop  [-q|--quiet] [--json]  # Gracefully stop daemon & child tree
agy-hub restart [-q] [--json]        # Restart (safe self-handoff if inside Hub tree)
agy-hub status [--json]              # Inspect live daemon, hub, proxy & tunnel state
agy-hub log [-n 50] [-f|--follow]    # Tail redacted logs
agy-hub register / unregister        # Manage OS autostart (Registry / LaunchAgent / systemd)
agy-hub run [--daemon]               # Foreground / daemon supervisor loop
agy-hub upgrade [--check] [--version vX.Y.Z]  # Self-upgrade from GitHub Releases (SHA-256 verified)
agy-hub version [--json]             # Show version & build metadata
agy-hub completion [bash|zsh|fish|powershell]
```

## Security & Contributing

- Security model, disclosure & code signing policy: [`SECURITY.md`](SECURITY.md)
- Contributing guide: [`CONTRIBUTING.md`](CONTRIBUTING.md)
- License: [MIT](LICENSE)

Free code signing provided by [SignPath.io](https://about.signpath.io/), certificate by [SignPath Foundation](https://signpath.org/).
