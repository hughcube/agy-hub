# agy-hub

English | [简体中文](README.zh-CN.md)

[![CI](https://github.com/hughcube/agy-hub/actions/workflows/ci.yml/badge.svg)](https://github.com/hughcube/agy-hub/actions/workflows/ci.yml)
[![Release](https://github.com/hughcube/agy-hub/actions/workflows/release.yml/badge.svg)](https://github.com/hughcube/agy-hub/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

A single-binary, cross-platform Go daemon that wraps `agy --hub` with a high-performance transparent reverse proxy, zero-Google direct connection defense, bidirectional HTTP gzip compression, external CLI session pre-warming, fail-closed Web takeover, and an optional resilient SSH reverse tunnel.

## Features

- **Zero-Dependency Static Binary (`CGO_ENABLED=0`)**: Ships as a single self-contained executable for Linux, macOS, and Windows (`amd64` / `arm64`) with pure-Go SQLite (`modernc.org/sqlite`), mature static minification (`tdewolff/minify/v2`), built-in ED25519 keygen & pure-Go SSH reverse tunnel (`golang.org/x/crypto/ssh`, zero external OpenSSH dependency), and embedded frontend assets.
- **Zero-Google Direct Connection Defense**: Strict CSP, telemetry header stripping, telemetry RPC blocking, `/main.js` & `/prism_bundle.js` patching, and SSRF-safe `/__agy_ext_raw/` local asset caching with per-host MIME whitelists.
- **Low-Latency Bidirectional Compression**: `TCP_NODELAY`, HTTP/1.1 Keep-Alive pooling, precompressed `gzip-9` static caches, bounded chunked compression with lossless spill-to-stream fallback, WebSocket `permessage-deflate` passthrough, and Gzip-Bomb-safe upstream request decompression.
- **External CLI Session Sync & Fail-Closed Web Takeover**: Read-only SQLite incremental pre-warmer and 2-phase (`inspect` / `execute`) OS-lock-verified takeover of standalone CLI sessions with single-use confirmation tokens and PID creation-time pinning.
- **Cross-Platform PTY & Process Isolation**: Windows ConPTY + Win32 Job Objects (`KILL_ON_JOB_CLOSE`) and POSIX PTY + process-group cleanup.
- **Machine-Independent Flexible Paths**: Defaults to `~/.config/agy/hub/` with every path (`config`, `log_file`, `run_dir`, `cache_dir`, `takeover_events_dir`, `ssh.*`, `sync.*`) configurable inside `config.json`, via CLI flags, or via `AGY_HUB_*` environment variables.

---

## Global Installation

### Option 1: Install via Prebuilt Release Binary (Recommended)

Download the archive for your OS & architecture from [GitHub Releases](https://github.com/hughcube/agy-hub/releases) and place `agy-hub` in a global `PATH` directory.

#### macOS / Linux

```bash
# Detect OS & ARCH (linux/darwin, amd64/arm64)
OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m | sed -e 's/x86_64/amd64/' -e 's/aarch64/arm64/')"

# Choose a directory already on your PATH (override with INSTALL_DIR=/your/bin/dir)
INSTALL_DIR="${INSTALL_DIR:-/usr/local/bin}"

# Download latest release binary
curl -fsSL "https://github.com/hughcube/agy-hub/releases/latest/download/agy-hub-${OS}-${ARCH}" -o agy-hub
chmod +x agy-hub

# Install globally
mkdir -p "$INSTALL_DIR"
mv agy-hub "$INSTALL_DIR/agy-hub"   # prefix with sudo if installing into a root-owned directory

agy-hub version
```

#### Windows (PowerShell)

```powershell
$arch = if ([System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture -eq 'Arm64') { 'arm64' } else { 'amd64' }

# Pick a writable bin directory (override $InstallDir as needed, or pick an existing directory in $env:Path)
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

### Option 2: Install Globally with Go Toolchain (`Go 1.26+`)

```bash
go install github.com/hughcube/agy-hub/cmd/agy-hub@latest
agy-hub version
```

### Option 3: Build & Install from Source

```bash
git clone https://github.com/hughcube/agy-hub.git
cd agy-hub
make install   # optionally override: make install PREFIX=/your/bin/dir
agy-hub version
```

---

## AI Agent Global Installation Guide

Copy and paste the following prompt to your AI coding assistant (Antigravity, Claude Code, Cursor, Codex, etc.) to install and verify `agy-hub` globally on your machine:

```text
Please install `agy-hub` globally on my machine from https://github.com/hughcube/agy-hub:
1. Detect my OS (linux / darwin / windows) and CPU architecture (amd64 / arm64).
2. Download the latest `agy-hub-<os>-<arch>[.exe]` binary and `SHA256SUMS.txt` from GitHub Releases (or build with `CGO_ENABLED=0 go install github.com/hughcube/agy-hub/cmd/agy-hub@latest` if Go is available).
3. Verify the SHA-256 checksum before installing.
4. Detect an appropriate writable global bin directory already on my `PATH` (do not hardcode a fixed personal path; if none is writable on `PATH`, pick a standard per-OS user bin directory, place the binary there, and persist it in my shell/user `PATH`), and set executable permissions on Unix (`chmod +x`).
5. Run `agy-hub version`, `agy-hub init`, and `agy-hub validate` to confirm the binary works from any directory and configuration is valid, then report the exact installed path and version.
```

---

## Quick Start

### 1. Local Mode (Default — Zero VPS Required)

```bash
agy-hub init
agy-hub start
agy-hub status
```

Open `http://127.0.0.1:4401/` in your browser.

### 2. Optional SSH Reverse Tunnel Mode

1. Edit `~/.config/agy/hub/config.json`:
   - Set `"launch_mode": "tunnel"` and `"public_url": "https://agy.example.com/"`.
   - Under `"ssh"`, set `"host"`, `"port"`, `"user"`, `"remote_port"`, `"key_path"` (e.g. `"tunnel.key"` or `"~/.ssh/agy_tunnel"`), and your server's `"host_key"` (e.g. from `ssh-keyscan`). Setting `"launch_mode": "tunnel"` automatically enables SSH without needing a redundant `"enabled": true` toggle (you can still set `"ssh": {"enabled": false}` to disable it explicitly).
2. Add the dedicated public key printed by `agy-hub pubkey` to your gateway server's restricted tunnel account (see [`deploy/sshd-tunnel.conf.example`](deploy/sshd-tunnel.conf.example), [`deploy/nginx.conf.example`](deploy/nginx.conf.example), and [`deploy/Caddyfile.example`](deploy/Caddyfile.example)).
3. Validate and restart:

```bash
agy-hub validate
agy-hub restart
```

---

## Configuration & Flexible Paths

`config.json` uses **sparse overrides**: omit any optional field you do not need to customize (`agy-hub init` creates a clean starter config with active defaults and explicit `ssh.key_path` while omitting blank placeholder fields, and `agy-hub config` shows the full effective configuration with all resolved paths).

Mutable runtime state, logs, and caches are stored separately from the pure config directory:

```text
~/.config/agy/hub/               # Pure config & keys (safe to back up / sync)
├── config.json                  # Sparse configuration (--config / AGY_HUB_CONFIG)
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

## Low-Latency Caching Architecture (Browser + Edge Nginx)

Upstream `agy --hub` is designed for `localhost` and falls back to `Cache-Control: no-cache` + `ETag` whenever a static file has no `?v=<etag-prefix>` query parameter (including `/audio_processor.js?v=`, `/diff_worker.js?v=`, `/workers/shiki_worker.js?v=`, `/prism/components/*`, `/symbols-icons/*`, and notification `.mp3` files). Over a public HTTPS + SSH reverse tunnel, relying solely on `ETag` (`304`) still pays a full tunnel round-trip on every request and prevents Nginx from caching those files on disk.

`agy-hub` applies a **4-tier caching strategy** that minimizes latency without risking stale assets across `agy` upgrades:

| Tier | Assets | Cache Policy | Why It Is Safe & Fast |
|---|---|---|---|
| **1. Hash-versioned bundles** | `/main.js?v=...`, `/prism_bundle.js?v=...`, `/jetbox.css?v=...`, `/compiled_tailwind.css?v=...`, `/i18n/*.json?v=...`, `/__agy_assets/*?v=...`, `/__agy_ext_raw/*` | `public, max-age=31536000, immutable` (or `7d` for icons/external assets) | Content hash changes on every update; 0ms browser hits & 0-tunnel-RTT edge Nginx hits. |
| **2. Coupled Worker scripts** | `/audio_processor.js`, `/diff_worker.js`, `/workers/shiki_worker.js` | `PatchIndexHTML` automatically injects the live `agy --hub` server version (e.g. `2.43.0`) into `window.__APP_CONFIG__.appVersion` when empty, turning `?v=` into `?v=2.43.0`; non-empty `?v=` gets `public, max-age=31536000, immutable` | Upgrading `agy` automatically changes `?v=` so old workers are never served to a new `main.js`, while staying 0-RTT within a version. |
| **3. Unversioned read-only assets** | `/symbols-icons/*` (also normalizes `image/svg` → `image/svg+xml` with CSP sandbox), `/prism/components/*`, `/voices/*`, `/antigravity*.mp3` | `public, max-age=86400, stale-while-revalidate=604800` with upstream `ETag` / `Last-Modified` preserved | Pair with Nginx `proxy_cache_revalidate on` + `proxy_cache_background_update on` (see [`deploy/nginx.conf.example`](deploy/nginx.conf.example)): 0ms hits for 24h, and expired entries serve immediately while renewing asynchronously via `304` in the background. |
| **4. Dynamic HTML & private uploads** | `/`, `/c/*`, `/__agy_*`, `/static/artifacts/*?csrf=...` | HTML stays `no-store`; `/static/artifacts/` is **never** edge-cached | Guarantees fresh `csrfToken` & `appVersion` on every load and prevents private conversation media from leaking into shared edge disk caches. |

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
