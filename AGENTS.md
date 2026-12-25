# AGENTS.md — operating, debugging, releasing, and upgrading `agy-hub`

This document is for AI agents and maintainers working on `agy-hub`: diagnosing
issues, fixing bugs safely, monitoring GitHub Actions to completion, cutting
releases, and installing or upgrading to the latest published GitHub Release.

## Hard rules

1. **Never leak personal or machine-specific bindings.** Do not commit personal
   domains, host keys, private keys, tokens, or hardcoded filesystem paths
   (such as `C:\Windows`, `%USERPROFILE%\.local\bin`, or `/Users/<name>`).
   Resolve system tools via `PATH` / standard OS env vars (`SystemRoot`,
   `LOCALAPPDATA`, `HOME`) and resolve the active binary via `os.Executable()`.
2. **Never edit a user's `~/.config/agy/hub/config.json` or host dotfiles while
   debugging a code bug.** Use an isolated temporary config (`--config /tmp/...`)
   for local reproduction so the user's production config and running daemon
   remain untouched.
3. **Keep builds 100% pure Go (`CGO_ENABLED=0`).** Every package must compile
   cleanly across `linux`, `darwin`, and `windows` (`amd64` and `arm64`) without
   a C toolchain.
4. **English code comments only.** Keep all comments in `.go`, `.js`, `.yml`,
   and `deploy/` files in concise English (`README.zh-CN.md` is the dedicated
   Chinese user doc).
5. **Production deployments run published releases, not dirty local builds.**
   After shipping a fix, wait for GitHub Actions to publish the tagged release,
   verify `SHA256SUMS.txt`, and upgrade via `agy-hub upgrade` (or verified
   `gh release download`).

---

## Architecture & package map

| Path | Responsibility |
| :--- | :--- |
| `cmd/agy-hub/main.go` | Entrypoint; version/commit/date injected via `-ldflags` |
| `internal/config/` | Config schema, strict validation, path precedence (`CLI > env > config > default`), profile isolation, secret redaction |
| `internal/keys/` | Pure-Go ED25519 keygen, symlink/reparse/hardlink guards, Windows DACL / POSIX `0600`, atomic `known_hosts` |
| `internal/probe/` | Interruptible pre-flight network stability prober with strict proxy env isolation & native SOCKS5 |
| `internal/procutil/` | Cross-platform PID liveness, creation-time fingerprints (`win:`/`linux:`/`darwin:`), parent tree traversal |
| `internal/assets/` | Embedded `privacy_guard.js`, original geometric SVG/PNG icons, `tdewolff/minify/v2` wrapper |
| `internal/ptyproc/` | Windows ConPTY + Win32 Job Object (`KILL_ON_JOB_CLOSE`), POSIX PTY + process groups, banner token capture, soft restart |
| `internal/tunnel/` | Resilient SSH reverse tunnel (`openssh` primary + built-in pure-Go `gossh` fallback) |
| `internal/syncer/` | Pure-Go read-only SQLite (`modernc.org/sqlite`) external CLI session pre-warmer & stale step tracker |
| `internal/takeover/` | Fail-Closed 2-phase `inspect`/`execute` Web takeover, OS lock ownership (Restart Manager / `/proc/locks` / `lsof`), SWR L1 cache |
| `internal/proxy/` | HTTP/1.1 Keep-Alive + `TCP_NODELAY` + WebSocket hijack bridge, zero-Google 3-layer defense, bidirectional gzip, 5-gate `/__agy_*` endpoints |
| `internal/service/` | OS single-instance lock, detached daemon spawn, in-tree `restart.flag` self-handoff, OS autostart, rotated redacted logs |
| `internal/updater/` | GitHub Releases self-upgrader (`SHA256SUMS.txt` verified, Windows `.old` rename + rollback, POSIX atomic rename) |
| `internal/cli/` | Cobra CLI, lifecycle progress reporter, supervisor loop orchestration |

---

## Diagnosing & fixing bugs

### 1. Gather evidence first (read-only)

```bash
agy-hub version --json
agy-hub status --json
agy-hub validate
agy-hub log -n 100
agy-hub probe --once
```

Check live local endpoints when the proxy is running (replace host/port if customized):

```bash
curl -fsS http://127.0.0.1:4401/__agy_health
```

For deep debugging without disturbing the user's default profile, launch an
isolated foreground run on alternate ports:

```bash
agy-hub run --debug --config /tmp/agy-debug/config.json --hub-port 4500 --proxy-port 4501 --no-probe
```

### 2. Mandatory local verification gate before commit / PR

Run every check below and fix all errors before pushing:

```bash
# 1) Static analysis & unit tests (use -race on Linux/macOS)
go vet ./...
go test -count=1 ./...

# 2) Verify all 6 CGO_ENABLED=0 release targets compile cleanly
for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64; do
  GOOS="${target%/*}"
  GOARCH="${target#*/}"
  CGO_ENABLED=0 GOOS="$GOOS" GOARCH="$GOARCH" go build -trimpath -ldflags="-s -w" -o /tmp/agy-hub-check ./cmd/agy-hub
done
rm -f /tmp/agy-hub-check

# 3) Verify embedded frontend guard JS syntax
node -e '
  const fs = require("fs");
  const s = fs.readFileSync("internal/assets/privacy_guard.js", "utf8")
    .replace(/__AGY_ALLOWED_HOSTS__/g, "[]")
    .replace(/__AGY_BLOCKED_HOSTS__/g, "[]");
  new Function(s);
  console.log("privacy_guard.js syntax OK");
'
```

Always add regression tests alongside every bug fix (especially for proxy
security gates, bidirectional gzip, PTY UTF-8 boundaries, takeover state
transitions, and updater checksum verification).

---

## Cutting a release (`vX.Y.Z`)

1. Ensure `main` is green in CI (see the monitoring section below) and working
   tree is clean (`git status --short` is empty).
2. Pick the next semver tag (`vMAJOR.MINOR.PATCH`) using `git tag --sort=-v:refname | head -n 5`.
3. Create and push an annotated tag:

```bash
TAG="v1.0.0"
git tag -a "$TAG" -m "Release $TAG"
git push origin "$TAG"
```

Pushing `v*` triggers `.github/workflows/release.yml`, which:
- Runs `test-before-release` across `ubuntu-latest`, `macos-latest`, and `windows-latest`;
- Builds 6 `CGO_ENABLED=0` static binaries (`agy-hub-<os>-<arch>[.exe]`), 6 packaged archives (`.tar.gz` / `.zip`), and `SHA256SUMS.txt`;
- Publishes the GitHub Release with auto-generated release notes.

---

## Monitoring all GitHub Actions workflows

Never declare a push or release "done" immediately after `git push`. Always
watch **every** triggered workflow run (`CI` and `Release`) until all jobs reach
a terminal `completed` + `success` state.

```bash
# 1) List recent workflow runs for the current branch or tag
gh run list --limit 10

# 2) Block and watch a specific run live until completion (exits non-zero on failure)
gh run watch <run-id> --exit-status

# 3) Inspect exact per-job statuses (must verify EVERY matrix OS & job passed)
gh run view <run-id> --json status,conclusion,jobs \
  --jq '.jobs[] | "\(.name): \(.status) / \(.conclusion)"'

# 4) If any job failed, pull only the failing step logs immediately
gh run view <run-id> --log-failed
```

After `Release` succeeds on tag `$TAG`, verify that all expected release assets
(6 binaries + 6 archives + `SHA256SUMS.txt`) are published:

```bash
gh release view "$TAG" --json tagName,assets \
  --jq '.tagName, (.assets[].name)'
```

If any CI or Release job fails:
1. Read `gh run view <run-id> --log-failed` to diagnose the exact root cause.
2. Fix locally, re-run the local verification gate, push the fix, and re-watch
   CI until green.
3. For a failed tag release, bump to the next patch tag (or only re-tag if no
   release was published yet and the maintainer explicitly asks).

---

## Installing or upgrading to the latest GitHub release

### Method A: Built-in verified self-upgrade (preferred when `agy-hub` is already installed)

```bash
# Preview available version without modifying files
agy-hub upgrade --check

# Download latest release, verify SHA-256 against SHA256SUMS.txt,
# atomically replace the active binary in-place, and restart daemon if running
agy-hub upgrade

# Pin a specific tag if needed
agy-hub upgrade --version v1.0.0
```

`agy-hub upgrade` automatically detects the active executable path via
`os.Executable()` (never hardcoding install directories), verifies `SHA256SUMS.txt`,
handles Windows `.old` rename + rollback on failure, and safely restarts a
running daemon (using `restart.flag` self-handoff when invoked inside the Hub tree).

### Method B: Fresh install or manual verified install via `gh`

Resolve the target directory dynamically from the machine's `PATH` (never
hardcode a personal path):

```bash
TAG="$(gh release view --json tagName --jq .tagName)"
OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m | sed -e 's/x86_64/amd64/' -e 's/aarch64/arm64/')"
EXT=""; [ "$OS" = "windows" ] && EXT=".exe"
ASSET="agy-hub-${OS}-${ARCH}${EXT}"
TMPDIR="$(mktemp -d)"

# 1) Download platform binary + published checksums
gh release download "$TAG" -p "$ASSET" -p "SHA256SUMS.txt" -D "$TMPDIR"

# 2) Verify SHA-256 strictly before installing
(cd "$TMPDIR" && grep " ${ASSET}$" SHA256SUMS.txt | sha256sum -c -)

# 3) Resolve existing binary on PATH or pick a writable directory on PATH
TARGET="$(command -v agy-hub || true)"
if [ -z "$TARGET" ]; then
  echo "Set INSTALL_DIR to a writable directory in your PATH and copy $TMPDIR/$ASSET there."
  exit 1
fi

# 4) Keep rollback copy, install atomically, verify exact release tag
cp "$TARGET" "${TARGET}.release"
install -m 755 "$TMPDIR/$ASSET" "$TARGET"
agy-hub version   # must report exactly $TAG (not "dev" or "-dirty")
agy-hub validate
```

---

## Symptom -> first action

| Symptom | First action |
| :--- | :--- |
| `agy-hub start` times out waiting for network | Run `agy-hub probe --once`; verify proxy env vars (`HTTPS_PROXY` / `ALL_PROXY` / `NO_PROXY`) or pass `--no-probe` to isolate |
| Proxy returns 503 waiting page | Run `agy-hub status --json` and `agy-hub log -n 50`; check `agy_state`, `bootstrap_ready`, `session_ready` |
| Public URL unreachable (`502` on gateway) | Check `ssh_state` in `agy-hub status`, test `--ssh-backend gossh`, verify `known_hosts` & gateway `PermitListen` |
| External CLI sessions missing in Web UI | Verify `sync.db_path` / `sync.conversations_dir` in `agy-hub config` and check `sync_last_error` in `agy-hub status` |
| Web takeover blocked (`owner_kind` != `cli_standalone`) | Inspect `block_reason` from `/__agy_takeover/inspect`; shared CLI servers, multi-session CLIs, and IDEs are intentionally Fail-Closed |
| `agy-hub upgrade` fails with SHA-256 mismatch or missing asset | Check `gh release view <tag>` to confirm `release.yml` finished uploading both the platform binary and `SHA256SUMS.txt` |

## Do not

- Commit `config.json`, `tunnel.key`, `known_hosts`, logs, or built binaries.
- Hardcode personal domains, SSH host keys, or user-specific install paths.
- Skip `SHA256SUMS.txt` verification when installing or upgrading a release binary.
- Declare a release complete before every GitHub Actions job in `ci.yml` and `release.yml` reports `success`.
