# Security Policy

## Security Model

`agy-hub` runs locally in front of `agy --hub` and implements defense-in-depth:

1. **In-Memory Tokens Only**: `bootstrapToken` and `sessionToken` are kept exclusively in process memory and scrubbed from logs, `state.json`, and `agy-hub config`.
2. **DNS Rebinding & CSRF Protection**: All requests are checked against an explicit `Host` allowlist; state-changing endpoints (`POST /__agy_hub/refresh`, `POST /__agy_takeover/inspect`, `POST /__agy_takeover/execute`) enforce five gates: `Host` allowlist, same-origin `Origin`, constant-time `x-codeium-csrf-token`, strict `application/json`, and 4 KB body cap.
3. **Zero-Google Direct Connection**: Strict CSP, telemetry header stripping, telemetry RPC blocking, `/main.js` patching, and SSRF-safe `/__agy_ext_raw/` proxying with per-host MIME whitelists.
4. **Bidirectional Gzip Safety**: Upstream gzip decompression enforces dual wire (8 MB) and decompressed (16 MB) limits against Gzip Bombs and strict single-value header checks.
5. **Fail-Closed CLI Takeover**: Two-phase `inspect` / `execute` with single-use 25 s tokens, OS lock ownership verification, process bloodline checks (only standalone single-session `agy` CLI processes), and PID creation-time pinning.
6. **Public Deployment**: If you expose `agy-hub` via SSH reverse tunnel (`launch_mode: "tunnel"`), always enforce authentication (mTLS, OAuth2 Proxy, Authelia, or Basic Auth) at your public HTTPS gateway.

## Reporting a Vulnerability

Please report security issues privately via GitHub Security Advisories instead of opening a public issue.

## Code Signing Policy

Free code signing provided by [SignPath.io](https://about.signpath.io/), certificate by [SignPath Foundation](https://signpath.org/).

### Scope & Build Provenance

- **Signed Artifacts**: Official Windows release executables (`agy-hub-windows-amd64.exe` and `agy-hub-windows-arm64.exe`) built exclusively from tagged commits on GitHub-hosted runners via [`.github/workflows/release.yml`](.github/workflows/release.yml) and published on [GitHub Releases](https://github.com/hughcube/agy-hub/releases).
- **Excluded Artifacts**: Pull-request builds, local development builds, and third-party binaries are never signed with release keys.
- **Integrity Verification**: `SHA256SUMS.txt` is generated strictly after signing so `agy-hub upgrade` verifies the final signed release binaries.

### Team Roles

- **Committers & Reviewers**: Repository maintainers (`@hughcube`) responsible for source code changes and pull-request review.
- **Approvers**: Repository maintainers (`@hughcube`) authorized to approve release signing requests in SignPath. Multi-factor authentication (MFA) is enforced on GitHub and SignPath accounts.

### Privacy Policy

- This software runs locally on the user's machine and does not collect or transmit personal telemetry to third-party servers.
- The signing workflow transmits only compiled Windows release binaries and GitHub Actions provenance metadata to SignPath for cryptographic signing.
