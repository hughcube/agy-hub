# Contributing to agy-hub

Thank you for your interest in contributing to `agy-hub`!

## Development Prerequisites

- Go 1.24+ (`CGO_ENABLED=0` pure-Go builds)
- Node.js 20+ (optional, for checking embedded `internal/assets/privacy_guard.js`)

## Local Verification

Before submitting a Pull Request, please run:

```bash
go vet ./...
go test -race ./...
```

And verify cross-platform compilation:

```bash
for t in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64; do
  CGO_ENABLED=0 GOOS="${t%/*}" GOARCH="${t#*/}" go build ./cmd/agy-hub
done
```

## Guidelines

- Never commit personal domains, host keys, private keys, tokens, or machine-specific hardcoded paths.
- Keep all dependencies pure Go (`CGO_ENABLED=0` compatible).
- Follow Conventional Commits (`feat:`, `fix:`, `docs:`, `refactor:`, `test:`, `chore:`).
