BINARY    := agy-hub
PKG       := ./cmd/agy-hub
VERSION   ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT    ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
DATE      ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo unknown)
LDFLAGS   := -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.date=$(DATE)
PREFIX    ?= /usr/local/bin

.PHONY: build winres test test-race vet lint install clean

build:
	CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o $(BINARY) $(PKG)

winres:
	go run github.com/tc-hib/go-winres@v0.3.3 make \
		--in cmd/agy-hub/winres/winres.json \
		--out cmd/agy-hub/rsrc \
		--arch amd64,arm64 \
		--product-version=git-tag \
		--file-version=git-tag

vet:
	go vet ./...

lint: vet

test:
	go test -v ./...

test-race:
	go test -v -race ./...

install: build
	install -d "$(PREFIX)"
	install -m 755 $(BINARY) "$(PREFIX)/$(BINARY)"

clean:
	rm -f $(BINARY) $(BINARY).exe cmd/agy-hub/rsrc_windows_*.syso
	rm -rf dist/
