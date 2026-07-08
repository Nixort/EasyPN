# Copyright Nixort & Itan Winter <https://github.com/Nixort/EasyPN> 2026.
#
# License: MIT
# You can find the license file in the project root.
#
# EasyPN — version 0.1.0
# The code was written for EasyPN.
# 9 july 2026
#
# This Makefile is the project operator surface: it runs tests, builds binaries,
# creates local certificates, and produces release archives with checksums.
# Variable validation is intentionally strict because release targets execute
# shell commands and remove generated directories.

# VERSION, COMMIT, and BUILD_DATE are embedded into the binaries with ldflags.
VERSION ?= dev
COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
BUILD_DATE ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
GOOS ?= linux
GOARCH ?= amd64
DIST_DIR ?= dist
RELEASE_NAME := easypn-$(VERSION)-$(GOOS)-$(GOARCH)
LDFLAGS := -X easypn/internal/version.Version=$(VERSION) -X easypn/internal/version.Commit=$(COMMIT) -X easypn/internal/version.BuildDate=$(BUILD_DATE)
RELEASE_LDFLAGS := $(LDFLAGS) -s -w

# All targets are phony because they represent actions rather than durable files.
.PHONY: test integration-test build clean version certs release checksums check-vars check-dist-dir

# test runs fast unit tests and go vet. It does not require root or /dev/net/tun.
test:
	go test ./...
	go vet ./...

# integration-test runs Linux namespace tests and usually needs sudo/CAP_NET_ADMIN.
integration-test:
	go test -tags=integration -count=1 -v ./test/integration

# check-vars rejects unsafe release metadata before it reaches shell commands.
check-vars:
	@case "$(VERSION)" in ''|*[!A-Za-z0-9._-]*) echo "refusing unsafe VERSION='$(VERSION)'" >&2; exit 1;; esac
	@case "$(COMMIT)" in ''|*[!A-Za-z0-9._-]*) echo "refusing unsafe COMMIT='$(COMMIT)'" >&2; exit 1;; esac
	@case "$(BUILD_DATE)" in ''|*[!A-Za-z0-9:._TZ+-]*) echo "refusing unsafe BUILD_DATE='$(BUILD_DATE)'" >&2; exit 1;; esac
	@case "$(GOOS)" in ''|*[!A-Za-z0-9_-]*) echo "refusing unsafe GOOS='$(GOOS)'" >&2; exit 1;; esac
	@case "$(GOARCH)" in ''|*[!A-Za-z0-9_-]*) echo "refusing unsafe GOARCH='$(GOARCH)'" >&2; exit 1;; esac

# check-dist-dir prevents accidental deletion of dangerous paths during clean/release.
check-dist-dir:
	@case "$(DIST_DIR)" in ''|'.'|'..'|'/'|/*|-*|*'..'*|*[!A-Za-z0-9_./-]*) echo "refusing unsafe DIST_DIR='$(DIST_DIR)'" >&2; exit 1;; esac

# build produces local binaries with version metadata.
build: check-vars
	mkdir -p bin
	go build -ldflags "$(LDFLAGS)" -o bin/easypn-server ./cmd/easypn-server
	go build -ldflags "$(LDFLAGS)" -o bin/easypn-client ./cmd/easypn-client

# version verifies that both binaries report embedded build information.
version: build
	./bin/easypn-server -version
	./bin/easypn-client -version

# certs creates a local CA plus server/client certificates for development.
certs:
	./scripts/gen-certs.sh certs

# release builds a trimmed Linux archive and then writes SHA256SUMS.
release: check-vars check-dist-dir clean test
	mkdir -p $(DIST_DIR)/$(RELEASE_NAME)/bin $(DIST_DIR)/$(RELEASE_NAME)/scripts
	GOOS=$(GOOS) GOARCH=$(GOARCH) CGO_ENABLED=0 go build -trimpath -ldflags "$(RELEASE_LDFLAGS)" -o $(DIST_DIR)/$(RELEASE_NAME)/bin/easypn-server ./cmd/easypn-server
	GOOS=$(GOOS) GOARCH=$(GOARCH) CGO_ENABLED=0 go build -trimpath -ldflags "$(RELEASE_LDFLAGS)" -o $(DIST_DIR)/$(RELEASE_NAME)/bin/easypn-client ./cmd/easypn-client
	cp README.md LICENSE go.mod $(DIST_DIR)/$(RELEASE_NAME)/
	cp scripts/gen-certs.sh $(DIST_DIR)/$(RELEASE_NAME)/scripts/
	chmod +x $(DIST_DIR)/$(RELEASE_NAME)/scripts/gen-certs.sh
	tar -C $(DIST_DIR) -cf $(DIST_DIR)/$(RELEASE_NAME).tar $(RELEASE_NAME)
	$(MAKE) checksums

# checksums records SHA-256 digests for release tarballs in the dist directory.
checksums: check-dist-dir
	cd $(DIST_DIR) && sha256sum *.tar > SHA256SUMS

# clean removes generated binaries and release artifacts after path validation.
clean: check-dist-dir
	rm -rf bin $(DIST_DIR)
