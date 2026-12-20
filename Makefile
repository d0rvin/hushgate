DISTDIR             := $(CURDIR)/dist
INSTALL_PATH        ?= /usr/local/bin
UI_BINNAME          ?= hushgate
SERVER_BINNAME      ?= hushgate-server
APP_NAME            ?= HushGate
APP_IDENTIFIER      ?= io.github.d0rvin.hushgate
APPLE_SIGN_IDENTITY ?= -
DEB_MAINTAINER      ?= HushGate <noreply@github.com>
VERSION_PKG         := github.com/d0rvin/hushgate/internal/version

TARGET_OS   := $(shell go env GOOS)
TARGET_ARCH := $(shell go env GOARCH)

# Cross-compile matrix for both desktop UI (purego, CGO_ENABLED=0) and relay server
PLATFORMS ?= darwin/amd64 darwin/arm64 linux/amd64 linux/arm64 windows/amd64 windows/arm64

# Go build & test options (modeled after helm/helm Makefile, native on Windows cmd.exe + Unix sh)
PKG         := ./...
TAGS        :=
TESTS       := .
TESTFLAGS   := -shuffle=on -count=1
LDFLAGS     := -w -s
GOFLAGS     :=
CGO_ENABLED ?= 0

# Evaluated once at startup (before `icons` touches generated assets)
GIT_COMMIT := $(firstword $(shell git rev-parse HEAD))
ifeq ($(GIT_COMMIT),)
	GIT_COMMIT := unknown
endif
GIT_SHA := $(firstword $(shell git rev-parse --short HEAD))
ifeq ($(GIT_SHA),)
	GIT_SHA := unknown
endif
GIT_TAG := $(firstword $(shell git tag --points-at HEAD --sort=-v:refname))

ifdef VERSION
	BINARY_VERSION := $(VERSION)
endif
BINARY_VERSION ?= $(GIT_TAG)

# Only override default package version if building a tag or VERSION is explicitly set
ifneq ($(BINARY_VERSION),)
	LDFLAGS += -X $(VERSION_PKG).version=$(BINARY_VERSION)
endif

LDFLAGS += -X $(VERSION_PKG).gitCommit=$(GIT_COMMIT)
LDFLAGS += $(EXT_LDFLAGS)

UI_WINDOWS_LDFLAGS := $(LDFLAGS) -H=windowsgui

# Version label embedded into PE resources (falls back to v1.0.0 on untagged dev builds)
RELEASE_VERSION := $(BINARY_VERSION)
ifeq ($(RELEASE_VERSION),)
	RELEASE_VERSION := v1.0.0
endif

.PHONY: all
all: build

# ------------------------------------------------------------------------------
#  icons & Windows PE resources

.PHONY: icons
icons:
	@echo --- Generating brand icons and Windows PE .syso resources ---
	go run ./scripts/gen_icons.go -version "$(RELEASE_VERSION)" -commit "$(GIT_COMMIT)"

# ------------------------------------------------------------------------------
#  build (current OS/arch into ./dist)

.PHONY: build
build: build-ui build-server

.PHONY: build-ui
build-ui: icons
	@echo --- Building desktop UI for $(TARGET_OS)/$(TARGET_ARCH) ---
	go run ./scripts/package.go -mode=build-ui \
		-os "$(TARGET_OS)" -arch "$(TARGET_ARCH)" \
		-ui-binname "$(UI_BINNAME)" \
		-app-name "$(APP_NAME)" \
		-bundle-id "$(APP_IDENTIFIER)" \
		-version "$(RELEASE_VERSION)" \
		-icon "assets/hushgate.icns" \
		-sign "$(APPLE_SIGN_IDENTITY)" \
		-linux-icon-png "assets/hushgate.png" \
		-linux-icon-svg "assets/hushgate.svg" \
		-deb-maintainer "$(DEB_MAINTAINER)" \
		-dist-dir "$(DISTDIR)" \
		-ldflags "$(LDFLAGS)" -win-ldflags "$(UI_WINDOWS_LDFLAGS)" \
		-tags "$(TAGS)" -goflags "$(GOFLAGS)" -cgo "$(CGO_ENABLED)"

.PHONY: build-server
build-server:
	@echo --- Building relay server for $(TARGET_OS)/$(TARGET_ARCH) ---
	go run ./scripts/package.go -mode=build-server \
		-os "$(TARGET_OS)" -arch "$(TARGET_ARCH)" \
		-server-binname "$(SERVER_BINNAME)" \
		-dist-dir "$(DISTDIR)" \
		-ldflags "$(LDFLAGS)" \
		-tags "$(TAGS)" -goflags "$(GOFLAGS)" -cgo "$(CGO_ENABLED)"

# ------------------------------------------------------------------------------
#  install (Unix)

.PHONY: install
install: build-server
	@install "$(DISTDIR)/$(SERVER_BINNAME)-$(TARGET_OS)-$(TARGET_ARCH)" "$(INSTALL_PATH)/$(SERVER_BINNAME)"

# ------------------------------------------------------------------------------
#  cross-compilation & release (artifacts in ./dist: macOS .dmg, Linux .deb, Windows .exe; release adds 1-to-1 .sha256sum)

.PHONY: build-cross
build-cross: build-cross-ui build-cross-server

.PHONY: build-cross-ui
build-cross-ui: icons
	@echo --- Cross-building desktop UI for: $(PLATFORMS) ---
	go run ./scripts/package.go -mode=build-cross-ui \
		-platforms "$(PLATFORMS)" \
		-ui-binname "$(UI_BINNAME)" \
		-app-name "$(APP_NAME)" \
		-bundle-id "$(APP_IDENTIFIER)" \
		-version "$(RELEASE_VERSION)" \
		-icon "assets/hushgate.icns" \
		-sign "$(APPLE_SIGN_IDENTITY)" \
		-linux-icon-png "assets/hushgate.png" \
		-linux-icon-svg "assets/hushgate.svg" \
		-deb-maintainer "$(DEB_MAINTAINER)" \
		-dist-dir "$(DISTDIR)" \
		-ldflags "$(LDFLAGS)" -win-ldflags "$(UI_WINDOWS_LDFLAGS)" \
		-tags "$(TAGS)" -goflags "$(GOFLAGS)" -cgo "$(CGO_ENABLED)"

.PHONY: build-cross-server
build-cross-server:
	@echo --- Cross-building relay server for: $(PLATFORMS) ---
	go run ./scripts/package.go -mode=build-cross-server \
		-platforms "$(PLATFORMS)" \
		-server-binname "$(SERVER_BINNAME)" \
		-dist-dir "$(DISTDIR)" \
		-ldflags "$(LDFLAGS)" \
		-tags "$(TAGS)" -goflags "$(GOFLAGS)" -cgo "$(CGO_ENABLED)"

.PHONY: build-windows
build-windows:
	@$(MAKE) build-cross PLATFORMS="windows/amd64 windows/arm64"

.PHONY: build-darwin
build-darwin:
	@$(MAKE) build-cross PLATFORMS="darwin/amd64 darwin/arm64"

.PHONY: build-linux
build-linux:
	@$(MAKE) build-cross PLATFORMS="linux/amd64 linux/arm64"

# Generate per-binary .sha256sum files in ./dist (compatible with `sha256sum -c <file>.sha256sum`)
.PHONY: checksum
checksum:
	@echo --- Generating per-binary .sha256sum files ---
	go run ./scripts/package.go -mode=checksum -dist-dir "$(DISTDIR)"

.PHONY: release
release:
	@$(MAKE) clean
	@$(MAKE) build-cross
	@$(MAKE) checksum

# ------------------------------------------------------------------------------
#  test & lint

.PHONY: test
test: vet test-unit

.PHONY: vet
vet:
	@echo --- Running go vet ---
	go vet $(GOFLAGS) $(PKG)

.PHONY: test-unit
test-unit:
	@echo --- Running unit and integration tests ---
	go test $(GOFLAGS) -run "$(TESTS)" $(PKG) $(TESTFLAGS) -ldflags "$(LDFLAGS)"

.PHONY: test-1tb
test-1tb:
	@echo --- Running full 1 TiB TLS 1.3 forwarding stress test ---
	go run ./scripts/package.go -mode=test-1tb -goflags "$(GOFLAGS)"

# ------------------------------------------------------------------------------
#  housekeeping & info

.PHONY: clean
clean:
	@echo --- Cleaning dist, generated assets, and Windows .syso files ---
	go run ./scripts/package.go -mode=clean -dist-dir "$(DISTDIR)"

.PHONY: tidy
tidy:
	go mod tidy

EMPTY :=

.PHONY: info
info:
	$(info Version:           $(RELEASE_VERSION))
	$(info Binary Version:    $(BINARY_VERSION))
	$(info Git Tag:           $(GIT_TAG))
	$(info Git Commit:        $(GIT_COMMIT))
	$(info Git Short SHA:     $(GIT_SHA))
	$(info App Name:          $(APP_NAME))
	$(info Bundle ID:         $(APP_IDENTIFIER))
	$(info Apple Sign ID:     $(APPLE_SIGN_IDENTITY))
	$(info Deb Maintainer:    $(DEB_MAINTAINER))
	$(info Target Platform:   $(TARGET_OS)/$(TARGET_ARCH))
	$(info Cross Platforms:   $(PLATFORMS))
	$(info Output Dir:        $(DISTDIR))
	$(info LDFLAGS:           $(LDFLAGS))
	@cd .

.PHONY: help
help:
	$(info HushGate Makefile targets:)
	$(info $(EMPTY)  make build              Build host UI (.dmg on macOS, .deb on Linux) and server into ./dist)
	$(info $(EMPTY)  make icons              Generate assets icons and Windows .syso resources)
	$(info $(EMPTY)  make build-cross        Cross-build all PLATFORMS artifacts into ./dist (macOS .dmg, Linux .deb))
	$(info $(EMPTY)  make build-windows      Cross-build Windows UI and server binaries into ./dist)
	$(info $(EMPTY)  make build-darwin       Cross-build macOS UI (.dmg) and server binaries into ./dist)
	$(info $(EMPTY)  make build-linux        Cross-build Linux UI (.deb) and server binaries into ./dist)
	$(info $(EMPTY)  make checksum           Generate per-artifact .sha256sum files in ./dist)
	$(info $(EMPTY)  make release            Clean, cross-build all artifacts, and generate .sha256sum in ./dist)
	$(info $(EMPTY)  make test               Run go vet and unit/integration tests with build ldflags)
	$(info $(EMPTY)  make test-1tb           Run full 1 TiB TLS 1.3 forwarding stress test)
	$(info $(EMPTY)  make info               Print resolved version, commit, platforms, and LDFLAGS)
	$(info $(EMPTY)  make clean              Remove ./dist, generated assets, and Windows .syso files)
	@cd .
