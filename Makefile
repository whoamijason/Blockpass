APP := blockpass
DAEMON := blockpassd
MUSL_TARGET := x86_64-unknown-linux-musl
PREFIX ?= $(HOME)/.local
BIN_DIR ?= $(PREFIX)/bin
CARGO_FLAGS ?=

# Detect whether the static musl target is installed; fallback gracefully to native release.
HAS_MUSL := $(shell rustup target list --installed 2>/dev/null | grep -qx '$(MUSL_TARGET)' && echo 1 || echo 0)

ifeq ($(HAS_MUSL),1)
BUILD_CMD := cargo build --release --target $(MUSL_TARGET) $(CARGO_FLAGS)
OUT_DIR := target/$(MUSL_TARGET)/release
else
BUILD_CMD := cargo build --release $(CARGO_FLAGS)
OUT_DIR := target/release
endif

BIN_PATH := $(OUT_DIR)/$(APP)
DAEMON_PATH := $(OUT_DIR)/$(DAEMON)

.PHONY: all build compile install install-global install-system uninstall uninstall-system test check clean help

all: build

## Builds the static binary and installs the 'blockpass' command in ~/.local/bin
build: install

## Only compiles the optimized binaries without installing them
compile:
	@echo "==> Building $(APP) and $(DAEMON) ($(OUT_DIR))..."
	$(BUILD_CMD)

## Installs the user-local binary into $(BIN_DIR)/blockpass (defaults to ~/.local/bin/blockpass, no sudo)
install: compile
	@mkdir -p "$(BIN_DIR)"
	@install -m 755 "$(BIN_PATH)" "$(BIN_DIR)/$(APP)"
	@echo "==> Command '$(APP)' installed at $(BIN_DIR)/$(APP)"
	@case ":$$PATH:" in \
		*":$(BIN_DIR):"*) \
			echo "==> Ready: you can now run '$(APP)' from any terminal." ;; \
		*) \
			echo ""; \
			echo "NOTICE: '$(BIN_DIR)' is not in your current PATH yet."; \
			echo "To use the '$(APP)' command directly, add this line to your ~/.zshrc or ~/.bashrc:"; \
			echo "    export PATH=\"\$$HOME/.local/bin:\$$PATH\""; \
			echo "Or install globally with Guardian isolation using:"; \
			echo "    sudo make install-system"; ;; \
	esac

## Installs the command globally at /usr/local/bin/blockpass (requires sudo)
install-global: compile
	install -Dm755 "$(BIN_PATH)" "/usr/local/bin/$(APP)"
	@echo "==> Command '$(APP)' installed globally at /usr/local/bin/$(APP)"

## Installs blockpass + isolated blockpassd Guardian daemon + systemd units (requires sudo)
install-system: compile
	install -Dm755 "$(BIN_PATH)" "/usr/local/bin/$(APP)"
	install -Dm755 "$(DAEMON_PATH)" "/usr/local/bin/$(DAEMON)"
	install -Dm644 packaging/systemd/blockpass.sysusers /usr/lib/sysusers.d/blockpass.conf
	install -Dm644 packaging/systemd/blockpass.tmpfiles /usr/lib/tmpfiles.d/blockpass.conf
	install -Dm644 packaging/systemd/blockpassd.socket /etc/systemd/system/blockpassd.socket
	install -Dm644 packaging/systemd/blockpassd.service /etc/systemd/system/blockpassd.service
	@if command -v systemd-sysusers >/dev/null 2>&1; then \
		systemd-sysusers /usr/lib/sysusers.d/blockpass.conf; \
	elif ! id -u _blockpass >/dev/null 2>&1; then \
		useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin _blockpass; \
	fi
	@install -d -m 0700 -o _blockpass -g _blockpass /var/lib/blockpass
	@if command -v systemctl >/dev/null 2>&1; then \
		systemctl daemon-reload && \
		systemctl enable --now blockpassd.socket; \
	fi
	@echo "==> Installed '$(APP)' and Guardian daemon '$(DAEMON)' (/var/lib/blockpass 0700 _blockpass)."

## Removes the user-local installed binary
uninstall:
	@rm -f "$(BIN_DIR)/$(APP)"
	@echo "==> Removed $(BIN_DIR)/$(APP)"

## Removes global binaries and systemd units (preserves /var/lib/blockpass unless manually deleted)
uninstall-system:
	@if command -v systemctl >/dev/null 2>&1; then \
		systemctl disable --now blockpassd.socket blockpassd.service 2>/dev/null || true; \
	fi
	@rm -f /usr/local/bin/$(APP) /usr/local/bin/$(DAEMON) \
		/etc/systemd/system/blockpassd.socket \
		/etc/systemd/system/blockpassd.service \
		/usr/lib/sysusers.d/blockpass.conf \
		/usr/lib/tmpfiles.d/blockpass.conf
	@if command -v systemctl >/dev/null 2>&1; then systemctl daemon-reload; fi
	@echo "==> Removed system binaries and systemd units (note: /var/lib/blockpass preserved)."

## Runs the full test suite (crypto, state machine, TUI snapshots, guardian IPC, and real PTY)
test:
	cargo test $(CARGO_FLAGS)
	cargo build $(CARGO_FLAGS)
	python3 tests/pty_lifecycle.py ./target/debug/$(APP)

## Strict lint verification with Clippy
check:
	cargo clippy --all-targets $(CARGO_FLAGS) -- -D warnings

clean:
	cargo clean

help:
	@echo "Available targets:"
	@echo "  make build            Builds the static binary and installs 'blockpass' in ~/.local/bin"
	@echo "  make compile          Only compiles blockpass and blockpassd without installing"
	@echo "  make install          Installs into \$$(BIN_DIR)/blockpass (default ~/.local/bin)"
	@echo "  make install-global   Installs blockpass globally at /usr/local/bin/blockpass (sudo)"
	@echo "  make install-system   Installs blockpass + isolated blockpassd Guardian service (sudo)"
	@echo "  make uninstall        Removes the user-local installed command"
	@echo "  make uninstall-system Removes system binaries and systemd units (sudo)"
	@echo "  make test             Runs unit, state-machine, snapshot, guardian, and real PTY tests"
	@echo "  make check            Runs Clippy with -D warnings"
	@echo "  make clean            Cleans build artifacts"
