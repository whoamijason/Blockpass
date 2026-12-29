APP := blockpass
MUSL_TARGET := x86_64-unknown-linux-musl
PREFIX ?= $(HOME)/.local
BIN_DIR ?= $(PREFIX)/bin
CARGO_FLAGS ?=

# Detect whether the static musl target is installed; fallback gracefully to native release.
HAS_MUSL := $(shell rustup target list --installed 2>/dev/null | grep -qx '$(MUSL_TARGET)' && echo 1 || echo 0)

ifeq ($(HAS_MUSL),1)
BUILD_CMD := cargo build --release --target $(MUSL_TARGET) $(CARGO_FLAGS)
BIN_PATH := target/$(MUSL_TARGET)/release/$(APP)
else
BUILD_CMD := cargo build --release $(CARGO_FLAGS)
BIN_PATH := target/release/$(APP)
endif

.PHONY: all build compile install install-global uninstall test check clean help

all: build

## Builds the static binary and installs the 'blockpass' command in ~/.local/bin
build: install

## Only compiles the optimized binary without installing it in PATH
compile:
	@echo "==> Building $(APP) ($(BIN_PATH))..."
	$(BUILD_CMD)

## Installs the binary into $(BIN_DIR)/blockpass (defaults to ~/.local/bin/blockpass, no sudo)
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
			echo "Or install globally for all users with:"; \
			echo "    sudo make install-global"; ;; \
	esac

## Installs the command globally at /usr/local/bin/blockpass (requires sudo)
install-global: compile
	install -Dm755 "$(BIN_PATH)" "/usr/local/bin/$(APP)"
	@echo "==> Command '$(APP)' installed globally at /usr/local/bin/$(APP)"

## Removes the installed binary
uninstall:
	@rm -f "$(BIN_DIR)/$(APP)"
	@echo "==> Removed $(BIN_DIR)/$(APP)"

## Runs the full test suite (crypto, state machine, TUI snapshots, and real PTY)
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
	@echo "  make build           Builds the static binary and installs 'blockpass' in ~/.local/bin"
	@echo "  make compile         Only compiles the binary without installing it"
	@echo "  make install         Installs into \$$(BIN_DIR)/blockpass (default ~/.local/bin)"
	@echo "  make install-global  Installs into /usr/local/bin/blockpass (requires sudo)"
	@echo "  make uninstall       Removes the installed command"
	@echo "  make test            Runs unit, state-machine, snapshot, and real PTY tests"
	@echo "  make check           Runs Clippy with -D warnings"
	@echo "  make clean           Cleans build artifacts"
