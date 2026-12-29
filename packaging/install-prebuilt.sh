#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MODE="${1:---user}"

usage() {
  cat <<'EOF'
Usage: ./install-prebuilt.sh [--user | --system | --uninstall-system]

  --user              Install prebuilt 'blockpass' to ~/.local/bin/blockpass (no sudo)
  --system            Install 'blockpass' + isolated 'blockpassd' systemd service (requires sudo)
  --uninstall-system  Remove global binaries and systemd units (preserves /var/lib/blockpass)
EOF
}

case "${MODE}" in
  --user)
    BIN_DIR="${HOME}/.local/bin"
    mkdir -p "${BIN_DIR}"
    install -m 755 "${SCRIPT_DIR}/blockpass" "${BIN_DIR}/blockpass"
    echo "==> Installed prebuilt 'blockpass' to ${BIN_DIR}/blockpass"
    case ":${PATH}:" in
      *":${BIN_DIR}:"*)
        echo "==> Ready: run 'blockpass' from any terminal."
        ;;
      *)
        echo "NOTICE: '${BIN_DIR}' is not in your PATH yet. Add:"
        echo "    export PATH=\"\$HOME/.local/bin:\$PATH\""
        ;;
    esac
    ;;

  --system)
    if [ "$(id -u)" -ne 0 ]; then
      echo "Error: --system requires root privileges (run with sudo)." >&2
      exit 1
    fi
    install -Dm755 "${SCRIPT_DIR}/blockpass" /usr/local/bin/blockpass
    install -Dm755 "${SCRIPT_DIR}/blockpassd" /usr/local/bin/blockpassd
    install -Dm644 "${SCRIPT_DIR}/packaging/systemd/blockpass.sysusers" /usr/lib/sysusers.d/blockpass.conf
    install -Dm644 "${SCRIPT_DIR}/packaging/systemd/blockpass.tmpfiles" /usr/lib/tmpfiles.d/blockpass.conf
    install -Dm644 "${SCRIPT_DIR}/packaging/systemd/blockpassd.socket" /etc/systemd/system/blockpassd.socket
    install -Dm644 "${SCRIPT_DIR}/packaging/systemd/blockpassd.service" /etc/systemd/system/blockpassd.service

    if command -v systemd-sysusers >/dev/null 2>&1; then
      systemd-sysusers /usr/lib/sysusers.d/blockpass.conf
    elif ! id -u _blockpass >/dev/null 2>&1; then
      useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin _blockpass
    fi

    install -d -m 0700 -o _blockpass -g _blockpass /var/lib/blockpass

    if command -v systemctl >/dev/null 2>&1; then
      systemctl daemon-reload
      systemctl enable --now blockpassd.socket
    fi
    echo "==> Installed 'blockpass' and isolated Guardian daemon 'blockpassd' (/var/lib/blockpass 0700 _blockpass)."
    ;;

  --uninstall-system)
    if [ "$(id -u)" -ne 0 ]; then
      echo "Error: --uninstall-system requires root privileges (run with sudo)." >&2
      exit 1
    fi
    if command -v systemctl >/dev/null 2>&1; then
      systemctl disable --now blockpassd.socket blockpassd.service 2>/dev/null || true
    fi
    rm -f /usr/local/bin/blockpass /usr/local/bin/blockpassd \
      /etc/systemd/system/blockpassd.socket \
      /etc/systemd/system/blockpassd.service \
      /usr/lib/sysusers.d/blockpass.conf \
      /usr/lib/tmpfiles.d/blockpass.conf
    if command -v systemctl >/dev/null 2>&1; then
      systemctl daemon-reload
    fi
    echo "==> Removed system binaries and systemd units (/var/lib/blockpass preserved)."
    ;;

  -h|--help)
    usage
    ;;

  *)
    echo "Unknown option: ${MODE}" >&2
    usage
    exit 1
    ;;
esac
