#!/usr/bin/env bash
# One-shot installer for javid-server. Run on the server as root:
#   curl -fsSL https://raw.githubusercontent.com/amith00sain/javid/main/deploy/start.sh | sudo bash
#
# What it does:
#   - downloads the javid-server binary from this repo's latest GitHub Release
#   - installs it to /usr/local/bin/javid-server
#   - installs the `javid` management menu to /usr/local/bin/javid (already on PATH)
#   - installs + enables a systemd unit so javid-server always runs and restarts on boot
#
# Built from github.com/amith00sain/javid -- change REPO below (or export JAVID_REPO)
# if you publish your own fork under a different owner/repo.
set -euo pipefail

REPO="${JAVID_REPO:-amith00sain/javid}"
BIN_DIR="/usr/local/bin"
CONF_DIR="/etc/javid-server"
STATE_DIR="/var/lib/javid-server"
UNIT_PATH="/etc/systemd/system/javid-server.service"
ENV_PATH="${CONF_DIR}/env"
CFG_PATH="${CONF_DIR}/javid-server.json"

require_root() {
  if [ "$(id -u)" -ne 0 ]; then
    echo "This script must be run as root (sudo bash start.sh)" >&2
    exit 1
  fi
}

detect_arch() {
  case "$(uname -m)" in
    x86_64|amd64) echo "x86_64" ;;
    aarch64|arm64) echo "aarch64" ;;
    *) echo "unsupported CPU architecture: $(uname -m)" >&2; exit 1 ;;
  esac
}

fetch_binary() {
  local arch asset url tmp
  arch="$(detect_arch)"
  asset="javid-server-linux-${arch}"
  url="https://github.com/${REPO}/releases/latest/download/${asset}"
  tmp="$(mktemp)"
  echo "Downloading ${asset} from ${REPO} ..."
  if ! curl -fsSL "$url" -o "$tmp"; then
    echo "Download failed. Make sure a GitHub Release has been published and REPO is set correctly (currently: ${REPO})." >&2
    rm -f "$tmp"
    exit 1
  fi
  install -m 0755 "$tmp" "${BIN_DIR}/javid-server"
  rm -f "$tmp"
}

fetch_javid() {
  local url tmp
  url="https://raw.githubusercontent.com/${REPO}/main/deploy/javid.sh"
  tmp="$(mktemp)"
  if curl -fsSL "$url" -o "$tmp"; then
    install -m 0755 "$tmp" "${BIN_DIR}/javid"
  else
    echo "Downloading javid failed; using the copy that ships with this script instead." >&2
  fi
  rm -f "$tmp"
}

write_unit() {
  mkdir -p "$CONF_DIR" "$STATE_DIR"
  [ -f "$ENV_PATH" ] || cat > "$ENV_PATH" <<EOF
# Overridden by: javid -> change port
PORT=1234
EOF
  if [ ! -f "$CFG_PATH" ]; then
    cat > "$CFG_PATH" <<EOF
{"listen":"0.0.0.0:1234","token":"CHANGE-ME","public_ip":""}
EOF
    echo "Created a default javid-server.json at ${CFG_PATH} -- make sure to change the token." >&2
  fi
  cat > "$UNIT_PATH" <<EOF
[Unit]
Description=javid-server (SNI/IP-spoof relay)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=-${ENV_PATH}
ExecStart=/bin/sh -c '${BIN_DIR}/javid-server --config ${CFG_PATH} start --listen 0.0.0.0:\${PORT}'
Restart=always
RestartSec=2
StandardOutput=journal
StandardError=journal
AmbientCapabilities=CAP_NET_RAW
NoNewPrivileges=false

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable --now javid-server
}

main() {
  require_root
  fetch_binary
  fetch_javid
  write_unit
  echo
  echo "Installed. Status: systemctl status javid-server"
  echo "Manage: javid"
}

main "$@"
