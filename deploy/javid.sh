#!/usr/bin/env bash
# javid -- management menu for the javid-server install done by start.sh.
# Installed to /usr/local/bin/javid by start.sh, so running `javid` from anywhere
# brings this menu up.
set -euo pipefail

BIN_DIR="/usr/local/bin"
CONF_DIR="/etc/javid-server"
ENV_PATH="${CONF_DIR}/env"
UNIT="javid-server"
REPO="${JAVID_REPO:-amith00sain/javid}"

need_root() {
  if [ "$(id -u)" -ne 0 ]; then
    echo "این گزینه نیاز به root دارد؛ javid را با sudo اجرا کنید." >&2
    return 1
  fi
}

current_port() {
  if [ -f "$ENV_PATH" ]; then
    grep -E '^PORT=' "$ENV_PATH" | tail -1 | cut -d= -f2
  else
    echo "1234"
  fi
}

action_reinstall() {
  need_root || return
  echo "در حال نصب مجدد javid-server از ${REPO} ..."
  JAVID_REPO="$REPO" bash <(curl -fsSL "https://raw.githubusercontent.com/${REPO}/main/deploy/start.sh")
}

action_uninstall() {
  need_root || return
  read -r -p "مطمئن هستید؟ سرویس و فایل‌های نصب حذف می‌شوند (پیکربندی/توکن هم). [y/N] " ans
  case "$ans" in
    y|Y)
      systemctl disable --now "$UNIT" 2>/dev/null || true
      rm -f "/etc/systemd/system/${UNIT}.service"
      systemctl daemon-reload
      rm -f "${BIN_DIR}/javid-server"
      rm -rf "$CONF_DIR" "/var/lib/javid-server"
      echo "حذف شد. (برای حذف کامل javid هم: rm -f ${BIN_DIR}/javid)"
      ;;
    *) echo "لغو شد." ;;
  esac
}

action_log() {
  journalctl -u "$UNIT" -n 200 --no-pager
  echo
  read -r -p "برای دنبال‌کردن زنده‌ی لاگ، Enter بزنید یا Ctrl+C بزنید تا خارج شوید... " _ || true
  journalctl -u "$UNIT" -f
}

human_bytes() {
  local n=$1
  awk -v n="$n" 'BEGIN{
    split("B KB MB GB TB", u, " ")
    i=1
    while (n>=1024 && i<5) { n/=1024; i++ }
    printf "%.1f %s", n, u[i]
  }'
}

action_status() {
  systemctl --no-pager status "$UNIT" || true
  echo
  echo "پورت فعلی: $(current_port)"
  local line up down
  line="$(journalctl -u "$UNIT" --no-pager | grep -E '^.*STAT [0-9]+ [0-9]+$' | tail -1 || true)"
  if [ -n "$line" ]; then
    up="$(echo "$line" | awk '{print $(NF-1)}')"
    down="$(echo "$line" | awk '{print $NF}')"
    echo "ترافیک از زمان آخرین اجرا -- بالا: $(human_bytes "$up")   پایین: $(human_bytes "$down")"
  else
    echo "هنوز آماری ثبت نشده (سرویس تازه بالا آمده یا کلاینتی وصل نشده)."
  fi
}

action_off() {
  need_root || return
  systemctl stop "$UNIT"
  echo "خاموش شد."
}

action_on() {
  need_root || return
  systemctl start "$UNIT"
  echo "روشن شد."
}

action_change_port() {
  need_root || return
  read -r -p "پورت جدید: " newport
  if ! [[ "$newport" =~ ^[0-9]+$ ]] || [ "$newport" -lt 1 ] || [ "$newport" -gt 65535 ]; then
    echo "پورت نامعتبر." >&2
    return 1
  fi
  mkdir -p "$CONF_DIR"
  printf 'PORT=%s\n' "$newport" > "$ENV_PATH"
  systemctl restart "$UNIT"
  echo "پورت به ${newport} تغییر کرد و سرویس ری‌استارت شد."
}

menu() {
  cat <<EOF

javid -- مدیریت javid-server
--------------------------------
1) reinstall
2) uninstall
3) log
4) status
5) turn off
6) turn on
7) change port
0) خروج
EOF
  read -r -p "> " choice
  case "$choice" in
    1) action_reinstall ;;
    2) action_uninstall ;;
    3) action_log ;;
    4) action_status ;;
    5) action_off ;;
    6) action_on ;;
    7) action_change_port ;;
    0) exit 0 ;;
    *) echo "گزینه‌ی نامعتبر." ;;
  esac
}

if [ "${1:-}" != "" ]; then
  case "$1" in
    reinstall) action_reinstall ;;
    uninstall) action_uninstall ;;
    log) action_log ;;
    status) action_status ;;
    off) action_off ;;
    on) action_on ;;
    port) action_change_port ;;
    *) echo "usage: javid [reinstall|uninstall|log|status|off|on|port]"; exit 1 ;;
  esac
  exit 0
fi

while true; do
  menu
done
