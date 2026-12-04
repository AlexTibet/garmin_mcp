#!/usr/bin/env bash
# Создаёт или дополняет .env: адрес sslip.io, внутренний токен MCP и поля для GitHub OAuth.
# Существующий .env не перезаписывается: недостающие ключи добавляются, устаревший SECRET_PATH удаляется.
#
#   ./setup.sh                      # создать или дополнить .env и показать адреса
#   ./setup.sh --rotate-mcp-token   # дополнительно выпустить новый MCP_TOKEN
set -euo pipefail
cd "$(dirname "$0")"

ENV_FILE=.env
DEFAULT_ALLOWED_GITHUB_ID=63358719

usage() {
  sed -n '2,6p' "$0" | sed 's/^# \{0,1\}//'
}

rotate_mcp_token=false
for arg in "$@"; do
  case "$arg" in
    --rotate-mcp-token) rotate_mcp_token=true ;;
    -h | --help) usage; exit 0 ;;
    *) echo "Неизвестный параметр: $arg" >&2; usage >&2; exit 1 ;;
  esac
done

has_key() {
  grep -qE "^$1=" "$ENV_FILE"
}

get_value() {
  { grep -E "^$1=" "$ENV_FILE" || true; } | tail -n 1 | cut -d= -f2-
}

# Перезаписывает файл целиком через временный, чтобы не оставить .env наполовину записанным
rewrite_without_key() {
  local tmp
  tmp=$(mktemp "$ENV_FILE.XXXXXX")
  { grep -vE "^$1=" "$ENV_FILE" || true; } > "$tmp"
  if [ $# -ge 2 ]; then
    printf '%s=%s\n' "$1" "$2" >> "$tmp"
  fi
  chmod 600 "$tmp"
  mv "$tmp" "$ENV_FILE"
}

set_value() {
  rewrite_without_key "$1" "$2"
}

remove_key() {
  rewrite_without_key "$1"
}

if [ ! -f "$ENV_FILE" ]; then
  echo "Создаю $ENV_FILE"
  touch "$ENV_FILE"
fi
chmod 600 "$ENV_FILE"

if has_key SECRET_PATH; then
  remove_key SECRET_PATH
  echo "Удалён SECRET_PATH: секретный адрес больше не нужен, доступ теперь через OAuth."
fi

if [ -z "$(get_value DOMAIN)" ]; then
  ip=$(curl -4 -fsS https://ifconfig.me)
  set_value DOMAIN "$(echo "$ip" | tr . -).sslip.io"
fi

if [ -z "$(get_value MCP_TOKEN)" ] || [ "$rotate_mcp_token" = true ]; then
  set_value MCP_TOKEN "$(openssl rand -hex 32)"
fi

for key in GITHUB_CLIENT_ID GITHUB_CLIENT_SECRET; do
  has_key "$key" || set_value "$key" ""
done

if [ -z "$(get_value ALLOWED_GITHUB_ID)" ]; then
  set_value ALLOWED_GITHUB_ID "$DEFAULT_ALLOWED_GITHUB_ID"
fi

DOMAIN=$(get_value DOMAIN)

echo
echo "Адрес коннектора для Claude:"
echo "  https://${DOMAIN}/mcp"
echo
echo "Callback URL для GitHub OAuth App:"
echo "  https://${DOMAIN}/github/callback"

if [ -z "$(get_value GITHUB_CLIENT_ID)" ] || [ -z "$(get_value GITHUB_CLIENT_SECRET)" ]; then
  echo
  echo "Заполните GITHUB_CLIENT_ID и GITHUB_CLIENT_SECRET в $(pwd)/$ENV_FILE (см. README.md, шаг 2)."
fi

if [ "$rotate_mcp_token" = true ]; then
  echo
  echo "MCP_TOKEN обновлён. Примените: docker compose up -d --force-recreate garmin-mcp caddy"
fi
