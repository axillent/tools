#!/usr/bin/env bash
# =============================================================
# tg-test.sh — проверка настроек Telegram из ru-block.local.conf.
# Отправляет тестовое сообщение и показывает результат:
#   [OK]  — всё настроено верно;
#   [ERR] — что именно не так (токен, chat_id, прокси, доступ).
# Использует PROXY_URL/PROXY_USER/PROXY_PASS, если заданы.
# Запуск: bash /root/axill/tools/tg-test.sh
# =============================================================
set -uo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=ru-block-lib.sh
. "$SCRIPT_DIR/ru-block-lib.sh"

if [ -z "${TG_BOT_TOKEN:-}" ] || [ -z "${TG_CHAT_ID:-}" ]; then
    echo "[ERR] Не заданы TG_BOT_TOKEN и TG_CHAT_ID."
    echo "      Добавьте их в $SCRIPT_DIR/ru-block.local.conf и повторите."
    exit 1
fi

host=$(hostname 2>/dev/null || echo unknown)
text="[${host}] тестовое сообщение axill-tools — настройки Telegram работают."

cargs=(-sS --max-time 20)
if [ -n "${PROXY_URL:-}" ]; then
    cargs+=(--proxy "$PROXY_URL")
    echo "Прокси: $(mask_proxy_creds "$PROXY_URL")"
    if [ -n "${PROXY_USER:-}" ]; then
        cargs+=(--proxy-user "$PROXY_USER:$PROXY_PASS")
        echo "Авторизация на прокси: да"
    fi
else
    echo "Прокси: не используется"
fi
if [ -n "${TG_MESSAGE_THREAD_ID:-}" ]; then
    cargs+=(--data-urlencode "message_thread_id=$TG_MESSAGE_THREAD_ID")
    echo "Топик (message_thread_id): $TG_MESSAGE_THREAD_ID"
fi

out=$(curl "${cargs[@]}" \
    --data-urlencode "chat_id=$TG_CHAT_ID" \
    --data-urlencode "text=$text" \
    "https://api.telegram.org/bot${TG_BOT_TOKEN}/sendMessage" 2>&1)
rc=$?

if [ "$rc" -ne 0 ]; then
    echo "[ERR] curl не смог отправить сообщение (код $rc): ${out:0:200}"
    echo "      Проверьте PROXY_URL/PROXY_USER/PROXY_PASS и доступ до api.telegram.org"
    exit 1
fi
if printf '%s' "$out" | grep -q '"ok":true'; then
    echo "[OK] Сообщение отправлено в чат $TG_CHAT_ID — проверьте его в Telegram."
    exit 0
fi
echo "[ERR] Telegram API вернул ошибку: ${out:0:200}"
echo "      Проверьте TG_BOT_TOKEN и TG_CHAT_ID (и message_thread_id, если задан)."
exit 1
