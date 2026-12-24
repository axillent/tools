#!/usr/bin/env bash
# =============================================================
# Общие функции для скриптов ru-block-*.
# Подключение: . "$(dirname "$0")/ru-block-lib.sh"
# =============================================================

LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=ru-block.conf
[ -f "$LIB_DIR/ru-block.conf" ] && . "$LIB_DIR/ru-block.conf"
# Локальные переопределения настроек конкретного сервера:
# файл не перезаписывается при обновлении скриптов (см. README)
[ -f "$LIB_DIR/ru-block.local.conf" ] && . "$LIB_DIR/ru-block.local.conf"

# Запись в журнал с меткой времени
log() {
    mkdir -p "$LOG_DIR" 2>/dev/null
    echo "$(date '+%Y-%m-%d %H:%M:%S') $*" >> "$UPDATE_LOG"
}

need_root() {
    if [ "$(id -u)" -ne 0 ]; then
        echo "Ошибка: скрипт должен запускаться от root" >&2
        exit 1
    fi
}

# Обрезка журнала, чтобы он не рос бесконечно
rotate_log() {
    local max_bytes=$((5 * 1024 * 1024))
    if [ -f "$UPDATE_LOG" ] && [ "$(stat -c %s "$UPDATE_LOG" 2>/dev/null || echo 0)" -gt "$max_bytes" ]; then
        tail -n 2000 "$UPDATE_LOG" > "$UPDATE_LOG.tmp" && mv "$UPDATE_LOG.tmp" "$UPDATE_LOG"
    fi
}

# Возраст списка в секундах (время последнего успешного скачивания)
list_age_sec() {
    local mtime
    mtime=$(stat -c %Y "$STATE_FILE" 2>/dev/null || echo 0)
    echo $(( $(date +%s) - mtime ))
}

# Маскирует пароль в URL прокси для журналов:
# http://user:secret@host:3128 -> http://user:***@host:3128
mask_proxy_creds() {
    printf '%s' "$1" | sed -E 's#(://[^/@:]+:)[^@]+@#\1***@#'
}

# Telegram-уведомление об ошибке. Отправляет только если заданы
# TG_BOT_TOKEN и TG_CHAT_ID (ru-block.local.conf); запрос идёт через
# PROXY_URL, если он настроен. Никогда не влияет на основной поток:
# любые проблемы отправки пишутся только в журнал. Повторяющиеся
# одинаковые сообщения подавляются (каталог .tg-sent) и очищаются
# apply'ом после сеанса без предупреждений — см. конец ru-block-apply.sh.
tg_notify() {
    local msg="$1"
    local dedupe="${2:-dedupe}"   # "nodupe" — отправлять всегда (для мониторинга событий)
    [ -n "${TG_BOT_TOKEN:-}" ] || return 0
    [ -n "${TG_CHAT_ID:-}" ] || return 0
    local host
    host=$(hostname 2>/dev/null || echo unknown)
    msg="[$host] ${msg}"
    msg=$(printf '%s' "$msg" | head -c 3500)
    local h=""
    h=$(printf '%s' "$msg" | md5sum 2>/dev/null | cut -d' ' -f1)
    if [ "$dedupe" != "nodupe" ] && [ -n "$h" ] && [ -f "$BASE_DIR/.tg-sent/$h" ]; then
        return 0
    fi
    local -a cargs=(-sS --max-time 15)
    if [ -n "${PROXY_URL:-}" ]; then
        cargs+=(--proxy "$PROXY_URL")
        if [ -n "${PROXY_USER:-}" ]; then
            cargs+=(--proxy-user "$PROXY_USER:$PROXY_PASS")
        fi
        if [ "${PROXY_ANYAUTH:-0}" = 1 ]; then
            cargs+=(--proxy-anyauth)
        fi
    fi
    local -a pargs=(--data-urlencode "chat_id=$TG_CHAT_ID")
    if [ -n "${TG_MESSAGE_THREAD_ID:-}" ]; then
        pargs+=(--data-urlencode "message_thread_id=$TG_MESSAGE_THREAD_ID")
    fi
    pargs+=(--data-urlencode "text=$msg")
    local out rc
    if out=$(curl "${cargs[@]}" "${pargs[@]}" \
             "https://api.telegram.org/bot${TG_BOT_TOKEN}/sendMessage" 2>&1); then
        rc=0
    else
        rc=$?
    fi
    if [ "$rc" -ne 0 ]; then
        log "telegram: ошибка отправки (curl код $rc)"
        return 0
    fi
    if printf '%s' "$out" | grep -q '"ok":true'; then
        if [ -n "$h" ] && [ "$dedupe" != "nodupe" ]; then
            mkdir -p "$BASE_DIR/.tg-sent" 2>/dev/null || true
            printf '%s' "$h" > "$BASE_DIR/.tg-sent/$h" 2>/dev/null || true
        fi
    else
        log "telegram: API вернул ошибку: $(printf '%s' "$out" | head -c 200)"
    fi
    return 0
}

# Есть ли хоть один непустой кэш geo-источников (используется в update,
# apply и status как признак "гео-список когда-то скачивался")
geo_cache_nonempty() {
    local f
    for f in "$LIST_DIR"/geo-src*-v4.list; do
        if [ -s "$f" ]; then return 0; fi
    done
    return 1
}

# Выбор бэкенда firewall: nft (предпочтительно) или iptables+ipset
detect_backend() {
    if command -v nft >/dev/null 2>&1 && nft list ruleset >/dev/null 2>&1; then
        echo "nft"
        return 0
    fi
    if command -v iptables >/dev/null 2>&1 && command -v ipset >/dev/null 2>&1; then
        echo "iptables"
        return 0
    fi
    echo "none"
}

# Вывод текущего бэкенда или сообщение об отсутствии утилит
require_backend() {
    local backend
    backend=$(detect_backend)
    if [ "$backend" = "none" ]; then
        echo "Ошибка: не найдено ни nft, ни iptables+ipset. Установите пакет nftables (или iptables и ipset)." >&2
        exit 1
    fi
    echo "$backend"
}
