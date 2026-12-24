#!/usr/bin/env bash
# =============================================================
# ru-block-update.sh — обновление списков и применение блокировок:
#   1. гео-список российских сетей (Ground-Zerro/Geo-Aggregator) —
#      блокировка ИСХОДЯЩИХ соединений (output + forward);
#   2. списки РКН (AS_Network_List, CyberOK_Skipa) — блокировка
#      ВХОДЯЩИХ соединений со сканеров (input + forward).
#
# Скачивает не чаще раза в сутки (MAX_AGE_HOURS в ru-block.conf),
# при каждом запуске (в т.ч. после перезагрузки) повторно
# применяет правила firewall из имеющихся списков.
#
# Опции:
#   --force        скачать списки независимо от их возраста
#   --no-download  только применить правила из имеющихся списков
#
# Запускается из crontab под root (ставит install.sh).
# =============================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=ru-block-lib.sh
. "$SCRIPT_DIR/ru-block-lib.sh"

need_root
mkdir -p "$LIST_DIR" "$LOG_DIR"
rotate_log
# Флаг для apply: не запускать update рекурсивно из apply, вызванного отсюда
export RUB_IN_UPDATE=1

# Нельзя запускать в двух экземплярах одновременно
exec 9>> "$LOCK_FILE"
if command -v flock >/dev/null 2>&1 && ! flock -n 9; then
    log "update: уже запущен другим процессом — выход"
    exit 0
fi

FORCE=0
NO_DOWNLOAD=0
for arg in "$@"; do
    case "$arg" in
        --force)       FORCE=1 ;;
        --no-download) NO_DOWNLOAD=1 ;;
        --boot)        : ;;   # допускается из crontab @reboot, поведение обычное
        *) echo "Неизвестная опция: $arg" >&2; exit 1 ;;
    esac
done

if [ -n "${PROXY_URL:-}" ] && [ "$NO_DOWNLOAD" -eq 0 ]; then
    log "update: загрузки идут через прокси $(mask_proxy_creds "$PROXY_URL")$([ -n "${PROXY_USER:-}" ] && echo ' (с авторизацией)')"
fi

# ---------- скачивание ----------

FETCH_ERROR=""
# Одно скачивание с диагностикой: причина ошибки пишется в FETCH_ERROR
# (код возврата curl и текст его stderr — например "403 Forbidden").
fetch_list() {
    local url="$1" tmp="$2"
    local errfile rc
    FETCH_ERROR=""
    errfile=$(mktemp "${LIST_DIR}/.curlerr.XXXXXX")
    # ВАЖНО: без --proxy-anyauth. С ним curl не шлёт учётные данные в
    # первом CONNECT, а ждёт 407 — простые прокси, ожидающие Basic
    # сразу, рвут соединение ("Proxy CONNECT aborted", curl 56).
    # anyauth включается флагом PROXY_ANYAUTH=1 (NTLM/Digest-прокси).
    local -a cargs=(-fsS --retry "$CURL_RETRY" --retry-delay 5 --connect-timeout 20 --max-time "$CURL_TIMEOUT")
    if [ -n "${PROXY_URL:-}" ]; then
        cargs+=(--proxy "$PROXY_URL")
        if [ -n "${PROXY_USER:-}" ]; then
            cargs+=(--proxy-user "$PROXY_USER:$PROXY_PASS")
        fi
        if [ "${PROXY_ANYAUTH:-0}" = 1 ]; then
            cargs+=(--proxy-anyauth)
        fi
    fi
    if command -v curl >/dev/null 2>&1; then
        cargs+=("$url" -o "$tmp")
        if curl "${cargs[@]}" 2> "$errfile"; then
            rc=0
        else
            rc=$?
        fi
        if [ "$rc" -ne 0 ]; then
            FETCH_ERROR="curl код $rc; $(tail -c 300 "$errfile" | tr '\n' ' ')"
        fi
        rm -f "$errfile"
        return "$rc"
    elif command -v wget >/dev/null 2>&1; then
        local -a wargs=(-q -T 20 -t "$CURL_RETRY")
        if [ -n "${PROXY_URL:-}" ]; then
            # wget берёт прокси из переменных окружения
            if [ -n "${PROXY_USER:-}" ]; then
                wargs+=(--proxy-user="$PROXY_USER" --proxy-password="$PROXY_PASS")
            fi
            if env "https_proxy=$PROXY_URL" "http_proxy=$PROXY_URL" \
                wget "${wargs[@]}" -O "$tmp" "$url"; then
                rc=0
            else
                rc=$?
            fi
        else
            if wget "${wargs[@]}" -O "$tmp" "$url"; then
                rc=0
            else
                rc=$?
            fi
        fi
        [ "$rc" -ne 0 ] && FETCH_ERROR="wget код $rc"
        return "$rc"
    else
        FETCH_ERROR="не найден ни curl, ни wget"
        return 1
    fi
}

# Альтернативные адреса того же файла. Если прокси обрывает CONNECT
# к raw.githubusercontent.com (curl 56 "Proxy CONNECT aborted" —
# фильтрация назначений на прокси), файл берётся с зеркал jsDelivr:
# то же содержимое из тех же репозиториев, но другой хост.
url_candidates() {
    local url="$1" rest owner repo tail branch path
    case "$url" in
        https://raw.githubusercontent.com/*)
            rest="${url#https://raw.githubusercontent.com/}"
            owner="${rest%%/*}"; rest="${rest#*/}"
            repo="${rest%%/*}"; rest="${rest#*/}"
            branch="${rest%%/*}"; path="${rest#*/}"
            echo "$url"
            echo "https://cdn.jsdelivr.net/gh/${owner}/${repo}@${branch}/${path}"
            echo "https://fastly.jsdelivr.net/gh/${owner}/${repo}@${branch}/${path}"
            ;;
        https://github.com/*/raw/*)
            rest="${url#https://github.com/}"
            owner="${rest%%/*}"; rest="${rest#*/}"
            repo="${rest%%/*}"; rest="${rest#*/raw/}"
            branch="${rest%%/*}"; path="${rest#*/}"
            echo "https://raw.githubusercontent.com/${owner}/${repo}/${branch}/${path}"
            echo "https://cdn.jsdelivr.net/gh/${owner}/${repo}@${branch}/${path}"
            echo "https://fastly.jsdelivr.net/gh/${owner}/${repo}@${branch}/${path}"
            ;;
        *)
            echo "$url"
            ;;
    esac
}

# Пробует по очереди основной адрес и зеркала; при успехе через
# зеркало пишет это в журнал. FETCH_ERROR содержит причины по всем.
fetch_any() {
    local url="$1" tmp="$2" cand errs=""
    for cand in $(url_candidates "$url"); do
        if fetch_list "$cand" "$tmp"; then
            if [ "$cand" != "$url" ]; then
                log "update: получено через зеркало: $cand"
            fi
            return 0
        fi
        errs="$errs${errs:+ | }$FETCH_ERROR"
    done
    FETCH_ERROR="$errs"
    return 1
}

# Скачивание с внешними повторами: curl --retry покрывает только
# "временные" ошибки, а 403/407 и разовые сбои прокси завершаются
# мгновенно — их добираем повторными запусками с паузой.
fetch_with_retries() {
    local url="$1" tmp="$2" attempts="${3:-3}"
    local i
    for i in $(seq 1 "$attempts"); do
        if fetch_any "$url" "$tmp"; then
            return 0
        fi
        log "update: попытка $i/$attempts не удалась ($FETCH_ERROR)"
        if [ "$i" -lt "$attempts" ]; then
            sleep 5
        fi
    done
    case "$FETCH_ERROR" in
        *CONNECT*aborted*)
            if [ "${PROXY_ANYAUTH:-0}" != 1 ]; then
                log "update: подсказка — если прокси требует авторизацию только по 407 (NTLM/Digest), установите PROXY_ANYAUTH=1 в ru-block.local.conf; иначе проверьте ACL назначений прокси (ru-block-status.sh proxytest)"
            else
                log "update: подсказка — прокси обрывает CONNECT даже с anyauth: проверьте ACL назначений прокси (ru-block-status.sh proxytest)"
            fi
            ;;
    esac
    return 1
}

# Отбор валидных CIDR: IPv4 в один файл, IPv6 в другой.
# Приватные и служебные диапазоны исключаются, чтобы случайно не
# отрезать серверу LAN/DNS/loopback, даже если они попадут в список.
sanitize_v4() {
    awk '
{ sub(/\r$/, "") }
/^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(\/[0-9]+)?$/ {
    split($0, a, "/"); ip = a[1]; pl = (a[2] == "" ? 32 : a[2]+0)
    if (pl < 8 || pl > 32) next
    n = split(ip, o, "."); ok = 1
    for (i = 1; i <= 4; i++) {
        if (o[i] !~ /^[0-9]+$/) { ok = 0; break }
        if (length(o[i]) > 1 && substr(o[i], 1, 1) == "0") { ok = 0; break }
        if (o[i] + 0 > 255) { ok = 0; break }
    }
    if (!ok) next
    if (o[1]+0 == 0   || o[1]+0 == 10  || o[1]+0 == 127) next
    if (o[1]+0 == 100 && o[2]+0 == 64)  next   # CGNAT
    if (o[1]+0 == 169 && o[2]+0 == 254) next   # link-local
    if (o[1]+0 == 172 && o[2]+0 >= 16 && o[2]+0 <= 31) next
    if (o[1]+0 == 192 && o[2]+0 == 168) next
    if (o[1]+0 == 192 && o[2]+0 == 0 && o[3]+0 == 0) next
    if (o[1]+0 == 198 && o[2]+0 >= 18 && o[2]+0 <= 19) next
    if (o[1]+0 >= 224) next                    # multicast и зарезервированные
    print ip "/" pl
}'
}

sanitize_v6() {
    awk '
{ sub(/\r$/, "") }
/^[0-9A-Fa-f:]+(\/[0-9]+)?$/ {
    split($0, a, "/"); ip = tolower(a[1]); pl = (a[2] == "" ? 128 : a[2]+0)
    if (pl < 16 || pl > 128) next
    if (ip !~ /:/) next
    if (ip ~ /[^0-9a-f:]/) next
    if (ip ~ /^f[cd]/) next          # fc00::/7 ULA
    if (ip ~ /^fe[89ab]/) next       # fe80::/10 link-local
    if (ip ~ /^ff/) next             # ff00::/8 multicast
    if (ip == "::" || ip == "::1") next
    if (ip ~ /^::ffff:/) next        # IPv4-mapped
    print ip "/" pl
}'
}

# Гео-источники: каждый кэшируется отдельно (geo-srcN-*), при сбое
# одного продолжают действовать прежние данные именно этого источника.
update_geo_source() {
    local idx="$1" url="$2"
    local v4="$LIST_DIR/geo-src${idx}-v4.list"
    local v6="$LIST_DIR/geo-src${idx}-v6.list"
    local tmp v4tmp v6tmp n
    tmp=$(mktemp "$LIST_DIR/.geodl.XXXXXX")
    v4tmp=$(mktemp "$LIST_DIR/.geov4.XXXXXX")
    v6tmp=$(mktemp "$LIST_DIR/.geov6.XXXXXX")

    log "update: geo-источник [$idx]: скачивание $url"
    if ! fetch_with_retries "$url" "$tmp" 3; then
        rm -f "$tmp" "$v4tmp" "$v6tmp"
        log "update: geo-источник [$idx]: ОШИБКА скачивания ($FETCH_ERROR) — сохранён прежний"
        tg_notify "geo-источник [$idx]: ошибка скачивания — ${FETCH_ERROR:-причина неизвестна}"
        return 1
    fi

    sanitize_v4 < "$tmp" | sort -u > "$v4tmp"
    sanitize_v6 < "$tmp" | sort -u > "$v6tmp"
    rm -f "$tmp"
    n=$(wc -l < "$v4tmp")
    if [ "$n" -lt "$GEO_MIN_LINES" ]; then
        rm -f "$v4tmp" "$v6tmp"
        log "update: geo-источник [$idx]: подозрительно мало адресов ($n < $GEO_MIN_LINES) — сохранён прежний"
        tg_notify "geo-источник [$idx]: подозрительно мало адресов ($n) — сохранён прежний"
        return 1
    fi

    mv -f "$v4tmp" "$v4"
    if [ "$(wc -l < "$v6tmp")" -gt 0 ]; then
        mv -f "$v6tmp" "$v6"
    else
        rm -f "$v6tmp"
        touch "$v6"
    fi
    log "update: geo-источник [$idx]: обновлён — IPv4: $n, IPv6: $(wc -l < "$v6")"
    return 0
}

if [ "$NO_DOWNLOAD" -eq 1 ]; then
    log "update: скачивание пропущено (--no-download)"
else
    age=$(list_age_sec)
    if [ "$FORCE" -eq 0 ] && [ "$age" -lt $((MAX_AGE_HOURS * 3600)) ] && geo_cache_nonempty; then
        log "update: списки свежие ($(( age / 3600 )) ч назад) — скачивание пропущено"
    else
        if [ "$FORCE" -eq 1 ]; then
            log "update: принудительное скачивание (--force)"
        fi
        if [ "${BLOCK_GEO_OUT:-1}" = 1 ]; then
            geo_errors=0
            idx=1
            for u in "${GEO_SOURCE_URLS[@]}"; do
                if ! update_geo_source "$idx" "$u"; then
                    geo_errors=$((geo_errors + 1))
                fi
                idx=$((idx + 1))
            done
            [ "$geo_errors" -gt 0 ] && log "update: предупреждение — geo-источников с ошибками: $geo_errors"
            # метка свежести: успешной считаем загрузку, когда хоть один источник обновился
            if [ "$geo_errors" -lt "${#GEO_SOURCE_URLS[@]}" ]; then
                touch "$STATE_FILE"
            fi
        fi
    fi
fi

# ---------- РКН-источники (для блокировки входящих соединений) ----------
# Каждый источник обновляется и кэшируется отдельно: при сбое одного
# продолжают действовать прежние данные именно этого источника.

update_rkn_source() {
    local idx="$1" url="$2"
    local v4="$LIST_DIR/rkn-src${idx}-v4.list"
    local v6="$LIST_DIR/rkn-src${idx}-v6.list"
    local tmp v4tmp v6tmp n
    tmp=$(mktemp "$LIST_DIR/.rkndl.XXXXXX")
    v4tmp=$(mktemp "$LIST_DIR/.rknv4.XXXXXX")
    v6tmp=$(mktemp "$LIST_DIR/.rknv6.XXXXXX")

    if ! fetch_with_retries "$url" "$tmp" 2; then
        rm -f "$tmp" "$v4tmp" "$v6tmp"
        log "update: РКН-источник [$idx]: ОШИБКА скачивания ($FETCH_ERROR) — сохранён прежний"
        tg_notify "РКН-источник [$idx]: ошибка скачивания — ${FETCH_ERROR:-причина неизвестна}"
        return 1
    fi

    sanitize_v4 < "$tmp" | sort -u > "$v4tmp"
    sanitize_v6 < "$tmp" | sort -u > "$v6tmp"
    rm -f "$tmp"
    n=$(wc -l < "$v4tmp")
    if [ "$n" -lt "$RKN_MIN_LINES" ]; then
        rm -f "$v4tmp" "$v6tmp"
        log "update: РКН-источник [$idx]: подозрительно мало адресов ($n < $RKN_MIN_LINES) — сохранён прежний"
        tg_notify "РКН-источник [$idx]: подозрительно мало адресов ($n) — сохранён прежний"
        return 1
    fi

    mv -f "$v4tmp" "$v4"
    if [ "$(wc -l < "$v6tmp")" -gt 0 ]; then
        mv -f "$v6tmp" "$v6"
    else
        rm -f "$v6tmp"
        touch "$v6"
    fi
    log "update: РКН-источник [$idx]: обновлён — IPv4: $n, IPv6: $(wc -l < "$v6")"
    return 0
}

if [ "$NO_DOWNLOAD" -eq 1 ]; then
    log "update: РКН-источники: скачивание пропущено (--no-download)"
elif [ "${BLOCK_RKN_IN:-1}" != 1 ]; then
    log "update: РКН-источники: скачивание пропущено (BLOCK_RKN_IN=0)"
else
    rkn_errors=0
    idx=1
    for u in "${RKN_SOURCE_URLS[@]}"; do
        if ! update_rkn_source "$idx" "$u"; then
            rkn_errors=$((rkn_errors + 1))
        fi
        idx=$((idx + 1))
    done
    [ "$rkn_errors" -gt 0 ] && log "update: предупреждение — РКН-источников с ошибками: $rkn_errors"
fi

# ---------- применение правил firewall ----------

if ! geo_cache_nonempty; then
    log "update: предупреждение — гео-списки отсутствуют (скачивание не удалось, кэша нет); применяем доступную часть (РКН, порты); гео подтянется при следующем обновлении"
fi

log "update: применение правил firewall"
if "$SCRIPT_DIR/ru-block-apply.sh"; then
    if geo_cache_nonempty; then
        log "update: блокировка исходящих соединений в российские сети активна"
    else
        log "update: применены доступные блокировки (без гео — списки не скачаны)"
    fi
else
    log "update: ОШИБКА применения правил firewall"
    tg_notify "ошибка применения правил firewall — детали в log/update.log"
    exit 1
fi
