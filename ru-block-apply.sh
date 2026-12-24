#!/usr/bin/env bash
# =============================================================
# ru-block-apply.sh — применение блокировок firewall.
#
#   1. GEO (BLOCK_GEO_OUT=1): исходящий трафик в российские сети
#      запрещён — цепочки OUTPUT и FORWARD, drop по daddr.
#   2. РКН (BLOCK_RKN_IN=1): входящий трафик со сканеров запрещён —
#      цепочки INPUT и FORWARD, молчаливый drop по saddr (ни RST,
#      ни ICMP — сканер не получает никакого ответа).
#   3. Приватные порты (каталог $PORTS_DIR): доступ к порту только
#      с адресов из файла разрешений, остальным — молчаливый DROP.
#
# Общие принципы всех цепочек:
#   - INPUT не фильтруется целиком: блокируются только адреса из
#     РКН-списка и незапрещённые источники приватных портов;
#   - whitelist (allow_v4/allow_v6) проверяется раньше всех drop'ов
#     и действует на всё;
#   - established/related пропускается — ответы на легитимные
#     соединения (SSH:22 и т.п.) не блокируются;
#   - пересекающиеся CIDR сливаются до применения (старые ядра
#     без in-transaction auto-merge дают "Error: File exists");
#   - после применения правила проверяются.
#
# Бэкенд выбирается автоматически: nftables, иначе iptables+ipset.
# =============================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=ru-block-lib.sh
. "$SCRIPT_DIR/ru-block-lib.sh"

need_root
mkdir -p "$LIST_DIR" "$LOG_DIR" "$PORTS_DIR"

BLOCK_GEO_OUT="${BLOCK_GEO_OUT:-1}"
BLOCK_RKN_IN="${BLOCK_RKN_IN:-1}"

tg_warned=0   # были ли предупреждения в этом запуске (для сброса дедупликации Telegram)

# Гео-список может отсутствовать (скачивание ещё не удавалось) — тогда
# применяется остальная часть (РКН, приватные порты), а гео подтянется
# при следующем успешном обновлении. Ошибка только если НИЧЕГО нет.
GEO_READY=1
geo_n4=0
geo_n6=0
for f in "$LIST_DIR"/geo-src*-v4.list; do
    if [ -s "$f" ]; then geo_n4=$((geo_n4 + $(wc -l < "$f"))); fi
done
for f in "$LIST_DIR"/geo-src*-v6.list; do
    if [ -s "$f" ]; then geo_n6=$((geo_n6 + $(wc -l < "$f"))); fi
done
if [ "$geo_n4" -eq 0 ]; then
    GEO_READY=0
    if [ "$BLOCK_GEO_OUT" = 1 ]; then
        echo "ВНИМАНИЕ: гео-списки не скачаны — исходящая гео-блокировка не установлена." >&2
        echo "  Повторите позже: $SCRIPT_DIR/ru-block-update.sh --force" >&2
        log "apply: ВНИМАНИЕ — гео-списки отсутствуют, geo-часть пропущена"
        tg_warned=1
        tg_notify "гео-списки не скачаны — исходящая гео-блокировка не установлена (повтор: ru-block-update.sh --force)"
    fi
fi

# Итоговое состояние частей: настройка + доступность списка
geo_enabled=0
rkn_enabled=0
if [ "$BLOCK_GEO_OUT" = 1 ] && [ "$GEO_READY" = 1 ]; then
    geo_enabled=1
fi
if [ "$BLOCK_RKN_IN" = 1 ]; then
    rkn_enabled=1
fi

WHITELIST_V4="$LIST_DIR/whitelist-v4.list"
WHITELIST_V6="$LIST_DIR/whitelist-v6.list"
EXTRA_V4="$LIST_DIR/extra-v4.list"
EXTRA_V6="$LIST_DIR/extra-v6.list"
RKN_EXTRA_V4="$LIST_DIR/rkn-extra-v4.list"
RKN_EXTRA_V6="$LIST_DIR/rkn-extra-v6.list"
RKN_BLOCK_V4="$LIST_DIR/rkn-block-v4.list"
RKN_BLOCK_V6="$LIST_DIR/rkn-block-v6.list"

# Whitelist и ручной РКН-список создаются при первом запуске,
# чтобы было куда вписывать исключения и адреса сканеров
if [ ! -f "$WHITELIST" ]; then
    cat > "$WHITELIST" <<'EOF'
# Сети-исключения: не блокируются НИ одна из блокировок
# (geo-исходящий и РКН-входящий). Формат: CIDR или одиночный IP,
# по одному на строку. После правки выполнить ru-block-apply.sh
EOF
    log "apply: создан $WHITELIST без исключений"
fi
if [ ! -f "$RKN_LIST" ]; then
    cat > "$RKN_LIST" <<'EOF'
# Ручной список РКН: IP/CIDR, ВХОДЯЩИЕ соединения с которых блокируются
# (сканеры не получают никакого ответа). Формат: CIDR или одиночный IP,
# по одному на строку. После правки выполнить ru-block-apply.sh
# Пример: 203.0.113.7
EOF
    log "apply: создан $RKN_LIST (ручной список РКН)"
fi

# --- фильтры валидных CIDR (с защитой от Windows-переносов CRLF) ---
wl_v4() {
    awk '
{ sub(/\r$/, "") }
/^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(\/[0-9]+)?$/ {
    split($0, a, "/"); ip = a[1]; pl = (a[2] == "" ? 32 : a[2]+0)
    if (pl < 8 || pl > 32) next
    n = split(ip, o, "."); ok = 1
    for (i = 1; i <= 4; i++) {
        if (o[i] !~ /^[0-9]+$/ || o[i] + 0 > 255) { ok = 0; break }
    }
    if (!ok) next
    print ip "/" pl
}'
}
wl_v6() {
    awk '
{ sub(/\r$/, "") }
/^[0-9A-Fa-f:]+(\/[0-9]+)?$/ {
    split($0, a, "/"); ip = tolower(a[1]); pl = (a[2] == "" ? 128 : a[2]+0)
    if (pl < 16 || pl > 128) next
    if (ip !~ /:/) next
    if (ip ~ /[^0-9a-f:]/) next
    print ip "/" pl
}'
}

# --- whitelist: сети, которые НЕ блокировать никогда ---
if [ -f "$WHITELIST" ]; then
    wl_v4 < "$WHITELIST" | sort -u > "$WHITELIST_V4"
    wl_v6 < "$WHITELIST" | sort -u > "$WHITELIST_V6"
else
    : > "$WHITELIST_V4"
    : > "$WHITELIST_V6"
fi

# --- extralist: ручное дополнение гео-списка ---
if [ -f "$EXTRA_LIST" ]; then
    wl_v4 < "$EXTRA_LIST" | sort -u > "$EXTRA_V4"
    wl_v6 < "$EXTRA_LIST" | sort -u > "$EXTRA_V6"
else
    : > "$EXTRA_V4"
    : > "$EXTRA_V6"
fi

# --- ручной список РКН (входящие) ---
if [ -f "$RKN_LIST" ]; then
    wl_v4 < "$RKN_LIST" | sort -u > "$RKN_EXTRA_V4"
    wl_v6 < "$RKN_LIST" | sort -u > "$RKN_EXTRA_V6"
else
    : > "$RKN_EXTRA_V4"
    : > "$RKN_EXTRA_V6"
fi

# =============================================================
#  Слияние пересекающихся CIDR
# =============================================================
# Источники содержат вложенные и дублирующиеся сети (например,
# 192.0.2.0/24 и 192.0.2.0/25). Свежие ядра склеивают их
# auto-merge'ом, старые дают "Error: File exists" (EEXIST), поэтому
# перед генерацией правил списки приводятся к непересекающемуся виду.

# IPv4: 32-битная целочисленная арифметика (точна в double до 2^53),
# полное слияние вложенных И смежных сетей.
merge_v4() {
    awk '{
        split($0, a, "/")
        m = split(a[1], o, ".")
        if (m != 4) next
        pl = (a[2] == "" ? 32 : a[2] + 0)
        s = o[1]*16777216 + o[2]*65536 + o[3]*256 + o[4]
        print s, s + 2^(32-pl) - 1
    }' "$@" | LC_ALL=C sort -n | awk '
    function int2ip(n) { return int(n/16777216)%256 "." int(n/65536)%256 "." int(n/256)%256 "." n%256 }
    function emit(s, e,   rem, p, l2, x) {
        rem = e - s + 1
        while (rem > 0) {
            p = 1
            while (p < 4294967296 && s % (p * 2) == 0) p *= 2
            while (p > rem) p /= 2
            l2 = 0; x = p
            while (x > 1) { x /= 2; l2++ }
            print int2ip(s) "/" (32 - l2)
            s += p; rem -= p
        }
    }
    NR == 1 { s = $1; e = $2; next }
    $1 <= e + 1 { if ($2 > e) e = $2; next }
    { emit(s, e); s = $1; e = $2 }
    END { if (NR > 0) emit(s, e) }'
}

# IPv6: вложенность определяется по полному 128-битному двоичному
# представлению (128-битной арифметики в awk нет): адрес разворачивается
# в 128 бит, сортировка ставит объемлющую сеть раньше вложенной,
# вложенные отбрасываются за один проход.
merge_v6() {
    awk '
    function hex2bin(h,   i, out) {
        out = ""
        for (i = 1; i <= length(h); i++)
            out = out substr("0000000100100011001001010110011110001001101010111100110111101111", (index("0123456789abcdef", substr(h, i, 1)) - 1) * 4 + 1, 4)
        return out
    }
    function expand6(ip,   pos, head, tail, hg, tg, need, i, g, hex) {
        pos = index(ip, "::")
        if (pos > 0) { head = substr(ip, 1, pos - 1); tail = substr(ip, pos + 2) }
        else { head = ip; tail = "" }
        hg = head == "" ? 0 : split(head, H, ":")
        tg = tail == "" ? 0 : split(tail, T, ":")
        need = 8 - hg - tg
        hex = ""
        for (i = 1; i <= hg; i++) { g = H[i]; while (length(g) < 4) g = "0" g; hex = hex g }
        for (i = 1; i <= need; i++) hex = hex "0000"
        for (i = 1; i <= tg; i++) { g = T[i]; while (length(g) < 4) g = "0" g; hex = hex g }
        return hex2bin(hex)
    }
    {
        split($0, a, "/")
        pl = (a[2] == "" ? 128 : a[2] + 0)
        print expand6(tolower(a[1])), pl, tolower(a[1]) "/" pl
    }' "$@" | LC_ALL=C sort -k1,1 -k2,2n | awk '
    NR == 1 { pb = substr($1, 1, $2); pp = $2; print $3; next }
    substr($1, 1, pp) == pb { next }
    { pb = substr($1, 1, $2); pp = $2; print $3 }'
}

# Объединяем кэши всех geo-источников и extralist в непересекающиеся
# наборы — именно они идут в nft/ipset
BLOCK_V4="$LIST_DIR/block-v4.list"
BLOCK_V6="$LIST_DIR/block-v6.list"
geo_v4_inputs=()
geo_v6_inputs=()
if [ "$geo_enabled" = 1 ]; then
    for f in "$LIST_DIR"/geo-src*-v4.list; do
        if [ -s "$f" ]; then geo_v4_inputs+=("$f"); fi
    done
    for f in "$LIST_DIR"/geo-src*-v6.list; do
        if [ -s "$f" ]; then geo_v6_inputs+=("$f"); fi
    done
    if [ -s "$EXTRA_V4" ]; then geo_v4_inputs+=("$EXTRA_V4"); fi
    if [ -s "$EXTRA_V6" ]; then geo_v6_inputs+=("$EXTRA_V6"); fi
fi
if [ "${#geo_v4_inputs[@]}" -gt 0 ]; then
    merge_v4 "${geo_v4_inputs[@]}" > "$BLOCK_V4"
else
    : > "$BLOCK_V4"
fi
if [ "${#geo_v6_inputs[@]}" -gt 0 ]; then
    merge_v6 "${geo_v6_inputs[@]}" > "$BLOCK_V6"
else
    : > "$BLOCK_V6"
fi

# РКН: объединяем кэши всех источников + ручной список.
# Кэши создаёт ru-block-update.sh. Если их ещё нет (например, после
# обновления скриптов запустили только apply) — сами запускаем update
# один раз; RUB_IN_UPDATE=1 защищает от рекурсии, когда apply вызван
# ИЗ update.
need_fetch=0
if [ "$geo_enabled" = 1 ] && ! geo_cache_nonempty; then
    need_fetch=1
fi
if [ "$rkn_enabled" = 1 ] && ! ls "$LIST_DIR"/rkn-src*-v4.list >/dev/null 2>&1; then
    need_fetch=1
fi
if [ "$need_fetch" -eq 1 ] && [ -z "${RUB_IN_UPDATE:-}" ]; then
    echo "Списки источников не скачаны — запускаю ru-block-update.sh (разово)..."
    if ! RUB_IN_UPDATE=1 "$SCRIPT_DIR/ru-block-update.sh"; then
        echo "Предупреждение: update завершился с ошибкой — часть списков может остаться пустой" >&2
    fi
fi
rkn_v4_inputs=()
rkn_v6_inputs=()
if [ "$rkn_enabled" = 1 ]; then
    for f in "$LIST_DIR"/rkn-src*-v4.list; do
        if [ -s "$f" ]; then rkn_v4_inputs+=("$f"); fi
    done
    for f in "$LIST_DIR"/rkn-src*-v6.list; do
        if [ -s "$f" ]; then rkn_v6_inputs+=("$f"); fi
    done
    if [ -s "$RKN_EXTRA_V4" ]; then rkn_v4_inputs+=("$RKN_EXTRA_V4"); fi
    if [ -s "$RKN_EXTRA_V6" ]; then rkn_v6_inputs+=("$RKN_EXTRA_V6"); fi
fi
if [ "${#rkn_v4_inputs[@]}" -gt 0 ]; then
    merge_v4 "${rkn_v4_inputs[@]}" > "$RKN_BLOCK_V4"
else
    : > "$RKN_BLOCK_V4"
    if [ "$rkn_enabled" = 1 ]; then
        echo "ВНИМАНИЕ: РКН-источники недоступны — входящая блокировка пуста." >&2
        echo "  Проверьте доступность github.com / raw.githubusercontent.com и выполните: $SCRIPT_DIR/ru-block-update.sh --force" >&2
        log "apply: ВНИМАНИЕ — РКН-списки пусты (источники недоступны?)"
    tg_warned=1
    tg_notify "РКН-источники недоступны — входящая блокировка пуста"
    fi
fi
if [ "${#rkn_v6_inputs[@]}" -gt 0 ]; then
    merge_v6 "${rkn_v6_inputs[@]}" > "$RKN_BLOCK_V6"
else
    : > "$RKN_BLOCK_V6"
fi

# =============================================================
#  Приватные входящие порты
# =============================================================
# Каталог $PORTS_DIR: файл <порт>.<протокол>.allow (tcp|udp) со списком
# IP/CIDR, которым разрешён доступ к порту. Всем остальным — молчаливый
# DROP. Пустой файл = порт закрыт для всех (кроме localhost, whitelist
# и установленных соединений).
pp_defs=()      # элементы: "порт протокол"
shopt -s nullglob
for f in "$PORTS_DIR"/*.tcp.allow "$PORTS_DIR"/*.udp.allow; do
    base="${f##*/}"
    port="${base%%.*}"
    rest="${base#*.}"
    proto="${rest%%.*}"
    case "$port" in
        ''|*[!0-9]*) echo "Предупреждение: пропускаю $base — имя не начинается с номера порта" >&2; continue ;;
    esac
    if [ "$port" -lt 1 ] || [ "$port" -gt 65535 ]; then
        echo "Предупреждение: пропускаю $base — порт вне диапазона 1-65535" >&2
        continue
    fi
    pp_defs+=("$port $proto")
done
shopt -u nullglob

pp_v4_files=()   # слитые списки разрешённых v4 (для gen)
pp_v6_files=()
for def in "${pp_defs[@]}"; do
    port="${def%% *}"; proto="${def##* }"
    src="$PORTS_DIR/$port.$proto.allow"
    v4="$LIST_DIR/pp-${port}-${proto}-v4.list"
    v6="$LIST_DIR/pp-${port}-${proto}-v6.list"
    wl_v4 < "$src" | sort -u | merge_v4 > "$v4"
    wl_v6 < "$src" | sort -u | merge_v6 > "$v6"
    pp_v4_files+=("$v4")
    pp_v6_files+=("$v6")
done

# Имя nft-набора/ipset для порта
pp_setname() {
    echo "pp_${1}_${2}_v$3"
}

# =============================================================
#  nftables
# =============================================================

nft_gen_elements() {
    # add element ... { cidr, cidr, ... } — порциями по 2000 записей
    local setname="$1" file="$2" chunk=() cidr
    [ -s "$file" ] || return 0
    while IFS= read -r cidr; do
        [ -n "$cidr" ] || continue
        chunk+=("$cidr")
        if [ "${#chunk[@]}" -ge 2000 ]; then
            printf 'add element inet %s %s { %s }\n' \
                "$NFT_TABLE" "$setname" "$(IFS=', '; echo "${chunk[*]}")"
            chunk=()
        fi
    done < "$file"
    if [ "${#chunk[@]}" -gt 0 ]; then
        printf 'add element inet %s %s { %s }\n' \
            "$NFT_TABLE" "$setname" "$(IFS=', '; echo "${chunk[*]}")"
    fi
}

apply_nft() {
    local tmpfile="$NFT_FILE.new"

    {
        echo '#!/usr/sbin/nft -f'
        echo '# Сгенерировано ru-block-apply.sh — НЕ редактировать вручную.'
        echo '# Транзакция "declare + delete + create" заменяет правила атомарно.'
        echo "table inet $NFT_TABLE"
        echo "delete table inet $NFT_TABLE"
        echo "table inet $NFT_TABLE {"
        echo "    set $SET_V4 {"
        echo '        type ipv4_addr'
        echo '        flags interval'
        echo '        auto-merge'
        echo '    }'
        echo "    set $SET_V6 {"
        echo '        type ipv6_addr'
        echo '        flags interval'
        echo '        auto-merge'
        echo '    }'
        echo "    set $SET_RKN_V4 {"
        echo '        type ipv4_addr'
        echo '        flags interval'
        echo '        auto-merge'
        echo '    }'
        echo "    set $SET_RKN_V6 {"
        echo '        type ipv6_addr'
        echo '        flags interval'
        echo '        auto-merge'
        echo '    }'
        echo "    set $SET_ALLOW_V4 {"
        echo '        type ipv4_addr'
        echo '        flags interval'
        echo '        auto-merge'
        echo '    }'
        echo "    set $SET_ALLOW_V6 {"
        echo '        type ipv6_addr'
        echo '        flags interval'
        echo '        auto-merge'
        echo '    }'
        local def port proto
        for def in "${pp_defs[@]}"; do
            port="${def%% *}"; proto="${def##* }"
            echo "    set $(pp_setname "$port" "$proto" 4) {"
            echo '        type ipv4_addr'
            echo '        flags interval'
            echo '        auto-merge'
            echo '    }'
            echo "    set $(pp_setname "$port" "$proto" 6) {"
            echo '        type ipv6_addr'
            echo '        flags interval'
            echo '        auto-merge'
            echo '    }'
        done

        # --- INPUT: whitelist, established, приватные порты, РКН ---
        echo '    chain input {'
        echo '        type filter hook input priority filter; policy accept;'
        echo '        iif "lo" accept'
        echo '        ct state invalid drop'
        echo "        ip saddr @$SET_ALLOW_V4 accept"
        echo "        ip6 saddr @$SET_ALLOW_V6 accept"
        echo '        ct state established,related accept'
        if [ "${#pp_defs[@]}" -gt 0 ]; then
            echo '        jump private_in'
        fi
        if [ "$rkn_enabled" = 1 ]; then
            echo "        ip saddr @$SET_RKN_V4 counter drop"
            echo "        ip6 saddr @$SET_RKN_V6 counter drop"
        fi
        echo '    }'

        # --- OUTPUT: только гео-блокировка исходящих ---
        echo '    chain output {'
        echo '        type filter hook output priority filter; policy accept;'
        echo '        oif "lo" accept'
        echo '        ct state established,related accept'
        if [ "$geo_enabled" = 1 ]; then
            echo "        ip daddr @$SET_ALLOW_V4 accept"
            echo "        ip6 daddr @$SET_ALLOW_V6 accept"
            echo "        ip daddr @$SET_V4 counter drop"
            echo "        ip6 daddr @$SET_V6 counter drop"
        fi
        echo '    }'

        # --- FORWARD: geo по daddr (исходящие клиентов), РКН по saddr ---
        echo '    chain forward {'
        echo '        type filter hook forward priority filter; policy accept;'
        echo '        ct state established,related accept'
        if [ "$geo_enabled" = 1 ]; then
            echo "        ip daddr @$SET_ALLOW_V4 accept"
            echo "        ip6 daddr @$SET_ALLOW_V6 accept"
        fi
        if [ "$rkn_enabled" = 1 ]; then
            echo "        ip saddr @$SET_ALLOW_V4 accept"
            echo "        ip6 saddr @$SET_ALLOW_V6 accept"
        fi
        if [ "$geo_enabled" = 1 ]; then
            echo "        ip daddr @$SET_V4 counter drop"
            echo "        ip6 daddr @$SET_V6 counter drop"
        fi
        if [ "$rkn_enabled" = 1 ]; then
            echo "        ip saddr @$SET_RKN_V4 counter drop"
            echo "        ip6 saddr @$SET_RKN_V6 counter drop"
        fi
        echo '    }'

        # --- приватные порты ---
        if [ "${#pp_defs[@]}" -gt 0 ]; then
            echo '    chain private_in {'
            for def in "${pp_defs[@]}"; do
                port="${def%% *}"; proto="${def##* }"
                echo "        $proto dport $port ip saddr @$(pp_setname "$port" "$proto" 4) accept"
                echo "        $proto dport $port ip6 saddr @$(pp_setname "$port" "$proto" 6) accept"
                echo "        $proto dport $port counter drop"
            done
            echo '    }'
        fi

        echo '}'
        if [ "$geo_enabled" = 1 ]; then
            nft_gen_elements "$SET_V4" "$BLOCK_V4"
            nft_gen_elements "$SET_V6" "$BLOCK_V6"
        fi
        if [ "$rkn_enabled" = 1 ]; then
            nft_gen_elements "$SET_RKN_V4" "$RKN_BLOCK_V4"
            nft_gen_elements "$SET_RKN_V6" "$RKN_BLOCK_V6"
        fi
        nft_gen_elements "$SET_ALLOW_V4" "$WHITELIST_V4"
        nft_gen_elements "$SET_ALLOW_V6" "$WHITELIST_V6"
        local i
        for i in "${!pp_defs[@]}"; do
            def="${pp_defs[$i]}"; port="${def%% *}"; proto="${def##* }"
            nft_gen_elements "$(pp_setname "$port" "$proto" 4)" "${pp_v4_files[$i]}"
            nft_gen_elements "$(pp_setname "$port" "$proto" 6)" "${pp_v6_files[$i]}"
        done
    } > "$tmpfile"

    # Файл применяется как одна транзакция: при ошибке целиком
    # откатывается, и продолжает действовать прежняя таблица.
    if ! nft -f "$tmpfile"; then
        echo "Ошибка применения правил nft (текст ошибки выше). Прежние правила не изменены." >&2
        tg_notify "ошибка применения правил nft — прежние правила не изменены"
        exit 1
    fi
    mv -f "$tmpfile" "$NFT_FILE"
}

# Проверка после применения. При успехе ничего не выводит и возвращает 0,
# при ошибке выводит причину и возвращает 1.
# NB: вывод nft list set сначала записывается в файл — нельзя гнать его
# напрямую в "grep -q": grep завершается после первого совпадения, nft
# получает SIGPIPE, а pipefail превращает это в ложную ошибку проверки.
verify_nft() {
    local tmp rc=0 reason=""
    tmp=$(mktemp "${LIST_DIR}/.verify.XXXXXX")
    if ! nft list chain inet "$NFT_TABLE" output >/dev/null 2>&1; then
        reason="цепочка output отсутствует"; rc=1
    elif ! nft list chain inet "$NFT_TABLE" forward >/dev/null 2>&1; then
        reason="цепочка forward отсутствует"; rc=1
    elif ! nft list chain inet "$NFT_TABLE" input >/dev/null 2>&1; then
        reason="цепочка input отсутствует"; rc=1
    elif [ "$geo_enabled" = 1 ]; then
        if ! nft list set inet "$NFT_TABLE" "$SET_V4" > "$tmp" 2>/dev/null; then
            reason="set $SET_V4 не читается"; rc=1
        elif ! grep -qE '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' "$tmp"; then
            reason="set $SET_V4 пуст"; rc=1
        elif ! nft list set inet "$NFT_TABLE" "$SET_V6" > "$tmp" 2>/dev/null; then
            reason="set $SET_V6 не читается"; rc=1
        elif ! grep -qE '[0-9a-fA-F]*:[0-9a-fA-F]*:' "$tmp"; then
            reason="set $SET_V6 пуст"; rc=1
        fi
    fi
    if [ "$rc" -eq 0 ] && [ "$rkn_enabled" = 1 ]; then
        if ! nft list set inet "$NFT_TABLE" "$SET_RKN_V4" > "$tmp" 2>/dev/null; then
            reason="set $SET_RKN_V4 не читается"; rc=1
        fi
    fi
    rm -f "$tmp"
    if [ -n "$reason" ]; then
        echo "$reason"
    fi
    return "$rc"
}

# =============================================================
#  iptables + ipset
# =============================================================

ipset_gen_restore() {
    local tmpset="$1" mainset="$2" family="$3"
    shift 3
    echo "create $tmpset hash:net family $family maxelem $IPSET_MAXELEM -exist"
    echo "flush $tmpset"
    local file
    for file in "$@"; do
        if [ -s "$file" ]; then
            while IFS= read -r cidr; do
                [ -n "$cidr" ] && echo "add $tmpset $cidr"
            done < "$file"
        fi
    done
    echo "swap $tmpset $mainset"
    echo "destroy $tmpset"
}

apply_iptables() {
    modprobe -q ip_set_hash_net 2>/dev/null || true
    modprobe -q xt_set 2>/dev/null || true

    ipset create "$IPSET_V4"       hash:net family inet  maxelem "$IPSET_MAXELEM" -exist
    ipset create "$IPSET_V6"       hash:net family inet6 maxelem "$IPSET_MAXELEM" -exist
    ipset create "$IPSET_RKN_V4"   hash:net family inet  maxelem "$IPSET_MAXELEM" -exist
    ipset create "$IPSET_RKN_V6"   hash:net family inet6 maxelem "$IPSET_MAXELEM" -exist
    ipset create "$IPSET_ALLOW_V4" hash:net family inet  maxelem "$IPSET_MAXELEM" -exist
    ipset create "$IPSET_ALLOW_V6" hash:net family inet6 maxelem "$IPSET_MAXELEM" -exist
    local def port proto
    for def in "${pp_defs[@]}"; do
        port="${def%% *}"; proto="${def##* }"
        ipset create "$(pp_setname "$port" "$proto" 4)" hash:net family inet  maxelem "$IPSET_MAXELEM" -exist
        ipset create "$(pp_setname "$port" "$proto" 6)" hash:net family inet6 maxelem "$IPSET_MAXELEM" -exist
    done

    local restore_tmp="$IPSET_RESTORE.new"
    {
        ipset_gen_restore "ru_blk_tmp4" "$IPSET_V4"       "inet"  "$BLOCK_V4"
        ipset_gen_restore "ru_blk_tmp6" "$IPSET_V6"       "inet6" "$BLOCK_V6"
        ipset_gen_restore "ru_rkn_tmp4" "$IPSET_RKN_V4"   "inet"  "$RKN_BLOCK_V4"
        ipset_gen_restore "ru_rkn_tmp6" "$IPSET_RKN_V6"   "inet6" "$RKN_BLOCK_V6"
        ipset_gen_restore "ru_wlh_tmp4" "$IPSET_ALLOW_V4" "inet"  "$WHITELIST_V4"
        ipset_gen_restore "ru_wlh_tmp6" "$IPSET_ALLOW_V6" "inet6" "$WHITELIST_V6"
        local i
        for i in "${!pp_defs[@]}"; do
            def="${pp_defs[$i]}"; port="${def%% *}"; proto="${def##* }"
            ipset_gen_restore "ru_pp_tmp4_${port}_${proto}" "$(pp_setname "$port" "$proto" 4)" "inet"  "${pp_v4_files[$i]}"
            ipset_gen_restore "ru_pp_tmp6_${port}_${proto}" "$(pp_setname "$port" "$proto" 6)" "inet6" "${pp_v6_files[$i]}"
        done
    } > "$restore_tmp"
    ipset -exist restore < "$restore_tmp"
    mv -f "$restore_tmp" "$IPSET_RESTORE"

    # Цепочка RU_BLOCK_OUT для OUTPUT (только geo) и FORWARD (geo + РКН)
    if [ "$geo_enabled" = 1 ] || [ "$rkn_enabled" = 1 ]; then
        iptables -w -N "$IPT_CHAIN" 2>/dev/null || true
        iptables -w -F "$IPT_CHAIN"
        iptables -w -A "$IPT_CHAIN" -o lo -j RETURN
        iptables -w -A "$IPT_CHAIN" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
        if [ "$geo_enabled" = 1 ]; then
            iptables -w -A "$IPT_CHAIN" -m set --match-set "$IPSET_ALLOW_V4" dst -j RETURN
        fi
        if [ "$rkn_enabled" = 1 ]; then
            iptables -w -A "$IPT_CHAIN" -m set --match-set "$IPSET_ALLOW_V4" src -j RETURN
        fi
        if [ "$geo_enabled" = 1 ]; then
            iptables -w -A "$IPT_CHAIN" -m set --match-set "$IPSET_V4" dst -j DROP
        fi
        if [ "$rkn_enabled" = 1 ]; then
            iptables -w -A "$IPT_CHAIN" -m set --match-set "$IPSET_RKN_V4" src -j DROP
        fi
        iptables -w -A "$IPT_CHAIN" -j RETURN
        if [ "$geo_enabled" = 1 ]; then
            iptables -w -C OUTPUT  -j "$IPT_CHAIN" 2>/dev/null || iptables -w -I OUTPUT  1 -j "$IPT_CHAIN"
        fi
        iptables -w -C FORWARD -j "$IPT_CHAIN" 2>/dev/null || iptables -w -I FORWARD 1 -j "$IPT_CHAIN"

        if command -v ip6tables >/dev/null 2>&1; then
            ip6tables -w -N "$IPT_CHAIN" 2>/dev/null || true
            ip6tables -w -F "$IPT_CHAIN"
            ip6tables -w -A "$IPT_CHAIN" -o lo -j RETURN
            ip6tables -w -A "$IPT_CHAIN" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
            if [ "$geo_enabled" = 1 ]; then
                ip6tables -w -A "$IPT_CHAIN" -m set --match-set "$IPSET_ALLOW_V6" dst -j RETURN
            fi
            if [ "$rkn_enabled" = 1 ]; then
                ip6tables -w -A "$IPT_CHAIN" -m set --match-set "$IPSET_ALLOW_V6" src -j RETURN
            fi
            if [ "$geo_enabled" = 1 ]; then
                ip6tables -w -A "$IPT_CHAIN" -m set --match-set "$IPSET_V6" dst -j DROP
            fi
            if [ "$rkn_enabled" = 1 ]; then
                ip6tables -w -A "$IPT_CHAIN" -m set --match-set "$IPSET_RKN_V6" src -j DROP
            fi
            ip6tables -w -A "$IPT_CHAIN" -j RETURN
            if [ "$geo_enabled" = 1 ]; then
                ip6tables -w -C OUTPUT -j "$IPT_CHAIN" 2>/dev/null || ip6tables -w -I OUTPUT 1 -j "$IPT_CHAIN"
            fi
            if ip6tables -w -nL FORWARD >/dev/null 2>&1; then
                ip6tables -w -C FORWARD -j "$IPT_CHAIN" 2>/dev/null || ip6tables -w -I FORWARD 1 -j "$IPT_CHAIN"
            fi
        else
            echo "Предупреждение: ip6tables не найден — IPv6-сети не блокируются" >&2
        fi
    fi

    # Цепочка RKN_BLOCK_IN для INPUT: сканеры не получают ни ответа
    if [ "$rkn_enabled" = 1 ]; then
        iptables -w -N "$IPT_RKN_CHAIN" 2>/dev/null || true
        iptables -w -F "$IPT_RKN_CHAIN"
        iptables -w -A "$IPT_RKN_CHAIN" -i lo -j RETURN
        iptables -w -A "$IPT_RKN_CHAIN" -m set --match-set "$IPSET_ALLOW_V4" src -j RETURN
        iptables -w -A "$IPT_RKN_CHAIN" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
        iptables -w -A "$IPT_RKN_CHAIN" -m set --match-set "$IPSET_RKN_V4" src -j DROP
        iptables -w -A "$IPT_RKN_CHAIN" -j RETURN
        iptables -w -C INPUT -j "$IPT_RKN_CHAIN" 2>/dev/null || iptables -w -I INPUT 1 -j "$IPT_RKN_CHAIN"

        if command -v ip6tables >/dev/null 2>&1; then
            ip6tables -w -N "$IPT_RKN_CHAIN" 2>/dev/null || true
            ip6tables -w -F "$IPT_RKN_CHAIN"
            ip6tables -w -A "$IPT_RKN_CHAIN" -i lo -j RETURN
            ip6tables -w -A "$IPT_RKN_CHAIN" -m set --match-set "$IPSET_ALLOW_V6" src -j RETURN
            ip6tables -w -A "$IPT_RKN_CHAIN" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
            ip6tables -w -A "$IPT_RKN_CHAIN" -m set --match-set "$IPSET_RKN_V6" src -j DROP
            ip6tables -w -A "$IPT_RKN_CHAIN" -j RETURN
            if ip6tables -w -nL INPUT >/dev/null 2>&1; then
                ip6tables -w -C INPUT -j "$IPT_RKN_CHAIN" 2>/dev/null || ip6tables -w -I INPUT 1 -j "$IPT_RKN_CHAIN"
            fi
        fi
    fi

    # Цепочка PP_IN для приватных портов: whitelist → established →
    # (разрешённый источник на порт → ACCEPT) → (порт → DROP)
    if [ "${#pp_defs[@]}" -gt 0 ]; then
        iptables -w -N "$IPT_PP_CHAIN" 2>/dev/null || true
        iptables -w -F "$IPT_PP_CHAIN"
        iptables -w -A "$IPT_PP_CHAIN" -m set --match-set "$IPSET_ALLOW_V4" src -j ACCEPT
        iptables -w -A "$IPT_PP_CHAIN" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
        for def in "${pp_defs[@]}"; do
            port="${def%% *}"; proto="${def##* }"
            iptables -w -A "$IPT_PP_CHAIN" -p "$proto" --dport "$port" -m set --match-set "$(pp_setname "$port" "$proto" 4)" src -j ACCEPT
            iptables -w -A "$IPT_PP_CHAIN" -p "$proto" --dport "$port" -j DROP
        done
        iptables -w -C INPUT -j "$IPT_PP_CHAIN" 2>/dev/null || iptables -w -I INPUT 1 -j "$IPT_PP_CHAIN"

        if command -v ip6tables >/dev/null 2>&1; then
            ip6tables -w -N "$IPT_PP_CHAIN" 2>/dev/null || true
            ip6tables -w -F "$IPT_PP_CHAIN"
            ip6tables -w -A "$IPT_PP_CHAIN" -m set --match-set "$IPSET_ALLOW_V6" src -j ACCEPT
            ip6tables -w -A "$IPT_PP_CHAIN" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
            for def in "${pp_defs[@]}"; do
                port="${def%% *}"; proto="${def##* }"
                ip6tables -w -A "$IPT_PP_CHAIN" -p "$proto" --dport "$port" -m set --match-set "$(pp_setname "$port" "$proto" 6)" src -j ACCEPT
                ip6tables -w -A "$IPT_PP_CHAIN" -p "$proto" --dport "$port" -j DROP
            done
            if ip6tables -w -nL INPUT >/dev/null 2>&1; then
                ip6tables -w -C INPUT -j "$IPT_PP_CHAIN" 2>/dev/null || ip6tables -w -I INPUT 1 -j "$IPT_PP_CHAIN"
            fi
        fi
    fi
}

verify_iptables() {
    if [ "$geo_enabled" = 1 ]; then
        iptables -w -C OUTPUT  -j "$IPT_CHAIN" 2>/dev/null || return 1
    fi
    if [ "$geo_enabled" = 1 ] || [ "$rkn_enabled" = 1 ]; then
        iptables -w -C FORWARD -j "$IPT_CHAIN" 2>/dev/null || return 1
    fi
    if [ "$rkn_enabled" = 1 ]; then
        iptables -w -C INPUT   -j "$IPT_RKN_CHAIN" 2>/dev/null || return 1
    fi
    if [ "${#pp_defs[@]}" -gt 0 ]; then
        iptables -w -C INPUT   -j "$IPT_PP_CHAIN" 2>/dev/null || return 1
    fi
    if [ "$geo_enabled" = 1 ]; then
        [ "$(ipset list "$IPSET_V4" 2>/dev/null | awk '/Number of entries/{print $NF}')" -gt 0 ] 2>/dev/null || return 1
    fi
    return 0
}

# =============================================================

backend=$(require_backend)
case "$backend" in
    nft)
        apply_nft
        if ! reason=$(verify_nft); then
            log "apply: ОШИБКА проверки после применения — $reason"
            echo "Ошибка проверки nft: $reason. Смотрите $UPDATE_LOG" >&2
        tg_notify "ошибка проверки nft после применения: $reason"
            exit 1
        fi
        ;;
    iptables)
        apply_iptables
        if ! reason=$(verify_iptables); then
            log "apply: ОШИБКА проверки после применения — правила iptables не на месте"
            echo "Ошибка: правила iptables не прошли проверку. Смотрите $UPDATE_LOG" >&2
        tg_notify "ошибка проверки iptables после применения"
            exit 1
        fi
        ;;
esac

if [ "$GEO_READY" = 1 ]; then
    n4=$geo_n4
    n6=$geo_n6
else
    n4=0
    n6=0
fi
ne4=$(wc -l < "$EXTRA_V4")
ne6=$(wc -l < "$EXTRA_V6")
nm4=$(wc -l < "$BLOCK_V4")
nm6=$(wc -l < "$BLOCK_V6")
rk4=$(wc -l < "$RKN_BLOCK_V4")
rk6=$(wc -l < "$RKN_BLOCK_V6")
nw4=$(wc -l < "$WHITELIST_V4")
nw6=$(wc -l < "$WHITELIST_V6")
log "apply: backend=$backend; geo-out=$([ "$geo_enabled" = 1 ] && echo on || echo off):$nm4/$nm6; rkn-in=$([ "$rkn_enabled" = 1 ] && echo on || echo off):$rk4/$rk6; whitelist: $nw4/$nw6; приватных портов: ${#pp_defs[@]}"
echo "Готово (backend: $backend)."
if [ "$geo_enabled" = 1 ]; then
    echo "  Исходящий трафик в гео-сети (output + forward): IPv4 $nm4 сетей, IPv6 $nm6 (до слияния $n4+$ne4 и $n6+$ne6)"
elif [ "$BLOCK_GEO_OUT" = 0 ]; then
    echo "  Гео-блокировка исходящего трафика: ОТКЛЮЧЕНА (BLOCK_GEO_OUT=0)"
else
    echo "  Гео-блокировка исходящего трафика: список не скачан — активируется после успешного обновления"
fi
if [ "$rkn_enabled" = 1 ]; then
    echo "  Входящий трафик с адресов РКН (input + forward): IPv4 $rk4 сетей, IPv6 $rk6"
else
    echo "  РКН-блокировка входящего трафика: ОТКЛЮЧЕНА (BLOCK_RKN_IN=0)"
fi
if [ "${#pp_defs[@]}" -gt 0 ]; then
    echo "  Приватные порты ($PORTS_DIR):"
    for def in "${pp_defs[@]}"; do
        port="${def%% *}"; proto="${def##* }"
        cnt=$(wc -l < "$LIST_DIR/pp-${port}-${proto}-v4.list")
        echo "    $proto/$port — разрешено $cnt IPv4-сетей"
    done
fi
if [ "$((nw4 + nw6))" -gt 0 ]; then
    echo "  Whitelist: $nw4 IPv4 + $nw6 IPv6 сетей не блокируются."
fi
if [ "$rkn_enabled" = 1 ] && [ "$rk4" -eq 0 ]; then
    echo "  ВНИМАНИЕ: РКН-список пуст — выполните $SCRIPT_DIR/ru-block-update.sh --force и повторите apply."
fi
if [ "${tg_warned:-0}" != 1 ]; then
    rm -rf "$BASE_DIR/.tg-sent" 2>/dev/null || true
fi   # сброс дедупликации Telegram — после успеха сообщать о новых ошибках
exit 0
