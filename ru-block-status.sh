#!/usr/bin/env bash
# =============================================================
# ru-block-status.sh — состояние блокировок:
#   1. geo: исходящий трафик в российские сети (output + forward);
#   2. РКН: входящий трафик со сканеров (input + forward).
#
#   ru-block-status.sh              — общий статус
#   ru-block-status.sh check <IP>   — вердикты для конкретного IP
# =============================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=ru-block-lib.sh
. "$SCRIPT_DIR/ru-block-lib.sh"

cmd="${1:-}"
case "$cmd" in
    check)
        [ -n "${2:-}" ] || { echo "Использование: $0 check <IP-адрес>" >&2; exit 1; }
        ip="$2"
        backend=$(detect_backend)
        geo_blocked=""; geo_allowed=""; rkn_blocked=""; rkn_allowed=""; where=""

        # точное совпадение IP с CIDR/маской по файлам (только IPv4, без битовых операций)
        cidr_match() {
            awk -v IP="$1" '
                BEGIN {
                    n = split(IP, o, ".")
                    if (n != 4) exit 2
                    target = o[1]*16777216 + o[2]*65536 + o[3]*256 + o[4]
                }
                {
                    split($0, p, "/")
                    m = split(p[1], q, ".")
                    if (m != 4) next
                    pl = (p[2] == "" ? 32 : p[2] + 0)
                    size = 2 ^ (32 - pl)
                    net = q[1]*16777216 + q[2]*65536 + q[3]*256 + q[4]
                    if (int(target / size) == int(net / size)) { found = 1; print "    совпадение: " $0; exit }
                }
                END { exit found ? 0 : 1 }
            ' "${@:2}" 2>/dev/null
        }

        # verdict <kind> <fam>: kind = dst (geo-исходящий) или src (РКН-входящий);
        # печатает "blocked" / "whitelist" / пусто, если IP нигде не найден
        check_in_kernel() {
            local kind="$1" fam="$2" rc=""
            local setname allowset ipsetname allowipset
            if [ "$kind" = "dst" ]; then
                if [ "$fam" = 4 ]; then setname="$SET_V4";       allowset="$SET_ALLOW_V4"; ipsetname="$IPSET_V4";       allowipset="$IPSET_ALLOW_V4"
                else                   setname="$SET_V6";       allowset="$SET_ALLOW_V6"; ipsetname="$IPSET_V6";       allowipset="$IPSET_ALLOW_V6"; fi
            else
                if [ "$fam" = 4 ]; then setname="$SET_RKN_V4";   allowset="$SET_ALLOW_V4"; ipsetname="$IPSET_RKN_V4";   allowipset="$IPSET_ALLOW_V4"
                else                   setname="$SET_RKN_V6";   allowset="$SET_ALLOW_V6"; ipsetname="$IPSET_RKN_V6";   allowipset="$IPSET_ALLOW_V6"; fi
            fi
            case "$backend" in
                nft)
                    if nft get element inet "$NFT_TABLE" "$allowset" "{ $ip }" >/dev/null 2>&1; then rc="whitelist"
                    elif nft get element inet "$NFT_TABLE" "$setname" "{ $ip }" >/dev/null 2>&1; then rc="blocked"
                    fi ;;
                iptables)
                    if ipset test "$allowipset" "$ip" >/dev/null 2>&1; then rc="whitelist"
                    elif ipset test "$ipsetname" "$ip" >/dev/null 2>&1; then rc="blocked"
                    fi ;;
            esac
            echo "$rc"
        }

        fam=$([[ "$ip" == *:* ]] && echo 6 || echo 4)

        if [ "$BLOCK_GEO_OUT" = 1 ]; then
            geo_verdict=$(check_in_kernel dst "$fam" || true)
        else
            geo_verdict="off"
        fi
        if [ "$BLOCK_RKN_IN" = 1 ]; then
            rkn_verdict=$(check_in_kernel src "$fam" || true)
        else
            rkn_verdict="off"
        fi

        # резервная проверка по файлам (v4), если firewall-проверка не дала ответа
        if [ "$fam" = 4 ]; then
            if [ -z "$geo_verdict" ] && [ "$BLOCK_GEO_OUT" = 1 ]; then
                if [ -f "$LIST_DIR/block-v4.list" ]; then
                    blockfiles=("$LIST_DIR/block-v4.list")
                else
                    blockfiles=()
                    for f in "$LIST_DIR"/geo-src*-v4.list; do
                        if [ -s "$f" ]; then blockfiles+=("$f"); fi
                    done
                fi
                wl_verdict=$(cidr_match "$ip" "$LIST_DIR/whitelist-v4.list" || true)
                if [ -n "$wl_verdict" ]; then geo_verdict="whitelist"; rkn_verdict="whitelist"; where=" (по файлам)"
                elif cidr_match "$ip" "${blockfiles[@]}"; then geo_verdict="blocked"; where=" (по файлам)"
                fi
            fi
            if [ -z "$rkn_verdict" ] && [ "$BLOCK_RKN_IN" = 1 ] && cidr_match "$ip" "$LIST_DIR/rkn-block-v4.list" 2>/dev/null; then
                rkn_verdict="blocked"; where=" (по файлам)"
            fi
        fi

        verdict_line() {
            local label="$1" v="$2"
            case "$v" in
                blocked)   echo "  $label: БЛОКИРУЕТСЯ$where" ;;
                whitelist) echo "  $label: НЕ блокируется — в whitelist$where (трафик разрешён)" ;;
                off)       echo "  $label: отключено настройкой" ;;
                *)         echo "  $label: нет в списках" ;;
            esac
        }
        verdict_line "исходящий в гео-сети (RU)" "$geo_verdict"
        verdict_line "входящий со сканеров (РКН)" "$rkn_verdict"

        if [ "$geo_verdict" = "blocked" ] || [ "$rkn_verdict" = "blocked" ]; then
            exit 0
        fi
        if [ -n "$geo_verdict" ] || [ -n "$rkn_verdict" ]; then
            exit 0
        fi
        echo "  Ручные списки: geo — $EXTRA_LIST, РКН — $RKN_LIST (после правки: ru-block-apply.sh)"
        exit 1
        ;;
    proxytest)
        if [ -z "${PROXY_URL:-}" ]; then
            echo "Прокси не настроен (PROXY_URL в ru-block.local.conf) — проверять нечего."
            exit 0
        fi
        echo "Проверка доступности через прокси $(mask_proxy_creds "$PROXY_URL"):"
        probe() {
            local label="$1" url="$2" code
            local -a cargs=(-sS -o /dev/null -w '%{http_code}' --max-time 20 --proxy "$PROXY_URL")
            if [ -n "${PROXY_USER:-}" ]; then cargs+=(--proxy-user "$PROXY_USER:$PROXY_PASS"); fi
            if code=$(curl "${cargs[@]}" "$url" 2>/dev/null); then
                [[ "$code" =~ ^[0-9]{3}$ ]] || code="? (${code:0:30})"
                printf '  %-38s HTTP %s
' "$label" "$code"
            else
                printf '  %-38s НЕДОСТУПНО
' "$label"
            fi
        }
        probe "api.telegram.org" "https://api.telegram.org/"
        probe "raw.githubusercontent.com (geo 1)" "${GEO_SOURCE_URLS[0]}"
        probe "raw.githubusercontent.com (geo 2)" "${GEO_SOURCE_URLS[1]}"
        probe "raw.githubusercontent.com (rkn 1)" "${RKN_SOURCE_URLS[0]}"
        probe "raw.githubusercontent.com (rkn 2)" "${RKN_SOURCE_URLS[1]}"
        probe "cdn.jsdelivr.net (зеркало)" "https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/text/ru.txt"
        probe "fastly.jsdelivr.net (зеркало)" "https://fastly.jsdelivr.net/gh/Loyalsoldier/geoip@release/text/ru.txt"
        local -a aargs=(-sS -o /dev/null -w '%{http_code}' --max-time 20 --proxy "$PROXY_URL" --proxy-anyauth)
        if [ -n "${PROXY_USER:-}" ]; then aargs+=(--proxy-user "$PROXY_USER:$PROXY_PASS"); fi
        if acode=$(curl "${aargs[@]}" "${GEO_SOURCE_URLS[0]}" 2>/dev/null); then
            [[ "$acode" =~ ^[0-9]{3}$ ]] || acode="? (${acode:0:30})"
            printf '  %-38s HTTP %s
' "raw (anyauth-режим)" "$acode"
        else
            printf '  %-38s НЕДОСТУПНО
' "raw (anyauth-режим)"
        fi
        echo
        echo "Если обычные запросы НЕДОСТУПНЫ, а строка anyauth даёт HTTP 200 —"
        echo "  установите PROXY_ANYAUTH=1 в ru-block.local.conf."
        echo "HTTP 200 — доступен. НЕДОСТУПНО — прокси обрывает CONNECT:"
        echo "  добавьте хост в ACL прокси (или полагайтесь на доступные зеркала)."
        exit 0
        ;;
    "") : ;;
    *)  echo "Использование: $0 [check <IP>|proxytest]" >&2; exit 1 ;;
esac

backend=$(detect_backend)

echo "=== Блокировки: geo — исходящий трафик (output+forward), РКН — входящий (input+forward) ==="
echo "Бэкенд firewall: $backend"
echo "geo-исходящий:   $([ "${BLOCK_GEO_OUT:-1}" = 1 ] && echo включена || echo ОТКЛЮЧЕНА \(BLOCK_GEO_OUT=0\))"
echo "РКН-входящий:    $([ "${BLOCK_RKN_IN:-1}" = 1 ] && echo включена || echo ОТКЛЮЧЕНА \(BLOCK_RKN_IN=0\))"

if [ -f "$STATE_FILE" ]; then
    age=$(list_age_sec)
    echo "Списки скачаны:  $(date -d "@$(stat -c %Y "$STATE_FILE")" '+%Y-%m-%d %H:%M:%S') ($(( age / 3600 )) ч назад)"
else
    echo "Списки скачаны:  ещё ни разу (update не выполнялся)"
fi

geo_total4=0
geo_total6=0
for f in "$LIST_DIR"/geo-src*-v4.list; do
    if [ -s "$f" ]; then geo_total4=$((geo_total4 + $(wc -l < "$f"))); fi
done
for f in "$LIST_DIR"/geo-src*-v6.list; do
    if [ -s "$f" ]; then geo_total6=$((geo_total6 + $(wc -l < "$f"))); fi
done
if [ "$geo_total4" -gt 0 ]; then
    echo "Geo-список:      IPv4 $geo_total4 сетей, IPv6 $geo_total6 сетей (${#GEO_SOURCE_URLS[@]} источника)"
fi
if [ -f "$LIST_DIR/rkn-block-v4.list" ]; then
    echo "РКН-список:      IPv4 $(wc -l < "$LIST_DIR/rkn-block-v4.list") сетей, IPv6 $(wc -l < "$LIST_DIR/rkn-block-v6.list" 2>/dev/null || echo 0) сетей"
fi
[ -f "$RKN_LIST" ] && echo "Ручной РКН:      $RKN_LIST ($(grep -c . "$RKN_LIST" 2>/dev/null || echo 0) значащих строк)"
[ -f "$WHITELIST" ] && echo "Whitelist:       $WHITELIST ($(grep -c . "$WHITELIST" 2>/dev/null || echo 0) значащих строк)"
[ -f "$EXTRA_LIST" ] && echo "Extralist (geo): $EXTRA_LIST ($(grep -c . "$EXTRA_LIST" 2>/dev/null || echo 0) значащих строк)"
if [ -d "$PORTS_DIR" ]; then
    shopt -s nullglob
    ppfiles=("$PORTS_DIR"/*.tcp.allow "$PORTS_DIR"/*.udp.allow)
    shopt -u nullglob
    if [ "${#ppfiles[@]}" -gt 0 ]; then
        echo "Приватные порты:"
        for f in "${ppfiles[@]}"; do
            base="${f##*/}"; port="${base%%.*}"; rest="${base#*.}"; proto="${rest%%.*}"
            echo "  $proto/$port — разрешено: $(grep -cvE '^[[:space:]]*(#|$)' "$f" 2>/dev/null || true) адресов ($base)"
        done
    fi
fi

echo
case "$backend" in
    nft)
        if nft list table inet "$NFT_TABLE" >/dev/null 2>&1; then
            for chain in output forward input private_in; do
                if nft list chain inet "$NFT_TABLE" "$chain" >/dev/null 2>&1; then
                    echo "--- Цепочка '$chain' таблицы '$NFT_TABLE': ---"
                    nft list chain inet "$NFT_TABLE" "$chain" || true
                fi
            done
            echo
            echo "Элементов в наборах:"
            sets_loop=("$SET_V4" "$SET_V6" "$SET_RKN_V4" "$SET_RKN_V6" "$SET_ALLOW_V4" "$SET_ALLOW_V6")
            if [ -d "$PORTS_DIR" ]; then
                shopt -s nullglob
                for f in "$PORTS_DIR"/*.tcp.allow "$PORTS_DIR"/*.udp.allow; do
                    base="${f##*/}"; port="${base%%.*}"; rest="${base#*.}"; proto="${rest%%.*}"
                    case "$port" in ''|*[!0-9]*) continue ;; esac
                    sets_loop+=("pp_${port}_${proto}_v4" "pp_${port}_${proto}_v6")
                done
                shopt -u nullglob
            fi
            for s in "${sets_loop[@]}"; do
                echo "  $s: $(nft list set inet "$NFT_TABLE" "$s" 2>/dev/null | grep -cE '[0-9]+\.[0-9]+\.[0-9]+\.|[0-9a-fA-F]*:[0-9a-fA-F]*:' || true)"
            done
        else
            echo "Таблица nftables '$NFT_TABLE': НЕ УСТАНОВЛЕНА (блокировки не активны)"
        fi
        ;;
    iptables)
        if iptables -w -nL "$IPT_CHAIN" >/dev/null 2>&1 && iptables -w -C OUTPUT -j "$IPT_CHAIN" 2>/dev/null; then
            for c in "$IPT_CHAIN" "$IPT_RKN_CHAIN"; do
                echo "--- Цепочка iptables '$c': ---"
                iptables -w -nL "$c" -v --line-numbers
            done
            echo
            for s in "$IPSET_V4" "$IPSET_V6" "$IPSET_RKN_V4" "$IPSET_RKN_V6" "$IPSET_ALLOW_V4" "$IPSET_ALLOW_V6"; do
                echo "  $s: $(ipset list "$s" 2>/dev/null | awk '/Number of entries/{print $NF}') записей"
            done
        else
            echo "Цепочка iptables '$IPT_CHAIN': НЕ ПОДКЛЮЧЕНА (блокировки не активны)"
        fi
        ;;
    *)
        echo "Утилиты firewall не найдены."
        exit 1
        ;;
esac

echo
echo "Проверить конкретный IP: $0 check <IP>"
echo "Журнал: $UPDATE_LOG (последние 10 строк)"
tail -n 10 "$UPDATE_LOG" 2>/dev/null || echo "  (журнал пуст)"
