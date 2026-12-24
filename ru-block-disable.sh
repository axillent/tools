#!/usr/bin/env bash
# =============================================================
# ru-block-disable.sh — полное отключение блокировки:
#   1. удаляет задания crontab (иначе они вернут правила при
#      следующем запуске),
#   2. удаляет правила firewall (nft-таблицу или chain+ipset).
# Скачанные списки сохраняются в $LIST_DIR и используются снова,
# если позже запустить install.sh или ru-block-apply.sh.
# =============================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=ru-block-lib.sh
. "$SCRIPT_DIR/ru-block-lib.sh"

need_root
mkdir -p "$LOG_DIR"

# --- 1. crontab ---
if command -v crontab >/dev/null 2>&1; then
    if crontab -l 2>/dev/null | grep -q "ru-geo-block"; then
        tmp=$(mktemp)
        crontab -l 2>/dev/null | sed '/# >>> ru-geo-block >>>/,/# <<< ru-geo-block <<</d' > "$tmp"
        crontab "$tmp"
        rm -f "$tmp"
        echo "Задания crontab удалены."
    else
        echo "Заданий crontab не найдено."
    fi
else
    echo "crontab не найден — пропускаю."
fi

# --- 2. firewall ---
backend=$(detect_backend)
case "$backend" in
    nft)
        if nft list table inet "$NFT_TABLE" >/dev/null 2>&1; then
            nft delete table inet "$NFT_TABLE"
            echo "Таблица nftables '$NFT_TABLE' удалена."
        else
            echo "Таблица nftables '$NFT_TABLE' отсутствовала."
        fi
        ;;
    iptables)
        removed=0
        while iptables -w -D OUTPUT -j "$IPT_CHAIN" 2>/dev/null; do removed=1; done
        while iptables -w -D FORWARD -j "$IPT_CHAIN" 2>/dev/null; do removed=1; done
        iptables -w -F "$IPT_CHAIN" 2>/dev/null || true
        iptables -w -X "$IPT_CHAIN" 2>/dev/null || true
        while iptables -w -D INPUT -j "$IPT_RKN_CHAIN" 2>/dev/null; do removed=1; done
        iptables -w -F "$IPT_RKN_CHAIN" 2>/dev/null || true
        iptables -w -X "$IPT_RKN_CHAIN" 2>/dev/null || true
        # приватные порты (файлы ports/<порт>.<протокол>.allow)
        if [ -d "$PORTS_DIR" ]; then
            shopt -s nullglob
            for f in "$PORTS_DIR"/*.tcp.allow "$PORTS_DIR"/*.udp.allow; do
                base="${f##*/}"; port="${base%%.*}"; rest="${base#*.}"; proto="${rest%%.*}"
                case "$port" in ''|*[!0-9]*) continue ;; esac
                while iptables -w -D INPUT -j "$IPT_PP_CHAIN" 2>/dev/null; do removed=1; done
                iptables -w -F "$IPT_PP_CHAIN" 2>/dev/null || true
                iptables -w -X "$IPT_PP_CHAIN" 2>/dev/null || true
                ipset destroy "pp_${port}_${proto}_v4" 2>/dev/null || true
                ipset destroy "pp_${port}_${proto}_v6" 2>/dev/null || true
            done
            shopt -u nullglob
        fi
        if command -v ip6tables >/dev/null 2>&1; then
            while ip6tables -w -D OUTPUT -j "$IPT_CHAIN" 2>/dev/null; do removed=1; done
            while ip6tables -w -D FORWARD -j "$IPT_CHAIN" 2>/dev/null; do removed=1; done
            while ip6tables -w -D INPUT -j "$IPT_RKN_CHAIN" 2>/dev/null; do removed=1; done
            ip6tables -w -F "$IPT_CHAIN" 2>/dev/null || true
            ip6tables -w -X "$IPT_CHAIN" 2>/dev/null || true
            ip6tables -w -F "$IPT_RKN_CHAIN" 2>/dev/null || true
            ip6tables -w -X "$IPT_RKN_CHAIN" 2>/dev/null || true
        fi
        ipset destroy "$IPSET_V4" 2>/dev/null || true
        ipset destroy "$IPSET_V6" 2>/dev/null || true
        ipset destroy "$IPSET_RKN_V4" 2>/dev/null || true
        ipset destroy "$IPSET_RKN_V6" 2>/dev/null || true
        ipset destroy "$IPSET_ALLOW_V4" 2>/dev/null || true
        ipset destroy "$IPSET_ALLOW_V6" 2>/dev/null || true
        [ "$removed" -eq 1 ] && echo "Правила iptables/ipset удалены." || echo "Правил iptables не было."
        ;;
    *)
        echo "Утилиты firewall не найдены — удалять нечего."
        ;;
esac

log "disable: блокировка отключена (правила и crontab удалены)"
rm -rf "$BASE_DIR/.tg-sent" 2>/dev/null || true   # сброс дедупликации Telegram
echo "Готово. Списки сохранены в $LIST_DIR — повторное включение: $SCRIPT_DIR/install.sh"
