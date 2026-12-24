#!/usr/bin/env bash
# =============================================================
# auth-monitor.sh — мониторинг SSH-входов: успешные и неудачные
# авторизации, уведомления в Telegram.
#
# Источник — стандартные журналы wtmp/btmp (утилиты last/lastb):
# НЕ зависит от версии OpenSSH, настроек journal/auth.log.
#   успешные входы  -> /var/log/wtmp (last, сессии pts/*)
#   неудачные       -> /var/log/btmp (lastb)
#
# Состояние — время прошлого запуска; каждый запуск обрабатывает
# события С последнего запуска. Нет событий — тишина.
# Первый запуск (нет состояния) — подтверждение в Telegram с
# последним успешным входом.
# Крон каждые 10 минут (ставит install.sh). Firewall не меняет.
# =============================================================
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=ru-block-lib.sh
. "$SCRIPT_DIR/ru-block-lib.sh"

need_root
mkdir -p "$LOG_DIR" "$BASE_DIR"
rotate_log

STATE="$BASE_DIR/auth-monitor.state"
NL=$'\n'
MAX_SUCCESS_LINES=15
MAX_FAIL_GROUPS=8

LAST_RUN=''
if [ -f "$STATE" ]; then
    # shellcheck disable=SC1090
    . "$STATE" 2>/dev/null || true
fi
FIRST_RUN=0
[ -n "$LAST_RUN" ] || FIRST_RUN=1

now=$(date +%s)
now_hm=$(date '+%H:%M:%S')

# ---------- первый запуск: подтверждение ----------
if [ "$FIRST_RUN" = 1 ]; then
    lastlogin=$(last -w -F -n 10 2>/dev/null | awk '$2 ~ /^pts\// { print $1 " с " $3 " (" $5 " " $6 " " $7 ")"; exit }')
    if [ -n "$lastlogin" ]; then
        echo "первый запуск: мониторинг включён. Последний успешный вход: $lastlogin"
        tg_notify "мониторинг SSH-входов включён. Последний успешный вход: $lastlogin"
    else
        echo "первый запуск: мониторинг включён (последних входов не найдено)"
        tg_notify "мониторинг SSH-входов включён (успешных входов пока не зафиксировано)"
    fi
    printf 'LAST_RUN=%s\n' "$now" > "$STATE.new" && mv -f "$STATE.new" "$STATE"
    exit 0
fi

# ---------- события с прошлого запуска ----------
mins=$(( (now - LAST_RUN + 59) / 60 ))
period="за ${mins} мин (до $now_hm)"
since_compact=$(date -d "@$(( LAST_RUN + 1 ))" '+%Y%m%d%H%M%S' 2>/dev/null)

suc_list=$(last -w -F -n 300 -s "$since_compact" 2>/dev/null | awk '$2 ~ /^pts\// { print $7" "$1" <- "$3 }')
n_suc=$(printf '%s\n' "$suc_list" | grep -c .)

fail_raw=$(lastb -w -F -n 300 -s "$since_compact" 2>/dev/null | awk '
    {
        t = 0
        for (i = 2; i <= NF; i++) if ($i ~ /^ssh:/) { t = i; break }
        if (t == 0) next
        user = $1; for (j = 2; j < t; j++) user = user " " $j
        print $(t + 5) " " user " <- " $(t + 1)
    }')
n_fail=$(printf '%s\n' "$fail_raw" | grep -c .)

# ---------- состояние (события обработаны — не дублируются) ----------
printf 'LAST_RUN=%s\n' "$now" > "$STATE.new" && mv -f "$STATE.new" "$STATE"

# ---------- дайджест ----------
if [ "$n_suc" -eq 0 ] && [ "$n_fail" -eq 0 ]; then
    exit 0
fi

msg="SSH-входы $period:✅ успешных: $n_suc ❌ неудачных: $n_fail"
if [ "$n_suc" -gt 0 ]; then
    msg="$msg${NL}Успешные входы:"
    n=0
    while IFS= read -r l; do
        if [ "$n" -lt "$MAX_SUCCESS_LINES" ]; then msg="$msg${NL}  $l"; fi
        n=$((n + 1))
    done <<< "$suc_list"
    if [ "$n_suc" -gt "$MAX_SUCCESS_LINES" ]; then
        msg="$msg${NL}  ... и ещё $((n_suc - MAX_SUCCESS_LINES))"
    fi
fi
if [ "$n_fail" -gt 0 ]; then
    msg="$msg${NL}Неудачные попытки:"
    n=0
    while IFS= read -r l; do
        if [ "$n" -lt "$MAX_FAIL_GROUPS" ]; then msg="$msg${NL}  $l"; fi
        n=$((n + 1))
    done <<< "$(printf '%s\n' "$fail_raw" | awk '{ sub(/^[^ ]+ /, ""); cnt[$0]++ } END { for (k in cnt) printf "%5d  %s\n", cnt[k], k }' | sort -rn)"
fi

log "auth-monitor: события — успешных: $n_suc, неудачных: $n_fail"
tg_notify "$msg" nodupe
echo "$msg"

exit 0
