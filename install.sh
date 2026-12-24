#!/usr/bin/env bash
# =============================================================
# install.sh — установка блокировки исходящих соединений в
# российские сети (источник: Ground-Zerro/Geo-Aggregator).
#
# Делает:
#   1. копирует скрипты в $BASE_DIR (/root/axill/tools), если они
#      лежат в другом месте;
#   2. проверяет/ставит зависимости (nftables, либо iptables+ipset,
#      и curl);
#   3. сразу скачивает список и применяет блокировку;
#   4. добавляет задания в crontab root:
#        @reboot    — применить блокировку после перезагрузки
#        ежедневно  — обновить список (не чаще раза в сутки)
# =============================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# библиотека сама подключает ru-block.conf
# shellcheck source=ru-block-lib.sh
if [ -f "$SCRIPT_DIR/ru-block-lib.sh" ]; then
    . "$SCRIPT_DIR/ru-block-lib.sh"
else
    echo "Файл ru-block-lib.sh не найден рядом с install.sh" >&2
    exit 1
fi
need_root

# --- 1. размещение скриптов в $BASE_DIR ---
if [ "$SCRIPT_DIR" != "$BASE_DIR" ]; then
    mkdir -p "$BASE_DIR"
    cp -f "$SCRIPT_DIR"/ru-block.conf \
          "$SCRIPT_DIR"/ru-block-lib.sh \
          "$SCRIPT_DIR"/ru-block-update.sh \
          "$SCRIPT_DIR"/ru-block-apply.sh \
          "$SCRIPT_DIR"/ru-block-status.sh \
          "$SCRIPT_DIR"/ru-block-disable.sh \
          "$SCRIPT_DIR"/auth-monitor.sh \
          "$SCRIPT_DIR"/tg-test.sh "$BASE_DIR/"
    echo "Скрипты скопированы в $BASE_DIR"
fi

chmod 700 "$BASE_DIR"
mkdir -p "$LIST_DIR" "$LOG_DIR" "$PORTS_DIR"
# состояние старого мониторинга несовместимо с новым — сброс
rm -f "$BASE_DIR/auth-monitor.state" "$BASE_DIR/.tg-sent" 2>/dev/null || true
# скрипты должны быть исполняемыми после установки (tar/scp с Windows
# не сохраняют право выполнения)
for f in "$BASE_DIR"/*.sh; do
    chmod 700 "$f"
done
for f in "$BASE_DIR"/*.sh; do
    if [ ! -x "$f" ]; then
        echo "ВНИМАНИЕ: не удалось установить право выполнения: $f" >&2
    fi
done
# в local-конфиге может быть пароль прокси — закрываем от чтения другими
if [ -f "$BASE_DIR/ru-block.local.conf" ]; then
    chmod 600 "$BASE_DIR/ru-block.local.conf"
fi

# --- 2. зависимости ---
pkg_install() {
    echo "Устанавливаю пакеты: $*"
    if command -v apt-get >/dev/null 2>&1; then
        DEBIAN_FRONTEND=noninteractive apt-get install -y "$@"
    elif command -v dnf >/dev/null 2>&1; then
        dnf install -y "$@"
    elif command -v yum >/dev/null 2>&1; then
        yum install -y "$@"
    elif command -v zypper >/dev/null 2>&1; then
        zypper --non-interactive install "$@"
    elif command -v apk >/dev/null 2>&1; then
        apk add "$@"
    elif command -v pacman >/dev/null 2>&1; then
        pacman -Sy --noconfirm "$@"
    else
        echo "Не удалось определить пакетный менеджер — установите вручную: $*" >&2
        return 1
    fi
}

# nftables (предпочтительно) либо iptables+ipset
if ! command -v nft >/dev/null 2>&1 && { ! command -v iptables >/dev/null 2>&1 || ! command -v ipset >/dev/null 2>&1; }; then
    echo "Не найдены утилиты firewall, устанавливаю nftables..."
    pkg_install nftables
fi
if ! command -v curl >/dev/null 2>&1 && ! command -v wget >/dev/null 2>&1; then
    echo "Не найден curl/wget, устанавливаю curl..."
    pkg_install curl
fi

if [ "$(require_backend 2>/dev/null || echo none)" = "none" ]; then
    echo "Ошибка: нет ни nft, ни iptables+ipset. Установите пакет nftables и повторите." >&2
    exit 1
fi

# --- 3. первое скачивание списка и применение правил ---
echo "Скачиваю список российских сетей и применяю блокировку..."
"$BASE_DIR/ru-block-update.sh" --force

# --- 4. crontab ---
if ! command -v crontab >/dev/null 2>&1; then
    echo "ВНИМАНИЕ: crontab не найден — автоматическое обновление не установлено." >&2
    echo "Правила уже применены вручную; после перезагрузки запустите $BASE_DIR/ru-block-update.sh" >&2
else
    tmp=$(mktemp)
    # убираем прежний блок (идемпотентность), гарантируем завершающий перевод строки
    crontab -l 2>/dev/null | sed '/# >>> ru-geo-block >>>/,/# <<< ru-geo-block <<</d' > "$tmp" || true
    if [ -s "$tmp" ] && [ -n "$(tail -c 1 "$tmp")" ]; then
        echo >> "$tmp"
    fi
    cat >> "$tmp" <<EOF
# >>> ru-geo-block >>>
# Применить блокировку после перезагрузки (список докачается, если старше суток)
@reboot $BASE_DIR/ru-block-update.sh >> $CRON_LOG 2>&1
# Ежедневное обновление списка
$CRON_DAILY $BASE_DIR/ru-block-update.sh >> $CRON_LOG 2>&1
# Мониторинг SSH-авторизаций -> Telegram (каждые 10 минут)
$AUTH_MONITOR_CRON $BASE_DIR/auth-monitor.sh >> $CRON_LOG 2>&1
# <<< ru-geo-block <<<
EOF
    crontab "$tmp"
    rm -f "$tmp"
    echo "Задания crontab установлены:"
    crontab -l | sed -n '/# >>> ru-geo-block >>>/,/# <<< ru-geo-block <<</p'
fi

echo
echo "=== Установка завершена ==="
"$BASE_DIR/ru-block-status.sh"
