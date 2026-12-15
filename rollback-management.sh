#!/bin/bash

set -Eeuo pipefail
umask 077

BACKUP_ROOT="/var/backups/auditoria-management"
BIN_DIR="/usr/local/sbin"
SYSTEMD_DIR="/etc/systemd/system"

TOOLS=(
    auditoria
    auditoria-status
    auditoria-healthcheck
    auditoria-backup
    auditoria-storage
    auditoria-integridade
)

UNITS=(
    auditoria-backup.service
    auditoria-backup.timer
    auditoria-healthcheck.service
    auditoria-healthcheck.timer
)

TIMERS=(
    auditoria-backup.timer
    auditoria-healthcheck.timer
)

fail() {
    echo "[FAIL] $*" >&2
    exit 1
}

[ "$EUID" -eq 0 ] || fail "Execute como root"

MODE="${1:---list}"

case "$MODE" in
    --list)
        echo "========== BACKUPS DISPONIVEIS =========="
        find "$BACKUP_ROOT" -mindepth 1 -maxdepth 1 \
            -type d -printf '%f\n' | sort -r
        exit 0
        ;;
    --check|--restore)
        ;;
    *)
        echo "Uso:"
        echo "  $0 --list"
        echo "  $0 --check ID-BACKUP"
        echo "  $0 --restore ID-BACKUP"
        exit 1
        ;;
esac

ID="${2:-}"

[[ "$ID" =~ ^[0-9]{8}-[0-9]{6}-[0-9]+$ ]] \
    || fail "ID de backup invalido"

SOURCE="$BACKUP_ROOT/$ID"

[ -d "$SOURCE" ] || fail "Backup inexistente"

echo "========== AUDITORIA MANAGEMENT ROLLBACK =========="
echo "Backup selecionado: $SOURCE"

for tool in "${TOOLS[@]}"; do
    FILE="$SOURCE/bin/$tool"

    [ -f "$FILE" ] && [ ! -L "$FILE" ] \
        || fail "Backup incompleto: $tool"

    case "$tool" in
        auditoria-backup|auditoria-integridade)
            python3 - "$FILE" <<'PY'
import sys
from pathlib import Path
p = Path(sys.argv[1])
compile(p.read_text(), str(p), "exec")
PY
            ;;
        *)
            bash -n "$FILE"
            ;;
    esac

    echo "[OK] $tool"
done

for unit in "${UNITS[@]}"; do
    [ -f "$SOURCE/systemd/$unit" ] \
        && [ ! -L "$SOURCE/systemd/$unit" ] \
        || fail "Unit ausente ou invalida: $unit"

    echo "[OK] $unit"
done

systemd-analyze verify "$SOURCE/systemd/"*.service \
    "$SOURCE/systemd/"*.timer

if [ "$MODE" = "--check" ]; then
    echo "STATUS: ROLLBACK PRECHECK SUCCESS"
    exit 0
fi

read -r -p "Confirma restauracao do Management? [s/N]: " CONFIRM

[[ "$CONFIRM" =~ ^[sS]$ ]] || {
    echo "Operacao cancelada."
    exit 0
}

SAFETY="$BACKUP_ROOT/$(date +%Y%m%d-%H%M%S)-$$"

install -d -m 700 "$SAFETY/bin" "$SAFETY/systemd"

for tool in "${TOOLS[@]}"; do
    cp -a "$BIN_DIR/$tool" "$SAFETY/bin/"
done

for unit in "${UNITS[@]}"; do
    cp -a "$SYSTEMD_DIR/$unit" "$SAFETY/systemd/"
done

echo "[OK] Backup preventivo: $SAFETY"

trap 'echo "[FAIL] Rollback interrompido. Backup preventivo: $SAFETY" >&2' ERR

ACTIVE_TIMERS=()

for timer in "${TIMERS[@]}"; do
    if systemctl is-active --quiet "$timer"; then
        ACTIVE_TIMERS+=("$timer")
    fi
done

systemctl stop "${TIMERS[@]}"

for service in auditoria-backup.service auditoria-healthcheck.service; do
    while systemctl is-active --quiet "$service"; do
        echo "Aguardando $service finalizar..."
        sleep 2
    done
done

for tool in "${TOOLS[@]}"; do
    install -o root -g root -m 750 \
        "$SOURCE/bin/$tool" "$BIN_DIR/$tool"

    echo "[OK] Restaurado: $tool"
done

for unit in "${UNITS[@]}"; do
    install -o root -g root -m 644 \
        "$SOURCE/systemd/$unit" "$SYSTEMD_DIR/$unit"

    echo "[OK] Restaurado: $unit"
done

systemctl daemon-reload

for timer in "${ACTIVE_TIMERS[@]}"; do
    systemctl start "$timer"
done

"$BIN_DIR/auditoria-healthcheck"
"$BIN_DIR/auditoria-integridade"

echo
echo "STATUS: ROLLBACK SUCCESS"
echo "Backup preventivo: $SAFETY"
