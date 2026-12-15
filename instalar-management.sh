#!/bin/bash

set -Eeuo pipefail
umask 077

VERSION="1.1.0"
BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TOOLS_DIR="$BASE_DIR/tools"
BIN_DIR="/usr/local/sbin"
SYSTEMD_DIR="/etc/systemd/system"
BACKUP_DIR="/var/backups/auditoria-management/$(date +%Y%m%d-%H%M%S)-$$"

GREEN='\033[0;32m'
RED='\033[0;31m'
CYAN='\033[0;36m'
YELLOW='\033[1;33m'
NC='\033[0m'

ok() {
    printf "${GREEN}[OK]${NC} %s\n" "$*"
}

info() {
    printf "${CYAN}[INFO]${NC} %s\n" "$*"
}

warn() {
    printf "${YELLOW}[WARN]${NC} %s\n" "$*"
}

fail() {
    printf "${RED}[FAIL]${NC} %s\n" "$*" >&2
    exit 1
}

trap 'echo "[FAIL] Instalacao interrompida na linha $LINENO. Backup: $BACKUP_DIR" >&2' ERR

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

echo
echo "=================================================="
echo "       AUDITORIA LINUX - MANAGEMENT"
echo "                 v$VERSION"
echo "=================================================="
echo

# Validacao dos argumentos

MODE="${1:---install}"

case "$MODE" in
    --install|--check)
        ;;
    --help|-h)
        echo "Uso:"
        echo "  bash instalar-management.sh --check"
        echo "  sudo bash instalar-management.sh --install"
        exit 0
        ;;
    *)
        fail "Argumento invalido: $MODE"
        ;;
esac

# Pre-requisitos

info "Validando pre-requisitos"

[ "$(uname -s)" = "Linux" ] || fail "Linux necessario"

if [ "$MODE" = "--install" ]; then
    [ "$EUID" -eq 0 ] || fail "Execute como root"
fi

for cmd in bash python3 systemctl systemd-analyze \
           install curl pgrep ss auditctl sudo \
           journalctl df du awk grep; do
    command -v "$cmd" >/dev/null 2>&1 \
        || fail "Comando ausente: $cmd"
done

[ -d /run/systemd/system ] \
    || fail "Systemd nao identificado"

[ -f /opt/auditoria-central/auditoria_central.py ] \
    || fail "Central nao instalada"

[ -f /opt/auditoria-agente/auditoria_agente.py ] \
    || fail "Agente nao instalado"

[ -f /etc/auditoria-central/central.conf ] \
    || fail "Configuracao da central ausente"

[ -f /etc/auditoria-agente/agente.conf ] \
    || fail "Configuracao do agente ausente"

ok "Pre-requisitos atendidos"

# Validacao dos arquivos

info "Validando ferramentas"

for tool in "${TOOLS[@]}"; do
    [ -f "$TOOLS_DIR/$tool" ] \
        || fail "Arquivo ausente: $tool"

    case "$tool" in
        auditoria-backup|auditoria-integridade)
            python3 - "$TOOLS_DIR/$tool" <<'PY'
import sys
from pathlib import Path

p = Path(sys.argv[1])
compile(p.read_text(), str(p), "exec")
PY
            ;;
        *)
            bash -n "$TOOLS_DIR/$tool"
            ;;
    esac

    ok "Sintaxe: $tool"
done

for unit in "${UNITS[@]}"; do
    [ -f "$TOOLS_DIR/systemd/$unit" ] \
        || fail "Unit ausente: $unit"
done

ok "Arquivos systemd encontrados"

if [ "$MODE" = "--check" ]; then
    ok "Validacao previa concluida"
    echo "STATUS: PRECHECK SUCCESS"
    exit 0
fi

# Backup preventivo

info "Criando backup das ferramentas existentes"

install -d -m 700 \
    "$BACKUP_DIR/bin" \
    "$BACKUP_DIR/systemd"

for tool in "${TOOLS[@]}"; do
    if [ -f "$BIN_DIR/$tool" ]; then
        cp -a "$BIN_DIR/$tool" "$BACKUP_DIR/bin/"
    fi
done

for unit in "${UNITS[@]}"; do
    if [ -f "$SYSTEMD_DIR/$unit" ]; then
        cp -a "$SYSTEMD_DIR/$unit" "$BACKUP_DIR/systemd/"
    fi
done

ok "Backup: $BACKUP_DIR"

# Instalacao dos comandos

info "Instalando ferramentas administrativas"

install -d -m 755 "$BIN_DIR"

for tool in "${TOOLS[@]}"; do
    install -o root -g root -m 750 \
        "$TOOLS_DIR/$tool" "$BIN_DIR/$tool"

    ok "Instalado: $tool"
done

# Diretorio de backup SQLite

install -d -o root -g root -m 700 \
    /var/backups/auditoria-linux

# Validacao e instalacao systemd

info "Validando units systemd"

systemd-analyze verify \
    "$TOOLS_DIR/systemd/"*.service \
    "$TOOLS_DIR/systemd/"*.timer

info "Instalando units systemd"

for unit in "${UNITS[@]}"; do
    install -o root -g root -m 644 \
        "$TOOLS_DIR/systemd/$unit" \
        "$SYSTEMD_DIR/$unit"

    ok "Instalado: $unit"
done

systemctl daemon-reload

# Ativacao dos timers

info "Ativando automacoes"

systemctl enable --now auditoria-backup.timer
systemctl enable --now auditoria-healthcheck.timer

ok "Timers habilitados"

# Validacao final

info "Executando healthcheck"

if "$BIN_DIR/auditoria-healthcheck"; then
    ok "Healthcheck aprovado"
else
    fail "Healthcheck apresentou falhas"
fi

echo
echo "=================================================="
echo "          INSTALACAO CONCLUIDA"
echo "=================================================="
echo
echo "Versao Management: $VERSION"
echo "Backup: $BACKUP_DIR"
echo
echo "Comandos disponiveis:"
echo "  auditoria help"
echo "  auditoria status"
echo "  auditoria health"
echo "  auditoria storage"
echo "  auditoria integridade"
echo "  auditoria backup"
echo "  auditoria timers"
echo
echo "STATUS: INSTALL SUCCESS"
