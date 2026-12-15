#!/bin/bash

set -uo pipefail

VERSION="1.1.0"
BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

GREEN='\033[0;32m'
CYAN='\033[0;36m'
RED='\033[0;31m'
NC='\033[0m'

if [ "$EUID" -ne 0 ]; then
    echo "Execute como root."
    exit 1
fi

pause() {
    echo
    read -r -p "Pressione ENTER para continuar..."
}

run() {
    echo

    if "$@"; then
        echo -e "${GREEN}[OK] Operacao concluida${NC}"
    else
        echo -e "${RED}[FAIL] Verifique a saida acima${NC}"
    fi
}

while true; do

    clear

    echo -e "${CYAN}==================================================${NC}"
    echo -e "${CYAN}         AUDITORIA LINUX - INSTALLER${NC}"
    echo -e "${CYAN}                  v$VERSION${NC}"
    echo -e "${CYAN}==================================================${NC}"
    echo
    echo " Hostname: $(hostname -f)"
    echo " Kernel  : $(uname -r)"
    echo
    echo " [1] Validar pre-requisitos Management"
    echo " [2] Instalar / Atualizar Management"
    echo " [3] Status completo"
    echo " [4] Healthcheck"
    echo " [5] Verificar integridade"
    echo " [6] Verificar armazenamento"
    echo " [7] Executar backup SQLite"
    echo " [8] Visualizar agendamentos"
    echo " [9] Visualizar logs"
    echo " [10] Executar testes automatizados"
    echo " [11] Rollback Management"
    echo " [0] Sair"
    echo
    echo "=================================================="

    read -r -p "Selecione uma opcao: " OPCAO || exit 0

    case "$OPCAO" in

        1)
            run bash "$BASE_DIR/instalar-management.sh" --check
            ;;

        2)
            read -r -p "Confirmar instalacao/atualizacao? [s/N]: " CONFIRMAR

            if [[ "$CONFIRMAR" =~ ^[sS]$ ]]; then
                run bash "$BASE_DIR/instalar-management.sh" --install
            else
                echo "Operacao cancelada."
            fi
            ;;

        3)
            run /usr/local/sbin/auditoria status
            ;;

        4)
            run /usr/local/sbin/auditoria health
            ;;

        5)
            run /usr/local/sbin/auditoria integridade
            ;;

        6)
            run /usr/local/sbin/auditoria storage
            ;;

        7)
            run /usr/local/sbin/auditoria backup
            ;;

        8)
            run /usr/local/sbin/auditoria timers
            ;;

        9)
            run /usr/local/sbin/auditoria logs
            ;;

        10)
            (
                cd "$BASE_DIR" || exit 1
                run python3 -m unittest discover -s testes -v
            )
            ;;

        11)
            bash "$BASE_DIR/rollback-management.sh" --list
            echo
            read -r -p "Informe o ID do backup: " BACKUP_ID
            if bash "$BASE_DIR/rollback-management.sh" --check "$BACKUP_ID"; then
                run bash "$BASE_DIR/rollback-management.sh" --restore "$BACKUP_ID"
            fi
            ;;

        0)
            echo "Encerrando Auditoria Linux Installer."
            exit 0
            ;;

        *)
            echo "Opcao invalida."
            ;;

    esac

    pause

done
