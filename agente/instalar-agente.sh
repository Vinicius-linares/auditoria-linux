#!/bin/sh
# Instala o agente de auditoria num servidor Linux (Debian/Ubuntu ou RHEL/Rocky/Alma).
#
# Uso (como root, dentro da pasta agente/):
#   ./instalar-agente.sh --host srv-web-01 --central https://central.exemplo:8443 \
#       --chave <chave dada por "host-adicionar"> --ca ./ca.pem [--travar]
#
# --travar   acrescenta "-e 2" às regras: ninguém (nem o root) muda as regras até o próximo boot.
set -eu

HOST=""; CENTRAL=""; CHAVE=""; CA=""; TRAVAR=0; SEM_TTY=0
while [ $# -gt 0 ]; do
  case "$1" in
    --host) HOST="$2"; shift 2 ;;
    --central) CENTRAL="$2"; shift 2 ;;
    --chave) CHAVE="$2"; shift 2 ;;
    --ca) CA="$2"; shift 2 ;;
    --travar) TRAVAR=1; shift ;;
    --sem-teclas) SEM_TTY=1; shift ;;
    *) echo "opção desconhecida: $1" >&2; exit 1 ;;
  esac
done
[ "$(id -u)" = 0 ] || { echo "rode como root" >&2; exit 1; }
[ -n "$HOST" ] && [ -n "$CENTRAL" ] && [ -n "$CHAVE" ] || { echo "informe --host, --central e --chave" >&2; exit 1; }
AQUI=$(cd "$(dirname "$0")" && pwd)

echo "==> Instalando auditd (se faltar)"
if ! command -v auditctl >/dev/null 2>&1; then
  if command -v apt-get >/dev/null 2>&1; then DEBIAN_FRONTEND=noninteractive apt-get install -y auditd
  elif command -v dnf >/dev/null 2>&1; then dnf install -y audit
  elif command -v yum >/dev/null 2>&1; then yum install -y audit
  else echo "instale o pacote auditd/audit manualmente" >&2; exit 1; fi
fi
command -v python3 >/dev/null 2>&1 || { echo "python3 é necessário" >&2; exit 1; }

echo "==> Copiando o agente"
install -d -m 0750 /opt/auditoria-agente
install -d -m 0700 /etc/auditoria-agente /var/lib/auditoria-agente
install -m 0750 "$AQUI/auditoria_agente.py" /opt/auditoria-agente/auditoria_agente.py
[ -n "$CA" ] && install -m 0644 "$CA" /etc/auditoria-agente/ca.pem
umask 077
cat > /etc/auditoria-agente/agente.conf <<EOF
[agente]
host = $HOST
central = $CENTRAL
chave = $CHAVE
ca = $( [ -n "$CA" ] && echo /etc/auditoria-agente/ca.pem )
intervalo_pulso = 30
EOF
chmod 600 /etc/auditoria-agente/agente.conf

echo "==> Regras do auditd"
install -m 0640 "$AQUI/regras/99-auditoria.rules" /etc/audit/rules.d/99-auditoria.rules
if [ "$TRAVAR" = 1 ]; then
  sed -i 's/^## -e 2$/-e 2/' /etc/audit/rules.d/99-auditoria.rules
fi
PLUGDIR=/etc/audit/plugins.d; [ -d "$PLUGDIR" ] || PLUGDIR=/etc/audisp/plugins.d   # auditd 2.x usa /etc/audisp
install -m 0640 "$AQUI/plugin-auditd.conf" "$PLUGDIR/auditoria-agente.conf"

if [ "$SEM_TTY" = 0 ]; then
  echo "==> Captura do que é digitado (pam_tty_audit)"
  for f in /etc/pam.d/sshd /etc/pam.d/login; do
    [ -f "$f" ] || continue
    if ! grep -q pam_tty_audit "$f"; then
      cp -p "$f" "$f.antes-auditoria"
      if grep -q pam_loginuid "$f"; then
        sed -i '/pam_loginuid.so/a session    required     pam_tty_audit.so enable=*' "$f"
      else
        echo 'session    required     pam_tty_audit.so enable=*' >> "$f"
      fi
    fi
  done
fi

echo "==> Serviço de envio"
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  install -m 0644 "$AQUI/systemd/auditoria-agente-enviador.service" /etc/systemd/system/
  systemctl daemon-reload
  systemctl enable --now auditoria-agente-enviador.service
  augenrules --load || true
  # auditd não aceita "systemctl restart" em várias distros; service funciona
  service auditd restart 2>/dev/null || systemctl restart auditd
else
  echo "   sem systemd: rode '/opt/auditoria-agente/auditoria_agente.py enviador' com seu supervisor"
fi

echo "==> Conferindo"
sleep 3
python3 /opt/auditoria-agente/auditoria_agente.py status || true
echo
echo "Pronto. Faça um login novo por SSH e veja a sessão aparecer na central."
[ "$TRAVAR" = 1 ] && echo "Regras travadas (-e 2): para mudar regras de novo será preciso reiniciar o servidor."
