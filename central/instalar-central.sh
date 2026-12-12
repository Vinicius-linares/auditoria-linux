#!/bin/sh
# Instala a central de auditoria (Debian/Ubuntu ou RHEL/Rocky/Alma), como root, dentro da pasta central/.
#
#   ./instalar-central.sh --nome central.exemplo.com.br [--ip 10.0.0.5] [--porta 8443]
#
# Gera um certificado TLS próprio (autoassinado) e pede a senha do painel.
# O arquivo /etc/auditoria-central/tls.crt deve ser copiado para cada servidor (vira o ca.pem do agente).
set -eu
NOME=""; IP=""; PORTA=8443
while [ $# -gt 0 ]; do
  case "$1" in
    --nome) NOME="$2"; shift 2 ;;
    --ip) IP="$2"; shift 2 ;;
    --porta) PORTA="$2"; shift 2 ;;
    *) echo "opção desconhecida: $1" >&2; exit 1 ;;
  esac
done
[ "$(id -u)" = 0 ] || { echo "rode como root" >&2; exit 1; }
[ -n "$NOME" ] || { echo "informe --nome (nome DNS da central)" >&2; exit 1; }
AQUI=$(cd "$(dirname "$0")" && pwd)

id auditoria >/dev/null 2>&1 || useradd --system --home /var/lib/auditoria-central --shell /usr/sbin/nologin auditoria
install -d -m 0755 /opt/auditoria-central /opt/auditoria-central/web
install -d -m 0750 -o root -g auditoria /etc/auditoria-central
install -d -m 0700 -o auditoria -g auditoria /var/lib/auditoria-central
install -m 0644 "$AQUI/auditoria_central.py" /opt/auditoria-central/
install -m 0644 "$AQUI"/web/* /opt/auditoria-central/web/

if [ ! -f /etc/auditoria-central/tls.crt ]; then
  SAN="DNS:$NOME"; [ -n "$IP" ] && SAN="$SAN,IP:$IP"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 825 \
    -keyout /etc/auditoria-central/tls.key -out /etc/auditoria-central/tls.crt \
    -subj "/CN=$NOME" -addext "subjectAltName=$SAN"
  chown root:auditoria /etc/auditoria-central/tls.key; chmod 640 /etc/auditoria-central/tls.key
fi
if [ ! -f /etc/auditoria-central/central.conf ]; then
  python3 /opt/auditoria-central/auditoria_central.py -c /etc/auditoria-central/central.conf iniciar \
    --banco /var/lib/auditoria-central/auditoria.db --porta "$PORTA" \
    --certificado /etc/auditoria-central/tls.crt --chave-tls /etc/auditoria-central/tls.key
  chown root:auditoria /etc/auditoria-central/central.conf; chmod 640 /etc/auditoria-central/central.conf
  chown -R auditoria:auditoria /var/lib/auditoria-central
fi
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  install -m 0644 "$AQUI/systemd/auditoria-central.service" /etc/systemd/system/
  systemctl daemon-reload
  systemctl enable --now auditoria-central.service
fi
echo
echo "Central pronta em https://$NOME:$PORTA"
echo "Cadastre cada servidor com:"
echo "  sudo -u auditoria python3 /opt/auditoria-central/auditoria_central.py -c /etc/auditoria-central/central.conf host-adicionar NOME-DO-SERVIDOR"
