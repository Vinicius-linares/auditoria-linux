#!/usr/bin/env python3
"""
Central de auditoria de atividade de usuários Linux.

- Recebe eventos dos agentes (HTTPS + HMAC por servidor) e confere a cadeia de hash.
- Guarda tudo em SQLite.
- Gera alertas (tentativas de desligar a auditoria, apagar logs, lacunas, servidor mudo...).
- Serve um painel web e uma API para investigar por usuário, servidor, horário e sessão.

Só biblioteca padrão do Python 3 (3.8+).

Comandos:
  iniciar          cria a configuração, o banco e define a senha do painel
  servir           sobe a API e o painel
  host-adicionar   cadastra um servidor e mostra a chave do agente
  buscar           pesquisa eventos pela linha de comando
  sessoes          lista sessões
  sessao           mostra a linha do tempo de uma sessão
  alertas          lista alertas
  verificar        recalcula a cadeia de hash guardada e aponta adulterações
  reconhecer       marca alertas como vistos (um a um ou por regra/servidor)
  regras-esperadas define quantas regras de auditoria cada servidor deve ter
  reclassificar    refaz a separação entre comandos digitados e automáticos
"""
import argparse
import base64
import configparser
import datetime as dt
import getpass
import hashlib
import hmac
import html as html_mod
import http.server
import json
import logging
import os
import re
import secrets
import socketserver
import sqlite3
import ssl
import sys
import threading
import time
import urllib.parse

VERSAO = "1.1.1"
GENESIS = "0" * 64
CONF_PADRAO = "/etc/auditoria-central/central.conf"
AUID_VAZIO = 4294967295
JANELA_RELOGIO = 300  # segundos de diferença aceitos no X-Timestamp
log = logging.getLogger("auditoria-central")
DIR_WEB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "web")


# --------------------------------------------------------------------------
# Utilidades
# --------------------------------------------------------------------------
def canonico(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def hash_evento(ev):
    sem = {k: v for k, v in ev.items() if k != "hash"}
    return hashlib.sha256(canonico(sem).encode("utf-8")).hexdigest()


def hash_senha(senha, sal=None, iteracoes=200_000):
    sal = sal or secrets.token_hex(16)
    h = hashlib.pbkdf2_hmac("sha256", senha.encode(), sal.encode(), iteracoes).hex()
    return "pbkdf2$%d$%s$%s" % (iteracoes, sal, h)


def conferir_senha(senha, guardado):
    try:
        _, it, sal, h = guardado.split("$")
        return hmac.compare_digest(hash_senha(senha, sal, int(it)), guardado)
    except (ValueError, AttributeError):
        return False


def para_ts(texto):
    """Aceita epoch, '2026-12-12 10:00', '2026-12-12T10:00:00' ou '-2h' / '-30m' / '-7d'."""
    if texto in (None, ""):
        return None
    texto = str(texto).strip()
    m = re.match(r"^-?(\d+)([smhd])$", texto)
    if m:
        mult = {"s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]
        return time.time() - int(m.group(1)) * mult
    try:
        return float(texto)
    except ValueError:
        pass
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M", "%Y-%m-%d"):
        try:
            return dt.datetime.strptime(texto, fmt).timestamp()
        except ValueError:
            continue
    raise ValueError("data inválida: %s" % texto)


def hora(ts):
    return dt.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S") if ts else "-"


# --------------------------------------------------------------------------
# Banco
# --------------------------------------------------------------------------
ESQUEMA = """
CREATE TABLE IF NOT EXISTS hosts (
  nome TEXT PRIMARY KEY, chave TEXT NOT NULL, criado REAL,
  ultimo_contato REAL, ultimo_pulso TEXT, epoca TEXT, ultimo_seq INTEGER DEFAULT 0,
  ultimo_hash TEXT, boot_id TEXT, condicoes TEXT DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS eventos (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  host TEXT NOT NULL, epoca TEXT NOT NULL, seq INTEGER NOT NULL, ts REAL NOT NULL,
  tipo TEXT NOT NULL, boot_id TEXT, ses INTEGER, auid INTEGER, usuario TEXT,
  uid INTEGER, usuario_real TEXT, euid INTEGER, usuario_efetivo TEXT,
  pid INTEGER, ppid INTEGER, tty TEXT, exe TEXT, comm TEXT, cwd TEXT, cmd TEXT,
  sucesso INTEGER, chave TEXT, dados TEXT NOT NULL, hash TEXT NOT NULL, hash_anterior TEXT,
  recebido REAL, UNIQUE(host, epoca, seq)
);
CREATE INDEX IF NOT EXISTS ix_ev_ts ON eventos(ts);
CREATE INDEX IF NOT EXISTS ix_ev_host_ts ON eventos(host, ts);
CREATE INDEX IF NOT EXISTS ix_ev_user_ts ON eventos(usuario, ts);
CREATE INDEX IF NOT EXISTS ix_ev_sessao ON eventos(host, boot_id, ses, ts);
CREATE INDEX IF NOT EXISTS ix_ev_tipo ON eventos(tipo, ts);
CREATE TABLE IF NOT EXISTS alertas (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, host TEXT, severidade TEXT NOT NULL,
  regra TEXT NOT NULL, titulo TEXT NOT NULL, detalhe TEXT, evento_id INTEGER,
  usuario TEXT, boot_id TEXT, ses INTEGER, reconhecido INTEGER DEFAULT 0
);
CREATE INDEX IF NOT EXISTS ix_al_ts ON alertas(ts);
-- Retenção: até onde cada cadeia foi apagada e o hash do último evento apagado (âncora da verificação)
CREATE TABLE IF NOT EXISTS retencao (
  host TEXT NOT NULL, epoca TEXT NOT NULL, ate_seq INTEGER NOT NULL, hash TEXT NOT NULL,
  apagados INTEGER NOT NULL DEFAULT 0, atualizado REAL, PRIMARY KEY(host, epoca)
);
"""

# Colunas novas (v1.1.1). Bancos antigos ganham as colunas na primeira abertura.
MIGRACOES = {
    "eventos": [("origem", "TEXT"), ("via", "TEXT")],
    "hosts": [("regras_esperadas", "INTEGER")],
    "alertas": [("reconhecido_por", "TEXT"), ("reconhecido_em", "REAL"), ("nota", "TEXT")],
}
INDICES_NOVOS = """
CREATE INDEX IF NOT EXISTS ix_ev_pid ON eventos(host, boot_id, pid, ts);
CREATE INDEX IF NOT EXISTS ix_ev_origem ON eventos(origem, ts);
CREATE INDEX IF NOT EXISTS ix_al_regra ON alertas(regra, host);
"""


class Banco:
    def __init__(self, caminho):
        d = os.path.dirname(caminho)
        if d:
            os.makedirs(d, mode=0o700, exist_ok=True)
        self.caminho = caminho
        self.local = threading.local()
        self.escrita = threading.Lock()
        c = self.con()
        c.executescript(ESQUEMA)
        for tabela_, colunas in MIGRACOES.items():
            existentes = {r[1] for r in c.execute("PRAGMA table_info(%s)" % tabela_)}
            for nome, tipo in colunas:
                if nome not in existentes:
                    c.execute("ALTER TABLE %s ADD COLUMN %s %s" % (tabela_, nome, tipo))
        c.executescript(INDICES_NOVOS)

    def con(self):
        c = getattr(self.local, "c", None)
        if c is None:
            c = sqlite3.connect(self.caminho, timeout=30, isolation_level=None)
            c.row_factory = sqlite3.Row
            c.execute("PRAGMA journal_mode=WAL")
            c.execute("PRAGMA busy_timeout=30000")
            self.local.c = c
        return c

    def q(self, sql, args=()):
        return [dict(r) for r in self.con().execute(sql, args).fetchall()]

    def um(self, sql, args=()):
        r = self.con().execute(sql, args).fetchone()
        return dict(r) if r else None


# --------------------------------------------------------------------------
# Regras de detecção
# --------------------------------------------------------------------------
RE_AUD_LOG = re.compile(r"/var/log/audit|/etc/audit|/var/lib/auditoria-agente|/etc/auditoria-agente|/opt/auditoria-agente")
RE_HIST = re.compile(r"history\s+-c|unset\s+HISTFILE|HISTFILE=/dev/null|HISTSIZE=0|set\s+\+o\s+history|rm\s+[^\n]*\.bash_history|>\s*~?/?[^\n]*\.bash_history")

# Serviços cujo fim é grave. Os timers de backup e healthcheck são "oneshot": rodam,
# terminam e o systemd registra SERVICE_STOP toda vez. Isso não é a auditoria parando.
SERVICOS_CRITICOS = {"auditd", "auditoria-agente-enviador", "auditoria-central"}
RE_UNIDADE_CRITICA = re.compile(r"(^|[\s/])(auditd|auditoria-agente[\w.-]*|auditoria-central)(\.service)?($|\s)")

# Mexer nos arquivos da auditoria: programas que sempre alteram e programas que só
# alteram em certas formas. Ler (cat, less, grep, cp do log para outro lugar,
# find sem -delete, sed sem -i, vim só olhando) não gera alerta.
SEMPRE_ALTERAM = {"rm", "shred", "truncate", "unlink", "chattr", "chmod", "chown", "mv", "ln"}


# Comandos perigosos: só marcam a linha no painel e na busca, não geram alerta.
# Cada item: (nível, motivo, regex). "alto" vem antes de "atencao"; vale o primeiro que casar.
_P = r"(?:^|[\s/;&|(])"          # começo do nome do programa (aceita /usr/bin/rm, sudo rm, bash -c "...; rm")
_SIS = r"/(?:\s|$|\*|(?:etc|var|usr|boot|home|root|bin|sbin|lib|lib64|opt|srv|dev|proc|sys)(?:/|\s|$))"
PERIGOSOS = [
    ("alto", "apaga pasta inteira do sistema", _P + r"rm\s+(?:-\S+\s+)*-\S*(?:r\S*f|f\S*r)\S*\s+(?:\S+\s+)*" + _SIS),
    ("alto", "apaga pasta inteira do sistema", _P + r"rm\s+(?:\S+\s+)*(?:-r|--recursive)\s+(?:\S+\s+)*-f\s+(?:\S+\s+)*" + _SIS),
    ("alto", "formata disco", _P + r"(?:mkfs(?:\.\w+)?|wipefs|mkswap)\s"),
    ("alto", "grava direto no disco", _P + r"dd\s+.*\bof=/dev/(?!null\b)"),
    ("alto", "destrói arquivo sem volta", _P + r"shred\s"),
    ("alto", "dá permissão total a todo mundo", _P + r"chmod\s+(?:-\S+\s+)*0?777\b"),
    ("alto", "liga o setuid (roda como dono)", _P + r"chmod\s+(?:-\S+\s+)*(?:[ugoa]*\+\S*s|[2-7][0-7]{3}\b)"),
    ("alto", "troca o dono da raiz do sistema", _P + r"chown\s+(?:-\S+\s+)*-R\s+(?:\S+\s+)*" + _SIS),
    ("alto", "remove usuário ou grupo", _P + r"(?:userdel|deluser|groupdel|delgroup)\s"),
    ("alto", "derruba o firewall", _P + r"(?:iptables|ip6tables)\s+(?:.*\s)?(?:-F|--flush|-X)\b|" + _P + r"nft\s+flush|" + _P + r"ufw\s+disable"),
    ("alto", "desliga a proteção do sistema", _P + r"setenforce\s+0|" + _P + r"(?:aa-teardown|aa-disable)\b"),
    ("alto", "para firewall ou auditoria",
     _P + r"systemctl\s+(?:stop|disable|mask|kill)\s+(?:\S+\s+)*(?:firewalld|ufw|iptables|nftables|auditd|apparmor)(?:\.service)?\b"),
    ("alto", "baixa e executa script da internet", r"(?:curl|wget)\s[^|]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b"),
    ("alto", "abre shell remoto (reverse shell)", r"/dev/tcp/|" + _P + r"(?:nc|ncat|netcat)\s+(?:.*\s)?-[ec]\s|" + _P + r"socat\s+.*exec:"),
    ("alto", "apaga todos os agendamentos", _P + r"crontab\s+(?:-\S+\s+)*-r\b"),
    ("alto", "apaga ou zera log", _P + r"(?:rm|truncate|shred)\s+(?:.*\s)?/var/log/"),
    ("alto", "apaga o histórico de comandos", r"history\s+-c|unset\s+HISTFILE|HISTFILE=/dev/null|HISTSIZE=0|set\s+\+o\s+history"),
    ("atencao", "apaga pasta inteira", _P + r"rm\s+(?:\S+\s+)*-\S*(?:r\S*f|f\S*r)|" + _P + r"rm\s+(?:\S+\s+)*(?:-r|--recursive)\s"),
    ("atencao", "cria ou altera conta", _P + r"(?:useradd|adduser|usermod|groupadd|groupmod|gpasswd)\s"),
    ("atencao", "troca senha de outra conta", _P + r"passwd\s+(?!-S\b)(?:-\S+\s+)*[a-z_][\w.-]*\s*$"),
    ("atencao", "mexe em quem pode usar sudo", _P + r"visudo\b|(?:vi|vim|nano|tee|sed\s+-i)\s+(?:.*\s)?/etc/sudoers"),
    ("atencao", "edita arquivo de contas", _P + r"(?:vi|vim|nano|vipw|vigr|tee|sed\s+-i)\s+(?:.*\s)?/etc/(?:passwd|shadow|group|gshadow)\b"),
    ("atencao", "desliga ou reinicia o servidor", _P + r"(?:shutdown|reboot|halt|poweroff)\b|" + _P + r"init\s+[06]\b|" + _P + r"systemctl\s+(?:reboot|poweroff|halt)\b"),
    ("atencao", "regra de firewall", _P + r"(?:iptables|ip6tables)\s+(?:.*\s)?-[ADIP]\s|" + _P + r"ufw\s+(?:allow|deny|delete)\b|" + _P + r"firewall-cmd\s+.*--(?:add|remove)"),
    ("atencao", "mexe em chaves SSH", _P + r"(?:vi|vim|nano|tee|cp|mv|rm)\s+(?:.*\s)?\S*\.ssh/authorized_keys"),
    ("atencao", "carrega ou remove módulo do kernel", _P + r"(?:insmod|rmmod|modprobe\s+(?:.*\s)?-r)\s"),
    ("atencao", "mata processos à força", _P + r"(?:kill|pkill|killall)\s+(?:.*\s)?-(?:9|KILL|SIGKILL)\b"),
]
PERIGOSOS = [(n, m, re.compile(r)) for n, m, r in PERIGOSOS]


def perigo(cmd):
    """Diz se um comando é perigoso: {"nivel": "alto"|"atencao", "motivo": "..."} ou None."""
    if not cmd:
        return None
    texto = str(cmd)
    for nivel, motivo, rx in PERIGOSOS:
        if rx.search(texto):
            return {"nivel": nivel, "motivo": motivo}
    return None


def _altera_arquivos_auditoria(prog, argv):
    args = argv[1:]
    alvos = [a for a in args if RE_AUD_LOG.search(a)]
    if not alvos:
        return False
    if prog in SEMPRE_ALTERAM:
        return True
    if prog in ("cp", "install", "rsync", "scp"):
        nao_opcoes = [a for a in args if not a.startswith("-")]
        t = [a for a in args if a.startswith("--target-directory=")]
        destino = t[0].split("=", 1)[1] if t else (nao_opcoes[-1] if nao_opcoes else "")
        if "-t" in args and args.index("-t") + 1 < len(args):
            destino = args[args.index("-t") + 1]
        return bool(RE_AUD_LOG.search(destino))
    if prog == "dd":
        return any(a.startswith("of=") and RE_AUD_LOG.search(a) for a in args)
    if prog == "tee":
        return True  # tudo que não é opção é destino
    if prog in ("sed", "perl"):
        return any(a == "-i" or a.startswith("-i") or a.startswith("--in-place") for a in args)
    if prog == "find":
        return any(a in ("-delete", "-exec", "-execdir", "-ok") for a in args) and \
            any(re.search(r"^(rm|shred|truncate|mv|unlink)$|/(rm|shred|truncate|mv|unlink)$", a) or a == "-delete" for a in args)
    return False


# Contas: formas que só consultam
def _so_consulta_conta(prog, argv):
    args = argv[1:]
    if prog == "chage":
        return "-l" in args or "--list" in args
    if prog == "passwd":
        return any(a in ("-S", "--status", "-a", "--all") for a in args)
    return False


# O que um evento de arquivo fez (mesma lógica do agente, para eventos de agentes antigos)
O_CREAT, O_TRUNC, O_APPEND = 0o100, 0o1000, 0o2000
ACOES_ALTERAM = {"criou", "apagou", "renomeou", "sobrescreveu", "acrescentou", "abriu para escrita",
                 "mudou permissões", "mudou dono", "mudou atributos", "alterou"}


def acao_do_evento(ev):
    if ev.get("acao"):
        return ev["acao"]
    sc = (ev.get("syscall") or "").lower()
    tipos = {(c.get("tipo") or "").upper() for c in ev.get("caminhos") or []}
    if sc.startswith("rename"):
        return "renomeou"
    if sc in ("unlink", "unlinkat", "rmdir") or "DELETE" in tipos:
        return "apagou"
    if sc in ("execve", "execveat"):
        return "executou"
    if "chmod" in sc:
        return "mudou permissões"
    if "chown" in sc:
        return "mudou dono"
    if "xattr" in sc:
        return "mudou atributos"
    if sc.startswith("utime"):
        return "mudou data"
    if "CREATE" in tipos:
        return "criou"
    if sc in ("open", "openat", "openat2"):
        return "abriu para escrita"
    return "alterou"


def _alvo(ev):
    cs = ev.get("caminhos") or []
    nomes = [c["nome"] for c in cs if (c.get("tipo") or "").upper() != "PARENT"] or [c["nome"] for c in cs]
    return " ".join(nomes) or ev.get("cmd") or ""


def regras_evento(ev):
    """Devolve lista de (severidade, regra, título) para um evento recebido."""
    a = []
    tipo, cmd = ev.get("tipo"), ev.get("cmd") or ""
    argv = ev.get("argv") or []
    prog = os.path.basename(argv[0]) if argv else os.path.basename(ev.get("exe") or "")
    humano = ev.get("auid") not in (None, AUID_VAZIO, -1)
    quem = ev.get("usuario") or "?"
    if quem == "unset":
        quem = "o sistema (sem login)"
    if tipo == "exec" and ev.get("sucesso", True):
        args = " ".join(argv[1:])
        if prog == "auditctl" and re.search(r"(^|\s)(-D|-d|-W|-e\s*0|--reset-lost|-a\s+never|-A\s+never)", args):
            a.append(("alta", "auditctl", "%s tentou alterar ou desligar regras da auditoria: %s" % (quem, cmd)))
        if prog in ("systemctl", "service", "chkconfig", "update-rc.d") and RE_UNIDADE_CRITICA.search(args):
            if re.search(r"(^|\s)(stop|disable|mask|kill|off|remove)(\s|$)", args):
                a.append(("alta", "servico_auditoria", "%s parou ou desativou um serviço da auditoria: %s" % (quem, cmd)))
            elif re.search(r"(^|\s)(restart|reload|try-restart|reload-or-restart)(\s|$)", args):
                a.append(("media", "servico_auditoria", "%s reiniciou um serviço da auditoria: %s" % (quem, cmd)))
        if prog in ("kill", "pkill", "killall") and re.search(r"audit|auditoria", args):
            a.append(("alta", "matar_auditoria", "%s tentou matar o processo de auditoria: %s" % (quem, cmd)))
        if _altera_arquivos_auditoria(prog, argv):
            a.append(("alta", "logs_auditoria", "%s mexeu em arquivos da auditoria: %s" % (quem, cmd)))
        if prog in ("insmod", "rmmod", "modprobe") and humano and not ("-n" in argv or "--dry-run" in argv):
            a.append(("alta", "modulo_kernel", "%s carregou/removeu módulo do kernel: %s" % (quem, cmd)))
        if prog in ("usermod", "passwd", "chpasswd", "visudo", "gpasswd", "chage") and humano \
                and not _so_consulta_conta(prog, argv) and not (prog == "visudo" and ("-c" in argv or "--check" in argv)):
            a.append(("media", "contas", "%s alterou contas ou permissões: %s" % (quem, cmd)))
        if prog == "systemd-run" and humano:
            a.append(("media", "fora_da_sessao", "%s iniciou processo fora da sessão (systemd-run): %s" % (quem, cmd)))
    elif tipo == "teclas" and RE_HIST.search(ev.get("teclas") or ""):
        a.append(("media", "historico", "%s tentou apagar ou esconder o histórico do shell" % quem))
    elif tipo == "arquivo" and humano:
        ch = ev.get("chave") or ""
        acao = acao_do_evento(ev)
        if acao in ACOES_ALTERAM:  # leitura, execução e troca de data não são alteração
            if ch in ("aud_config", "aud_logs", "aud_agente"):
                a.append(("alta", "arquivos_auditoria", "%s %s arquivo da auditoria: %s" % (quem, acao, _alvo(ev))))
            elif ch in ("aud_privilegio", "aud_pam", "aud_ssh", "aud_persistencia"):
                a.append(("media", ch, "%s %s configuração sensível: %s" % (quem, acao, _alvo(ev))))
    elif tipo == "syscall" and humano and ev.get("chave") in ("aud_modulo", "aud_bpf"):
        a.append(("alta", ev["chave"], "%s usou %s (%s)" % (quem, ev.get("syscall"), ev.get("comm"))))
    elif tipo == "config_auditoria":
        op = ev.get("operacao") or ""
        if op == "tty_set":  # o pam_tty_audit liga/desliga a captura de teclas em todo login
            if "new-log_passwd=1" in cmd:
                a.append(("media", "tty_senhas", "Captura de teclas passou a gravar senhas (log_passwd)"))
        elif humano:
            if ev.get("sucesso") is False:
                a.append(("alta", "config_auditoria", "%s tentou mudar a configuração do auditd (recusado): %s" % (quem, cmd)))
            else:
                a.append(("alta", "config_auditoria", "%s mudou a configuração do auditd: %s" % (quem, cmd)))
        elif re.search(r"(^|\s)enabled=0", cmd):
            a.append(("alta", "config_auditoria", "Auditoria do kernel desligada: %s" % cmd))
        elif op == "remove_rule":  # recarga de regras pelo sistema (boot, augenrules)
            a.append(("info", "regras_recarregadas", "Regras do auditd recarregadas pelo sistema"))
    elif tipo == "daemon_auditoria" and ev.get("operacao") in ("DAEMON_END", "DAEMON_ABORT"):
        a.append(("alta", "auditd_parou", "auditd foi encerrado (%s)" % ev.get("operacao")))
    elif tipo == "servico" and ev.get("operacao") == "SERVICE_STOP":
        unidade = (ev.get("unidade") or "").replace(".service", "")
        if unidade in SERVICOS_CRITICOS:
            a.append(("alta", "auditd_parou", "Serviço %s foi parado" % unidade))
    elif tipo == "anomalia":
        op = ev.get("operacao") or cmd
        dono = " ".join(x for x in (ev.get("comm"), ev.get("exe")) if x)
        if op == "ANOM_ABEND":  # um programa travou (core dump): só é grave se for a própria auditoria
            if re.search(r"auditd|auditoria", dono):
                a.append(("alta", "anomalia", "Processo da auditoria travou: %s" % dono))
            else:
                a.append(("info", "programa_travou", "Programa travou: %s" % (dono or "?")))
        elif op == "ANOM_PROMISCUOUS" and not humano:
            a.append(("info", "anomalia", "Interface de rede em modo promíscuo (pelo sistema)"))
        elif op in ("spool_apagado", "log_removido", "log_truncado"):
            a.append(("alta", "anomalia", "Anomalia: %s" % cmd))
        else:
            a.append(("media", "anomalia", "Anomalia: %s" % cmd))
    elif tipo in ("autenticacao", "sudo", "login") and ev.get("sucesso") is False:
        a.append(("media", "falha_" + tipo, "Falha de %s: %s (usuário %s)" % (tipo, cmd, quem)))
    elif tipo == "privilegio" and ev.get("conta_destino") == "root":
        a.append(("info", "virou_root", "%s virou root com %s" % (quem, ev.get("programa"))))
    elif tipo == "sudo" and ev.get("sucesso"):
        a.append(("info", "sudo", "%s usou sudo: %s" % (quem, cmd)))
    elif tipo == "conta" and re.match(r"(display|query|list|show)", ev.get("operacao") or "", re.I):
        pass  # chage -l / passwd -S também geram USER_CHAUTHTOK, só que com op=display...: é consulta
    elif tipo == "conta":
        a.append(("media", "contas", "Conta alterada: %s (%s)" % (cmd, "pelo sistema, sem login" if quem.startswith("o sistema") else "por " + quem)))
    return a


# --------------------------------------------------------------------------
# Comando digitado ou automático
# --------------------------------------------------------------------------
# Um comando é "digitado" quando o processo pai é um shell interativo da sessão
# (ou um sudo/su/env... que o próprio usuário digitou). Tudo o que nasce de um
# script, do motd, do .bashrc, do cron ou de um programa é "automático" e fica
# ligado ao comando digitado que o originou ("via"). Processos sem login são "sistema".
SHELLS = {"bash", "sh", "dash", "zsh", "ksh", "fish", "tcsh", "csh", "mksh", "ash"}
TRANSPARENTES = {"sudo", "su", "doas", "runuser", "env", "nice", "nohup", "time", "timeout", "stdbuf",
                 "ionice", "taskset", "chrt", "setsid", "xargs"}
# Coisas que o .bashrc e o /etc/profile rodam sozinhos no login
RUIDO_LOGIN = [re.compile(x) for x in (r"update-motd", r"^run-parts", r"lesspipe", r"^dircolors", r"locale-check",
                                       r"^groups$", r"debuginfod", r"^mesg n$", r"clear_console", r"^uname -[orms]+$",
                                       r"command-not-found", r"^tput ", r"^id -[ung]+$")]
# O .bashrc/profile roda em rajada: cada comando sai milissegundos depois do anterior.
# Ninguém digita um comando menos de meio segundo depois do shell abrir (o prompt nem apareceu).
JANELA_LOGIN = 0.5
JANELA_HERANCA = 1.0
# Um processo que se troca por outro com exec faz isso logo; depois disso o número pode ser reaproveitado.
JANELA_EXEC = 60.0
# Entre o sudo e o comando dele pode haver a digitação da senha.
JANELA_SENHA = 120.0


def prog_de(argv, exe=None):
    p = os.path.basename(argv[0]) if argv else os.path.basename(exe or "")
    return p.lstrip("-")


def shell_interativo(argv, tty):
    if not argv or prog_de(argv) not in SHELLS:
        return False
    if not tty or tty in ("(none)", "none", "?"):
        return False
    for x in argv[1:]:
        if x == "-c" or (x.startswith("-") and not x.startswith("--") and "c" in x[1:]):
            return False   # bash -c "...": roda um comando e sai
        if not x.startswith("-"):
            return False   # bash script.sh
    return True


def repete_comando(filho, pai):
    """O filho é o próprio comando que o sudo/su/env... recebeu: "sudo apt-get update" -> "apt-get update".

    Aceita também a forma que o kernel registra para scripts com #!: "sudo deploy.sh" -> "/bin/bash ./deploy.sh".
    """
    if not filho or not pai:
        return False
    formas = [list(filho)]
    if len(filho) >= 2 and "/" in filho[1]:
        formas.append(list(filho[1:]))   # interpretador + caminho do script
    for f in formas:
        if len(f) >= len(pai):
            continue
        cauda = list(pai[-len(f):])
        if prog_de(cauda) == prog_de(f) and cauda[1:] == f[1:]:
            return True
    return False


def classificar_exec(ev, pai, rajada_login=False, anterior=None, mesmo_pid=None, chamador=None):
    """Devolve (origem, via) de um evento exec.

    `pai` é o exec do processo pai (ou None se não houver). `rajada_login` diz se o
    exec anterior no mesmo terminal foi a abertura de um shell ou um comando de login,
    há menos de JANELA_LOGIN segundos (ou seja, o .bashrc ainda está rodando).
    `anterior` é o exec imediatamente anterior no mesmo terminal, se veio há menos de
    JANELA_HERANCA segundos: serve quando o pai não fez exec (subshell, sudo com use_pty).
    `mesmo_pid` é um exec anterior do mesmo processo: o programa se trocou por outro com exec
    (um script que termina em "exec sudo ...", "env X=1 comando", "nohup comando").
    `chamador` é um sudo/su/env... recente da mesma sessão cujo comando é exatamente este:
    com use_pty o sudo abre outro terminal para o comando, e o pai dele não fez exec.
    """
    if ev.get("auid") in (None, AUID_VAZIO, -1):
        return "sistema", None
    cmd = ev.get("cmd") or ""
    argv = ev.get("argv") or cmd.split()
    if mesmo_pid and mesmo_pid.get("origem") in ("digitado", "automatico"):
        mp_argv = (mesmo_pid.get("_dados") or {}).get("argv") or (mesmo_pid.get("cmd") or "").split()
        if shell_interativo(mp_argv, mesmo_pid.get("tty")):   # "exec htop" digitado no shell
            if rajada_login or any(r.search(cmd) for r in RUIDO_LOGIN):
                return "automatico", "login"
            return "digitado", None
        if mesmo_pid["origem"] == "automatico":
            return "automatico", mesmo_pid.get("via")
        return "automatico", (mesmo_pid.get("cmd") or "")[:200]
    ruido = any(r.search(cmd) for r in RUIDO_LOGIN)
    if pai is None and chamador:
        if chamador.get("origem") == "automatico":
            return "automatico", chamador.get("via")
        return "automatico", (chamador.get("cmd") or "")[:200]   # já aparece no "sudo ..." digitado
    if pai is None:
        # Sem o exec do pai: o próprio shell da sessão (filho do sshd/login), filhos de um
        # sudo com use_pty (o pai é um sudo bifurcado, que não faz exec), subshells "( ... )"
        # e "$( ... )" (inclusive os do .bashrc).
        if ruido or rajada_login or shell_interativo(ev.get("argv") or cmd.split(), ev.get("tty")):
            return "automatico", "login"
        if ev.get("tty") and ev["tty"] not in ("(none)", "none", "?"):
            if anterior:   # algo acabou de rodar neste terminal: este processo quase certamente é dele
                if anterior.get("origem") == "automatico":
                    return "automatico", anterior.get("via")
                if anterior.get("origem") == "digitado":
                    ant_argv = (anterior.get("_dados") or {}).get("argv") or (anterior.get("cmd") or "").split()
                    if prog_de(ant_argv, anterior.get("exe")) in TRANSPARENTES:
                        if repete_comando(argv, ant_argv):   # o "su -" de um "sudo su -": já aparece no sudo
                            return "automatico", (anterior.get("cmd") or "")[:200]
                        return "digitado", None       # sudo comando (o sudo bifurca antes do exec)
                    return "automatico", (anterior.get("cmd") or "")[:200]
            return "digitado", None
        return "automatico", None   # cron, ssh sem terminal (ansible etc.)
    pai_dados = pai.get("_dados") or {}
    pai_argv = pai_dados.get("argv") or (pai.get("cmd") or "").split()
    pai_prog = prog_de(pai_argv, pai.get("exe"))
    if shell_interativo(pai_argv, pai.get("tty")):
        if ruido or rajada_login:
            return "automatico", "login"
        return "digitado", None
    if pai.get("origem") == "digitado":
        if pai_prog in TRANSPARENTES:   # sudo comando, env X=1 comando...
            if shell_interativo(argv, ev.get("tty")) or repete_comando(argv, pai_argv):
                # o shell aberto por "su - bob", ou o próprio comando do "sudo apt-get update"
                return "automatico", (pai.get("cmd") or "")[:200]
            return "digitado", None
        return "automatico", (pai.get("cmd") or "")[:200]
    if pai.get("origem") == "automatico":
        return "automatico", pai.get("via")
    return "automatico", None


# --------------------------------------------------------------------------
# Núcleo: ingestão, pulsos, vigia
# --------------------------------------------------------------------------
class Erro(Exception):
    def __init__(self, codigo, msg):
        super().__init__(msg)
        self.codigo = codigo


class Nucleo:
    def __init__(self, conf):
        self.conf = conf
        self.db = Banco(conf["banco"])
        if conf.get("servicos_criticos"):
            SERVICOS_CRITICOS.clear()
            SERVICOS_CRITICOS.update(x.replace(".service", "") for x in conf["servicos_criticos"].split())

    # ---- digitado x automático ----
    def _pai(self, host, ev):
        if ev.get("ppid") is None:
            return None
        r = self.db.um("SELECT id, ts, cmd, exe, tty, origem, via, dados FROM eventos WHERE host=? AND boot_id IS ? AND ses IS ? "
                       "AND pid=? AND tipo='exec' AND ts <= ? ORDER BY ts DESC, id DESC LIMIT 1",
                       (host, ev.get("boot_id"), ev.get("ses"), ev["ppid"], ev["ts"] + 0.01))
        if r:
            d = json.loads(r.pop("dados"))
            r["_dados"] = {"argv": d.get("argv")}
        return r

    def _anterior(self, host, ev):
        """Exec anterior no mesmo terminal da mesma sessão, se veio há menos de JANELA_HERANCA s."""
        tty = ev.get("tty")
        if not tty or tty in ("(none)", "none", "?"):
            return None
        r = self.db.um("SELECT ts, cmd, exe, tty, origem, via, dados FROM eventos WHERE host=? AND boot_id IS ? AND ses IS ? AND tty=? "
                       "AND tipo='exec' AND ts <= ? AND id < ? ORDER BY ts DESC, id DESC LIMIT 1",
                       (host, ev.get("boot_id"), ev.get("ses"), tty, ev["ts"], ev.get("id") or 2 ** 62))
        if not r or ev["ts"] - r["ts"] >= JANELA_HERANCA:
            return None
        r["_dados"] = {"argv": json.loads(r.pop("dados")).get("argv")}
        return r

    def _mesmo_pid(self, host, ev):
        """Exec anterior do mesmo processo (o programa se trocou por outro com exec)."""
        if ev.get("pid") is None:
            return None
        r = self.db.um("SELECT ts, cmd, exe, tty, origem, via, dados FROM eventos WHERE host=? AND boot_id IS ? AND ses IS ? "
                       "AND pid=? AND tipo='exec' AND ts <= ? AND ts > ? AND id < ? ORDER BY ts DESC, id DESC LIMIT 1",
                       (host, ev.get("boot_id"), ev.get("ses"), ev["pid"], ev["ts"], ev["ts"] - JANELA_EXEC,
                        ev.get("id") or 2 ** 62))
        if r:
            r["_dados"] = {"argv": json.loads(r.pop("dados")).get("argv")}
        return r

    def _chamador(self, host, ev):
        """sudo/su/env... recente da mesma sessão (qualquer terminal) que pediu exatamente este comando."""
        argv = ev.get("argv") or (ev.get("cmd") or "").split()
        if not argv:
            return None
        for r in self.db.q("SELECT ts, cmd, exe, tty, origem, via, dados FROM eventos WHERE host=? AND boot_id IS ? AND ses IS ? "
                           "AND tipo='exec' AND origem IN ('digitado', 'automatico') AND ts <= ? AND ts > ? AND id < ? "
                           "ORDER BY ts DESC, id DESC LIMIT 20",
                           (host, ev.get("boot_id"), ev.get("ses"), ev["ts"], ev["ts"] - JANELA_SENHA, ev.get("id") or 2 ** 62)):
            r_argv = json.loads(r["dados"]).get("argv") or (r["cmd"] or "").split()
            if prog_de(r_argv, r["exe"]) in TRANSPARENTES and repete_comando(argv, r_argv):
                r.pop("dados")
                return r
        return None

    def classificar(self, host, ev):
        ant = self._anterior(host, ev)
        rajada = bool(ant) and ev["ts"] - ant["ts"] < JANELA_LOGIN and (
            (ant["origem"] == "automatico" and ant["via"] == "login")
            or shell_interativo(ant["_dados"]["argv"] or (ant["cmd"] or "").split(), ant["tty"]))
        pai = self._pai(host, ev)
        return classificar_exec(ev, pai, rajada, ant, self._mesmo_pid(host, ev),
                                self._chamador(host, ev) if pai is None else None)

    def reclassificar(self, host=None, tudo=False, lote=5000):
        """Calcula origem/via dos comandos guardados antes da v1.1.1 (ou de todos, com tudo=True)."""
        total = 0
        while True:
            where = "tipo='exec'" + ("" if tudo else " AND origem IS NULL") + (" AND host=?" if host else "")
            args = [host] if host else []
            if tudo:
                where += " AND id > ?"
                args.append(getattr(self, "_ultimo_reclass", 0))
            linhas = self.db.q("SELECT id, host, ts, boot_id, ses, auid, pid, ppid, tty, cmd, exe, dados FROM eventos WHERE %s "
                               "ORDER BY id LIMIT ?" % where, args + [lote])
            if not linhas:
                break
            with self.db.escrita:
                c = self.db.con()
                c.execute("BEGIN IMMEDIATE")
                for l in linhas:
                    l["argv"] = json.loads(l.pop("dados")).get("argv")
                    origem, via = self.classificar(l["host"], l)
                    c.execute("UPDATE eventos SET origem=?, via=? WHERE id=?", (origem, via, l["id"]))
                c.execute("COMMIT")
            total += len(linhas)
            self._ultimo_reclass = linhas[-1]["id"]
        self._ultimo_reclass = 0
        return total

    def _contador(self, host, nome, ativo):
        """Conta pulsos seguidos em que algo vale (para não alertar no meio de uma recarga de regras)."""
        h = self.db.um("SELECT condicoes FROM hosts WHERE nome=?", (host,))
        cond = json.loads(h["condicoes"] or "{}") if h else {}
        cond[nome] = (cond.get(nome) or 0) + 1 if ativo else 0
        self.db.con().execute("UPDATE hosts SET condicoes=? WHERE nome=?", (json.dumps(cond), host))
        return cond[nome]

    def _guardar(self, host, nome, valor):
        h = self.db.um("SELECT condicoes FROM hosts WHERE nome=?", (host,))
        cond = json.loads(h["condicoes"] or "{}") if h else {}
        cond[nome] = valor
        self.db.con().execute("UPDATE hosts SET condicoes=? WHERE nome=?", (json.dumps(cond), host))
        return cond

    # ---- alertas ----
    def alertar(self, sev, regra, titulo, host=None, detalhe=None, ev=None, evento_id=None):
        ev = ev or {}
        self.db.con().execute(
            "INSERT INTO alertas(ts, host, severidade, regra, titulo, detalhe, evento_id, usuario, boot_id, ses) VALUES(?,?,?,?,?,?,?,?,?,?)",
            (ev.get("ts") or time.time(), host or ev.get("host"), sev, regra, titulo, detalhe, evento_id,
             ev.get("usuario"), ev.get("boot_id"), ev.get("ses")))
        if sev == "alta":
            log.warning("ALERTA [%s] %s: %s", host or ev.get("host"), regra, titulo)

    def _condicao(self, host, nome, ativa, sev, titulo, resolvido=None):
        """Gera alerta só quando a condição muda (evita repetir a cada pulso)."""
        h = self.db.um("SELECT condicoes FROM hosts WHERE nome=?", (host,))
        cond = json.loads(h["condicoes"] or "{}") if h else {}
        if ativa and not cond.get(nome):
            self.alertar(sev, nome, titulo, host=host)
        elif not ativa and cond.get(nome) and resolvido:
            self.alertar("info", nome + "_ok", resolvido, host=host)
        cond[nome] = bool(ativa)
        self.db.con().execute("UPDATE hosts SET condicoes=? WHERE nome=?", (json.dumps(cond), host))

    # ---- autenticação dos agentes ----
    def autenticar(self, cab, corpo):
        host, ts, ass = cab.get("X-Host"), cab.get("X-Timestamp"), cab.get("X-Assinatura")
        if not host or not ts or not ass:
            raise Erro(401, "cabeçalhos de assinatura ausentes")
        h = self.db.um("SELECT * FROM hosts WHERE nome=?", (host,))
        if not h:
            raise Erro(401, "servidor não cadastrado")
        try:
            if abs(time.time() - int(ts)) > JANELA_RELOGIO:
                raise Erro(401, "relógio fora da janela (sincronize NTP)")
        except ValueError:
            raise Erro(401, "timestamp inválido")
        esperado = hmac.new(h["chave"].encode(), ts.encode() + b"\n" + host.encode() + b"\n" + corpo, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(esperado, ass):
            self.alertar("alta", "assinatura_invalida", "Envio com assinatura inválida em nome de %s" % host, host=host)
            raise Erro(401, "assinatura inválida")
        return h

    # ---- eventos ----
    def receber_eventos(self, host_row, dados):
        host = host_row["nome"]
        eventos = dados.get("eventos") or []
        if dados.get("host") != host:
            raise Erro(400, "host do corpo difere do cabeçalho")
        for ev in eventos:  # confere tudo antes de gravar qualquer coisa
            if ev.get("host") != host or hash_evento(ev) != ev.get("hash"):
                self.alertar("alta", "lote_adulterado", "Lote de %s com evento adulterado (seq %s)" % (host, ev.get("seq")), host=host)
                raise Erro(400, "hash do evento não confere (seq %s)" % ev.get("seq"))
        with self.db.escrita:
            c = self.db.con()
            c.execute("BEGIN IMMEDIATE")
            try:
                h = self.db.um("SELECT * FROM hosts WHERE nome=?", (host,))
                epoca, ult_seq, ult_hash = h["epoca"], h["ultimo_seq"] or 0, h["ultimo_hash"]
                novos = []
                for ev in sorted(eventos, key=lambda e: e["seq"]):
                    seq = int(ev["seq"])
                    if ev["epoca"] != epoca:
                        if epoca is not None:
                            self.alertar("media" if seq == 1 else "alta", "epoca_nova",
                                         "Agente de %s recomeçou a numeração (spool novo ou apagado). Último seq anterior: %s" % (host, ult_seq), host=host)
                        if seq != 1 or ev["hash_anterior"] != GENESIS:
                            existe = self.db.um("SELECT 1 FROM eventos WHERE host=? AND epoca=? LIMIT 1", (host, ev["epoca"]))
                            if not existe and epoca is not None:
                                self.alertar("alta", "lacuna", "%s: nova numeração começa no seq %s (eventos anteriores não chegaram)" % (host, seq), host=host)
                        epoca, ult_seq, ult_hash = ev["epoca"], seq - 1, ev["hash_anterior"]
                    if seq <= ult_seq:
                        ant = self.db.um("SELECT hash FROM eventos WHERE host=? AND epoca=? AND seq=?", (host, epoca, seq))
                        if ant and ant["hash"] != ev["hash"]:
                            self.alertar("alta", "conflito", "%s reenviou o seq %s com conteúdo diferente" % (host, seq), host=host)
                        continue  # reenvio idêntico: ignora
                    if seq > ult_seq + 1:
                        self.alertar("alta", "lacuna", "%s: faltam %d eventos (seq %d a %d). Spool apagado ou adulterado?"
                                     % (host, seq - ult_seq - 1, ult_seq + 1, seq - 1), host=host)
                    elif ult_hash is not None and ev["hash_anterior"] != ult_hash:
                        self.alertar("alta", "cadeia_quebrada", "%s: cadeia de hash quebrada no seq %d" % (host, seq), host=host)
                    origem = via = None
                    if ev.get("tipo") == "exec":
                        origem, via = self.classificar(host, ev)
                    cur = c.execute(
                        """INSERT INTO eventos(host, epoca, seq, ts, tipo, boot_id, ses, auid, usuario, uid, usuario_real, euid,
                           usuario_efetivo, pid, ppid, tty, exe, comm, cwd, cmd, sucesso, chave, dados, hash, hash_anterior, recebido,
                           origem, via)
                           VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                        (host, epoca, seq, ev["ts"], ev.get("tipo", "?"), ev.get("boot_id"), ev.get("ses"), ev.get("auid"),
                         ev.get("usuario"), ev.get("uid"), ev.get("usuario_real"), ev.get("euid"), ev.get("usuario_efetivo"),
                         ev.get("pid"), ev.get("ppid"), ev.get("tty"), ev.get("exe"), ev.get("comm"), ev.get("cwd"),
                         ev.get("cmd"), None if ev.get("sucesso") is None else int(bool(ev.get("sucesso"))), ev.get("chave"),
                         canonico(ev), ev["hash"], ev.get("hash_anterior"), time.time(), origem, via))
                    novos.append((cur.lastrowid, ev))
                    ult_seq, ult_hash = seq, ev["hash"]
                c.execute("UPDATE hosts SET epoca=?, ultimo_seq=?, ultimo_hash=?, ultimo_contato=? WHERE nome=?",
                          (epoca, ult_seq, ult_hash, time.time(), host))
                ja = set()
                for eid, ev in novos:
                    for sev, regra, titulo in regras_evento(ev):
                        # comandos diferentes geram alertas separados; registros do mesmo ato
                        # (várias linhas de conta, várias regras removidas) viram um alerta só
                        if ev.get("tipo") == "exec":
                            ato = ev.get("cmd")
                        elif regra == "contas":
                            ato = ""
                        else:
                            ato = ev.get("operacao") or ""
                        chave = (regra, ev.get("ses"), ato, int(ev["ts"] // 10))
                        if chave in ja:  # um mesmo ato costuma gerar vários registros
                            continue
                        ja.add(chave)
                        self.alertar(sev, regra, titulo, host=host, ev=ev, evento_id=eid)
                c.execute("COMMIT")
            except Exception:
                c.execute("ROLLBACK")
                raise
        return {"ok": True, "ultimo_seq": ult_seq, "gravados": len(novos)}

    # ---- pulsos ----
    def receber_pulso(self, host_row, p):
        host = host_row["nome"]
        ant = json.loads(host_row["ultimo_pulso"] or "{}")
        aud, aud_ant = p.get("auditd") or {}, ant.get("auditd") or {}
        with self.db.escrita:
            c = self.db.con()
            c.execute("BEGIN IMMEDIATE")
            try:
                c.execute("UPDATE hosts SET ultimo_contato=?, ultimo_pulso=?, boot_id=? WHERE nome=?",
                          (time.time(), canonico(p), p.get("boot_id"), host))
                if host_row["boot_id"] and p.get("boot_id") and p["boot_id"] != host_row["boot_id"]:
                    self.alertar("media", "reboot", "%s foi reiniciado (novo boot)" % host, host=host)
                self._condicao(host, "auditd_parado", not aud.get("ativo"), "alta",
                               "auditd não está rodando em %s" % host, "auditd voltou a rodar em %s" % host)
                self._condicao(host, "auditoria_desligada", aud.get("enabled") == 0, "alta",
                               "Auditoria do kernel desligada em %s (enabled=0)" % host, "Auditoria religada em %s" % host)
                self._condicao(host, "coletor_parado", (p.get("coletor_idade") or 0) > 3 * 30, "alta",
                               "Coletor do agente parado em %s há %ss" % (host, p.get("coletor_idade")),
                               "Coletor voltou em %s" % host)
                self._pulso_regras(host, host_row, aud, p, ant)
                if aud_ant.get("perdidos") is not None and (aud.get("perdidos") or 0) > aud_ant["perdidos"]:
                    self.alertar("media", "eventos_perdidos", "%s: kernel perdeu %d eventos (backlog cheio?)"
                                 % (host, aud["perdidos"] - aud_ant["perdidos"]), host=host)
                if aud_ant.get("imutavel") and not aud.get("imutavel") and p.get("boot_id") == ant.get("boot_id"):
                    self.alertar("alta", "imutavel", "%s: regras deixaram de estar travadas (-e 2) sem reboot" % host, host=host)
                self._condicao(host, "sem_contato", False, "alta", "", "%s voltou a se comunicar" % host)
                c.execute("COMMIT")
            except Exception:
                c.execute("ROLLBACK")
                raise
        return {"ok": True}

    def _pulso_regras(self, host, host_row, aud, p, ant):
        """Confere a quantidade de regras carregadas.

        Com `regras-esperadas` definido para o servidor, compara com esse número. Sem ele,
        usa como referência a maior quantidade que ficou estável neste boot. Só alerta
        quando a falta se repete em dois pulsos seguidos: durante um `augenrules --load`
        as regras são apagadas e recarregadas, e um pulso no meio disso não é problema.
        """
        regras = aud.get("regras")
        if not aud.get("ativo") or regras is None:
            return
        cond = json.loads((self.db.um("SELECT condicoes FROM hosts WHERE nome=?", (host,)) or {}).get("condicoes") or "{}")
        if p.get("boot_id") != ant.get("boot_id"):
            cond = self._guardar(host, "_regras_ref", None)
        esperado = host_row.get("regras_esperadas")
        if not esperado:
            ref, ant_n = cond.get("_regras_ref"), (ant.get("auditd") or {}).get("regras")
            if ant_n == regras and (ref is None or regras > ref):
                self._guardar(host, "_regras_ref", regras)   # estável por dois pulsos: vira referência
            esperado = cond.get("_regras_ref")
        poucas = regras < 3
        abaixo = bool(esperado) and regras < esperado
        n = self._contador(host, "_regras_faltando", poucas or abaixo)
        self._condicao(host, "sem_regras", poucas and n >= 2, "alta",
                       "%s está com só %s regras de auditoria carregadas" % (host, regras),
                       "Regras de auditoria recarregadas em %s" % host)
        dica = "" if host_row.get("regras_esperadas") else \
            " Se a mudança foi de propósito, ajuste com: auditoria_central.py regras-esperadas %s %s" % (host, regras)
        self._condicao(host, "regras_abaixo_do_esperado", abaixo and not poucas and n >= 2, "alta",
                       "%s está com %s regras de auditoria, esperado %s.%s" % (host, regras, esperado, dica),
                       "%s voltou a ter as %s regras de auditoria esperadas" % (host, esperado))

    def definir_regras_esperadas(self, host, valor):
        h = self.db.um("SELECT ultimo_pulso FROM hosts WHERE nome=?", (host,))
        if not h:
            raise Erro(404, "servidor %s não cadastrado" % host)
        if valor in ("auto", "atual"):
            valor = (json.loads(h["ultimo_pulso"] or "{}").get("auditd") or {}).get("regras")
            if valor is None:
                raise Erro(400, "%s ainda não mandou a contagem de regras" % host)
        elif valor in (None, "", "nenhum", "0", 0):
            valor = None
        else:
            valor = int(valor)
            if valor < 1:
                raise Erro(400, "quantidade inválida")
        with self.db.escrita:
            self.db.con().execute("UPDATE hosts SET regras_esperadas=? WHERE nome=?", (valor, host))
        return {"host": host, "regras_esperadas": valor}

    def vigiar(self):
        """Thread: alerta quando um servidor para de mandar pulsos."""
        limite = self.conf["limite_sem_contato"]
        ultima_limpeza = 0
        while True:
            time.sleep(15)
            try:
                with self.db.escrita:
                    for h in self.db.q("SELECT nome, ultimo_contato FROM hosts WHERE ultimo_contato IS NOT NULL"):
                        mudo = time.time() - h["ultimo_contato"] > limite
                        if mudo:
                            self._condicao(h["nome"], "sem_contato", True, "alta",
                                           "%s sem contato há mais de %ds (agente parado, rede ou servidor desligado)" % (h["nome"], limite))
            except Exception:
                log.exception("falha no vigia")
            if time.time() - ultima_limpeza >= 3600:
                ultima_limpeza = time.time()
                try:
                    r = self.aplicar_retencao()
                    if r["eventos"] or r["alertas"]:
                        log.info("retenção de %d dias: %d eventos e %d alertas reconhecidos apagados",
                                 r["dias"], r["eventos"], r["alertas"])
                except Exception:
                    log.exception("falha na retenção")

    def aplicar_retencao(self, agora=None):
        """Apaga eventos mais velhos que retencao_dias.

        Só apaga o começo de cada cadeia (host + época), nunca um pedaço do meio, e guarda o hash do
        último evento apagado. Assim a verificação continua provando que o primeiro evento que ficou
        é a continuação exata do que a retenção apagou, e qualquer outra remoção aparece como problema.
        Alertas antigos só saem depois de reconhecidos; os pendentes ficam até alguém olhar."""
        dias = self.conf.get("retencao_dias") or 0
        res = {"dias": dias, "eventos": 0, "alertas": 0}
        if dias <= 0:
            return res
        corte = (agora or time.time()) - dias * 86400
        with self.db.escrita:
            c = self.db.con()
            for g in self.db.q("SELECT host, epoca FROM eventos GROUP BY host, epoca HAVING MIN(ts) < ?", (corte,)):
                novo = c.execute("SELECT MIN(seq) FROM eventos WHERE host=? AND epoca=? AND ts >= ?",
                                 (g["host"], g["epoca"], corte)).fetchone()[0]
                if novo is None:
                    ate = c.execute("SELECT MAX(seq) FROM eventos WHERE host=? AND epoca=?", (g["host"], g["epoca"])).fetchone()[0]
                else:
                    ate = novo - 1
                ultimo = c.execute("SELECT hash FROM eventos WHERE host=? AND epoca=? AND seq=?",
                                   (g["host"], g["epoca"], ate)).fetchone()
                if not ultimo:
                    continue
                c.execute("BEGIN IMMEDIATE")
                try:
                    n = c.execute("DELETE FROM eventos WHERE host=? AND epoca=? AND seq <= ?",
                                  (g["host"], g["epoca"], ate)).rowcount
                    c.execute("INSERT INTO retencao(host, epoca, ate_seq, hash, apagados, atualizado) VALUES(?,?,?,?,?,?) "
                              "ON CONFLICT(host, epoca) DO UPDATE SET ate_seq=excluded.ate_seq, hash=excluded.hash, "
                              "apagados=retencao.apagados + excluded.apagados, atualizado=excluded.atualizado",
                              (g["host"], g["epoca"], ate, ultimo["hash"], n, time.time()))
                    c.execute("COMMIT")
                except Exception:
                    c.execute("ROLLBACK")
                    raise
                res["eventos"] += n
            res["alertas"] = c.execute("DELETE FROM alertas WHERE ts < ? AND reconhecido=1", (corte,)).rowcount
        return res

    def _ancora(self, host, epoca):
        return self.db.um("SELECT ate_seq, hash, apagados FROM retencao WHERE host=? AND epoca=?", (host, epoca))

    # ---- consultas ----
    def buscar(self, f, limite=200):
        where, args = ["1=1"], []
        if f.get("usuario"):
            where.append("(usuario = ? OR usuario_efetivo = ? OR usuario_real = ?)")
            args += [f["usuario"]] * 3
        if f.get("login"):
            where.append("usuario = ?")
            args.append(f["login"])
        if f.get("host"):
            where.append("host = ?")
            args.append(f["host"])
        if f.get("tipo"):
            tipos = [t for t in str(f["tipo"]).split(",") if t]
            where.append("tipo IN (%s)" % ",".join("?" * len(tipos)))
            args += tipos
        if f.get("desde"):
            where.append("ts >= ?")
            args.append(para_ts(f["desde"]))
        if f.get("ate"):
            where.append("ts <= ?")
            args.append(para_ts(f["ate"]))
        if f.get("texto"):
            where.append("(cmd LIKE ? OR cwd LIKE ? OR exe LIKE ?)")
            args += ["%" + f["texto"] + "%"] * 3
        if f.get("ses") not in (None, ""):
            where.append("ses = ?")
            args.append(int(f["ses"]))
        if f.get("boot"):
            where.append("boot_id = ?")
            args.append(f["boot"])
        if f.get("como_root") in ("1", 1, True, "true"):
            where.append("(euid = 0 OR uid = 0) AND auid IS NOT NULL AND auid NOT IN (0, %d)" % AUID_VAZIO)
        if f.get("humano") in ("1", 1, True, "true"):
            where.append("auid IS NOT NULL AND auid != %d" % AUID_VAZIO)
        if f.get("so_digitados") in ("1", 1, True, "true"):
            # esconde comandos que rodaram sozinhos (scripts, .bashrc, cron, serviços);
            # eventos de outros tipos e comandos antigos ainda sem classificação continuam
            where.append("NOT (tipo = 'exec' AND origem IN ('automatico', 'sistema'))")
        if f.get("origem"):
            ors = [o for o in str(f["origem"]).split(",") if o]
            where.append("origem IN (%s)" % ",".join("?" * len(ors)))
            args += ors
        if f.get("antes_id"):
            where.append("id < ?")
            args.append(int(f["antes_id"]))
        sql = ("SELECT id, host, ts, tipo, boot_id, ses, auid, usuario, uid, usuario_real, euid, usuario_efetivo, pid, ppid, "
               "tty, exe, comm, cwd, cmd, sucesso, chave, origem, via FROM eventos WHERE %s ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?" % " AND ".join(where))
        limite = min(int(limite), 5000)
        so_perigosos = f.get("so_perigosos") in ("1", 1, True, "true")
        saida, offset, lote = [], 0, (2000 if so_perigosos else limite)
        while True:
            linhas = self.db.q(sql, args + [lote, offset])
            for l in linhas:
                l["perigo"] = perigo(l.get("cmd")) if l.get("tipo") in ("exec", "teclas") else None
                if not so_perigosos or l["perigo"]:
                    saida.append(l)
            offset += len(linhas)
            # sem filtro: uma consulta só; com filtro: lê em lotes até achar o bastante (no máximo 100 mil linhas)
            if not so_perigosos or len(saida) >= limite or len(linhas) < lote or offset >= 100000:
                return saida[:limite]

    def sessoes(self, f, limite=200):
        where, args = ["ses IS NOT NULL AND ses != %d" % AUID_VAZIO], []
        for campo in ("host", "usuario"):
            if f.get(campo):
                where.append("%s = ?" % campo)
                args.append(f[campo])
        if f.get("desde"):
            where.append("ts >= ?")
            args.append(para_ts(f["desde"]))
        if f.get("ate"):
            where.append("ts <= ?")
            args.append(para_ts(f["ate"]))
        sql = """SELECT host, boot_id, ses, MIN(ts) AS inicio, MAX(ts) AS fim,
                   MAX(CASE WHEN auid != %d THEN usuario END) AS usuario,
                   SUM(tipo='exec') AS processos, SUM(tipo='teclas') AS blocos_teclas,
                   SUM(tipo='exec' AND COALESCE(origem, 'digitado') = 'digitado') AS digitados,
                   SUM(tipo='exec' AND euid=0 AND COALESCE(origem, 'digitado') = 'digitado') AS como_root,
                   SUM(tipo IN ('privilegio','sudo')) AS elevacoes,
                   MAX(CASE WHEN tipo IN ('login','sessao_inicio') THEN json_extract(dados,'$.origem') END) AS origem,
                   MAX(tty) AS tty,
                   SUM(tipo='sessao_fim') AS encerrada
                 FROM eventos WHERE %s GROUP BY host, boot_id, ses ORDER BY inicio DESC LIMIT ?""" % (AUID_VAZIO, " AND ".join(where))
        linhas = self.db.q(sql, args + [int(limite)])
        if linhas:
            alertas = self.db.q("SELECT host, boot_id, ses, COUNT(*) n FROM alertas WHERE severidade IN ('alta','media') "
                                "AND ses IS NOT NULL GROUP BY host, boot_id, ses")
            idx = {(a["host"], a["boot_id"], a["ses"]): a["n"] for a in alertas}
            for l in linhas:
                l["alertas"] = idx.get((l["host"], l["boot_id"], l["ses"]), 0)
        return linhas

    def sessao(self, host, ses, boot=None):
        if not boot:
            r = self.db.um("SELECT boot_id FROM eventos WHERE host=? AND ses=? ORDER BY ts DESC LIMIT 1", (host, int(ses)))
            boot = r["boot_id"] if r else None
        evs = self.db.q("SELECT id, ts, tipo, auid, usuario, uid, usuario_real, euid, usuario_efetivo, pid, ppid, tty, exe, comm, "
                        "cwd, cmd, sucesso, chave, origem AS origem_cmd, via, dados FROM eventos WHERE host=? AND boot_id=? AND ses=? ORDER BY ts, seq",
                        (host, boot, int(ses)))
        # teclas repassadas pelo sudo repetem as do shell de dentro (agentes antigos ainda mandam)
        evs = [e for e in evs if not (e["tipo"] == "teclas" and e.get("comm") == "sudo")]
        for e in evs:
            d = json.loads(e.pop("dados"))
            for k in ("teclas", "argv", "origem", "conta_destino", "programa", "caminhos", "processo", "operacao"):
                if k in d:
                    e[k] = d[k]
            e["perigo"] = perigo(e.get("cmd")) if e["tipo"] == "exec" else None
        alertas = self.db.q("SELECT * FROM alertas WHERE host=? AND boot_id=? AND ses=? ORDER BY ts", (host, boot, int(ses)))
        return {"host": host, "boot_id": boot, "ses": int(ses), "eventos": evs, "alertas": alertas}

    def _integridade(self, host, brutos):
        """Confere os eventos de uma sessão: hash de cada um e a ligação com o evento anterior da cadeia."""
        problemas = []
        inicio = {}
        for r in brutos:
            ev = json.loads(r["dados"])
            if hash_evento(ev) != r["hash"] or ev.get("hash") != r["hash"]:
                problemas.append("seq %d: conteúdo alterado no banco (id %d)" % (r["seq"], r["id"]))
            a = self.db.um("SELECT hash FROM eventos WHERE host=? AND epoca=? AND seq=?", (host, r["epoca"], r["seq"] - 1))
            if a:
                if a["hash"] != r["hash_anterior"]:
                    problemas.append("seq %d não aponta para o hash do seq %d" % (r["seq"], r["seq"] - 1))
            elif (self._ancora(host, r["epoca"]) or {"ate_seq": None})["ate_seq"] == r["seq"] - 1:
                if self._ancora(host, r["epoca"])["hash"] != r["hash_anterior"]:
                    problemas.append("seq %d não continua o último evento apagado pela retenção" % r["seq"])
            else:
                if r["epoca"] not in inicio:
                    anc = self._ancora(host, r["epoca"])   # com retenção, a cadeia tem de começar logo depois da âncora
                    inicio[r["epoca"]] = anc["ate_seq"] + 1 if anc else self.db.um(
                        "SELECT MIN(seq) m FROM eventos WHERE host=? AND epoca=?", (host, r["epoca"]))["m"]
                if r["seq"] != inicio[r["epoca"]]:
                    problemas.append("seq %d: o evento anterior (seq %d) não está no banco" % (r["seq"], r["seq"] - 1))
        return {"eventos": len(brutos), "integro": not problemas, "problemas": problemas[:50]}

    def exportar_sessao(self, host, ses, boot=None, formato="html", quem="?"):
        """Gera o arquivo de uma investigação: (nome, tipo, bytes). formato = html ou json."""
        if formato not in ("html", "json"):
            raise Erro(400, "formato deve ser html ou json")
        s = self.sessao(host, ses, boot)
        if not s["eventos"]:
            raise Erro(404, "sessão não encontrada")
        brutos = self.db.q("SELECT id, epoca, seq, dados, hash, hash_anterior FROM eventos WHERE host=? AND boot_id=? AND ses=? "
                           "ORDER BY ts, seq", (host, s["boot_id"], int(ses)))
        hashes = {r["id"]: r["hash"] for r in brutos}
        for e in s["eventos"]:
            e["hash"] = hashes.get(e["id"])
        integ = self._integridade(host, brutos)
        # só o que não muda: o evento como o agente mandou e a cadeia (classificação e destaques podem ser refeitos)
        dados = {"host": host, "boot_id": s["boot_id"], "ses": int(ses),
                 "eventos": [{"epoca": r["epoca"], "seq": r["seq"], "hash": r["hash"], "hash_anterior": r["hash_anterior"],
                              "evento": json.loads(r["dados"])} for r in brutos]}
        dados_json = canonico(dados)
        sha = hashlib.sha256(dados_json.encode("utf-8")).hexdigest()
        gerado = time.time()
        nome = "investigacao-%s-sessao%d-%s.%s" % (re.sub(r"[^A-Za-z0-9._-]", "_", host), int(ses),
                                                   dt.datetime.fromtimestamp(gerado).strftime("%Y%m%d-%H%M"), formato)
        log.info("investigação exportada por %s: %s sessão %s (%s, %d eventos, sha256 %s)", quem, host, ses, formato,
                 len(brutos), sha[:16])
        if formato == "json":
            corpo = json.dumps({"gerado": _hora_completa(gerado), "gerado_ts": gerado, "por": quem, "versao": VERSAO,
                                "sha256_dados": sha, "integridade": integ, "alertas": s["alertas"], "dados": dados},
                               ensure_ascii=False, indent=1, default=str)
            return nome, "application/json; charset=utf-8", corpo.encode("utf-8")
        return nome, "text/html; charset=utf-8", investigacao_html(s, integ, quem, gerado, sha, dados_json).encode("utf-8")

    def _filtro_alertas(self, f):
        where, args = ["1=1"], []
        for campo, coluna in (("severidade", "severidade"), ("regra", "regra"), ("host", "host")):
            if f.get(campo):
                vals = [v for v in str(f[campo]).split(",") if v]
                where.append("%s IN (%s)" % (coluna, ",".join("?" * len(vals))))
                args += vals
        if f.get("usuario"):
            where.append("usuario = ?")
            args.append(f["usuario"])
        if f.get("texto"):
            where.append("(titulo LIKE ? OR detalhe LIKE ?)")
            args += ["%" + f["texto"] + "%"] * 2
        if f.get("pendentes") in ("1", 1, True, "true"):
            where.append("reconhecido = 0")
        if f.get("reconhecidos") in ("1", 1, True, "true"):
            where.append("reconhecido = 1")
        if f.get("desde"):
            where.append("ts >= ?")
            args.append(para_ts(f["desde"]))
        if f.get("ate"):
            where.append("ts <= ?")
            args.append(para_ts(f["ate"]))
        return where, args

    def alertas(self, f, limite=300):
        where, args = self._filtro_alertas(f)
        return self.db.q("SELECT * FROM alertas WHERE %s ORDER BY ts DESC, id DESC LIMIT ?" % " AND ".join(where),
                         args + [min(int(limite), 5000)])

    def reconhecer(self, quem, ids=None, filtro=None, nota=None, reabrir=False):
        """Marca alertas como vistos (ou reabre). `ids` = lista de ids; `filtro` = mesmos filtros da lista.

        Com filtro, só pega os pendentes que batem com ele. Sem ids nem filtro, não faz nada
        (para ninguém reconhecer tudo por engano).
        """
        if ids:
            ids = [int(i) for i in ids][:5000]
            where, args = ["id IN (%s)" % ",".join("?" * len(ids))], ids
        elif filtro and any(filtro.get(k) for k in ("regra", "host", "severidade", "usuario", "texto", "desde", "ate")):
            where, args = self._filtro_alertas(dict(filtro, pendentes=None, reconhecidos=None))
            where.append("reconhecido = %d" % (1 if reabrir else 0))
        else:
            raise Erro(400, "diga quais alertas (ids ou um filtro como regra/servidor)")
        if nota is not None:
            nota = str(nota)[:500]
        with self.db.escrita:
            c = self.db.con()
            if reabrir:
                cur = c.execute("UPDATE alertas SET reconhecido=0, reconhecido_por=NULL, reconhecido_em=NULL WHERE %s"
                                % " AND ".join(where), args)
            else:
                cur = c.execute("UPDATE alertas SET reconhecido=1, reconhecido_por=?, reconhecido_em=?, nota=COALESCE(?, nota) "
                                "WHERE %s" % " AND ".join(where), [quem, time.time(), nota] + args)
        return {"ok": True, "alterados": cur.rowcount}

    def hosts(self):
        out = []
        for h in self.db.q("SELECT nome, criado, ultimo_contato, ultimo_pulso, epoca, ultimo_seq, boot_id, condicoes, regras_esperadas "
                           "FROM hosts ORDER BY nome"):
            h["ultimo_pulso"] = json.loads(h["ultimo_pulso"] or "{}")
            cond = json.loads(h["condicoes"] or "{}")
            h["regras_referencia"] = h["regras_esperadas"] or cond.get("_regras_ref")
            h["condicoes"] = [k for k, v in cond.items() if v is True]
            h["sem_contato_s"] = round(time.time() - h["ultimo_contato"]) if h["ultimo_contato"] else None
            h["eventos"] = self.db.um("SELECT COUNT(*) n FROM eventos WHERE host=?", (h["nome"],))["n"]
            out.append(h)
        return out

    def verificar(self, host=None):
        """Recalcula o hash de cada evento guardado e a ligação com o anterior."""
        rel = []
        hosts = [host] if host else [h["nome"] for h in self.db.q("SELECT nome FROM hosts")]
        for nome in hosts:
            for ep in self.db.q("SELECT DISTINCT epoca FROM eventos WHERE host=?", (nome,)):
                ant_seq, ant_hash, total, problemas = None, None, 0, []
                anc = self._ancora(nome, ep["epoca"])
                if anc:
                    ant_seq, ant_hash = anc["ate_seq"], anc["hash"]
                for r in self.db.con().execute("SELECT id, seq, dados, hash, hash_anterior FROM eventos WHERE host=? AND epoca=? ORDER BY seq",
                                               (nome, ep["epoca"])):
                    total += 1
                    ev = json.loads(r["dados"])
                    if hash_evento(ev) != r["hash"] or ev.get("hash") != r["hash"]:
                        problemas.append("seq %d: conteúdo alterado no banco (id %d)" % (r["seq"], r["id"]))
                    if ant_seq is not None:
                        if r["seq"] != ant_seq + 1:
                            problemas.append("lacuna entre seq %d e %d" % (ant_seq, r["seq"]))
                        elif r["hash_anterior"] != ant_hash:
                            problemas.append("seq %d não aponta para o hash do seq %d" % (r["seq"], ant_seq))
                    ant_seq, ant_hash = r["seq"], r["hash"]
                rel.append({"host": nome, "epoca": ep["epoca"], "eventos": total, "integro": not problemas, "problemas": problemas[:50],
                            "apagados_retencao": anc["apagados"] if anc else 0})
        return rel

    def resumo(self):
        dia = time.time() - 86400
        return {
            "hosts": self.db.um("SELECT COUNT(*) n FROM hosts")["n"],
            "eventos_24h": self.db.um("SELECT COUNT(*) n FROM eventos WHERE ts>=?", (dia,))["n"],
            "comandos_root_24h": self.db.um("SELECT COUNT(*) n FROM eventos WHERE ts>=? AND tipo='exec' AND euid=0 AND auid NOT IN (0, ?) "
                                              "AND COALESCE(origem, 'digitado') = 'digitado'", (dia, AUID_VAZIO))["n"],
            "alertas_pendentes": self.db.um("SELECT COUNT(*) n FROM alertas WHERE reconhecido=0 AND severidade='alta'")["n"],
            "usuarios": [r["usuario"] for r in self.db.q("SELECT DISTINCT usuario FROM eventos WHERE usuario IS NOT NULL AND usuario != 'unset' ORDER BY usuario")],
            "servidores": [r["nome"] for r in self.db.q("SELECT nome FROM hosts ORDER BY nome")],
            "regras_alerta": [r["regra"] for r in self.db.q("SELECT DISTINCT regra FROM alertas ORDER BY regra")],
        }


# --------------------------------------------------------------------------
# Exportar investigação (um arquivo por sessão, para guardar como evidência)
# --------------------------------------------------------------------------
def _e(x):
    return html_mod.escape("" if x is None else str(x), quote=True)


def _hora_completa(ts):
    return dt.datetime.fromtimestamp(ts).strftime("%d/%m/%Y %H:%M:%S") if ts else "-"


def _so_hora(ts):
    return dt.datetime.fromtimestamp(ts).strftime("%H:%M:%S") if ts else "-"


def _automatico(e):
    return e.get("origem_cmd") in ("automatico", "sistema")


def _selo(pg):
    if not pg:
        return ""
    return '<span class="selo %s">⚠ %s</span>' % ("alto" if pg["nivel"] == "alto" else "atencao", _e(pg["motivo"]))


ROTULOS_TIPO = {"exec": "comando", "teclas": "teclas", "login": "login", "sessao_inicio": "início da sessão",
                "sessao_fim": "fim da sessão", "sudo": "sudo", "privilegio": "troca de usuário",
                "privilegio_fim": "fim da troca", "autenticacao": "autenticação", "arquivo": "arquivo vigiado",
                "conta": "conta", "servico": "serviço", "syscall": "chamada do sistema", "anomalia": "anomalia",
                "config_auditoria": "config. da auditoria", "daemon_auditoria": "auditd"}


def _detalhe(e):
    if e["tipo"] == "teclas":
        return (e.get("teclas") or "").strip()
    if e["tipo"] == "privilegio" and e.get("conta_destino"):
        return "%s → %s" % (e.get("programa") or "", e["conta_destino"])
    if e["tipo"] == "arquivo" and e.get("operacao"):
        return "%s: %s" % (e["operacao"], e.get("cmd") or "")
    return e.get("cmd") or e.get("exe") or ""


CSS_INVESTIGACAO = """
*{box-sizing:border-box}
body{font:14px/1.5 -apple-system,"Segoe UI",Roboto,Arial,sans-serif;color:#1b2430;background:#fff;margin:0;padding:32px;max-width:1100px;margin:auto}
h1{font-size:22px;margin:0 0 4px}h2{font-size:17px;margin:32px 0 10px;padding-bottom:4px;border-bottom:2px solid #1b2430}
.sutil{color:#5b6778;font-size:12px}
.fatos{display:grid;grid-template-columns:repeat(auto-fill,minmax(200px,1fr));gap:10px;margin-top:16px}
.fatos div{border:1px solid #d5dbe3;border-radius:6px;padding:8px 10px}
.fatos span{display:block;font-size:11px;color:#5b6778;text-transform:uppercase;letter-spacing:.03em}
.aviso{border-left:4px solid #b42318;background:#fef3f2;padding:8px 12px;margin:6px 0}
.aviso.media{border-color:#b54708;background:#fffaeb}.aviso.ok{border-color:#067647;background:#ecfdf3}
.term{background:#f4f6f9;border:1px solid #d5dbe3;border-radius:6px;padding:8px 0;font:13px/1.6 ui-monospace,Menlo,Consolas,monospace}
.term div{padding:0 12px;white-space:pre-wrap;word-break:break-all}
.term .root{background:#fdecec}.term .h{color:#5b6778;margin-right:10px}.term .p{color:#067647;margin-right:6px}.term .root .p{color:#b42318}
pre{background:#f4f6f9;border:1px solid #d5dbe3;border-radius:6px;padding:10px 12px;font:13px/1.5 ui-monospace,Menlo,Consolas,monospace;white-space:pre-wrap;word-break:break-all;margin:6px 0}
table{border-collapse:collapse;width:100%;font-size:13px}
th,td{text-align:left;padding:5px 8px;border-bottom:1px solid #e3e7ed;vertical-align:top}
th{font-size:11px;text-transform:uppercase;color:#5b6778}
td.cmd{font-family:ui-monospace,Menlo,Consolas,monospace;word-break:break-all}
td.n{white-space:nowrap}
.selo{display:inline-block;margin-left:8px;padding:0 6px;border-radius:4px;font:11px/18px -apple-system,Arial,sans-serif;white-space:nowrap}
.selo.alto{background:#b42318;color:#fff}.selo.atencao{background:#fdb022;color:#1b2430}
code{font:12px ui-monospace,Menlo,Consolas,monospace;word-break:break-all}
footer{margin-top:40px;font-size:12px;color:#5b6778}
tr,.term div,.aviso{break-inside:avoid}
@media print{body{padding:0}h2{break-after:avoid}}
"""


def investigacao_html(s, integ, quem, gerado, sha_dados, dados_json):
    evs = s["eventos"]
    usuario = next((e["usuario"] for e in evs if e.get("usuario") and e["usuario"] != "unset"), "?")
    origem = next((e["origem"] for e in evs if e.get("origem")), "local")
    digitados = [e for e in evs if e["tipo"] == "exec" and not _automatico(e)]
    autos = [e for e in evs if e["tipo"] == "exec" and _automatico(e)]
    teclas = [e for e in evs if e["tipo"] == "teclas"]
    root = [e for e in digitados if e.get("usuario_efetivo") == "root" and usuario != "root"]
    perigosos = [e for e in evs if e.get("perigo")]
    trocas = sorted({"%s → %s" % (e.get("programa") or "?", e.get("conta_destino") or "?") for e in evs if e["tipo"] == "privilegio"})
    alertas = [a for a in s["alertas"] if a.get("severidade") != "info"]
    host_curto = s["host"].split(".")[0]
    p = []
    p.append('<!DOCTYPE html><html lang="pt-BR"><head><meta charset="utf-8">'
             '<meta name="viewport" content="width=device-width,initial-scale=1">'
             '<title>Investigação: sessão %s de %s em %s</title><style>%s</style></head><body>'
             % (_e(s["ses"]), _e(usuario), _e(s["host"]), CSS_INVESTIGACAO))
    p.append('<h1>Investigação da sessão #%s de %s em %s</h1>' % (_e(s["ses"]), _e(usuario), _e(s["host"])))
    p.append('<div class="sutil">Gerado em %s (%s) por %s, na central de auditoria %s.</div>'
             % (_e(_hora_completa(gerado)), _e(time.strftime("%Z")), _e(quem), _e(VERSAO)))
    p.append('<div class="fatos">')
    for rot, val in (("Início", _hora_completa(evs[0]["ts"]) if evs else "-"),
                     ("Última atividade", _hora_completa(evs[-1]["ts"]) if evs else "-"),
                     ("Origem do acesso", origem), ("Comandos digitados", len(digitados)),
                     ("Digitados como root", len(root)), ("Comandos perigosos", len(perigosos)),
                     ("Trocas de usuário", ", ".join(trocas) or "nenhuma"), ("Alertas", len(alertas)),
                     ("Automáticos e sistema", len(autos)), ("Boot", (s.get("boot_id") or "?")[:8])):
        p.append('<div><span>%s</span>%s</div>' % (_e(rot), _e(val)))
    p.append('</div>')

    # integridade primeiro: é o que diz se dá para confiar no resto
    p.append('<h2>Integridade</h2>')
    if integ["integro"]:
        p.append('<div class="aviso ok">Os %d eventos desta sessão conferem com a cadeia de hashes enviada pelo agente: '
                 'nenhum foi alterado no banco da central e cada um aponta para o anterior.</div>' % integ["eventos"])
    else:
        p.append('<div class="aviso">A conferência encontrou problemas nos eventos desta sessão. Trate o conteúdo abaixo com cuidado.</div>')
        p.append('<pre>%s</pre>' % _e("\n".join(integ["problemas"])))

    p.append('<h2>Alertas</h2>')
    if alertas:
        p.append('<table><thead><tr><th>Quando</th><th>Gravidade</th><th>Alerta</th><th>Visto</th></tr></thead><tbody>')
        for a in alertas:
            visto = ("%s em %s" % (a.get("reconhecido_por") or "?", _hora_completa(a.get("reconhecido_em")))
                     if a.get("reconhecido") else "pendente")
            p.append('<tr><td class="n">%s</td><td>%s</td><td>%s%s</td><td>%s</td></tr>'
                     % (_e(_hora_completa(a["ts"])), _e(a["severidade"]), _e(a["titulo"]),
                        ('<div class="sutil">nota: %s</div>' % _e(a["nota"])) if a.get("nota") else "", _e(visto)))
        p.append('</tbody></table>')
    else:
        p.append('<p class="sutil">Nenhum alerta nesta sessão.</p>')

    p.append('<h2>Comandos digitados</h2>')
    p.append('<p class="sutil">Na ordem em que foram executados. Linhas em vermelho rodaram como root.</p>')
    if digitados:
        p.append('<div class="term">')
        for e in digitados:
            quem_sh = e.get("usuario_real") or e.get("usuario_efetivo") or usuario
            r = (e.get("usuario_efetivo") or quem_sh) == "root"
            falha = e.get("sucesso") in (0, False)
            p.append('<div class="%s"><span class="h">%s</span><span class="p">%s@%s:%s%s</span>%s%s%s</div>'
                     % ("root" if r else "", _e(_so_hora(e["ts"])), _e(quem_sh), _e(host_curto), _e(e.get("cwd") or "?"),
                        "#" if quem_sh == "root" else "$", _e(e.get("cmd")), " ✗ (terminou com erro)" if falha else "",
                        _selo(e.get("perigo"))))
        p.append('</div>')
    else:
        p.append('<p class="sutil">Nenhum comando digitado.</p>')

    p.append('<h2>Teclas gravadas</h2>')
    if teclas:
        for e in teclas:
            p.append('<div class="sutil">%s · digitado como %s%s</div><pre>%s</pre>'
                     % (_e(_hora_completa(e["ts"])), _e(e.get("usuario_real")), (" no " + _e(e.get("comm"))) if e.get("comm") else "",
                        _e((e.get("teclas") or "").strip())))
    else:
        p.append('<p class="sutil">Nada gravado pelo TTY nesta sessão (o pam_tty_audit grava ao fim de cada shell).</p>')

    p.append('<h2>Automáticos e do sistema</h2>')
    if autos:
        p.append('<table><thead><tr><th>Quando</th><th>Como</th><th>Veio de</th><th>Comando</th></tr></thead><tbody>')
        for e in autos:
            via = "login" if e.get("via") == "login" else (e.get("via") or ("sistema" if e.get("origem_cmd") == "sistema" else "-"))
            p.append('<tr><td class="n">%s</td><td>%s</td><td class="cmd">%s</td><td class="cmd">%s%s</td></tr>'
                     % (_e(_so_hora(e["ts"])), _e(e.get("usuario_efetivo")), _e(via), _e(e.get("cmd")), _selo(e.get("perigo"))))
        p.append('</tbody></table>')
    else:
        p.append('<p class="sutil">Nenhum.</p>')

    p.append('<h2>Linha do tempo completa</h2>')
    p.append('<table><thead><tr><th>Quando</th><th>Tipo</th><th>Como</th><th>Detalhe</th><th>Hash</th></tr></thead><tbody>')
    for e in evs:
        como = e.get("usuario_efetivo") if e["tipo"] == "exec" else e.get("usuario_real")
        p.append('<tr><td class="n">%s</td><td>%s%s</td><td>%s</td><td class="cmd">%s</td><td><code>%s</code></td></tr>'
                 % (_e(_hora_completa(e["ts"])), _e(ROTULOS_TIPO.get(e["tipo"], e["tipo"])),
                    " (automático)" if e["tipo"] == "exec" and _automatico(e) else "", _e(como),
                    _e(_detalhe(e)[:600]), _e((e.get("hash") or "")[:12])))
    p.append('</tbody></table>')

    p.append('<footer><p>Os dados originais de cada evento, como o agente mandou, vão no bloco JSON no fim deste arquivo '
             '(veja o código-fonte da página). SHA-256 dos dados (JSON com as chaves em ordem e sem espaços): <code>%s</code>. O mesmo valor sai no campo '
             '<code>sha256_dados</code> de <code>sudo auditoria exportar %s %s --formato json</code>, enquanto os '
             'eventos estiverem no banco.</p></footer>' % (_e(sha_dados), _e(s["host"]), _e(s["ses"])))
    # os dados brutos vão junto, sem virar código: o navegador não executa application/json
    # ("<" vira \\u003c: o JSON é o mesmo, e nada dentro dele fecha ou abre tag)
    p.append('<script type="application/json" id="dados">%s</script>' % dados_json.replace("<", "\\u003c"))
    p.append('</body></html>')
    return "\n".join(p)


# --------------------------------------------------------------------------
# HTTP
# --------------------------------------------------------------------------
TIPOS_MIME = {".html": "text/html; charset=utf-8", ".js": "application/javascript; charset=utf-8",
              ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml", ".png": "image/png"}


class Manipulador(http.server.BaseHTTPRequestHandler):
    nucleo = None
    server_version = "auditoria-central/" + VERSAO
    sys_version = ""
    tentativas = {}

    def log_message(self, fmt, *args):
        log.debug("%s %s", self.client_address[0], fmt % args)

    def _json(self, obj, codigo=200, extra=None):
        corpo = json.dumps(obj, ensure_ascii=False, default=str).encode()
        self.send_response(codigo)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(corpo)))
        self.send_header("Cache-Control", "no-store")
        self._seguranca()
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(corpo)

    def _seguranca(self):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:")

    def _corpo(self, maximo=20 * 1024 * 1024):
        n = int(self.headers.get("Content-Length") or 0)
        if n > maximo:
            raise Erro(413, "corpo grande demais")
        return self.rfile.read(n) if n else b""

    # ---- sessão do painel ----
    def _token(self, usuario):
        conf = self.nucleo.conf
        dados = base64.urlsafe_b64encode(canonico({"u": usuario, "exp": int(time.time()) + 12 * 3600}).encode()).decode()
        ass = hmac.new(conf["segredo_sessao"].encode(), dados.encode(), hashlib.sha256).hexdigest()
        return dados + "." + ass

    def _logado(self):
        ck = self.headers.get("Cookie") or ""
        m = re.search(r"(?:^|;\s*)aud_sessao=([^;]+)", ck)
        if not m or "." not in m.group(1):
            return None
        dados, ass = m.group(1).rsplit(".", 1)
        esperado = hmac.new(self.nucleo.conf["segredo_sessao"].encode(), dados.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(esperado, ass):
            return None
        try:
            info = json.loads(base64.urlsafe_b64decode(dados.encode()))
        except ValueError:
            return None
        return info["u"] if info.get("exp", 0) > time.time() else None

    def _cookie(self, valor, idade):
        seguro = "; Secure" if self.nucleo.conf.get("tls") else ""
        return "aud_sessao=%s; HttpOnly; SameSite=Strict; Path=/; Max-Age=%d%s" % (valor, idade, seguro)

    # ---- roteamento ----
    def do_POST(self):
        try:
            rota = urllib.parse.urlparse(self.path).path
            corpo = self._corpo()
            if rota in ("/api/v1/eventos", "/api/v1/pulso"):
                h = self.nucleo.autenticar(self.headers, corpo)
                dados = json.loads(corpo.decode("utf-8"))
                if rota.endswith("eventos"):
                    return self._json(self.nucleo.receber_eventos(h, dados))
                return self._json(self.nucleo.receber_pulso(h, dados))
            if rota == "/api/v1/login":
                ip = self.client_address[0]
                falhas = [t for t in self.tentativas.get(ip, []) if time.time() - t < 300]
                if len(falhas) >= 10:
                    return self._json({"erro": "muitas tentativas; espere alguns minutos"}, 429)
                d = json.loads(corpo.decode() or "{}")
                conf = self.nucleo.conf
                if d.get("usuario") == conf["usuario"] and conferir_senha(d.get("senha", ""), conf["senha_hash"]):
                    self.tentativas.pop(ip, None)
                    return self._json({"ok": True}, extra={"Set-Cookie": self._cookie(self._token(d["usuario"]), 12 * 3600)})
                falhas.append(time.time())
                self.tentativas[ip] = falhas
                time.sleep(1)
                return self._json({"erro": "usuário ou senha incorretos"}, 401)
            if rota == "/api/v1/logout":
                return self._json({"ok": True}, extra={"Set-Cookie": self._cookie("", 0)})
            if rota.startswith("/api/v1/alertas") or rota.startswith("/api/v1/hosts/"):
                quem = self._logado()
                if not quem:
                    return self._json({"erro": "faça login"}, 401)
                if self.headers.get("X-Requested-With") != "painel":
                    return self._json({"erro": "requisição recusada"}, 403)
                d = json.loads(corpo.decode() or "{}")
                n = self.nucleo
                m = re.match(r"^/api/v1/alertas/(\d+)/(reconhecer|reabrir)$", rota)
                if m:
                    return self._json(n.reconhecer(quem, ids=[m.group(1)], nota=d.get("nota"), reabrir=m.group(2) == "reabrir"))
                if rota in ("/api/v1/alertas/reconhecer", "/api/v1/alertas/reabrir"):
                    return self._json(n.reconhecer(quem, ids=d.get("ids"), filtro=d.get("filtro"), nota=d.get("nota"),
                                                   reabrir=rota.endswith("reabrir")))
                m = re.match(r"^/api/v1/hosts/([A-Za-z0-9._\-]{1,100})/regras-esperadas$", rota)
                if m:
                    return self._json(n.definir_regras_esperadas(m.group(1), d.get("valor")))
            self._json({"erro": "não encontrado"}, 404)
        except Erro as e:
            self._json({"erro": str(e)}, e.codigo)
        except (ValueError, KeyError, TypeError) as e:
            self._json({"erro": "requisição inválida: %s" % e}, 400)
        except Exception:
            log.exception("erro no POST %s", self.path)
            self._json({"erro": "erro interno"}, 500)

    def do_GET(self):
        try:
            u = urllib.parse.urlparse(self.path)
            q = {k: v[-1] for k, v in urllib.parse.parse_qs(u.query).items()}
            if u.path == "/saude":
                return self._json({"ok": True, "versao": VERSAO})
            if u.path.startswith("/api/"):
                quem = self._logado()
                if not quem:
                    return self._json({"erro": "faça login"}, 401)
                n = self.nucleo
                if u.path == "/api/v1/sessao/exportar":
                    nome, tipo, corpo = n.exportar_sessao(q["host"], q["ses"], q.get("boot"), q.get("formato", "html"), quem)
                    self.send_response(200)
                    self.send_header("Content-Type", tipo)
                    self.send_header("Content-Length", str(len(corpo)))
                    self.send_header("Content-Disposition", 'attachment; filename="%s"' % nome)
                    self.send_header("Cache-Control", "no-store")
                    self._seguranca()
                    self.end_headers()
                    self.wfile.write(corpo)
                    return
                rotas = {
                    "/api/v1/eventos": lambda: n.buscar(q, q.get("limite", 200)),
                    "/api/v1/sessoes": lambda: n.sessoes(q, q.get("limite", 200)),
                    "/api/v1/sessao": lambda: n.sessao(q["host"], q["ses"], q.get("boot")),
                    "/api/v1/alertas": lambda: n.alertas(q, q.get("limite", 300)),
                    "/api/v1/hosts": n.hosts,
                    "/api/v1/verificar": lambda: n.verificar(q.get("host")),
                    "/api/v1/resumo": n.resumo,
                    "/api/v1/eu": lambda: {"usuario": self._logado()},
                }
                if u.path in rotas:
                    return self._json(rotas[u.path]())
                return self._json({"erro": "não encontrado"}, 404)
            arquivo = "index.html" if u.path in ("/", "/index.html") else u.path.lstrip("/")
            if "/" in arquivo or ".." in arquivo:
                return self._json({"erro": "não encontrado"}, 404)
            caminho = os.path.join(DIR_WEB, arquivo)
            if not os.path.isfile(caminho):
                return self._json({"erro": "não encontrado"}, 404)
            with open(caminho, "rb") as f:
                corpo = f.read()
            self.send_response(200)
            self.send_header("Content-Type", TIPOS_MIME.get(os.path.splitext(arquivo)[1], "application/octet-stream"))
            self.send_header("Content-Length", str(len(corpo)))
            self._seguranca()
            self.end_headers()
            self.wfile.write(corpo)
        except Erro as e:
            self._json({"erro": str(e)}, e.codigo)
        except (ValueError, KeyError) as e:
            self._json({"erro": "parâmetro inválido: %s" % e}, 400)
        except Exception:
            log.exception("erro no GET %s", self.path)
            self._json({"erro": "erro interno"}, 500)


class Servidor(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


# --------------------------------------------------------------------------
# Configuração e linha de comando
# --------------------------------------------------------------------------
def carregar_conf(caminho):
    cp = configparser.ConfigParser(interpolation=None)
    if not os.path.exists(caminho):
        sys.exit("configuração %s não existe; rode: auditoria_central.py -c %s iniciar" % (caminho, caminho))
    cp.read(caminho)
    c, p = cp["central"], cp["painel"]
    return {
        "escutar": c.get("escutar", "0.0.0.0"), "porta": c.getint("porta", 8443),
        "banco": c.get("banco", "/var/lib/auditoria-central/auditoria.db"),
        "certificado": c.get("certificado", ""), "chave_tls": c.get("chave_tls", ""),
        "retencao_dias": c.getint("retencao_dias", 14), "limite_sem_contato": c.getint("limite_sem_contato", 120),
        "usuario": p.get("usuario", "admin"), "senha_hash": p.get("senha_hash", ""),
        "segredo_sessao": p.get("segredo_sessao", ""),
        # serviços cujo fim gera alerta (separados por espaço); os oneshot de backup/healthcheck ficam de fora
        "servicos_criticos": c.get("servicos_criticos", ""),
    }


def iniciar(caminho, args):
    if os.path.exists(caminho) and not args.forcar:
        sys.exit("%s já existe (use --forcar para recriar)" % caminho)
    senha = args.senha or os.environ.get("AUDITORIA_SENHA")
    if not senha:
        senha = getpass.getpass("Senha do painel (usuário %s): " % args.usuario)
        if senha != getpass.getpass("Repita: "):
            sys.exit("senhas diferentes")
    if len(senha) < 10:
        sys.exit("use uma senha com pelo menos 10 caracteres")
    cp = configparser.ConfigParser(interpolation=None)
    cp["central"] = {"escutar": "0.0.0.0", "porta": str(args.porta), "banco": args.banco,
                     "certificado": args.certificado or "", "chave_tls": args.chave_tls or "",
                     "retencao_dias": "14", "limite_sem_contato": "120"}
    cp["painel"] = {"usuario": args.usuario, "senha_hash": hash_senha(senha), "segredo_sessao": secrets.token_hex(32)}
    d = os.path.dirname(caminho)
    if d:
        os.makedirs(d, exist_ok=True)
    fd = os.open(caminho, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        cp.write(f)
    Banco(args.banco)
    print("Configuração criada em %s e banco em %s" % (caminho, args.banco))


def tabela(linhas, colunas):
    larg = {c: max([len(c)] + [len(str(l.get(c, "") if l.get(c) is not None else "")) for l in linhas]) for c in colunas}
    larg = {c: min(v, 70) for c, v in larg.items()}
    print("  ".join(c.ljust(larg[c]) for c in colunas))
    for l in linhas:
        print("  ".join(str(l.get(c) if l.get(c) is not None else "")[:70].ljust(larg[c]) for c in colunas))


def _reclassificar_fundo(nucleo):
    try:
        n = nucleo.reclassificar()
        if n:
            log.info("%d comandos antigos classificados entre digitados e automáticos", n)
    except Exception:
        log.exception("falha ao classificar comandos antigos")


def main():
    ap = argparse.ArgumentParser(description="Central de auditoria de usuários Linux")
    ap.add_argument("-c", "--conf", default=CONF_PADRAO)
    ap.add_argument("-v", "--verbose", action="store_true")
    sub = ap.add_subparsers(dest="cmd", required=True)
    i = sub.add_parser("iniciar")
    i.add_argument("--banco", default="/var/lib/auditoria-central/auditoria.db")
    i.add_argument("--porta", type=int, default=8443)
    i.add_argument("--certificado")
    i.add_argument("--chave-tls")
    i.add_argument("--usuario", default="admin")
    i.add_argument("--senha", help="(evite: fica no histórico; prefira digitar ou AUDITORIA_SENHA)")
    i.add_argument("--forcar", action="store_true")
    sub.add_parser("servir")
    ha = sub.add_parser("host-adicionar")
    ha.add_argument("nome")
    b = sub.add_parser("buscar")
    for o in ("usuario", "host", "tipo", "desde", "ate", "texto", "ses"):
        b.add_argument("--" + o)
    b.add_argument("--como-root", action="store_true")
    b.add_argument("--perigosos", action="store_true", help="só comandos perigosos (rm -rf, chmod 777, userdel...)")
    b.add_argument("--limite", type=int, default=100)
    b.add_argument("--json", action="store_true")
    s = sub.add_parser("sessoes")
    for o in ("usuario", "host", "desde", "ate"):
        s.add_argument("--" + o)
    se = sub.add_parser("sessao")
    se.add_argument("host")
    se.add_argument("ses", type=int, help="número da sessão (coluna ses do comando sessoes)")
    se.add_argument("--boot")
    se.add_argument("--teclas", action="store_true", help="mostra só o que foi digitado")
    ex = sub.add_parser("exportar", help="gera o arquivo de uma investigação (HTML para ler/imprimir, JSON para guardar)")
    ex.add_argument("host")
    ex.add_argument("ses", type=int, help="número da sessão (coluna ses do comando sessoes)")
    ex.add_argument("--boot")
    ex.add_argument("--formato", choices=("html", "json"), default="html")
    ex.add_argument("-o", "--saida", help="arquivo de saída (padrão: a tela; use > arquivo.html)")
    ex.add_argument("--por", default=os.environ.get("SUDO_USER") or os.environ.get("USER") or "cli")
    al = sub.add_parser("alertas")
    for o in ("severidade", "host", "desde", "ate", "regra", "usuario", "texto"):
        al.add_argument("--" + o)
    al.add_argument("--pendentes", action="store_true")
    al.add_argument("--limite", type=int, default=300)
    rc = sub.add_parser("reconhecer", help="marca alertas como vistos")
    rc.add_argument("ids", nargs="*", type=int)
    for o in ("regra", "host", "severidade", "desde", "ate", "usuario"):
        rc.add_argument("--" + o)
    rc.add_argument("--nota")
    rc.add_argument("--por", default=os.environ.get("SUDO_USER") or os.environ.get("USER") or "cli")
    rc.add_argument("--reabrir", action="store_true")
    re_ = sub.add_parser("regras-esperadas", help="quantas regras de auditoria o servidor deve ter")
    re_.add_argument("host")
    re_.add_argument("valor", help="número, 'auto' (usa a quantidade atual) ou 'nenhum'")
    rcl = sub.add_parser("reclassificar", help="separa digitados de automáticos nos comandos já guardados")
    rcl.add_argument("--host")
    rcl.add_argument("--tudo", action="store_true", help="refaz também os já classificados")
    v = sub.add_parser("verificar")
    v.add_argument("--host")
    sub.add_parser("retencao", help="apaga agora os eventos mais velhos que retencao_dias (a central também faz isso de hora em hora)")
    a = ap.parse_args()
    logging.basicConfig(level=logging.DEBUG if a.verbose else logging.INFO,
                        format="%(asctime)s %(name)s %(levelname)s %(message)s")
    if a.cmd == "iniciar":
        return iniciar(a.conf, a)
    conf = carregar_conf(a.conf)
    nucleo = Nucleo(conf)

    if a.cmd == "servir":
        Manipulador.nucleo = nucleo
        srv = Servidor((conf["escutar"], conf["porta"]), Manipulador)
        if conf["certificado"]:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.load_cert_chain(conf["certificado"], conf["chave_tls"])
            srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
            conf["tls"] = True
        else:
            log.warning("rodando SEM TLS: use só atrás de um proxy HTTPS ou em rede de laboratório")
        threading.Thread(target=nucleo.vigiar, daemon=True).start()
        threading.Thread(target=_reclassificar_fundo, args=(nucleo,), daemon=True).start()
        log.info("central %s ouvindo em %s:%d (%s)", VERSAO, conf["escutar"], conf["porta"], "https" if conf.get("tls") else "http")
        srv.serve_forever()
    elif a.cmd == "host-adicionar":
        if not re.match(r"^[A-Za-z0-9._\-]{1,100}$", a.nome):
            sys.exit("nome inválido (use letras, números, ponto, hífen)")
        chave = secrets.token_hex(32)
        try:
            nucleo.db.con().execute("INSERT INTO hosts(nome, chave, criado) VALUES(?,?,?)", (a.nome, chave, time.time()))
        except sqlite3.IntegrityError:
            sys.exit("servidor %s já cadastrado" % a.nome)
        print("Servidor %s cadastrado. Coloque em /etc/auditoria-agente/agente.conf (chmod 600):\n" % a.nome)
        print("[agente]\nhost = %s\ncentral = https://SEU-SERVIDOR-CENTRAL:%d\nchave = %s\nca = /etc/auditoria-agente/ca.pem" % (a.nome, conf["porta"], chave))
    elif a.cmd == "buscar":
        f = {k: getattr(a, k) for k in ("usuario", "host", "tipo", "desde", "ate", "texto", "ses")}
        f["como_root"] = a.como_root
        f["so_perigosos"] = a.perigosos
        r = nucleo.buscar(f, a.limite)
        if a.json:
            print(json.dumps(r, ensure_ascii=False, indent=1))
            return
        for l in r:
            l["quando"] = hora(l["ts"])
            l["como"] = l["usuario_efetivo"] if l["tipo"] == "exec" else l["usuario_real"]
            if l.get("ses") == AUID_VAZIO:  # processo sem login (serviço, cron, boot)
                l["ses"], l["usuario"] = "-", "(sistema)"
            pg = l.get("perigo")
            l["perigo"] = ("ALTO: " if pg["nivel"] == "alto" else "atenção: ") + pg["motivo"] if pg else ""
        tabela(list(reversed(r)), ["quando", "host", "ses", "usuario", "como", "tipo", "cmd"] + (["perigo"] if any(l["perigo"] for l in r) else []))
    elif a.cmd == "sessoes":
        r = nucleo.sessoes(vars(a))
        for l in r:
            l["inicio"], l["fim"] = hora(l["inicio"]), hora(l["fim"])
        tabela(r, ["inicio", "fim", "host", "ses", "usuario", "origem", "processos", "como_root", "elevacoes", "alertas"])
    elif a.cmd == "sessao":
        s = nucleo.sessao(a.host, a.ses, a.boot)
        print("Sessão %s no servidor %s (boot %s)\n" % (s["ses"], s["host"], (s["boot_id"] or "?")[:8]))
        for e in s["eventos"]:
            if a.teclas and e["tipo"] != "teclas":
                continue
            como = e.get("usuario_efetivo") if e["tipo"] == "exec" else e.get("usuario_real")
            marca = "#" if como == "root" else "$"
            if e["tipo"] == "teclas":
                print("%s  [%s digitou como %s]" % (hora(e["ts"]), e["usuario"], como))
                for l in (e.get("teclas") or "").splitlines():
                    print("      > " + l)
            else:
                print("%s  %-8s %-6s %s %s" % (hora(e["ts"]), e["tipo"], como or "", marca, e["cmd"] or ""))
        for al_ in s["alertas"]:
            print("ALERTA %s: %s" % (al_["severidade"], al_["titulo"]))
    elif a.cmd == "exportar":
        try:
            nome, _, corpo = nucleo.exportar_sessao(a.host, a.ses, a.boot, a.formato, a.por)
        except Erro as e:
            sys.exit(str(e))
        if a.saida:
            with open(a.saida, "wb") as f:
                f.write(corpo)
            print("investigação salva em %s" % a.saida, file=sys.stderr)
        else:
            sys.stdout.buffer.write(corpo)
            if sys.stdout.isatty():
                print("\n(dica: sudo auditoria exportar %s %s > %s)" % (a.host, a.ses, nome), file=sys.stderr)
    elif a.cmd == "alertas":
        r = nucleo.alertas(vars(a), a.limite)
        for l in r:
            l["quando"] = hora(l["ts"])
            l["visto"] = (l.get("reconhecido_por") or "sim") if l["reconhecido"] else ""
        tabela(list(reversed(r)), ["id", "quando", "severidade", "host", "regra", "visto", "titulo"])
    elif a.cmd == "reconhecer":
        filtro = {k: getattr(a, k) for k in ("regra", "host", "severidade", "desde", "ate", "usuario")}
        try:
            r = nucleo.reconhecer(a.por, ids=a.ids, filtro=filtro, nota=a.nota, reabrir=a.reabrir)
        except Erro as e:
            sys.exit(str(e))
        print("%d alerta(s) %s" % (r["alterados"], "reabertos" if a.reabrir else "marcados como vistos"))
    elif a.cmd == "regras-esperadas":
        try:
            r = nucleo.definir_regras_esperadas(a.host, a.valor)
        except Erro as e:
            sys.exit(str(e))
        print("%s: %s" % (a.host, ("%d regras esperadas" % r["regras_esperadas"]) if r["regras_esperadas"]
                          else "sem quantidade fixa (usa a maior quantidade estável como referência)"))
    elif a.cmd == "reclassificar":
        print("%d comandos classificados" % nucleo.reclassificar(a.host, a.tudo))
    elif a.cmd == "retencao":
        r = nucleo.aplicar_retencao()
        if not r["dias"]:
            print("retenção desligada (retencao_dias = 0): nada foi apagado")
        else:
            print("retenção de %d dias: %d eventos e %d alertas reconhecidos apagados" % (r["dias"], r["eventos"], r["alertas"]))
    elif a.cmd == "verificar":
        r = nucleo.verificar(a.host)
        ok = True
        for l in r:
            extra = ("  (%d antigos apagados pela retenção)" % l["apagados_retencao"]) if l.get("apagados_retencao") else ""
            print("%-20s época %s  %6d eventos  %s%s" % (l["host"], l["epoca"], l["eventos"],
                                                         "ÍNTEGRO" if l["integro"] else "PROBLEMAS", extra))
            for p in l["problemas"]:
                print("    - " + p)
            ok = ok and l["integro"]
        sys.exit(0 if ok else 2)


if __name__ == "__main__":
    main()
