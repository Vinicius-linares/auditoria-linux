#!/usr/bin/env python3
"""
Agente de auditoria de atividade de usuários Linux.

Lê os eventos do auditd (como plugin do auditd ou seguindo o arquivo de log),
transforma em eventos simples (comando executado, teclas digitadas, sudo, su,
login, mudança na configuração da auditoria...), grava num spool local
encadeado por hash e envia para a central por HTTPS, assinado com HMAC.

Só usa a biblioteca padrão do Python 3 (3.8+), para rodar em qualquer servidor.

Modos:
  coletor   lê eventos do auditd (stdin como plugin, ou --arquivo) e grava no spool
  enviador  envia o spool para a central e manda "pulsos" com o estado do auditd
  status    mostra o estado do spool local
"""
import argparse
import configparser
import hashlib
import hmac
import json
import logging
import os
import pwd
import grp
import re
import secrets
import shlex
import signal
import socket
import sqlite3
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

VERSAO = "1.1.1"
GENESIS = "0" * 64
CONF_PADRAO = "/etc/auditoria-agente/agente.conf"
log = logging.getLogger("auditoria-agente")

# --------------------------------------------------------------------------
# Leitura do formato do auditd
# --------------------------------------------------------------------------
RE_CAB = re.compile(r"^type=(\S+) msg=audit\((\d+\.\d+):(\d+)\):\s?(.*)$")
RE_CAMPO = re.compile(r"([A-Za-z0-9_\-\[\]]+)=('[^']*'|\"[^\"]*\"|\S*)")
RE_HEX = re.compile(r"^(?:[0-9A-F]{2})+$")
SEP_ENRIQ = "\x1d"  # separa a parte "enriquecida" (nomes) da parte crua

# Tipos de registro que não fazem parte de um evento de syscall (sem EOE)
AVULSOS = {
    "USER_CMD", "USER_START", "USER_END", "USER_LOGIN", "USER_LOGOUT", "USER_AUTH",
    "USER_ACCT", "USER_ERR", "USER_CHAUTHTOK", "USER_MGMT", "USER_TTY", "USER_ROLE_CHANGE",
    "CRED_ACQ", "CRED_DISP", "CRED_REFR", "LOGIN", "TTY",
    "DAEMON_START", "DAEMON_END", "DAEMON_ABORT", "DAEMON_CONFIG", "DAEMON_ROTATE",
    "DAEMON_RESUME", "ADD_USER", "DEL_USER", "ADD_GROUP", "DEL_GROUP", "GRP_MGMT",
    "SERVICE_START", "SERVICE_STOP", "SYSTEM_BOOT", "SYSTEM_SHUTDOWN", "SYSTEM_RUNLEVEL",
    "ANOM_ABEND", "ANOM_PROMISCUOUS", "ANOM_LOGIN_FAILURES", "ANOM_LOGIN_TIME",
    "ANOM_LOGIN_SESSIONS", "ANOM_LOGIN_LOCATION", "ANOM_ROOT_TRANS", "FEATURE_CHANGE",
}

TECLAS_ESPECIAIS = {
    "\x1b[A": "<cima>", "\x1b[B": "<baixo>", "\x1b[C": "<dir>", "\x1b[D": "<esq>",
    "\x1bOA": "<cima>", "\x1bOB": "<baixo>", "\x1bOC": "<dir>", "\x1bOD": "<esq>",
    "\x1b[H": "<home>", "\x1b[F": "<end>", "\x1b[3~": "<del>",
    "\x1b[200~": "", "\x1b[201~": "",  # marcas de "colar" (bracketed paste)
}


def decodificar(valor, sempre_hex=False):
    """Valor de campo do auditd: "texto" é literal; sem aspas e em hex é decodificado."""
    if valor is None:
        return None
    if len(valor) >= 2 and valor[0] == '"' and valor[-1] == '"':
        return valor[1:-1]
    if valor in ("(null)", "?", "(none)"):
        return None
    if RE_HEX.match(valor) and (sempre_hex or len(valor) >= 2):
        try:
            return bytes.fromhex(valor).decode("utf-8", "replace")
        except ValueError:
            return valor
    return valor


def campos(texto):
    """Extrai os pares chave=valor de um trecho de registro."""
    return {k: v for k, v in RE_CAMPO.findall(texto)}


def ler_linha(linha):
    """Converte uma linha do auditd em dict: tipo, ts, serial, campos, nomes."""
    linha = linha.rstrip("\n")
    m = RE_CAB.match(linha)
    if not m:
        return None
    tipo, ts, serial, resto = m.group(1), float(m.group(2)), int(m.group(3)), m.group(4)
    cru, _, enriq = resto.partition(SEP_ENRIQ)
    c = campos(cru)
    interno = c.get("msg")
    if interno and interno.startswith("'"):
        c.update({"m_" + k: v for k, v in campos(interno.strip("'")).items()})
    nomes = {k: decodificar(v) for k, v in campos(enriq).items()} if enriq else {}
    return {"tipo": tipo, "ts": ts, "serial": serial, "c": c, "nomes": nomes}


def nome_usuario(uid, nomes=None, chave=None):
    if uid is None:
        return None
    if nomes and chave and nomes.get(chave):
        return nomes[chave]
    try:
        uid = int(uid)
    except (TypeError, ValueError):
        return str(uid)
    if uid in (4294967295, -1):
        return "unset"
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return str(uid)


def inteiro(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def teclas_legiveis(dados):
    """Transforma bytes de terminal (pam_tty_audit) em texto legível."""
    saida, i = [], 0
    while i < len(dados):
        achou = False
        if dados[i] == "\x1b":
            for seq, rotulo in TECLAS_ESPECIAIS.items():
                if dados.startswith(seq, i):
                    saida.append(rotulo)
                    i += len(seq)
                    achou = True
                    break
            if not achou:
                m = re.match(r"\x1b\[[0-9;]*[A-Za-z~]", dados[i:])
                if m:
                    i += len(m.group(0))
                    continue
        if achou:
            continue
        ch = dados[i]
        if ch in "\r\n":
            saida.append("\n")
        elif ch in ("\x7f", "\x08"):
            if saida and saida[-1] not in ("\n",) and not saida[-1].startswith("<"):
                saida.pop()
            else:
                saida.append("<bs>")
        elif ch == "\t":
            saida.append("<tab>")
        elif ch == "\x03":
            saida.append("<^C>\n")
        elif ch == "\x04":
            saida.append("<^D>\n")
        elif ord(ch) < 32:
            saida.append("<^%s>" % chr(ord(ch) + 64))
        else:
            saida.append(ch)
        i += 1
    return "".join(saida)


def juntar_argv(argv):
    return " ".join(a if a and re.match(r"^[\w@%+=:,./\-]+$", a) else shlex.quote(a) for a in argv)


# --------------------------------------------------------------------------
# Montagem de eventos (agrupa as linhas de um mesmo serial)
# --------------------------------------------------------------------------
class Montador:
    """Agrupa registros do auditd por serial e entrega eventos normalizados."""

    def __init__(self, entregar, modo_arquivo=False, espera=2.0):
        self.entregar = entregar
        self.modo_arquivo = modo_arquivo
        self.espera = espera
        self.abertos = {}  # serial -> {"regs": [...], "t": time, "n": nº da linha}
        self.n = 0
        self.tty_vistos = {}  # (ses, hash) -> ts, para remover duplicata do sudo
        self.lock = threading.Lock()

    def linha(self, texto):
        r = ler_linha(texto)
        if not r:
            return
        with self.lock:
            s = r["serial"]
            self.n += 1
            if self.modo_arquivo:  # no arquivo não há EOE: fecha o que ficou para trás
                for outro in [k for k, g in self.abertos.items() if k != s and self.n - g["n"] > 40]:
                    self._fechar(outro)
            if r["tipo"] == "EOE":
                if s in self.abertos:
                    self._fechar(s)
                return
            g = self.abertos.setdefault(s, {"regs": [], "t": time.time()})
            g["regs"].append(r)
            g["t"], g["n"] = time.time(), self.n
            if r["tipo"] == "PROCTITLE":  # último registro de um evento de syscall
                self._fechar(s)
            elif r["tipo"] in AVULSOS and not any(x["tipo"] == "SYSCALL" for x in g["regs"]):
                self._fechar(s)

    def vencer(self):
        """Fecha grupos parados há mais de `espera` segundos."""
        with self.lock:
            agora = time.time()
            for s in [k for k, g in self.abertos.items() if agora - g["t"] > self.espera]:
                self._fechar(s)

    def esvaziar(self):
        with self.lock:
            for s in list(self.abertos):
                self._fechar(s)

    def _fechar(self, serial):
        g = self.abertos.pop(serial, None)
        if not g:
            return
        try:
            for ev in normalizar(g["regs"]):
                # o sudo (com use_pty) repassa ao programa de dentro o que foi digitado; o shell
                # de dentro já grava as mesmas teclas, então a cópia do sudo só duplica
                if ev["tipo"] == "teclas" and (ev.get("comm") == "sudo" or self._tty_repetido(ev)):
                    continue
                self.entregar(ev)
        except Exception:  # um registro estranho não pode derrubar o coletor
            log.exception("falha ao normalizar serial %s", serial)

    def _tty_repetido(self, ev):
        chave = (ev.get("ses"), hashlib.sha1(ev.get("teclas", "").encode()).hexdigest())
        agora = ev["ts"]
        for k in [k for k, t in self.tty_vistos.items() if agora - t > 10]:
            del self.tty_vistos[k]
        if chave in self.tty_vistos:
            return True
        self.tty_vistos[chave] = agora
        return False


# O que um evento de arquivo fez. As regras "-w ... -p wa" disparam também quando um
# programa só abre o arquivo com permissão de escrita, sem mudar nada. Por isso a
# ação é tirada da syscall, das flags do open e do tipo de cada caminho.
O_CREAT, O_TRUNC, O_APPEND = 0o100, 0o1000, 0o2000
POS_FLAGS = {"open": 1, "openat": 2}
ACOES_ALTERAM = {"criou", "apagou", "renomeou", "sobrescreveu", "acrescentou", "abriu para escrita",
                 "mudou permissões", "mudou dono", "mudou atributos", "alterou"}


# Números das syscalls no x86_64, para quando o log não vem "enriquecido" com os nomes
SC_X86_64 = {2: "open", 257: "openat", 437: "openat2", 85: "creat", 76: "truncate", 77: "ftruncate",
             82: "rename", 264: "renameat", 316: "renameat2", 87: "unlink", 263: "unlinkat", 84: "rmdir",
             90: "chmod", 91: "fchmod", 268: "fchmodat", 92: "chown", 93: "fchown", 94: "lchown", 260: "fchownat",
             83: "mkdir", 258: "mkdirat", 86: "link", 265: "linkat", 88: "symlink", 266: "symlinkat",
             59: "execve", 322: "execveat", 188: "setxattr", 189: "lsetxattr", 190: "fsetxattr",
             197: "removexattr", 198: "lremovexattr", 199: "fremovexattr", 132: "utime", 235: "utimes", 280: "utimensat"}


def acao_arquivo(syscall, args, tipos_caminho):
    sc = (syscall or "").lower()
    if sc.isdigit():
        sc = SC_X86_64.get(int(sc), sc)
    tipos = {(t or "").upper() for t in tipos_caminho}
    if sc.startswith("rename"):
        return "renomeou"
    if sc in ("unlink", "unlinkat", "rmdir"):
        return "apagou"
    if sc in ("execve", "execveat"):
        return "executou"
    if sc in ("chmod", "fchmod", "fchmodat", "fchmodat2"):
        return "mudou permissões"
    if sc in ("chown", "fchown", "lchown", "fchownat"):
        return "mudou dono"
    if "xattr" in sc:
        return "mudou atributos"
    if sc in ("utime", "utimes", "utimensat", "futimesat"):
        return "mudou data"
    if sc in ("truncate", "ftruncate"):
        return "sobrescreveu"
    if sc in ("mkdir", "mkdirat", "link", "linkat", "symlink", "symlinkat", "mknod", "mknodat"):
        return "criou"
    if sc in ("open", "openat", "creat", "openat2"):
        if "CREATE" in tipos:
            return "criou"
        if sc == "creat":
            return "sobrescreveu"
        try:
            flags = int(args[POS_FLAGS[sc]], 16)
        except (KeyError, IndexError, ValueError, TypeError):
            return "abriu para escrita"
        if flags & O_TRUNC:
            return "sobrescreveu"
        if flags & O_APPEND:
            return "acrescentou"
        if flags & 3:
            return "abriu para escrita"
        return "leu"
    if "DELETE" in tipos:
        return "apagou"
    if "CREATE" in tipos:
        return "criou"
    return "alterou"


def _base(r, c, n):
    return {
        "ts": r["ts"], "serial": r["serial"],
        "auid": inteiro(c.get("auid")), "usuario": nome_usuario(c.get("auid"), n, "AUID"),
        "uid": inteiro(c.get("uid")), "usuario_real": nome_usuario(c.get("uid"), n, "UID"),
        "ses": inteiro(c.get("ses")), "pid": inteiro(c.get("pid")),
    }


def normalizar(regs):
    """Recebe os registros de um serial e devolve 0..n eventos simples."""
    por_tipo = {}
    for r in regs:
        por_tipo.setdefault(r["tipo"], []).append(r)
    eventos = []
    sc = por_tipo.get("SYSCALL", [None])[0]

    if sc:
        c, n = sc["c"], sc["nomes"]
        chave = decodificar(c.get("key"))
        nome_sc = n.get("SYSCALL") or c.get("syscall")
        ev = _base(sc, c, n)
        ev.update({
            "euid": inteiro(c.get("euid")), "usuario_efetivo": nome_usuario(c.get("euid"), n, "EUID"),
            "ppid": inteiro(c.get("ppid")), "tty": decodificar(c.get("tty")),
            "comm": decodificar(c.get("comm")), "exe": decodificar(c.get("exe")),
            "sucesso": c.get("success") == "yes", "chave": chave, "syscall": nome_sc,
        })
        cwd = por_tipo.get("CWD")
        if cwd:
            ev["cwd"] = decodificar(cwd[0]["c"].get("cwd"))
        if "EXECVE" in por_tipo and nome_sc in ("execve", "execveat", "59", "322", "11", "358"):
            ev["tipo"] = "exec"
            ev["argv"] = argv_de(por_tipo["EXECVE"])
            ev["cmd"] = juntar_argv(ev["argv"])
        elif nome_sc in ("execve", "execveat") and chave == "aud_exec":
            # execve que falhou: ENOENT é só a busca no PATH (ruído); o resto interessa
            if c.get("exit") == "-2" or c.get("success") == "yes":
                return eventos
            nomes_path = [decodificar(p["c"].get("name")) for p in por_tipo.get("PATH", [])]
            ev.update(tipo="exec", argv=[], cmd="(falhou: %s) %s" % (c.get("exit"), " ".join(x for x in nomes_path if x)))
        elif chave and chave.startswith("aud_"):
            ev["tipo"] = "arquivo" if por_tipo.get("PATH") else "syscall"
            caminhos = []
            for p in por_tipo.get("PATH", []):
                nome = decodificar(p["c"].get("name"))
                if nome:
                    caminhos.append({"nome": nome, "tipo": p["c"].get("nametype")})
            ev["caminhos"] = caminhos
            ev["acao"] = acao_arquivo(nome_sc, [c.get("a%d" % i) for i in range(4)], [x["tipo"] for x in caminhos])
            alvo = " ".join(x["nome"] for x in caminhos if (x["tipo"] or "").upper() != "PARENT") \
                or " ".join(x["nome"] for x in caminhos)
            ev["cmd"] = ("%s %s" % (ev["acao"], alvo)).strip() if alvo else nome_sc
            pt = por_tipo.get("PROCTITLE")
            if pt:
                ev["processo"] = decodificar(pt[0]["c"].get("proctitle"), True).replace("\x00", " ")
        else:
            ev = None
        if ev:
            eventos.append(ev)
        for cc in por_tipo.get("CONFIG_CHANGE", []):
            eventos.append(_config(cc))
        return eventos

    for r in regs:
        c, n, t = r["c"], r["nomes"], r["tipo"]
        ev = _base(r, c, n)
        exe = decodificar(c.get("m_exe")) or ""
        res = c.get("m_res") or c.get("res")
        ev["sucesso"] = res in ("success", "1", "yes")
        ev["exe"] = exe or None
        ev["tty"] = decodificar(c.get("m_terminal")) or decodificar(c.get("tty"))
        acct = decodificar(c.get("m_acct"))
        prog = os.path.basename(exe)
        if t == "TTY":
            bruto = decodificar(c.get("data"), True) or ""
            ev.update(tipo="teclas", comm=decodificar(c.get("comm")), teclas=teclas_legiveis(bruto), sucesso=True)
            ev["cmd"] = ev["teclas"].strip().replace("\n", " ⏎ ")
        elif t == "USER_CMD":
            ev.update(tipo="sudo", cmd=decodificar(c.get("m_cmd"), True), cwd=decodificar(c.get("m_cwd")))
        elif t in ("USER_START", "USER_END") and prog in ("su", "sudo", "runuser", "doas"):
            ev.update(tipo="privilegio" if t == "USER_START" else "privilegio_fim", conta_destino=acct, programa=prog)
            ev["cmd"] = "%s → %s" % (prog, acct)
        elif t in ("USER_START", "USER_END", "USER_LOGIN", "USER_LOGOUT"):
            if t == "USER_LOGIN":
                ev["tipo"] = "login"
            elif t in ("USER_END", "USER_LOGOUT"):
                ev["tipo"] = "sessao_fim"
            else:
                ev["tipo"] = "sessao_inicio"
            ev.update(conta_destino=acct or nome_usuario(c.get("m_id"), n, "ID"), programa=prog,
                      origem=decodificar(c.get("m_addr")) or decodificar(c.get("m_hostname")))
            ev["cmd"] = "%s %s de %s" % (prog or "?", ev["conta_destino"] or "?", ev["origem"] or "local")
        elif t == "USER_AUTH":
            ev.update(tipo="autenticacao", conta_destino=acct, programa=prog,
                      origem=decodificar(c.get("m_addr")), cmd="%s → %s" % (prog, acct))
        elif t in ("ADD_USER", "DEL_USER", "ADD_GROUP", "DEL_GROUP", "USER_MGMT", "GRP_MGMT", "USER_CHAUTHTOK"):
            alvo = (decodificar(c.get("m_acct")) or decodificar(c.get("m_grp"))
                    or (nome_usuario(c.get("m_id"), n, "ID") if c.get("m_id") else None))
            ev.update(tipo="conta", operacao=decodificar(c.get("m_op")) or t, cmd="%s %s" % (t, alvo or ""), programa=prog)
        elif t == "CONFIG_CHANGE":
            ev = _config(r)
        elif t.startswith("DAEMON_"):
            ev.update(tipo="daemon_auditoria", operacao=t, cmd="%s %s" % (t, c.get("op", "")), sucesso=True)
        elif t in ("SERVICE_START", "SERVICE_STOP"):
            unidade = decodificar(c.get("m_unit"))
            ev.update(tipo="servico", operacao=t, unidade=unidade, cmd="%s %s" % (t, unidade))
        elif t.startswith("ANOM_"):
            ev.update(tipo="anomalia", operacao=t, comm=decodificar(c.get("comm")), exe=decodificar(c.get("exe")), cmd=t)
        elif t in ("SYSTEM_BOOT", "SYSTEM_SHUTDOWN"):
            ev.update(tipo="sistema", operacao=t, cmd=t)
        else:
            continue
        eventos.append(ev)
    return eventos


def _config(r):
    c, n = r["c"], r["nomes"]
    ev = _base(r, c, n)
    detalhe = " ".join("%s=%s" % (k, v) for k, v in c.items() if k not in ("auid", "ses", "subj", "pid", "uid"))
    ev.update(tipo="config_auditoria", operacao=c.get("op"), cmd=detalhe, sucesso=c.get("res") in ("1", "success"))
    return ev


def argv_de(regs_execve):
    """Monta o argv a partir dos registros EXECVE (inclui argumentos longos a1[0] a1[1]...)."""
    c = {}
    for r in regs_execve:
        c.update(r["c"])
    argc = inteiro(c.get("argc")) or 0
    argv = []
    for i in range(argc):
        k = "a%d" % i
        if k in c:
            argv.append(decodificar(c[k], True) or "")
        elif ("%s_len" % k) in c:
            partes, j = [], 0
            while "%s[%d]" % (k, j) in c:
                partes.append(c["%s[%d]" % (k, j)])
                j += 1
            argv.append(decodificar("".join(p.strip('"') for p in partes), True) or "")
    return argv


# --------------------------------------------------------------------------
# Spool local encadeado por hash
# --------------------------------------------------------------------------
def canonico(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def hash_evento(ev):
    sem = {k: v for k, v in ev.items() if k != "hash"}
    return hashlib.sha256(canonico(sem).encode("utf-8")).hexdigest()


def boot_id():
    try:
        with open("/proc/sys/kernel/random/boot_id") as f:
            return f.read().strip()
    except OSError:
        return "desconhecido"


class Spool:
    def __init__(self, caminho, host):
        self.caminho, self.host = caminho, host
        self.lock = threading.Lock()
        self._abrir()

    def _abrir(self):
        caminho = self.caminho
        d = os.path.dirname(caminho)
        if d:
            os.makedirs(d, mode=0o700, exist_ok=True)
        antiga = os.umask(0o077)  # spool e arquivos -wal/-shm só para o root
        try:
            self.db = sqlite3.connect(caminho, timeout=30, check_same_thread=False, isolation_level=None)
            self.db.execute("PRAGMA journal_mode=WAL")
        finally:
            os.umask(antiga)
        self.db.execute("PRAGMA busy_timeout=30000")
        self.db.execute("CREATE TABLE IF NOT EXISTS eventos (seq INTEGER PRIMARY KEY, corpo TEXT NOT NULL, enviado INTEGER NOT NULL DEFAULT 0)")
        self.db.execute("CREATE TABLE IF NOT EXISTS estado (chave TEXT PRIMARY KEY, valor TEXT)")
        try:
            os.chmod(caminho, 0o600)
        except OSError:
            pass
        if self.estado("epoca") is None:
            self.definir("epoca", secrets.token_hex(8))
        self.ino = os.stat(caminho).st_ino
        self.boot = boot_id()

    def sumiu(self):
        """Se o arquivo do spool foi apagado ou trocado, reabre (nova época) e devolve a época antiga."""
        try:
            if os.stat(self.caminho).st_ino == self.ino:
                return None
        except FileNotFoundError:
            pass
        with self.lock:
            antiga = self.estado("epoca")
            try:
                self.db.close()
            except sqlite3.Error:
                pass
            self._abrir()
        return antiga or "?"

    def estado(self, chave, padrao=None):
        r = self.db.execute("SELECT valor FROM estado WHERE chave=?", (chave,)).fetchone()
        return r[0] if r else padrao

    def definir(self, chave, valor):
        self.db.execute("INSERT INTO estado(chave, valor) VALUES(?,?) ON CONFLICT(chave) DO UPDATE SET valor=excluded.valor", (chave, str(valor)))

    def adicionar(self, ev):
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                ult = self.db.execute("SELECT seq, corpo FROM eventos ORDER BY seq DESC LIMIT 1").fetchone()
                if ult:
                    seq, anterior = ult[0] + 1, json.loads(ult[1])["hash"]
                else:
                    seq = int(self.estado("ultimo_seq", "0")) + 1
                    anterior = self.estado("ultimo_hash", GENESIS)
                ev = dict(ev)
                ev.update(host=self.host, boot_id=self.boot, epoca=self.estado("epoca"), seq=seq, hash_anterior=anterior)
                ev = {k: v for k, v in ev.items() if v is not None}
                ev["hash"] = hash_evento(ev)
                self.db.execute("INSERT INTO eventos(seq, corpo) VALUES(?,?)", (seq, canonico(ev)))
                self.db.execute("COMMIT")
            except Exception:
                self.db.execute("ROLLBACK")
                raise
        return ev

    def pendentes(self, limite=500):
        return [json.loads(r[0]) for r in self.db.execute(
            "SELECT corpo FROM eventos WHERE enviado=0 ORDER BY seq LIMIT ?", (limite,))]

    def confirmar(self, ate_seq):
        with self.lock:
            self.db.execute("UPDATE eventos SET enviado=1 WHERE seq<=? AND enviado=0", (ate_seq,))
            # guarda só os últimos enviados; o último fica sempre (ancora da cadeia)
            ult = self.db.execute("SELECT seq, corpo FROM eventos WHERE enviado=1 ORDER BY seq DESC LIMIT 1").fetchone()
            if ult:
                self.definir("ultimo_seq", ult[0])
                self.definir("ultimo_hash", json.loads(ult[1])["hash"])
                self.db.execute("DELETE FROM eventos WHERE enviado=1 AND seq < ?", (ult[0] - 5000,))

    def contagem(self):
        p = self.db.execute("SELECT COUNT(*), MIN(seq), MAX(seq) FROM eventos WHERE enviado=0").fetchone()
        u = self.db.execute("SELECT MAX(seq) FROM eventos").fetchone()[0]
        return {"pendentes": p[0], "primeiro_pendente": p[1], "ultimo_seq": u or int(self.estado("ultimo_seq", "0"))}


# --------------------------------------------------------------------------
# Configuração
# --------------------------------------------------------------------------
def carregar_conf(caminho):
    cp = configparser.ConfigParser()
    if caminho and os.path.exists(caminho):
        st = os.stat(caminho)
        if st.st_mode & 0o077:
            log.warning("%s pode ser lido por outros usuários; use chmod 600", caminho)
        cp.read(caminho)
    s = cp["agente"] if cp.has_section("agente") else {}
    return {
        "host": s.get("host") or socket.gethostname(),
        "central": (s.get("central") or "").rstrip("/"),
        "chave": s.get("chave") or "",
        "ca": s.get("ca") or "",
        "spool": s.get("spool") or "/var/lib/auditoria-agente/spool.db",
        "intervalo_envio": float(s.get("intervalo_envio") or 2),
        "intervalo_pulso": float(s.get("intervalo_pulso") or 30),
        "arquivo_log": s.get("arquivo_log") or "/var/log/audit/audit.log",
    }


# --------------------------------------------------------------------------
# Coletor
# --------------------------------------------------------------------------
def coletor(conf, arquivo=None, desde_inicio=False, uma_vez=False):
    spool = Spool(conf["spool"], conf["host"])
    contador = {"n": 0}

    def entregar(ev):
        spool.adicionar(ev)
        contador["n"] += 1

    montador = Montador(entregar, modo_arquivo=bool(arquivo))
    parar = threading.Event()

    def pulso_coletor():
        while not parar.wait(5):
            montador.vencer()
            antiga = spool.sumiu()
            if antiga:
                entregar({"tipo": "anomalia", "ts": time.time(), "operacao": "spool_apagado", "sucesso": False,
                          "cmd": "spool local %s foi apagado ou trocado (época anterior %s)" % (spool.caminho, antiga)})
            try:
                spool.definir("coletor_pulso", time.time())
                spool.definir("coletor_pid", os.getpid())
            except sqlite3.Error:
                pass

    def sair(*_):
        parar.set()
        montador.esvaziar()
        os._exit(0)

    signal.signal(signal.SIGTERM, sair)
    signal.signal(signal.SIGHUP, signal.SIG_IGN)  # auditd manda HUP ao recarregar
    spool.definir("coletor_pulso", time.time())
    spool.definir("coletor_pid", os.getpid())
    threading.Thread(target=pulso_coletor, daemon=True).start()
    # evento próprio: deixa registrado quando o coletor (re)começa
    entregar({"tipo": "agente", "ts": time.time(), "operacao": "coletor_iniciado",
              "cmd": "coletor iniciado (%s)" % ("arquivo " + arquivo if arquivo else "plugin auditd"),
              "versao": VERSAO, "sucesso": True})

    if not arquivo:
        for linha in sys.stdin:
            montador.linha(linha)
        montador.esvaziar()
        return
    seguir_arquivo(arquivo, montador, spool, entregar, desde_inicio, uma_vez, parar)


def seguir_arquivo(caminho, montador, spool, entregar, desde_inicio, uma_vez, parar):
    """Segue o arquivo de log como `tail -F`, guardando a posição no spool.
    Se o arquivo encolher sem rotação (truncado), registra uma anomalia."""
    pos_salva = int(spool.estado("arquivo_pos", "-1"))
    ino_salvo = spool.estado("arquivo_inode")
    f = open(caminho, "r", errors="replace")
    st = os.fstat(f.fileno())
    if desde_inicio or uma_vez:
        f.seek(0)
    elif ino_salvo == str(st.st_ino) and 0 <= pos_salva <= st.st_size:
        f.seek(pos_salva)
    else:
        f.seek(0, os.SEEK_END)
    ultimo_salvo = time.time()
    while not parar.is_set():
        linha = f.readline()
        if linha:
            if not linha.endswith("\n"):  # linha ainda sendo escrita
                time.sleep(0.2)
                f.seek(f.tell() - len(linha.encode("utf-8", "replace")))
                continue
            montador.linha(linha)
            if time.time() - ultimo_salvo > 1:
                spool.definir("arquivo_pos", f.tell())
                spool.definir("arquivo_inode", os.fstat(f.fileno()).st_ino)
                ultimo_salvo = time.time()
            continue
        montador.esvaziar()
        spool.definir("arquivo_pos", f.tell())
        spool.definir("arquivo_inode", os.fstat(f.fileno()).st_ino)
        if uma_vez:
            return
        time.sleep(0.5)
        try:
            st_novo = os.stat(caminho)
        except FileNotFoundError:
            entregar({"tipo": "anomalia", "ts": time.time(), "operacao": "log_removido",
                      "cmd": "arquivo %s sumiu" % caminho, "sucesso": False})
            while not os.path.exists(caminho) and not parar.is_set():
                time.sleep(1)
            f = open(caminho, "r", errors="replace")
            continue
        atual = os.fstat(f.fileno())
        if st_novo.st_ino != atual.st_ino:  # rotação normal
            resto = f.read()
            for l in resto.splitlines(True):
                montador.linha(l)
            f.close()
            f = open(caminho, "r", errors="replace")
        elif st_novo.st_size < f.tell():
            entregar({"tipo": "anomalia", "ts": time.time(), "operacao": "log_truncado",
                      "cmd": "%s encolheu de %d para %d bytes sem rotação" % (caminho, f.tell(), st_novo.st_size),
                      "sucesso": False})
            f.seek(0)


# --------------------------------------------------------------------------
# Enviador
# --------------------------------------------------------------------------
class Central:
    def __init__(self, conf):
        self.url = conf["central"]
        self.host = conf["host"]
        self.chave = conf["chave"].encode()
        self.ctx = None
        if self.url.startswith("https"):
            self.ctx = ssl.create_default_context(cafile=conf["ca"] or None)

    def post(self, caminho, corpo):
        dados = canonico(corpo).encode("utf-8")
        ts = str(int(time.time()))
        assinatura = hmac.new(self.chave, ts.encode() + b"\n" + self.host.encode() + b"\n" + dados, hashlib.sha256).hexdigest()
        req = urllib.request.Request(self.url + caminho, data=dados, method="POST", headers={
            "Content-Type": "application/json", "X-Host": self.host, "X-Timestamp": ts,
            "X-Assinatura": assinatura, "User-Agent": "auditoria-agente/" + VERSAO})
        with urllib.request.urlopen(req, timeout=20, context=self.ctx) as r:
            return json.loads(r.read().decode())


def estado_auditd():
    """Lê `auditctl -s` e conta as regras carregadas."""
    st = {"ativo": False}
    try:
        out = subprocess.run(["auditctl", "-s"], capture_output=True, text=True, timeout=10).stdout
        for l in out.splitlines():
            p = l.split()
            if len(p) >= 2:
                st[p[0]] = p[1]
        st["regras"] = len([l for l in subprocess.run(["auditctl", "-l"], capture_output=True, text=True, timeout=10)
                            .stdout.splitlines() if l.startswith("-")])
        st["ativo"] = st.get("pid", "0") != "0" and os.path.exists("/proc/%s" % st.get("pid", "0"))
    except (OSError, subprocess.SubprocessError) as e:
        st["erro"] = str(e)
    return {
        "ativo": st["ativo"], "enabled": inteiro(st.get("enabled")), "pid": inteiro(st.get("pid")),
        "perdidos": inteiro(st.get("lost")), "backlog": inteiro(st.get("backlog")),
        "regras": st.get("regras"), "imutavel": st.get("enabled") == "2",
        "loginuid_imutavel": st.get("loginuid_immutable") == "1", "erro": st.get("erro"),
    }


def enviador(conf, uma_vez=False):
    if not conf["central"] or not conf["chave"]:
        sys.exit("configure 'central' e 'chave' em %s" % CONF_PADRAO)
    spool = Spool(conf["spool"], conf["host"])
    central = Central(conf)
    ultimo_pulso, espera = 0.0, conf["intervalo_envio"]
    while True:
        try:
            spool.sumiu()
            lote = spool.pendentes(500)
            if lote:
                r = central.post("/api/v1/eventos", {"host": conf["host"], "eventos": lote})
                spool.confirmar(int(r["ultimo_seq"]))
                log.info("enviados %d eventos (até seq %s)", len(lote), r["ultimo_seq"])
            if time.time() - ultimo_pulso >= conf["intervalo_pulso"] or uma_vez:
                cont = spool.contagem()
                pulso_col = float(spool.estado("coletor_pulso", "0"))
                central.post("/api/v1/pulso", {
                    "host": conf["host"], "ts": time.time(), "boot_id": boot_id(), "versao": VERSAO,
                    "epoca": spool.estado("epoca"), "auditd": estado_auditd(),
                    "coletor_idade": round(time.time() - pulso_col, 1), "spool": cont,
                })
                ultimo_pulso = time.time()
            espera = conf["intervalo_envio"]
            if uma_vez and not spool.pendentes(1):
                return
            if lote and len(lote) == 500:
                continue
        except urllib.error.HTTPError as e:
            log.error("central recusou (%s): %s", e.code, e.read()[:300])
            espera = min(espera * 2, 60)
        except (urllib.error.URLError, OSError, ValueError) as e:
            log.warning("central indisponível: %s (eventos ficam no spool)", e)
            espera = min(espera * 2, 60)
        if uma_vez:
            return
        time.sleep(espera)


def main():
    ap = argparse.ArgumentParser(description="Agente de auditoria de usuários Linux")
    ap.add_argument("-c", "--conf", default=CONF_PADRAO)
    ap.add_argument("-v", "--verbose", action="store_true")
    sub = ap.add_subparsers(dest="modo", required=True)
    c = sub.add_parser("coletor", help="lê eventos do auditd e grava no spool")
    c.add_argument("--arquivo", help="seguir um arquivo de log em vez de ler do stdin (plugin)")
    c.add_argument("--desde-inicio", action="store_true", help="ler o arquivo desde o começo")
    c.add_argument("--uma-vez", action="store_true", help="ler o arquivo até o fim e sair (importação)")
    c.add_argument("--host", help="sobrescreve o nome do servidor (útil para importar logs de outra máquina)")
    c.add_argument("--spool", help="sobrescreve o caminho do spool")
    e = sub.add_parser("enviador", help="envia o spool para a central")
    e.add_argument("--uma-vez", action="store_true")
    e.add_argument("--host")
    e.add_argument("--spool")
    s = sub.add_parser("status", help="mostra o estado do spool")
    s.add_argument("--spool")
    a = ap.parse_args()
    logging.basicConfig(level=logging.DEBUG if a.verbose else logging.INFO,
                        format="%(asctime)s %(name)s %(levelname)s %(message)s", stream=sys.stderr)
    conf = carregar_conf(a.conf)
    if getattr(a, "host", None):
        conf["host"] = a.host
    if getattr(a, "spool", None):
        conf["spool"] = a.spool
    if a.modo == "coletor":
        coletor(conf, a.arquivo, a.desde_inicio, a.uma_vez)
    elif a.modo == "enviador":
        enviador(conf, a.uma_vez)
    else:
        sp = Spool(conf["spool"], conf["host"])
        print(json.dumps({"host": conf["host"], "epoca": sp.estado("epoca"), **sp.contagem(),
                          "auditd": estado_auditd()}, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
