"""Testes da central: autenticação dos agentes, cadeia de hash, lacunas, alertas e verificação.

Rodar:  python3 -m unittest discover -s testes -v
"""
import hashlib
import hmac
import json
import os
import ssl
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request

AQUI = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(AQUI, "..", "agente"))
sys.path.insert(0, os.path.join(AQUI, "..", "central"))
import auditoria_agente as ag  # noqa: E402
import auditoria_central as ce  # noqa: E402
from test_agente import eventos_da_amostra  # noqa: E402


def nucleo_novo():
    d = tempfile.mkdtemp()
    conf = {"banco": os.path.join(d, "a.db"), "limite_sem_contato": 120, "retencao_dias": 0,
            "usuario": "admin", "senha_hash": ce.hash_senha("senha-de-teste-123"), "segredo_sessao": "x" * 64}
    n = ce.Nucleo(conf)
    n.db.con().execute("INSERT INTO hosts(nome, chave, criado) VALUES('srv1', 'k' , 0)")
    return n, d


def lote(sp, evs):
    return [sp.adicionar(e) for e in evs]


class TestIngestao(unittest.TestCase):
    def setUp(self):
        self.n, self.d = nucleo_novo()
        self.sp = ag.Spool(os.path.join(self.d, "spool.db"), "srv1")
        self.h = self.n.db.um("SELECT * FROM hosts WHERE nome='srv1'")

    def enviar(self, evs):
        return self.n.receber_eventos(self.n.db.um("SELECT * FROM hosts WHERE nome='srv1'"), {"host": "srv1", "eventos": evs})

    def alertas(self):
        return [a["regra"] for a in self.n.alertas({})]

    def test_amostra_real_inteira(self):
        evs = lote(self.sp, eventos_da_amostra())
        r = self.enviar(evs)
        self.assertEqual(r["ultimo_seq"], len(evs))
        sess = {(s["usuario"], s["ses"]) for s in self.n.sessoes({})}
        self.assertEqual(sess, {("vinicius", 21), ("bob", 22)})
        root_vinicius = self.n.buscar({"usuario": "vinicius", "como_root": "1", "tipo": "exec"})
        self.assertIn("useradd -m eve", [e["cmd"] for e in root_vinicius])
        self.assertIn("historico", self.alertas())   # bob: history -c
        self.assertIn("virou_root", self.alertas())
        self.assertIn("falha_sudo", self.alertas())  # bob não está no sudoers
        self.assertTrue(all(v["integro"] for v in self.n.verificar()))

    def test_dois_comandos_no_mesmo_instante_geram_dois_alertas(self):
        base = {"tipo": "exec", "auid": 1000, "usuario": "vinicius", "ses": 3, "sucesso": True}
        evs = lote(self.sp, [dict(base, ts=10.0, argv=["auditctl", "-D"], cmd="auditctl -D"),
                             dict(base, ts=11.0, argv=["auditctl", "-e", "0"], cmd="auditctl -e 0")]
                   + [{"tipo": "config_auditoria", "operacao": "remove_rule", "auid": 1000, "usuario": "vinicius",
                       "ses": 3, "ts": 10.5, "sucesso": True, "cmd": "op=remove_rule key=k%d res=1" % i} for i in range(5)])
        self.enviar(evs)
        self.assertEqual(self.alertas().count("auditctl"), 2)
        self.assertEqual(self.alertas().count("config_auditoria"), 1)

    def test_reenvio_e_idempotente(self):
        evs = lote(self.sp, [{"tipo": "exec", "ts": 1.0, "cmd": "ls"}])
        self.enviar(evs)
        r = self.enviar(evs)
        self.assertEqual(r["gravados"], 0)
        self.assertEqual(self.n.db.um("SELECT COUNT(*) n FROM eventos")["n"], 1)

    def test_evento_adulterado_recusado(self):
        evs = lote(self.sp, [{"tipo": "exec", "ts": 1.0, "cmd": "rm -rf /var/log/audit"}])
        evs[0]["cmd"] = "ls"  # alguém editou o spool sem recalcular o hash
        with self.assertRaises(ce.Erro):
            self.enviar(evs)
        self.assertIn("lote_adulterado", self.alertas())

    def test_lacuna_detectada(self):
        evs = lote(self.sp, [{"tipo": "exec", "ts": float(i), "cmd": str(i)} for i in range(5)])
        self.enviar(evs[:2])
        self.enviar(evs[4:])  # seq 3 e 4 "sumiram" do spool
        self.assertIn("lacuna", self.alertas())
        v = self.n.verificar()[0]
        self.assertFalse(v["integro"])

    def test_cadeia_quebrada(self):
        evs = lote(self.sp, [{"tipo": "exec", "ts": float(i), "cmd": str(i)} for i in range(3)])
        falso = dict(evs[2], hash_anterior="f" * 64)
        falso["hash"] = ag.hash_evento(falso)  # hash recalculado, mas sem ligação com o anterior
        self.enviar(evs[:2])
        self.enviar([falso])
        self.assertIn("cadeia_quebrada", self.alertas())

    def test_spool_apagado_vira_epoca_nova(self):
        self.enviar(lote(self.sp, [{"tipo": "exec", "ts": 1.0, "cmd": "a"}]))
        sp2 = ag.Spool(os.path.join(self.d, "outro.db"), "srv1")
        self.enviar(lote(sp2, [{"tipo": "exec", "ts": 2.0, "cmd": "b"}]))
        self.assertIn("epoca_nova", self.alertas())
        self.assertEqual(self.n.db.um("SELECT COUNT(*) n FROM eventos")["n"], 2)

    def test_banco_adulterado_aparece_na_verificacao(self):
        self.enviar(lote(self.sp, [{"tipo": "exec", "ts": 1.0, "cmd": "cat /etc/shadow"}]))
        d = self.n.db.um("SELECT id, dados FROM eventos")
        self.n.db.con().execute("UPDATE eventos SET dados=? WHERE id=?", (d["dados"].replace("shadow", "hosts"), d["id"]))
        v = self.n.verificar()[0]
        self.assertFalse(v["integro"])
        self.assertIn("conteúdo alterado", v["problemas"][0])

    def test_pulso_gera_alertas_de_estado(self):
        h = lambda: self.n.db.um("SELECT * FROM hosts WHERE nome='srv1'")
        bom = {"boot_id": "b1", "coletor_idade": 1, "auditd": {"ativo": True, "enabled": 1, "regras": 22, "perdidos": 0}}
        self.n.receber_pulso(h(), bom)
        self.n.receber_pulso(h(), dict(bom, auditd={"ativo": True, "enabled": 0, "regras": 0, "perdidos": 5}))
        regras = self.alertas()
        for r in ("auditoria_desligada", "regras_removidas", "sem_regras", "eventos_perdidos"):
            self.assertIn(r, regras)
        self.n.receber_pulso(h(), dict(bom, auditd={"ativo": False, "enabled": 0, "regras": 0, "perdidos": 5}))
        self.n.receber_pulso(h(), dict(bom, auditd={"ativo": False, "enabled": 0, "regras": 0, "perdidos": 5}))
        self.assertEqual(self.alertas().count("auditd_parado"), 1)  # não repete a cada pulso


class TestRegras(unittest.TestCase):
    def regras(self, cmd, **extra):
        argv = cmd.split()
        ev = {"tipo": "exec", "argv": argv, "cmd": cmd, "auid": 1000, "usuario": "vinicius", "sucesso": True}
        ev.update(extra)
        return [r[1] for r in ce.regras_evento(ev)]

    def test_tentativas_de_desligar(self):
        self.assertIn("auditctl", self.regras("auditctl -D"))
        self.assertIn("auditctl", self.regras("auditctl -e 0"))
        self.assertNotIn("auditctl", self.regras("auditctl -l"))
        self.assertIn("servico_auditoria", self.regras("systemctl stop auditd"))
        self.assertIn("servico_auditoria", self.regras("service auditd stop"))
        self.assertIn("matar_auditoria", self.regras("pkill -f auditoria_agente"))
        self.assertIn("logs_auditoria", self.regras("rm -f /var/log/audit/audit.log"))
        self.assertIn("logs_auditoria", self.regras("shred -u /var/lib/auditoria-agente/spool.db"))
        self.assertEqual(self.regras("ls -la /tmp"), [])

    def test_historico(self):
        ev = {"tipo": "teclas", "teclas": "ls\nunset HISTFILE\n", "usuario": "bob", "auid": 1001}
        self.assertEqual([r[1] for r in ce.regras_evento(ev)], ["historico"])

    def test_config_recusada_pelo_kernel(self):
        ev = {"tipo": "config_auditoria", "operacao": "set", "cmd": "op=set audit_enabled=0 old=2 res=0",
              "auid": 1000, "usuario": "vinicius", "sucesso": False}
        titulos = [r[2] for r in ce.regras_evento(ev)]
        self.assertTrue(titulos and "recusado" in titulos[0])

    def test_tty_set_normal_nao_alerta(self):
        ev = {"tipo": "config_auditoria", "operacao": "tty_set", "auid": 1000, "usuario": "vinicius",
              "cmd": "op=tty_set old-enabled=0 new-enabled=1 old-log_passwd=0 new-log_passwd=0 res=1"}
        self.assertEqual(ce.regras_evento(ev), [])


class TestHTTP(unittest.TestCase):
    """Sobe a central de verdade (HTTP local) e fala com ela como o agente fala."""

    @classmethod
    def setUpClass(cls):
        cls.n, cls.d = nucleo_novo()
        ce.Manipulador.nucleo = cls.n
        cls.srv = ce.Servidor(("127.0.0.1", 0), ce.Manipulador)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.url = "http://127.0.0.1:%d" % cls.srv.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def central(self, chave="k"):
        return ag.Central({"central": self.url, "host": "srv1", "chave": chave, "ca": ""})

    def test_envio_assinado(self):
        sp = ag.Spool(os.path.join(self.d, "h.db"), "srv1")
        evs = lote(sp, [{"tipo": "exec", "ts": time.time(), "cmd": "whoami", "auid": 1000, "usuario": "vinicius"}])
        r = self.central().post("/api/v1/eventos", {"host": "srv1", "eventos": evs})
        self.assertTrue(r["ok"])

    def test_chave_errada_recusada(self):
        with self.assertRaises(urllib.error.HTTPError) as e:
            self.central("chave-errada").post("/api/v1/pulso", {"host": "srv1"})
        self.assertEqual(e.exception.code, 401)

    def test_timestamp_velho_recusado(self):
        corpo = b'{"host":"srv1"}'
        ts = str(int(time.time()) - 3600)
        ass = hmac.new(b"k", ts.encode() + b"\nsrv1\n" + corpo, hashlib.sha256).hexdigest()
        req = urllib.request.Request(self.url + "/api/v1/pulso", data=corpo, method="POST",
                                     headers={"X-Host": "srv1", "X-Timestamp": ts, "X-Assinatura": ass})
        with self.assertRaises(urllib.error.HTTPError) as e:
            urllib.request.urlopen(req)
        self.assertEqual(e.exception.code, 401)

    def test_painel_exige_login(self):
        with self.assertRaises(urllib.error.HTTPError) as e:
            urllib.request.urlopen(self.url + "/api/v1/eventos")
        self.assertEqual(e.exception.code, 401)
        req = urllib.request.Request(self.url + "/api/v1/login", method="POST",
                                     data=json.dumps({"usuario": "admin", "senha": "senha-de-teste-123"}).encode())
        with urllib.request.urlopen(req) as r:
            cookie = r.headers["Set-Cookie"].split(";")[0]
        req = urllib.request.Request(self.url + "/api/v1/resumo", headers={"Cookie": cookie})
        with urllib.request.urlopen(req) as r:
            self.assertIn("servidores", json.loads(r.read()))


if __name__ == "__main__":
    unittest.main()
