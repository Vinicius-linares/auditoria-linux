"""Testes do agente: leitura do formato do auditd, montagem dos eventos e spool encadeado.

Rodar:  python3 -m unittest discover -s testes -v
"""
import json
import os
import sys
import tempfile
import unittest

AQUI = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(AQUI, "..", "agente"))
import auditoria_agente as ag  # noqa: E402

AMOSTRA = os.path.join(AQUI, "amostras", "audit-plugin-real.log")


def eventos_da_amostra():
    evs = []
    m = ag.Montador(evs.append)
    with open(AMOSTRA) as f:
        for l in f:
            m.linha(l)
    m.esvaziar()
    return evs


class TestFormato(unittest.TestCase):
    def test_hex_e_aspas(self):
        self.assertEqual(ag.decodificar('"ls"'), "ls")
        self.assertEqual(ag.decodificar("636174202F6574632F736861646F77", True), "cat /etc/shadow")
        self.assertIsNone(ag.decodificar("(null)"))

    def test_argv_longo_e_hex(self):
        r = [ag.ler_linha('type=EXECVE msg=audit(1.0:1): argc=3 a0="echo" a1=6F6C61206D756E646F a2_len=6 a2[0]=616263 a2[1]=646566')]
        self.assertEqual(ag.argv_de(r), ["echo", "ola mundo", "abcdef"])

    def test_teclas(self):
        self.assertEqual(ag.teclas_legiveis("lss\x7f -la\r"), "ls -la\n")
        self.assertEqual(ag.teclas_legiveis("\x1b[Avim\t\r"), "<cima>vim<tab>\n")

    def test_juntar_argv(self):
        self.assertEqual(ag.juntar_argv(["echo", "a b", "x"]), "echo 'a b' x")


class TestAcaoArquivo(unittest.TestCase):
    """Uma regra -w ... -p wa dispara até quando o arquivo só é aberto para escrita: a ação diz o que houve."""

    def test_acoes(self):
        self.assertEqual(ag.acao_arquivo("openat", ["ffffff9c", "7f", "241", "1b6"], ["NORMAL"]), "sobrescreveu")  # O_WRONLY|O_CREAT|O_TRUNC
        self.assertEqual(ag.acao_arquivo("openat", ["ffffff9c", "7f", "441", "1b6"], ["NORMAL"]), "acrescentou")   # O_APPEND
        self.assertEqual(ag.acao_arquivo("openat", ["ffffff9c", "7f", "2", "0"], ["NORMAL"]), "abriu para escrita")
        self.assertEqual(ag.acao_arquivo("openat", ["ffffff9c", "7f", "0", "0"], ["NORMAL"]), "leu")
        self.assertEqual(ag.acao_arquivo("openat", ["ffffff9c", "7f", "241", "1b6"], ["PARENT", "CREATE"]), "criou")
        self.assertEqual(ag.acao_arquivo("unlinkat", [], ["PARENT", "DELETE"]), "apagou")
        self.assertEqual(ag.acao_arquivo("renameat2", [], ["PARENT", "PARENT", "DELETE", "CREATE"]), "renomeou")
        self.assertEqual(ag.acao_arquivo("fchmodat", [], ["NORMAL"]), "mudou permissões")
        self.assertEqual(ag.acao_arquivo("utimensat", [], ["NORMAL"]), "mudou data")


class TestAmostraReal(unittest.TestCase):
    """A amostra foi gravada de verdade: SSH do vinicius e do bob, sudo -i, su - bob, su -."""

    @classmethod
    def setUpClass(cls):
        cls.evs = eventos_da_amostra()

    def test_comando_apos_sudo_continua_do_vinicius(self):
        ev = [e for e in self.evs if e["tipo"] == "exec" and e.get("cmd") == "useradd -m eve"][0]
        self.assertEqual(ev["usuario"], "vinicius")
        self.assertEqual(ev["usuario_efetivo"], "root")
        self.assertEqual(ev["ses"], 21)
        self.assertEqual(ev["cwd"], "/root")

    def test_su_para_root_do_bob(self):
        ev = [e for e in self.evs if e["tipo"] == "exec" and e.get("cmd", "").startswith("python3 -c")][0]
        self.assertEqual((ev["usuario"], ev["usuario_efetivo"], ev["ses"]), ("bob", "root", 22))
        filho = [e for e in self.evs if e["tipo"] == "exec" and e.get("cmd") == "id -un"][0]
        self.assertEqual(filho["usuario"], "bob")  # processo filho do python também é atribuído ao bob

    def test_sudo_e_privilegio(self):
        sudo = [e for e in self.evs if e["tipo"] == "sudo"]
        self.assertEqual([(e["usuario"], e["cmd"], e["sucesso"]) for e in sudo], [("vinicius", "-bash", True), ("bob", "ls", False)])
        priv = [(e["usuario"], e["programa"], e["conta_destino"]) for e in self.evs if e["tipo"] == "privilegio"]
        self.assertIn(("vinicius", "sudo", "root"), priv)
        self.assertIn(("vinicius", "su", "bob"), priv)
        self.assertIn(("bob", "su", "root"), priv)

    def test_teclas_sem_duplicata_do_sudo(self):
        t = [e for e in self.evs if e["tipo"] == "teclas" and "useradd" in e["teclas"]]
        self.assertEqual(len(t), 1)
        self.assertEqual(t[0]["usuario_real"], "root")
        self.assertIn("cat /etc/shadow | head -2\n", t[0]["teclas"])

    def test_login_com_origem(self):
        l = [e for e in self.evs if e["tipo"] == "login"]
        self.assertEqual([(e["usuario"], e["origem"]) for e in l], [("vinicius", "127.0.0.1"), ("bob", "127.0.0.1")])

    def test_execve_enoent_descartado(self):
        self.assertFalse([e for e in self.evs if "run-parts" in (e.get("cmd") or "") and e["tipo"] == "arquivo"])

    def test_modo_arquivo_igual_ao_plugin(self):
        # sem as linhas EOE (como no audit.log), o resultado deve ser o mesmo
        evs = []
        m = ag.Montador(evs.append, modo_arquivo=True)
        with open(AMOSTRA) as f:
            for l in f:
                if not l.startswith("type=EOE"):
                    m.linha(l)
        m.esvaziar()
        chave = lambda e: (e["tipo"], e.get("cmd"), e.get("ses"))
        self.assertEqual(sorted(map(chave, evs), key=str), sorted(map(chave, self.evs), key=str))


class TestSpool(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.sp = ag.Spool(os.path.join(self.dir, "s.db"), "h1")

    def test_cadeia(self):
        a = self.sp.adicionar({"tipo": "exec", "ts": 1.0, "cmd": "ls"})
        b = self.sp.adicionar({"tipo": "exec", "ts": 2.0, "cmd": "id"})
        self.assertEqual((a["seq"], b["seq"]), (1, 2))
        self.assertEqual(a["hash_anterior"], ag.GENESIS)
        self.assertEqual(b["hash_anterior"], a["hash"])
        self.assertEqual(ag.hash_evento(b), b["hash"])

    def test_cadeia_continua_depois_de_limpar(self):
        for i in range(3):
            self.sp.adicionar({"tipo": "exec", "ts": float(i), "cmd": str(i)})
        self.sp.confirmar(3)
        self.sp.db.execute("DELETE FROM eventos")  # simula limpeza de enviados
        c = self.sp.adicionar({"tipo": "exec", "ts": 9.0, "cmd": "x"})
        self.assertEqual(c["seq"], 4)

    def test_spool_apagado_gera_epoca_nova(self):
        ep = self.sp.estado("epoca")
        os.unlink(os.path.join(self.dir, "s.db"))
        self.assertEqual(self.sp.sumiu(), ep)
        self.assertNotEqual(self.sp.estado("epoca"), ep)
        self.assertEqual(self.sp.adicionar({"tipo": "x", "ts": 1.0})["seq"], 1)


if __name__ == "__main__":
    unittest.main()
