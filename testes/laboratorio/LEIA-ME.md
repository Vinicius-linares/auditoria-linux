# Laboratório

Scripts usados para gerar atividade real num servidor **de teste** e conferir o que chega à central. Foi com eles que as saídas de [`exemplos/investigacao.md`](../../exemplos/investigacao.md) foram geradas. Não rode os ataques num servidor de verdade: eles apagam o `audit.log`, o spool do agente e matam o auditd.

## Preparar

1. Instale a central e o agente no servidor de teste (veja o README principal).
2. Crie os usuários de teste `vinicius` (no grupo `sudo`) e `bob`, cada um com uma senha só de laboratório.
3. Deixe o root entrar como esses usuários sem senha no SSH, copiando a chave pública do root para o `~/.ssh/authorized_keys` de cada um. As senhas ainda são pedidas pelo `sudo` e pelo `su`.
4. Passe as senhas pelo ambiente. Elas nunca ficam nos roteiros:

```sh
export SENHA_VINICIUS='...' SENHA_BOB='...' SENHA_ROOT='...'
```

## Rodar

```sh
sudo -E python3 dirigir.py roteiro1.json /tmp/sessoes.log
```

`dirigir.py` abre sessões SSH de verdade (com terminal) em 127.0.0.1 e digita os passos do roteiro. Um passo `"$SENHA_X"` é trocado pela variável de ambiente `SENHA_X`, e `["wait", 2]` espera 2 segundos. O que aparece na tela vai para o arquivo de log.

- `roteiro1.json`: uso normal: o `vinicius` usa `sudo -i` e `su - bob`, e o `bob` vira root com `su -`.
- `ataque1.json`: o `vinicius`, como root, tenta apagar rastros (histórico, `audit.log`, `auditctl -D`, matar o agente, apagar o spool).
- `ataque2.json`: com as regras travadas (`-e 2`), tenta desligar a auditoria e mata o auditd. Depois dele, religue o auditd.
- `teste-painel.js`: testa o painel com jsdom contra a central rodando em https://127.0.0.1:8443. Precisa de `npm install jsdom` e da senha do painel em `SENHA_PAINEL`. Use `SESSAO=17` para escolher qual sessão abrir.

Depois de cada roteiro, confira na central com `auditoria_central.py sessoes --desde 10m` e `auditoria_central.py alertas --desde 10m`.
