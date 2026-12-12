# Laboratório

Scripts usados para gerar atividade real num servidor de teste e conferir o que chega à central.
As senhas que aparecem aqui são de usuários de teste (`alice`, `bob`) criados só nesse laboratório. Não use em nada real.

- `dirigir.py ROTEIRO.json`: abre sessões SSH de verdade (com terminal) em 127.0.0.1 e digita os passos do roteiro.
- `roteiro1.json`: uso normal com `sudo -i`, `su - bob`, `su -`.
- `ataque1.json`: root tentando apagar rastros (histórico, audit.log, `auditctl -D`, matar o agente, apagar o spool).
- `ataque2.json`: com as regras travadas (`-e 2`), tenta desligar a auditoria e mata o auditd.
- `teste-painel.js`: testa o painel com jsdom contra a central rodando em https://127.0.0.1:8443 (precisa de `npm install jsdom` e da senha do painel em `SENHA_PAINEL`).
