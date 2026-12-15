# Painel web

Telas reais do painel da central, capturadas num navegador (motor Chromium) com os dados do laboratório de 12/12/2026 (e duas sessões de 15/12, na tela de atividade), os mesmos de [`investigacao.md`](investigacao.md). Origem `127.0.0.1` porque as sessões SSH de teste foram feitas na própria máquina. A contagem de alertas inclui rodadas de teste anteriores.

## Entrada

![Tela de entrada](painel/00-login.png)

## Atividade

Comandos digitados, agrupados por sessão, com busca por usuário, servidor, horário e texto. Aqui: o que o `vinicius` digitou, marcando "Só o que rodou como root". Linhas em vermelho rodaram como root.

![Atividade](painel/01-atividade-vinicius-como-root.png)

## Sessões

Cada login vira uma sessão, com quantos comandos rodaram como root, quantas trocas de usuário houve e quantos alertas.

![Sessões](painel/02-sessoes.png)

## Uma sessão por dentro

Linha do tempo da sessão 17: o `vinicius` entra, vira root com `sudo -i`, lê o `/etc/shadow`, cria um usuário e troca para o `bob`. Tudo fica no nome dele.

![Linha do tempo da sessão](painel/03-sessao-linha-do-tempo.png)

O que foi digitado, separado por quem estava no terminal (`#` é root, `$` é usuário comum). O `useradd` aparece marcado como comando perigoso:

![O que foi digitado](painel/04-sessao-o-que-foi-digitado.png)

Árvore de processos da mesma sessão:

![Árvore de processos](painel/05-sessao-arvore.png)

## Uma tentativa de desligar a auditoria

Sessão 20: como root, o `vinicius` tenta `auditctl -D`, `auditctl -e 0` e `systemctl stop auditd`, e mata o auditd. Os alertas aparecem no topo da sessão, e o `systemctl stop auditd` vem marcado como perigoso.

![Sessão do ataque](painel/06-sessao-ataque.png)

## Alertas

![Alertas](painel/07-alertas.png)

## Servidores e integridade

Estado de cada servidor (auditd rodando, regras travadas, eventos perdidos) e a conferência da cadeia de hashes. `srv-db-02` é um servidor simulado de um teste anterior, por isso aparece sem contato.

![Servidores](painel/08-servidores.png)
