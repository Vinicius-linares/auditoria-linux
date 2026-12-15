# Mudanças

## v1.1.1

Ajustes feitos depois de colocar o sistema em uso de verdade, onde apareceram muitos
alertas falsos e comandos que ninguém digitou.

### Comandos digitados x automáticos

Antes, todo processo de uma sessão aparecia como comando do usuário: o que o `.bashrc`
e o motd rodam no login, cada `date` e `grep` de dentro de um script, o `sh -c` do cron.

Agora a central classifica cada comando quando ele chega:

- **digitado**: o processo pai é o shell interativo da sessão (ou um `sudo`/`su`/`env`
  que o próprio usuário digitou);
- **automático**: rodou sozinho. Fica guardado de onde veio (`via`): `login` para o
  `.bashrc`/motd, ou o comando digitado que o originou (ex.: `via /tmp/deploy.sh`);
- **sistema**: sem login (serviços, timers, o próprio agente).

No painel, a aba Atividade abre em **Comandos digitados**: cada sessão vira um bloco de
terminal com hora, `usuário@servidor:pasta$` e o comando, e as linhas que rodaram como
root ficam em vermelho. O que é automático ou do sistema fica à parte, em
**Sistema e automáticos** (com a origem de cada um), e logins, sudo, arquivos e teclas
em **Outros eventos**. A tela de uma sessão segue a mesma divisão. Dentro de cada
sessão os comandos mais novos ficam em cima; o botão no cabeçalho do terminal inverte a
ordem, e o painel lembra a escolha.

A contagem de "comandos como root" usa só os digitados. Os alertas continuam valendo
para todos os processos: um script que apaga log gera alerta do mesmo jeito.

Um comando aparece uma vez só, do jeito que foi digitado. O que o `sudo`/`su`/`env`
roda por ele fica como automático, ligado a ele: `sudo su -` não vira também `su -`,
`sudo apt-get update` não vira também `apt-get update` (mesmo com `use_pty`, que abre
outro terminal para o comando), e um script que termina em `exec sudo ...`, como o
próprio `auditoria`, mostra só o que foi digitado.

Conferido contra a amostra real dos testes: os comandos marcados como digitados são
exatamente os que aparecem nas teclas gravadas pelo `pam_tty_audit`.

Bancos antigos são migrados sozinhos (colunas novas) e os comandos já guardados são
classificados em segundo plano quando a central sobe. Para refazer na mão:
`sudo auditoria reclassificar` (ou `auditoria_central.py reclassificar`).

### Comandos perigosos

Comandos como `rm -rf` em pasta do sistema, `chmod 777`, setuid, `userdel`, `mkfs`, `dd` para
disco, `iptables -F`, `systemctl stop auditd`, `curl ... | sh`, shell reverso, `crontab -r`,
apagar log ou histórico aparecem com ⚠ e o motivo (nível alto ou atenção). No painel, a
opção "Só comandos perigosos" filtra a lista; pela linha de comando:
`sudo auditoria buscar --perigosos`. É só destaque: os alertas continuam os mesmos.
A lista fica em `PERIGOSOS`, no começo do `auditoria_central.py`.

### Exportar investigação

Na tela de uma sessão, **Exportar investigação** baixa um arquivo HTML para guardar ou
imprimir em PDF: resumo (quem, de onde, quando, quantos comandos como root, perigosos,
trocas de usuário), alertas com quem viu, comandos digitados, teclas gravadas,
automáticos, linha do tempo completa com o hash de cada evento e a conferência de
integridade da sessão (hash de cada evento e ligação com o anterior). Os eventos
originais vão no fim do arquivo com o SHA-256 deles; **JSON** baixa os mesmos dados.
Pela linha de comando: `sudo auditoria exportar SERVIDOR SESSAO [--formato json] > arquivo`.
Cada exportação fica registrada no log da central com quem exportou.

### Visual novo do painel

Menu lateral com ícones e contador de alertas, título e explicação em cada página,
indicadores com ícone (o de alertas leva direto à aba Alertas), botão **Atualizar** com a
hora da última atualização, filtros e tabelas mais limpos, severidade com cor e acento,
cartões de servidor com o estado ("Saudável" ou "Precisa de atenção"), tela de entrada
nova e ícone na aba do navegador. Em telas pequenas o menu vira uma barra no topo.
Continua sem bibliotecas nem fontes externas, dentro da mesma política de segurança (CSP).

A tela de entrada ficou escura, no estilo de um console de segurança: à esquerda, o que o
sistema faz, com um terminal de exemplo e os recursos principais; à direita, o cartão de
acesso com ícones, botão para mostrar a senha e aviso quando a conexão não usa TLS.
Nenhum dado da central aparece antes do login.

O painel por dentro ganhou o mesmo visual: fundo escuro com grade, verde no lugar do azul
nos botões, abas e links, e o logo do menu e o ícone da aba iguais ao da tela de entrada.
Na impressão a página continua clara.

Os quatro indicadores do topo ganharam imagens próprias (servidores, eventos, root e
alertas), com um escudo verde no lugar do aviso quando não há alertas pendentes.

### Falsos alertas corrigidos

| Antes | Causa | Agora |
|---|---|---|
| "auditd foi parado" a cada 5 min | os timers `auditoria-healthcheck` e `auditoria-backup` são `oneshot`: terminam e o systemd registra `SERVICE_STOP` com "audit" no nome | só alerta para `auditd`, `auditoria-agente-enviador` e `auditoria-central` (configurável com `servicos_criticos` no `central.conf`) |
| `auditctl` e arquivos do agente aparecendo a cada 30 s como "(sistema)" | as regras `-w` não filtravam `auid`, e o agente roda `auditctl -s`/`-l` e grava o spool | regras com `-F auid!=unset`: só pessoas logadas entram |
| "mexeu em arquivos da auditoria" ao **ler** o log | regras `-p wa` disparam até quando o arquivo só é aberto para escrita; e `cp`, `find`, `sed`, `vim` com o log no comando contavam como alteração | o agente diz o que aconteceu (`leu`, `sobrescreveu`, `acrescentou`, `criou`, `apagou`, `renomeou`, `mudou permissões`...) e só alteração alerta; `cp` só alerta se o destino for da auditoria, `find` só com `-delete`, `sed` só com `-i` |
| "alterou contas" para `chage -l` e `passwd -S` | o comando era tratado como alteração e o PAM registra `USER_CHAUTHTOK` mesmo para consulta | consultas não alertam |
| qualquer programa que travava virava alerta alto | `ANOM_ABEND` de qualquer processo | alto só se for o auditd ou o agente; o resto vira `info` |
| "regras caíram" durante `augenrules --load` | um pulso no meio da recarga | só alerta se faltar regra em dois pulsos seguidos |

### Regras esperadas por servidor

Cada servidor pode ter sua quantidade de regras (arquitetura e regras locais mudam o
número). Sem configuração, a central usa como referência a maior quantidade estável
desde o boot. Para fixar:

```bash
auditoria_central.py regras-esperadas srv-web 27     # número
auditoria_central.py regras-esperadas srv-web auto   # usa a quantidade atual
auditoria_central.py regras-esperadas srv-web nenhum # volta para a referência automática
```

No painel, aba Servidores, botão "Usar N regras como esperado". O healthcheck também
compara as regras carregadas com o `/etc/audit/audit.rules`.

### Alertas

- Filtros por período (última hora, 24 h, 7 dias ou datas), tipo de alerta, usuário,
  texto e situação (não reconhecidos, já reconhecidos, todos).
- Reconhecer um, "Parecidos" (todos os pendentes do mesmo tipo no mesmo servidor) ou
  todos da lista, com observação opcional. Fica registrado quem reconheceu e quando.
- Reabrir um alerta reconhecido.
- Linha de comando: `alertas --regra --ate --pendentes --usuario --texto` e
  `reconhecer [IDS] [--regra --host ...] [--nota] [--reabrir]`.

### Retenção de eventos (14 dias)

A central apaga sozinha, uma vez por hora, os eventos com mais de 14 dias
(`retencao_dias = 14` no `central.conf`; `0` desliga). Assim o banco para de crescer
sem fim.

Apagar o começo de uma cadeia não quebra a verificação de integridade: antes de apagar,
a central guarda o número e o hash do último evento removido de cada cadeia (tabela
`retencao`). O `verificar`, o `auditoria-integridade` e a caixa de integridade da
investigação exportada continuam a cadeia a partir desse ponto. Se alguém apagar
eventos dentro dos 14 dias, ou mexer nesse ponto guardado, a quebra aparece como antes.

- Alertas reconhecidos com mais de 14 dias também são apagados. Alertas pendentes
  ficam até alguém reconhecer.
- `auditoria retencao` aplica a limpeza na hora e mostra quantos eventos saíram.
- O arquivo do SQLite não diminui de tamanho: o espaço liberado é reaproveitado pelos
  eventos novos.

### Testes

De 31 para 57 testes: classificação digitado/automático (amostra real, scripts,
`sudo` com `use_pty`, linhas repetidas de `sudo`/`su`/`exec`, subshells, cron, sistema), leitura x alteração de arquivos,
serviços oneshot, consultas de conta, programa travado, regras esperadas com recarga,
reconhecimento em lote pelo painel, exportação de investigação (com adulteração detectada e comando com HTML), retenção de 14 dias (cadeia íntegra depois da limpeza, adulteração dentro e fora da retenção) e migração de banco antigo.

### Como atualizar

Nos servidores monitorados (agente e regras):

```bash
install -m 755 agente/auditoria_agente.py /opt/auditoria-agente/auditoria_agente.py
install -m 640 agente/regras/99-auditoria.rules /etc/audit/rules.d/99-auditoria.rules
augenrules --load        # se as regras estiverem travadas com -e 2, só vale depois de reiniciar
```

O coletor só carrega o código novo quando o auditd o reinicia, e o enviador quando o
serviço reinicia:

```bash
service auditd restart                       # no RHEL o systemctl recusa; o "service" funciona
systemctl restart auditoria-agente-enviador
```

Isso gera um alerta médio "reiniciou um serviço da auditoria", que é o esperado.

Na central:

```bash
install -m 755 central/auditoria_central.py /opt/auditoria-central/auditoria_central.py
cp central/web/* /opt/auditoria-central/web/
install -m 750 tools/auditoria tools/auditoria-integridade /usr/local/sbin/
sed -i 's/^retencao_dias = .*/retencao_dias = 14/' /etc/auditoria-central/central.conf
systemctl restart auditoria-central
```

Centrais instaladas antes desta versão têm `retencao_dias = 365` escrito no
`central.conf`; o `sed` acima troca para 14.

Na primeira subida a central acrescenta as colunas novas ao banco e classifica os
comandos antigos em segundo plano. Faça o backup antes (`auditoria-backup`).
