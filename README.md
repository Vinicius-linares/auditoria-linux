# Auditoria de usuários Linux

Sistema próprio para registrar, centralizar e investigar o que cada usuário fez em cada servidor Linux: comandos executados, processos, sessões de terminal e o que foi digitado, inclusive depois de virar root com `sudo`, `sudo -i`, `su` ou `su -`.

Tudo é Python 3 puro (só biblioteca padrão), sem banco externo e sem dependências para instalar além do `auditd`.

```
 servidor 1 ─┐                                   ┌─ painel web (HTTPS)
 servidor 2 ─┼── HTTPS + HMAC ──▶  central  ─────┤
 servidor N ─┘                     (SQLite)      └─ linha de comando
```

## Sumário

1. [Como funciona](#como-funciona)
2. [Por que essa escolha](#por-que-essa-escolha)
3. [Instalação](#instalação)
4. [Investigando](#investigando)
5. [Alertas](#alertas)
6. [Proteção contra quem tenta apagar rastros](#proteção-contra-quem-tenta-apagar-rastros)
7. [Limites (leia antes de confiar)](#limites-leia-antes-de-confiar)
8. [O que foi testado de verdade](#o-que-foi-testado-de-verdade)
9. [Estrutura dos arquivos](#estrutura-dos-arquivos)
10. [Próximos passos sugeridos](#próximos-passos-sugeridos)

## Como funciona

### O truque que resolve o "virou root"

Quando alguém faz login (SSH, console), o kernel grava no processo dois valores: o **auid** (login uid, quem fez o login) e o **ses** (número da sessão). Esses valores passam para todos os processos filhos e **não mudam** com `sudo`, `su`, `sudo -i` ou programas setuid. Com `--loginuid-immutable` nas regras, nem o root consegue trocá-los.

Então, quando o `vinicius` entra por SSH, dá `sudo -i` e depois `su - bob`, cada comando continua registrado como "vinicius, sessão 17", com a informação extra de que estava rodando como root ou como bob.

### No servidor monitorado (agente)

- **auditd** com as regras de `agente/regras/99-auditoria.rules`: registra todo `execve` (cada programa executado, com argumentos, diretório, usuário efetivo, pai, terminal) de processos que vieram de um login, mais mudanças em arquivos sensíveis (`/etc/shadow`, `sudoers`, `/etc/pam.d`, `sshd_config`, cron, systemd) e nos próprios arquivos da auditoria.
- **pam_tty_audit**: grava o que foi digitado no terminal (sem senhas: a opção `log_passwd` fica desligada). Pega também o que não vira processo, como `cd`, `history -c` e `unset HISTFILE`.
- **Coletor** (`auditoria_agente.py coletor`): plugin do auditd. Recebe os eventos em tempo real, junta as várias linhas de cada evento, traduz para um formato simples e grava num spool local (SQLite). Cada evento leva número de sequência e o hash do anterior (cadeia de hashes), então apagar ou alterar um evento no meio fica visível na central.
- **Enviador** (`auditoria_agente.py enviador`): manda o spool para a central por HTTPS, assinando cada lote com HMAC-SHA256 (chave própria de cada servidor). Se a central estiver fora, guarda e manda depois. A cada 30 segundos manda também um "pulso" com o estado do auditd (rodando? regras carregadas? regras travadas? eventos perdidos?).

### Na central

- Recebe lotes, confere assinatura, horário, hash de cada evento e a continuidade da cadeia. Grava em SQLite.
- Gera alertas (tentativa de desligar a auditoria, apagar log, mexer em contas, virar root, servidor que parou de responder etc.).
- Painel web com abas Atividade, Sessões, Alertas e Servidores. Os comandos digitados aparecem como um terminal por sessão, os mais novos em cima (root em vermelho, comandos perigosos com ⚠ e filtro próprio), separados do que é automático ou do sistema; a visão de sessão mostra também as teclas gravadas, a linha do tempo completa e a árvore de processos, e exporta a investigação num arquivo para guardar como evidência.
- Linha de comando para as mesmas buscas (útil por SSH e em scripts).

## Por que essa escolha

| Opção | O que faz bem | Por que não foi a base |
|---|---|---|
| **auditd + execve** (escolhido) | Vem no kernel de toda distribuição, vê todo processo, inclusive os que não passam por um shell, e o auid resolve o problema do "virou root". | Não grava a saída dos comandos. |
| **pam_tty_audit** (escolhido, complemento) | Grava o que foi digitado, inclusive comandos internos do shell. | Só funciona em sessões com terminal; é por isso que não é a fonte principal. |
| tlog | Grava a sessão inteira, com a saída na tela, e permite "replay". | Volume grande, depende de journald/rsyslog, e não vê processos que não passam pelo terminal. Bom complemento futuro para servidores críticos. |
| sudo I/O logging | Grava entrada e saída do que roda via sudo. | Só cobre sudo; `su` ou um shell de root fica de fora. |
| eBPF (Falco, Tetragon, programa próprio) | Muito flexível e rápido. | Mais complexo de manter, depende da versão do kernel e precisa de root para carregar; o auditd já dá o que é preciso aqui. |
| Wazuh, Elastic, Graylog | Prontos e completos. | Pesados para poucos servidores e o pedido era um sistema próprio. A central daqui pode alimentar um deles depois, se precisar. |
| Agente próprio em vez de mandar o `audit.log` cru | O log cru tem dezenas de linhas por comando, em hexadecimal, e não tem proteção contra adulteração. | O agente junta, traduz, numera e encadeia os eventos antes de sair do servidor. |

## Instalação

Você precisa de:

- uma máquina para a **central** (Linux com Python 3.8 ou mais novo), separada dos servidores monitorados;
- em cada **servidor monitorado**: Linux com Python 3 e acesso de root (o `auditd` é instalado pelo script se faltar);
- a porta 8443 da central liberada para os servidores e para quem vai abrir o painel.

Baixe o projeto na central e em cada servidor:

```sh
git clone https://github.com/Vinicius-linares/auditoria-linux.git
cd auditoria-linux
```

Testado em Ubuntu 24.04. Deve funcionar em Debian 12, RHEL/Rocky/Alma 8 e 9 (os scripts tratam `apt` e `dnf`), mas isso não foi testado.

> Os scripts são rodados com `sh script.sh` porque a pasta pode estar montada sem permissão de execução. Rode como root.

### 1. Central

Numa máquina separada dos servidores monitorados (quem tem root num servidor não deve ter acesso à central).

```sh
cd central
sudo sh instalar-central.sh --nome auditoria.suaempresa.com.br --ip 10.0.0.5
```

Troque `auditoria.suaempresa.com.br` e `10.0.0.5` pelo nome e pelo IP da sua central. Eles entram no certificado TLS, então use os mesmos que os servidores vão usar para chegar nela.

O script cria o usuário de sistema `auditoria`, instala em `/opt/auditoria-central`, gera um certificado TLS próprio, pede a senha do painel (usuário `admin`) e, se houver systemd, liga o serviço `auditoria-central`.

Painel: `https://auditoria.suaempresa.com.br:8443` (o navegador vai avisar do certificado autoassinado; para produção use um certificado de verdade em `certificado`/`chave_tls` do `central.conf`, ou um proxy como Caddy/nginx na frente).

Para cada servidor que vai ser monitorado:

```sh
sudo -u auditoria python3 /opt/auditoria-central/auditoria_central.py \
  -c /etc/auditoria-central/central.conf host-adicionar web-01
```

Troque `web-01` pelo nome do servidor (é o nome que vai aparecer no painel). Isso imprime a chave daquele servidor. Guarde-a para o passo 2. Copie também `/etc/auditoria-central/tls.crt` para o servidor, por exemplo com `scp`.

### 2. Agente (em cada servidor)

```sh
cd agente
sudo sh instalar-agente.sh --host web-01 \
  --central https://auditoria.suaempresa.com.br:8443 \
  --chave COLE-A-CHAVE-AQUI --ca /caminho/para/tls.crt
```

Use o mesmo nome de servidor e a chave do passo 1. O script instala o `auditd` se faltar, copia o agente para `/opt/auditoria-agente`, grava a configuração em `/etc/auditoria-agente/agente.conf` (permissão 600), instala as regras, o plugin do auditd, o `pam_tty_audit` no login por SSH e console (guardando cópia dos arquivos originais com final `.antes-auditoria`) e liga o enviador no systemd.

Opções:

- `--travar`: liga `-e 2` nas regras. **Recomendado em produção.** Depois disso nenhuma regra pode ser mudada ou removida, nem pelo root, até reiniciar o servidor. Para mudar regras você vai precisar de um reboot.
- `--sem-teclas`: não instala o `pam_tty_audit` (se houver motivo legal ou de política para não gravar o que é digitado).

Para conferir:

```sh
sudo python3 /opt/auditoria-agente/auditoria_agente.py -c /etc/auditoria-agente/agente.conf status
```

Depois, entre no servidor com um usuário comum, rode alguns comandos e um `sudo -i`, saia, e veja a sessão aparecer no painel ou com `auditoria_central.py sessoes --desde 10m` na central.

### Avise os usuários

Gravar o que as pessoas digitam é monitoramento de funcionários. No Brasil isso tem a ver com a LGPD e com a política interna da empresa: deixe por escrito que os servidores são monitorados (por exemplo, num banner de login do SSH e na política de uso). O sistema nunca grava senhas digitadas em prompts de senha, mas grava qualquer coisa digitada na linha de comando, inclusive uma senha colada por engano num comando.

## Investigando

Pelo painel ou pela linha de comando da central. Nos exemplos abaixo, `auditoria_central.py` é um atalho para:

```sh
sudo -u auditoria python3 /opt/auditoria-central/auditoria_central.py -c /etc/auditoria-central/central.conf
```

Você pode criar esse atalho com um alias no seu shell.


```sh
# sessões das últimas 24 horas
auditoria_central.py sessoes --desde 24h

# sessões de um usuário num servidor
auditoria_central.py sessoes --usuario vinicius --host web-01 --desde 7d

# tudo o que aconteceu numa sessão (comandos, quem virou quem, alertas)
auditoria_central.py sessao web-01 17

# só o que foi digitado
auditoria_central.py sessao web-01 17 --teclas

# guardar a investigação de uma sessão num arquivo (abre no navegador e imprime em PDF)
sudo auditoria exportar web-01 17 > investigacao-web-01-17.html
sudo auditoria exportar web-01 17 --formato json > investigacao-web-01-17.json

# o que o vinicius rodou como root na última hora
auditoria_central.py buscar --usuario vinicius --como-root --desde 1h

# quem rodou algo com "shadow" entre duas datas
auditoria_central.py buscar --texto shadow --desde 2026-12-01 --ate 2026-12-12

# alertas altos de um servidor
auditoria_central.py alertas --severidade alta --host web-01

# conferir a integridade de tudo que chegou
auditoria_central.py verificar
```

`--desde` e `--ate` aceitam data (`2026-12-12`, `2026-12-12 14:30`), tempo relativo (`30m`, `6h`, `7d`) ou epoch. `buscar --json` devolve JSON para usar em scripts.

### Exportar uma investigação

Na tela de uma sessão, o botão **Exportar investigação** baixa um arquivo HTML que abre em qualquer navegador e pode ser impresso em PDF. Ele traz quem, onde e quando, os alertas, os comandos digitados (root em vermelho, perigosos com ⚠), as teclas gravadas, os automáticos, a linha do tempo completa e a conferência de integridade: cada evento da sessão é conferido contra a cadeia de hashes do agente, e o arquivo diz se algum foi alterado no banco. Os eventos originais vão junto, com o SHA-256 deles, e o link **JSON** baixa os mesmos dados para guardar. Cada exportação fica no log da central com quem exportou.

Exemplos com saídas reais, incluindo os dois ataques testados, estão em [`exemplos/investigacao.md`](exemplos/investigacao.md).

### Painel web

O painel fica em `https://SUA-CENTRAL:8443` e mostra a mesma coisa que a linha de comando, com filtros. Mais telas, com explicação, em [`exemplos/painel.md`](exemplos/painel.md).

![Comandos digitados no painel, root em vermelho](exemplos/painel/01-atividade-vinicius-como-root.png)

![O que foi digitado numa sessão](exemplos/painel/04-sessao-o-que-foi-digitado.png)

![Alertas de uma tentativa de desligar a auditoria](exemplos/painel/06-sessao-ataque.png)

### Como ler uma sessão

```
2026-12-12 17:18:15  exec       root     # sudo -i
2026-12-12 17:18:16  privilegio vinicius $ sudo → root
2026-12-12 17:18:19  exec       root     # cat /etc/shadow
```

Cada linha é atribuída a quem fez o login (`vinicius`). A coluna do meio e o `#` mostram com qual usuário o comando rodou de fato.

Cada comando também é marcado como **digitado** (o usuário teclou), **automático** (rodou sozinho: `.bashrc`, motd, filhos de um script ou programa, com o comando que o originou) ou **sistema** (sem login: serviços, timers, o próprio agente). O painel e a contagem de comandos como root mostram só os digitados por padrão; os alertas valem para todos.

## Alertas

| Severidade | Quando |
|---|---|
| alta | `auditctl -D`, `-d`, `-W`, `-e 0`; parar ou desabilitar o auditd; matar o agente; apagar ou truncar logs ou o spool; mexer em `/etc/audit` ou nos arquivos do agente; carregar módulo de kernel ou programa eBPF; auditd parou; regras sumiram; spool apagado; lote adulterado; cadeia quebrada; servidor sem contato |
| média | apagar histórico (`history -c`, `unset HISTFILE`); mexer em contas e grupos; alterar sudoers, PAM, sshd, cron, systemd ou `/root/.ssh`; falhas de login, sudo ou su; reinício do servidor; eventos perdidos pelo kernel |
| info | virou root, usou sudo |

Ler arquivos da auditoria (`cat`, `less`, `grep`, copiar o log para outro lugar) não gera alerta; só alterar. Consultas como `chage -l` e `passwd -S` também não. O fim dos serviços `oneshot` de backup e healthcheck não conta como "auditd parou".

Alertas de "servidor" (sem contato, auditd parado, regras abaixo do esperado) fecham sozinhos com um alerta `..._ok` quando a situação volta ao normal. Falta de regras só alerta se aparecer em dois pulsos seguidos, para não disparar durante um `augenrules --load`. A quantidade esperada pode ser fixada por servidor com `auditoria_central.py regras-esperadas SERVIDOR N` (ou pelo painel).

No painel os alertas podem ser filtrados por período, tipo, usuário e texto, e reconhecidos um a um, por tipo e servidor ("Parecidos") ou a lista inteira, com observação. Fica registrado quem reconheceu e quando, e dá para reabrir. Pela linha de comando: `sudo auditoria reconhecer --regra contas --host srv-web --nota "manutenção"`.

Para receber alertas por e-mail, Telegram ou Slack, o caminho mais simples hoje é um script que consulta `GET /api/v1/alertas` periodicamente; isso ainda não vem pronto.

## Proteção contra quem tenta apagar rastros

O modelo é: **o root do servidor consegue parar a auditoria daquele servidor, mas não consegue fazer isso sem que a central perceba, e não consegue apagar o que já saiu.**

| O que o atacante faz | O que acontece |
|---|---|
| `history -c`, `unset HISTFILE` | Não adianta: o histórico do bash não é usado. As teclas e os processos já foram gravados. Gera alerta. |
| Apaga ou trunca `/var/log/audit/audit.log` | O agente não depende dele (recebe direto do auditd). Gera alerta. |
| `auditctl -D` (remover regras) | Sem `-e 2`: funciona, mas gera alerta na hora e o pulso seguinte avisa "regras removidas". O que for digitado depois ainda chega pelas teclas. Com `-e 2`: o kernel recusa e gera alerta. |
| `auditctl -e 0` (desligar) | Com `-e 2`: recusado. Sem: alerta imediato e no pulso. |
| Mata o coletor | O auditd reinicia o plugin sozinho (até `max_restarts` vezes, 10 por padrão). Se ele desistir, a central alerta "coletor parado" em até 2 minutos; `systemctl reload auditd` (ou `kill -HUP` no auditd) sobe o coletor de novo. |
| Mata o enviador | O systemd reinicia. Se não voltar, alerta "sem contato" depois de `limite_sem_contato` segundos. |
| Apaga o spool local | O coletor percebe, abre um spool novo com outra "época" e manda alerta. A central também acusa a troca de época. Eventos que ainda não tinham sido enviados se perdem, e isso fica registrado. |
| Edita eventos no spool | A central confere o hash de cada evento e a cadeia: alerta "lote adulterado" ou "cadeia quebrada". |
| Para ou mata o auditd | Alerta pelo próprio evento de parada e pelo pulso ("auditd parado"). **O que for feito depois, até o auditd voltar, não chega à central.** Veja Limites. |
| Reinicia o servidor para soltar o `-e 2` | Alerta de reinício (novo boot_id). |

Os eventos ficam no servidor só até a central confirmar o recebimento (normalmente 2 segundos). Na central, ficam 14 dias (`retencao_dias` no `central.conf`) e depois são apagados sozinhos, sem quebrar a verificação de integridade.

## Limites (leia antes de confiar)

- **Root pode cegar a auditoria do próprio servidor.** Matando o auditd, carregando um módulo de kernel ou um programa eBPF, ele para a coleta. O sistema detecta e alerta, mas não registra o que vem depois. No teste, os comandos depois de `kill auditd` não chegaram à central. Eles ficaram no log do kernel (`dmesg`/`journalctl -k`), porque as regras usam `-f 1`; consulte ali quando aparecer o alerta "auditd parado". Uma melhoria possível é o agente ler esse log enquanto o auditd estiver fora.
- **As teclas chegam no fim da sessão** (ou quando o buffer enche). Se o auditd morrer antes disso, as teclas daquela sessão se perdem. Os comandos (execve) chegam na hora.
- **Não grava a saída dos comandos** (o que apareceu na tela). Para isso, adicionar tlog ou sudo I/O logging nos servidores críticos.
- **Serviços iniciados pelo systemd ou pelo cron não carregam o auid** de quem os criou. Se alguém cria um serviço ou um cron, a criação do arquivo é registrada (regras `aud_persistencia`) e gera alerta, mas o que o serviço roda depois aparece como "(sistema)". O mesmo vale para `systemd-run`, que gera alerta.
- **Scripts e interpretadores**: `python3 script.py` aparece como um comando; o que o script faz por dentro só aparece se ele executar outros programas.
- **A central é o ponto de confiança.** Quem tiver root na central pode mexer no banco. `verificar` detecta alterações, a menos que o atacante recalcule toda a cadeia. Guarde a central numa máquina com acesso restrito e faça backup do banco para outro lugar.
- **Volume**: servidores com muito processo automático (CI, containers) geram muitos eventos. As regras só gravam processos com login (`auid` definido), o que já corta a maior parte, mas teste antes num servidor movimentado. SQLite aguenta bem alguns servidores e milhões de eventos; para dezenas de servidores, trocar por PostgreSQL ou ClickHouse.
- **Usuários sem terminal** (por exemplo, `ssh servidor comando`) têm os processos gravados, mas não as teclas.

## O que foi testado de verdade

Ambiente: uma VM Ubuntu 24.04 com auditd 3.1.2 rodando de verdade no kernel, sshd e usuários de teste.

Testado e funcionando:

- Sessões SSH reais do `vinicius` e do `bob` com `sudo -i`, `su - bob`, `su -`, `python3 -c 'os.system(...)'`: todos os comandos chegaram à central atribuídos a quem fez o login, com o usuário efetivo correto, e as teclas apareceram.
- Ataque 1, como root: `history -c`, truncar o `audit.log`, `auditctl -D`, copiar `/etc/shadow`, matar o agente, apagar o spool. Apagar o histórico, mexer no `audit.log`, o `auditctl -D` (recusado pelo kernel) e apagar o spool geraram alerta. A cópia do `/etc/shadow` ficou registrada, mas não tem alerta próprio. O comando que matou o agente se perdeu porque derrubou o próprio coletor, mas aparece no que foi digitado. O auditd reiniciou o coletor sozinho e tudo depois chegou à central.
- Ataque 2, com `-e 2`: o kernel recusou `auditctl -D` e `auditctl -e 0` e isso gerou alerta. Matar o auditd funcionou, gerou alerta na hora e outro pelo pulso, e o que veio depois não chegou (ver Limites).
- Servidor sem contato: alerta depois do limite e alerta de volta quando o enviador voltou.
- Um segundo servidor simulado (mandando um log real capturado antes) aparecendo separado no painel.
- Instalador do agente (`instalar-agente.sh`) e da central (`instalar-central.sh`) rodados nesta VM; central rodando com o usuário sem privilégio `auditoria`.
- Painel web testado contra a central real, primeiro com jsdom e depois num navegador com motor Chromium (as telas em [`exemplos/painel.md`](exemplos/painel.md)): login, filtros, sessões, visão de sessão, alertas, servidores e verificação de integridade.
- Coletor parado sem voltar: alerta "coletor parado" na central em menos de 2 minutos, e alerta de volta quando o auditd foi religado.
- 50 testes automáticos, que você pode rodar sem root e sem auditd (`python3 -m unittest discover -s testes`): formato do auditd, eventos reais, spool e cadeia, assinatura errada, horário velho, evento adulterado, lacuna, cadeia quebrada, adulteração do banco da central, alertas de pulso, login do painel, separação entre comandos digitados e automáticos, leitura x alteração, serviços oneshot, regras esperadas, reconhecimento de alertas e exportação de investigação (com adulteração detectada).

Não testado:

- Os serviços do systemd (a VM não usa systemd). Os arquivos `.service` seguem o padrão, mas não foram executados.
- Vários servidores reais ao mesmo tempo, rede real e certificado de verdade.
- RHEL/Rocky/Alma e auditd 2.x.
- As regras `aud_persistencia` (cron, systemd, `/root/.ssh`): foram acrescentadas depois que as regras desta VM já estavam travadas, então não puderam ser carregadas aqui. Confira com `auditctl -l` depois de instalar.
- Desempenho com muitos eventos.

## Estrutura dos arquivos

```
agente/
  auditoria_agente.py          coletor, enviador e status
  instalar-agente.sh           instalação no servidor monitorado
  regras/99-auditoria.rules    regras do auditd (comentadas)
  plugin-auditd.conf           liga o coletor como plugin do auditd
  pam-tty-audit.txt            linha do PAM para captura de teclas
  systemd/                     serviço do enviador
central/
  auditoria_central.py         servidor HTTPS, alertas, busca e linha de comando
  instalar-central.sh          instalação da central
  web/                         painel (HTML, JS e CSS, sem bibliotecas externas)
  systemd/                     serviço da central
testes/
  test_agente.py, test_central.py   testes automáticos
  amostras/                    log real do auditd usado nos testes
  laboratorio/                 scripts usados para gerar sessões e ataques reais (veja o LEIA-ME de lá)
exemplos/
  investigacao.md              saídas reais das buscas e dos ataques
  painel.md, painel/           telas reais do painel web
```

### API da central

Todas as rotas de leitura exigem login no painel (cookie de sessão).

| Rota | Uso |
|---|---|
| `POST /api/v1/eventos` | agente envia eventos (assinado com HMAC) |
| `POST /api/v1/pulso` | agente envia o estado do servidor (assinado) |
| `GET /api/v1/eventos?usuario=&host=&tipo=&desde=&ate=&texto=&ses=&como_root=1&so_digitados=1&origem=` | busca |
| `GET /api/v1/sessoes`, `/api/v1/sessao?host=&ses=&boot=` | sessões |
| `GET /api/v1/sessao/exportar?host=&ses=&boot=&formato=html\|json` | arquivo da investigação (download) |
| `GET /api/v1/alertas?severidade=&host=&regra=&usuario=&texto=&desde=&ate=&pendentes=1&reconhecidos=1` | alertas |
| `POST /api/v1/alertas/ID/reconhecer`, `POST /api/v1/alertas/ID/reabrir` | um alerta (corpo opcional `{"nota": "..."}`) |
| `POST /api/v1/alertas/reconhecer` | vários: `{"ids": [...]}` ou `{"filtro": {"regra": "...", "host": "..."}}` |
| `POST /api/v1/hosts/NOME/regras-esperadas` | `{"valor": 27}`, `"auto"` ou `null` |
| `GET /api/v1/hosts`, `/api/v1/verificar`, `/api/v1/resumo` | servidores, integridade, números do painel |
| `GET /saude` | verificação simples (sem login) |

## Próximos passos sugeridos

1. Instalar num servidor de teste seu, com `--travar`, e deixar rodando alguns dias para ver o volume e os falsos alertas.
2. Notificação de alertas altos (Telegram ou e-mail).
3. Ler o log do kernel enquanto o auditd estiver parado, para cobrir a lacuna de "matar o auditd".
4. Gravar a saída dos comandos com tlog nos servidores mais sensíveis.
5. Ancorar o último hash de cada servidor fora da central (por exemplo, mandar por e-mail uma vez por dia) para que nem o root da central consiga reescrever a história sem ser percebido.

## Licença

MIT. Veja o arquivo [`LICENSE`](LICENSE). Você pode usar, modificar e distribuir, inclusive em projetos comerciais, desde que mantenha o aviso de copyright. O software é fornecido sem garantia.
