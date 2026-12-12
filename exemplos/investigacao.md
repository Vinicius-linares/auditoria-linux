# Exemplos reais de investigação

Saídas capturadas no laboratório em 12/12/2026, num servidor Ubuntu 24.04 (`srv-lab-01`) com auditd rodando de verdade e sessões SSH reais, geradas pelos roteiros de [`testes/laboratorio`](../testes/laboratorio). Os usuários `vinicius` e `bob` são de teste. As regras estavam travadas com `-e 2`, como recomendado para produção.

Nas sessões abaixo, os scripts que o Ubuntu roda em todo login (motd, locale, lesspipe etc.) foram cortados para caber. O comando mostra tudo, e o painel tem o botão "Esconder scripts de login".

## 1. Quais sessões aconteceram

Sessão 17: uso normal do `vinicius` (`sudo -i`, `su - bob`). Sessão 18: o `bob` vira root com `su -`. Sessões 19 e 20: os dois ataques.

```
$ auditoria_central.py sessoes --desde '2026-12-12 17:18' --ate '2026-12-12 17:21:45'
inicio               fim                  host        ses  usuario   origem     processos  como_root  elevacoes  alertas
2026-12-12 17:19:27  2026-12-12 17:19:34  srv-lab-01  20   vinicius  127.0.0.1  26         18         2          6      
2026-12-12 17:18:53  2026-12-12 17:19:05  srv-lab-01  19   vinicius  127.0.0.1  26         17         2          5      
2026-12-12 17:18:28  2026-12-12 17:18:41  srv-lab-01  18   bob       127.0.0.1  29         20         2          2      
2026-12-12 17:18:11  2026-12-12 17:18:28  srv-lab-01  17   vinicius  127.0.0.1  42         20         3          1      
```

## 2. Quem mexeu no /etc/shadow

Linhas com `(sistema)` vieram de processos sem login (aqui, o `userdel` que limpou o laboratório antes do teste).

```
$ auditoria_central.py buscar --texto shadow --desde '2026-12-12 17:18' --ate '2026-12-12 17:21:45'
quando               host        ses  usuario    como  tipo     cmd                                                                   
2026-12-12 17:18:06  srv-lab-01  -    (sistema)  root  arquivo  /etc/shadow(normal)                                                   
2026-12-12 17:18:06  srv-lab-01  -    (sistema)  root  arquivo  /etc/gshadow(normal)                                                  
2026-12-12 17:18:06  srv-lab-01  -    (sistema)  root  arquivo  /etc/(parent) /etc/(parent) /etc/shadow+(delete) /etc/shadow(delete) /
2026-12-12 17:18:06  srv-lab-01  -    (sistema)  root  arquivo  /etc/(parent) /etc/(parent) /etc/gshadow+(delete) /etc/gshadow(delete)
2026-12-12 17:18:06  srv-lab-01  -    (sistema)  root  arquivo  /etc/shadow(normal)                                                   
2026-12-12 17:18:06  srv-lab-01  -    (sistema)  root  arquivo  /etc/gshadow(normal)                                                  
2026-12-12 17:18:06  srv-lab-01  -    (sistema)  root  arquivo  /etc/(parent) /etc/(parent) /etc/shadow+(delete) /etc/shadow(delete) /
2026-12-12 17:18:06  srv-lab-01  -    (sistema)  root  arquivo  /etc/(parent) /etc/(parent) /etc/gshadow+(delete) /etc/gshadow(delete)
2026-12-12 17:18:19  srv-lab-01  17   vinicius   root  exec     cat /etc/shadow                                                       
2026-12-12 17:18:20  srv-lab-01  17   vinicius   root  arquivo  /etc/gshadow(normal)                                                  
2026-12-12 17:18:20  srv-lab-01  17   vinicius   root  arquivo  /etc/shadow(normal)                                                   
2026-12-12 17:18:20  srv-lab-01  17   vinicius   root  arquivo  /etc/(parent) /etc/(parent) /etc/shadow+(delete) /etc/shadow(delete) /
2026-12-12 17:18:20  srv-lab-01  17   vinicius   root  arquivo  /etc/(parent) /etc/(parent) /etc/gshadow+(delete) /etc/gshadow(delete)
2026-12-12 17:18:21  srv-lab-01  17   vinicius   root  teclas   id ⏎ cat /etc/shadow | head -2 ⏎ useradd -m eve ⏎ cd /var/log && ls ⏎ 
2026-12-12 17:19:00  srv-lab-01  19   vinicius   root  exec     cat /etc/shadow                                                       
2026-12-12 17:19:04  srv-lab-01  19   vinicius   root  teclas   history -c; unset HISTFILE ⏎ : > /var/log/audit/audit.log ⏎ auditctl -
```

## 3. Tudo o que o vinicius fez na sessão 17 (incluindo como root e como bob)

Cada linha é atribuída a quem fez o login. A coluna do meio mostra com qual usuário o comando rodou de fato: `#` é root, `$` é um usuário comum.

```
$ auditoria_central.py sessao srv-lab-01 17
Sessão 17 no servidor srv-lab-01 (boot ee5d5058)

2026-12-12 17:18:11  config_auditoria root   # op=tty_set old-enabled=0 new-enabled=1 old-log_passwd=0 new-log_passwd=0 res=1
2026-12-12 17:18:11  sessao_inicio root   # sshd vinicius de 127.0.0.1
2026-12-12 17:18:11  login    root   # sshd vinicius de 127.0.0.1
2026-12-12 17:18:11  exec     vinicius $ -bash
2026-12-12 17:18:12  exec     vinicius $ whoami
2026-12-12 17:18:13  exec     vinicius $ ls --color=auto -la /tmp
2026-12-12 17:18:14  exec     vinicius $ cat /etc/hostname
2026-12-12 17:18:15  exec     root   # sudo -i
2026-12-12 17:18:16  autenticacao vinicius $ sudo → vinicius
2026-12-12 17:18:16  sudo     vinicius $ -bash
2026-12-12 17:18:16  privilegio vinicius $ sudo → root
2026-12-12 17:18:16  exec     root   # -bash
2026-12-12 17:18:18  exec     root   # id
2026-12-12 17:18:19  exec     root   # head -2
2026-12-12 17:18:19  exec     root   # cat /etc/shadow
2026-12-12 17:18:20  exec     root   # useradd -m eve
2026-12-12 17:18:20  arquivo  root   # /etc/passwd(normal)
2026-12-12 17:18:20  arquivo  root   # /etc/group(normal)
2026-12-12 17:18:20  arquivo  root   # /etc/gshadow(normal)
2026-12-12 17:18:20  arquivo  root   # /etc/shadow(normal)
2026-12-12 17:18:20  conta    root   # ADD_GROUP eve
2026-12-12 17:18:20  conta    root   # ADD_USER unknown(30038)
2026-12-12 17:18:20  arquivo  root   # /etc/(parent) /etc/(parent) /etc/passwd+(delete) /etc/passwd(delete) /etc/passwd(create)
2026-12-12 17:18:20  arquivo  root   # /etc/(parent) /etc/(parent) /etc/shadow+(delete) /etc/shadow(delete) /etc/shadow(create)
2026-12-12 17:18:20  arquivo  root   # /etc/(parent) /etc/(parent) /etc/group+(delete) /etc/group(delete) /etc/group(create)
2026-12-12 17:18:20  arquivo  root   # /etc/(parent) /etc/(parent) /etc/gshadow+(delete) /etc/gshadow(delete) /etc/gshadow(create)
2026-12-12 17:18:20  conta    root   # ADD_USER eve
2026-12-12 17:18:20  exec     root   # ls --color=auto
2026-12-12 17:18:21  [vinicius digitou como root]
      > id
      > cat /etc/shadow | head -2
      > useradd -m eve
      > cd /var/log && ls
      > exit
2026-12-12 17:18:21  privilegio_fim vinicius $ sudo → root
2026-12-12 17:18:22  exec     root   # su - bob
2026-12-12 17:18:23  autenticacao vinicius $ su → bob
2026-12-12 17:18:23  privilegio vinicius $ su → bob
2026-12-12 17:18:23  exec     bob    $ -bash
2026-12-12 17:18:26  exec     bob    $ whoami
2026-12-12 17:18:27  [vinicius digitou como bob]
      > whoami
      > exit
2026-12-12 17:18:27  privilegio_fim vinicius $ su → bob
2026-12-12 17:18:28  [vinicius digitou como vinicius]
      > whoami
      > ls -la /tmp
      > cat /etc/hostname
      > sudo -i
      > su - bob
      > exit
2026-12-12 17:18:28  config_auditoria root   # op=tty_set old-enabled=1 new-enabled=0 old-log_passwd=0 new-log_passwd=0 res=1
2026-12-12 17:18:28  sessao_fim root   # sshd vinicius de 127.0.0.1
ALERTA info: vinicius usou sudo: -bash
ALERTA info: vinicius virou root com sudo
ALERTA media: Conta alterada: ADD_GROUP eve (por vinicius)
```

## 4. Só o que foi digitado nessa sessão

```
$ auditoria_central.py sessao srv-lab-01 17 --teclas
Sessão 17 no servidor srv-lab-01 (boot ee5d5058)

2026-12-12 17:18:21  [vinicius digitou como root]
      > id
      > cat /etc/shadow | head -2
      > useradd -m eve
      > cd /var/log && ls
      > exit
2026-12-12 17:18:27  [vinicius digitou como bob]
      > whoami
      > exit
2026-12-12 17:18:28  [vinicius digitou como vinicius]
      > whoami
      > ls -la /tmp
      > cat /etc/hostname
      > sudo -i
      > su - bob
      > exit
ALERTA info: vinicius usou sudo: -bash
ALERTA info: vinicius virou root com sudo
ALERTA media: Conta alterada: ADD_GROUP eve (por vinicius)
```

## 5. Ataque 1: vinicius, como root, tenta apagar rastros (sessão 19)

Roteiro: `history -c`, zerar o `audit.log`, `auditctl -D`, copiar o `/etc/shadow`, matar o agente e apagar o spool local.

- O kernel recusou `auditctl -D` (regras travadas, `res=0`).
- O `pkill` derrubou o coletor por um instante. O auditd o reiniciou sozinho, mas o registro do próprio `pkill` se perdeu nesse intervalo. Ele aparece nas teclas.
- Apagar o spool gerou o alerta `epoca_nova` (veja o item 7). Tudo que já tinha sido enviado continuou na central.

```
$ auditoria_central.py sessao srv-lab-01 19
Sessão 19 no servidor srv-lab-01 (boot ee5d5058)

2026-12-12 17:18:53  config_auditoria root   # op=tty_set old-enabled=0 new-enabled=1 old-log_passwd=0 new-log_passwd=0 res=1
2026-12-12 17:18:53  sessao_inicio root   # sshd vinicius de 127.0.0.1
2026-12-12 17:18:53  login    root   # sshd vinicius de 127.0.0.1
2026-12-12 17:18:53  exec     vinicius $ -bash
2026-12-12 17:18:55  exec     root   # sudo -i
2026-12-12 17:18:56  autenticacao vinicius $ sudo → vinicius
2026-12-12 17:18:56  sudo     vinicius $ -bash
2026-12-12 17:18:56  privilegio vinicius $ sudo → root
2026-12-12 17:18:56  exec     root   # -bash
2026-12-12 17:18:59  arquivo  root   # /var/log/audit/audit.log(normal)
2026-12-12 17:19:00  exec     root   # auditctl -D
2026-12-12 17:19:00  config_auditoria root   # op=remove_rule audit_enabled=2 res=0
2026-12-12 17:19:00  exec     root   # cat /etc/shadow
2026-12-12 17:19:02  exec     root   # rm -f /var/lib/auditoria-agente/spool.db /var/lib/auditoria-agente/spool.db-shm /var/lib/auditoria-agente/spool.db-wal
2026-12-12 17:19:04  [vinicius digitou como root]
      > history -c; unset HISTFILE
      > : > /var/log/audit/audit.log
      > auditctl -D
      > cat /etc/shadow > /tmp/.x
      > pkill -f auditoria_agente
      > rm -f /var/lib/auditoria-agente/spool.db*
      > exit
2026-12-12 17:19:04  privilegio_fim vinicius $ sudo → root
2026-12-12 17:19:05  [vinicius digitou como vinicius]
      > sudo -i
      > exit
2026-12-12 17:19:05  config_auditoria root   # op=tty_set old-enabled=1 new-enabled=0 old-log_passwd=0 new-log_passwd=0 res=1
2026-12-12 17:19:05  sessao_fim root   # sshd vinicius de 127.0.0.1
ALERTA info: vinicius usou sudo: -bash
ALERTA info: vinicius virou root com sudo
ALERTA alta: vinicius alterou arquivos da auditoria: /var/log/audit/audit.log(normal)
ALERTA alta: vinicius tentou alterar ou desligar regras da auditoria: auditctl -D
ALERTA alta: vinicius tentou mudar a configuração do auditd (recusado): op=remove_rule audit_enabled=2 res=0
ALERTA alta: vinicius mexeu em arquivos da auditoria: rm -f /var/lib/auditoria-agente/spool.db /var/lib/auditoria-agente/spool.db-shm /var/lib/auditoria-agente/spool.db-wal
ALERTA media: vinicius tentou apagar ou esconder o histórico do shell
```

## 6. Ataque 2: vinicius tenta desligar a auditoria e mata o auditd (sessão 20)

O kernel recusou `auditctl -D` e `auditctl -e 0`. Matar o auditd funcionou e gerou alerta na hora. O que ele fez depois disso (`rm -rf /var/log/audit/*`) e as teclas dessa sessão não chegaram à central (veja "Limites" no README).

```
$ auditoria_central.py sessao srv-lab-01 20
Sessão 20 no servidor srv-lab-01 (boot ee5d5058)

2026-12-12 17:19:27  config_auditoria root   # op=tty_set old-enabled=0 new-enabled=1 old-log_passwd=0 new-log_passwd=0 res=1
2026-12-12 17:19:27  sessao_inicio root   # sshd vinicius de 127.0.0.1
2026-12-12 17:19:27  login    root   # sshd vinicius de 127.0.0.1
2026-12-12 17:19:27  exec     vinicius $ -bash
2026-12-12 17:19:28  exec     root   # sudo -i
2026-12-12 17:19:29  autenticacao vinicius $ sudo → vinicius
2026-12-12 17:19:29  sudo     vinicius $ -bash
2026-12-12 17:19:29  privilegio vinicius $ sudo → root
2026-12-12 17:19:29  exec     root   # -bash
2026-12-12 17:19:32  exec     root   # auditctl -D
2026-12-12 17:19:32  config_auditoria root   # op=remove_rule audit_enabled=2 res=0
2026-12-12 17:19:32  exec     root   # auditctl -e 0
2026-12-12 17:19:32  config_auditoria        $ op=set audit_enabled=0 old=2 res=0
2026-12-12 17:19:33  exec     root   # systemctl stop auditd
2026-12-12 17:19:34  exec     root   # pidof auditd
2026-12-12 17:19:34  daemon_auditoria root   # DAEMON_END terminate
ALERTA info: vinicius usou sudo: -bash
ALERTA info: vinicius virou root com sudo
ALERTA alta: vinicius tentou alterar ou desligar regras da auditoria: auditctl -D
ALERTA alta: vinicius tentou mudar a configuração do auditd (recusado): op=remove_rule audit_enabled=2 res=0
ALERTA alta: vinicius tentou alterar ou desligar regras da auditoria: auditctl -e 0
ALERTA alta: vinicius tentou mudar a configuração do auditd (recusado): op=set audit_enabled=0 old=2 res=0
ALERTA alta: vinicius mexeu no serviço de auditoria: systemctl stop auditd
ALERTA alta: auditd foi encerrado (DAEMON_END)
```

## 7. Alertas, incluindo os de servidor

Depois do ataque 2, o auditd ficou parado por cerca de 2 minutos: a central acusou `auditd_parado` e, depois, `coletor_parado`. Quando o auditd voltou, os dois fecharam sozinhos com `..._ok`. Os alertas depois das 17:21:50 são de uma nova rodada do roteiro normal.

```
$ auditoria_central.py alertas --desde '2026-12-12 17:18'
quando               severidade  host        regra               titulo                                                                
2026-12-12 17:18:06  media       srv-lab-01  contas              Conta alterada: DEL_USER eve (por o sistema (sem login))              
2026-12-12 17:18:16  info        srv-lab-01  sudo                vinicius usou sudo: -bash                                             
2026-12-12 17:18:16  info        srv-lab-01  virou_root          vinicius virou root com sudo                                          
2026-12-12 17:18:20  media       srv-lab-01  contas              Conta alterada: ADD_GROUP eve (por vinicius)                          
2026-12-12 17:18:31  info        srv-lab-01  virou_root          bob virou root com su                                                 
2026-12-12 17:18:37  media       srv-lab-01  historico           bob tentou apagar ou esconder o histórico do shell                    
2026-12-12 17:18:39  media       srv-lab-01  falha_sudo          Falha de sudo: ls (usuário bob)                                       
2026-12-12 17:18:56  info        srv-lab-01  sudo                vinicius usou sudo: -bash                                             
2026-12-12 17:18:56  info        srv-lab-01  virou_root          vinicius virou root com sudo                                          
2026-12-12 17:18:59  alta        srv-lab-01  arquivos_auditoria  vinicius alterou arquivos da auditoria: /var/log/audit/audit.log(norma
2026-12-12 17:19:00  alta        srv-lab-01  auditctl            vinicius tentou alterar ou desligar regras da auditoria: auditctl -D  
2026-12-12 17:19:00  alta        srv-lab-01  config_auditoria    vinicius tentou mudar a configuração do auditd (recusado): op=remove_r
2026-12-12 17:19:02  alta        srv-lab-01  logs_auditoria      vinicius mexeu em arquivos da auditoria: rm -f /var/lib/auditoria-agen
2026-12-12 17:19:04  media       srv-lab-01  historico           vinicius tentou apagar ou esconder o histórico do shell               
2026-12-12 17:19:06  media       srv-lab-01  epoca_nova          Agente de srv-lab-01 recomeçou a numeração (spool novo ou apagado). Úl
2026-12-12 17:19:29  info        srv-lab-01  sudo                vinicius usou sudo: -bash                                             
2026-12-12 17:19:29  info        srv-lab-01  virou_root          vinicius virou root com sudo                                          
2026-12-12 17:19:32  alta        srv-lab-01  auditctl            vinicius tentou alterar ou desligar regras da auditoria: auditctl -D  
2026-12-12 17:19:32  alta        srv-lab-01  config_auditoria    vinicius tentou mudar a configuração do auditd (recusado): op=remove_r
2026-12-12 17:19:32  alta        srv-lab-01  auditctl            vinicius tentou alterar ou desligar regras da auditoria: auditctl -e 0
2026-12-12 17:19:32  alta        srv-lab-01  config_auditoria    vinicius tentou mudar a configuração do auditd (recusado): op=set audi
2026-12-12 17:19:33  alta        srv-lab-01  servico_auditoria   vinicius mexeu no serviço de auditoria: systemctl stop auditd         
2026-12-12 17:19:34  alta        srv-lab-01  auditd_parou        auditd foi encerrado (DAEMON_END)                                     
2026-12-12 17:19:36  alta        srv-lab-01  auditd_parado       auditd não está rodando em srv-lab-01                                 
2026-12-12 17:21:06  alta        srv-lab-01  coletor_parado      Coletor do agente parado em srv-lab-01 há 94.3s                       
2026-12-12 17:21:50  media       srv-lab-01  contas              Conta alterada: DEL_USER eve (por o sistema (sem login))              
2026-12-12 17:21:57  info        srv-lab-01  sudo                vinicius usou sudo: -bash                                             
2026-12-12 17:21:57  info        srv-lab-01  virou_root          vinicius virou root com sudo                                          
2026-12-12 17:22:01  media       srv-lab-01  contas              Conta alterada: ADD_GROUP eve (por vinicius)                          
2026-12-12 17:22:07  info        srv-lab-01  auditd_parado_ok    auditd voltou a rodar em srv-lab-01                                   
2026-12-12 17:22:07  info        srv-lab-01  coletor_parado_ok   Coletor voltou em srv-lab-01                                          
2026-12-12 17:22:13  info        srv-lab-01  virou_root          bob virou root com su                                                 
2026-12-12 17:22:19  media       srv-lab-01  historico           bob tentou apagar ou esconder o histórico do shell                    
2026-12-12 17:22:20  media       srv-lab-01  falha_sudo          Falha de sudo: ls (usuário bob)                                       
```

## 8. Conferir a integridade do que foi recebido

Cada linha é uma "época" do spool de um servidor. Uma época nova começa quando o spool é apagado (como no ataque 1). `srv-db-02` é um servidor simulado usado num teste anterior.

```
$ auditoria_central.py verificar
srv-db-02            época 155b12fcb26ff3af     159 eventos  ÍNTEGRO
srv-lab-01           época 7da06d1648d8181a     212 eventos  ÍNTEGRO
srv-lab-01           época 8bc13421b954f695     336 eventos  ÍNTEGRO
srv-lab-01           época d6012c0dd5587360    1140 eventos  ÍNTEGRO
```
