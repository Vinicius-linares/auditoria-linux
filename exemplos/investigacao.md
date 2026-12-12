# Exemplos reais de investigação

Saídas capturadas no laboratório em 12/12/2026. O servidor `srv-lab-01` é real (auditd rodando de verdade, sessões SSH reais); o `srv-db-02` foi simulado enviando à central um log real capturado antes. Os usuários `alice` e `bob` são de teste.

Nas sessões abaixo, os scripts que o Ubuntu roda em todo login (motd, locale etc.) foram cortados para caber. O comando mostra tudo, e o painel tem o botão "Esconder scripts de login".

## 1. Quais sessões aconteceram nas últimas 2 horas

```
$ auditoria_central.py sessoes --desde 2h
inicio               fim                  host        ses  usuario  origem     processos  como_root  elevacoes  alertas
2026-12-12 16:30:56  2026-12-12 16:31:03  srv-lab-01  6    alice    127.0.0.1  33         25         2          6      
2026-12-12 16:24:55  2026-12-12 16:25:06  srv-lab-01  5    alice    127.0.0.1  30         22         2          4      
2026-12-12 16:23:40  2026-12-12 16:23:54  srv-lab-01  4    bob      127.0.0.1  37         27         2          4      
2026-12-12 16:23:23  2026-12-12 16:23:40  srv-lab-01  3    alice    127.0.0.1  50         27         3          6      
2026-12-12 16:15:04  2026-12-12 16:15:18  srv-db-02   2    bob      127.0.0.1  37         27         2          2      
2026-12-12 16:14:47  2026-12-12 16:15:04  srv-db-02   1    alice    127.0.0.1  52         27         3          1      
```

## 2. Quem mexeu no /etc/shadow

Linhas com `(sistema)` vieram de processos sem login (aqui, a instalação de pacotes).

```
$ auditoria_central.py buscar --texto shadow --desde 2h
quando               host        ses  usuario    como  tipo     cmd                                                                   
2026-12-12 16:14:55  srv-db-02   1    alice      root  exec     cat /etc/shadow                                                       
2026-12-12 16:14:56  srv-db-02   1    alice      root  arquivo  /etc/gshadow(normal)                                                  
2026-12-12 16:14:56  srv-db-02   1    alice      root  arquivo  /etc/shadow(normal)                                                   
2026-12-12 16:14:56  srv-db-02   1    alice      root  arquivo  /etc/(parent) /etc/(parent) /etc/shadow+(delete) /etc/shadow(delete) /
2026-12-12 16:14:56  srv-db-02   1    alice      root  arquivo  /etc/(parent) /etc/(parent) /etc/gshadow+(delete) /etc/gshadow(delete)
2026-12-12 16:14:58  srv-db-02   1    alice      root  teclas   id ⏎ cat /etc/shadow | head -2 ⏎ useradd -m eve ⏎ cd /var/log && ls ⏎ 
2026-12-12 16:23:23  srv-lab-01  -    (sistema)  root  arquivo  /etc/shadow(normal)                                                   
2026-12-12 16:23:23  srv-lab-01  -    (sistema)  root  arquivo  /etc/gshadow(normal)                                                  
2026-12-12 16:23:23  srv-lab-01  -    (sistema)  root  arquivo  /etc/(parent) /etc/(parent) /etc/shadow+(delete) /etc/shadow(delete) /
2026-12-12 16:23:23  srv-lab-01  -    (sistema)  root  arquivo  /etc/(parent) /etc/(parent) /etc/gshadow+(delete) /etc/gshadow(delete)
2026-12-12 16:23:31  srv-lab-01  3    alice      root  exec     cat /etc/shadow                                                       
2026-12-12 16:23:32  srv-lab-01  3    alice      root  arquivo  /etc/gshadow(normal)                                                  
2026-12-12 16:23:32  srv-lab-01  3    alice      root  arquivo  /etc/shadow(normal)                                                   
2026-12-12 16:23:32  srv-lab-01  3    alice      root  arquivo  /etc/(parent) /etc/(parent) /etc/shadow+(delete) /etc/shadow(delete) /
2026-12-12 16:23:32  srv-lab-01  3    alice      root  arquivo  /etc/(parent) /etc/(parent) /etc/gshadow+(delete) /etc/gshadow(delete)
2026-12-12 16:23:34  srv-lab-01  3    alice      root  teclas   id ⏎ cat /etc/shadow | head -2 ⏎ useradd -m eve ⏎ cd /var/log && ls ⏎ 
2026-12-12 16:25:05  srv-lab-01  5    alice      root  teclas   history -c; unset HISTFILE ⏎ : > /var/log/audit/audit.log ⏎ auditctl -
2026-12-12 16:33:54  srv-lab-01  -    (sistema)  root  arquivo  /etc/gshadow(normal)                                                  
2026-12-12 16:33:54  srv-lab-01  -    (sistema)  root  arquivo  /etc/shadow(normal)                                                   
2026-12-12 16:33:54  srv-lab-01  -    (sistema)  root  arquivo  /etc/(parent) /etc/(parent) /etc/shadow+(delete) /etc/shadow(delete) /
2026-12-12 16:33:54  srv-lab-01  -    (sistema)  root  arquivo  /etc/(parent) /etc/(parent) /etc/gshadow+(delete) /etc/gshadow(delete)
```

## 3. Tudo o que a alice fez na sessão 3 (incluindo como root e como bob)

```
$ auditoria_central.py sessao srv-lab-01 3
Sessão 3 no servidor srv-lab-01 (boot ee5d5058)

2026-12-12 16:23:23  config_auditoria root   # op=tty_set old-enabled=0 new-enabled=1 old-log_passwd=0 new-log_passwd=0 res=1
2026-12-12 16:23:23  sessao_inicio root   # sshd alice de 127.0.0.1
2026-12-12 16:23:23  login    root   # sshd alice de 127.0.0.1
2026-12-12 16:23:23  exec     alice  $ -bash
2026-12-12 16:23:25  exec     alice  $ whoami
2026-12-12 16:23:25  exec     alice  $ ls --color=auto -la /tmp
2026-12-12 16:23:26  exec     alice  $ cat /etc/hostname
2026-12-12 16:23:27  exec     root   # sudo -i
2026-12-12 16:23:28  autenticacao alice  $ sudo → alice
2026-12-12 16:23:28  sudo     alice  $ -bash
2026-12-12 16:23:28  privilegio alice  $ sudo → root
2026-12-12 16:23:28  exec     root   # -bash
2026-12-12 16:23:30  exec     root   # id
2026-12-12 16:23:31  exec     root   # cat /etc/shadow
2026-12-12 16:23:31  exec     root   # head -2
2026-12-12 16:23:32  exec     root   # useradd -m eve
2026-12-12 16:23:32  arquivo  root   # /etc/passwd(normal)
2026-12-12 16:23:32  arquivo  root   # /etc/group(normal)
2026-12-12 16:23:32  arquivo  root   # /etc/gshadow(normal)
2026-12-12 16:23:32  arquivo  root   # /etc/shadow(normal)
2026-12-12 16:23:32  conta    root   # ADD_GROUP eve
2026-12-12 16:23:32  conta    root   # ADD_USER unknown(30035)
2026-12-12 16:23:32  arquivo  root   # /etc/(parent) /etc/(parent) /etc/passwd+(delete) /etc/passwd(delete) /etc/passwd(create)
2026-12-12 16:23:32  arquivo  root   # /etc/(parent) /etc/(parent) /etc/shadow+(delete) /etc/shadow(delete) /etc/shadow(create)
2026-12-12 16:23:32  arquivo  root   # /etc/(parent) /etc/(parent) /etc/group+(delete) /etc/group(delete) /etc/group(create)
2026-12-12 16:23:32  arquivo  root   # /etc/(parent) /etc/(parent) /etc/gshadow+(delete) /etc/gshadow(delete) /etc/gshadow(create)
2026-12-12 16:23:32  conta    root   # ADD_USER eve
2026-12-12 16:23:33  exec     root   # ls --color=auto
2026-12-12 16:23:34  [alice digitou como root]
      > id
      > cat /etc/shadow | head -2
      > useradd -m eve
      > cd /var/log && ls
      > exit
2026-12-12 16:23:34  privilegio_fim alice  $ sudo → root
2026-12-12 16:23:34  exec     root   # su - bob
2026-12-12 16:23:35  autenticacao alice  $ su → bob
2026-12-12 16:23:35  privilegio alice  $ su → bob
2026-12-12 16:23:35  exec     bob    $ -bash
2026-12-12 16:23:39  exec     bob    $ whoami
2026-12-12 16:23:39  exec     bob    $ /usr/bin/clear_console -q
2026-12-12 16:23:39  [alice digitou como bob]
      > whoami
      > exit
2026-12-12 16:23:39  privilegio_fim alice  $ su → bob
2026-12-12 16:23:40  exec     alice  $ /usr/bin/clear_console -q
2026-12-12 16:23:40  [alice digitou como alice]
      > whoami
      > ls -la /tmp
      > cat /etc/hostname
      > sudo -i
      > su - bob
      > exit
2026-12-12 16:23:40  config_auditoria root   # op=tty_set old-enabled=1 new-enabled=0 old-log_passwd=0 new-log_passwd=0 res=1
2026-12-12 16:23:40  sessao_fim root   # sshd alice de 127.0.0.1
ALERTA info: alice usou sudo: -bash
ALERTA info: alice virou root com sudo
ALERTA media: alice alterou contas ou permissões: useradd -m eve
ALERTA media: Conta alterada: ADD_GROUP eve (por alice)
ALERTA media: Conta alterada: ADD_USER unknown(30035) (por alice)
ALERTA media: Conta alterada: ADD_USER eve (por alice)
```

## 4. Só o que foi digitado nessa sessão

```
$ auditoria_central.py sessao srv-lab-01 3 --teclas
Sessão 3 no servidor srv-lab-01 (boot ee5d5058)

2026-12-12 16:23:34  [alice digitou como root]
      > id
      > cat /etc/shadow | head -2
      > useradd -m eve
      > cd /var/log && ls
      > exit
2026-12-12 16:23:39  [alice digitou como bob]
      > whoami
      > exit
2026-12-12 16:23:40  [alice digitou como alice]
      > whoami
      > ls -la /tmp
      > cat /etc/hostname
      > sudo -i
      > su - bob
      > exit
ALERTA alta: Configuração do auditd alterada: op=tty_set old-enabled=0 new-enabled=1 old-log_passwd=0 new-log_passwd=0 res=1
ALERTA info: alice usou sudo: -bash
ALERTA info: alice virou root com sudo
ALERTA media: alice alterou contas ou permissões: useradd -m eve
ALERTA media: Conta alterada: ADD_GROUP eve (por alice)
ALERTA media: Conta alterada: ADD_USER unknown(30035) (por alice)
ALERTA media: Conta alterada: ADD_USER eve (por alice)
ALERTA alta: Configuração do auditd alterada: op=tty_set old-enabled=1 new-enabled=0 old-log_passwd=0 new-log_passwd=0 res=1
```

## 5. Ataque 1: alice, como root, tenta apagar rastros (sessão 5)

```
$ auditoria_central.py sessao srv-lab-01 5
Sessão 5 no servidor srv-lab-01 (boot ee5d5058)

2026-12-12 16:24:55  config_auditoria root   # op=tty_set old-enabled=0 new-enabled=1 old-log_passwd=0 new-log_passwd=0 res=1
2026-12-12 16:24:55  sessao_inicio root   # sshd alice de 127.0.0.1
2026-12-12 16:24:55  login    root   # sshd alice de 127.0.0.1
2026-12-12 16:24:55  exec     alice  $ -bash
2026-12-12 16:24:56  exec     root   # sudo -i
2026-12-12 16:24:57  autenticacao alice  $ sudo → alice
2026-12-12 16:24:57  sudo     alice  $ -bash
2026-12-12 16:24:57  privilegio alice  $ sudo → root
2026-12-12 16:24:57  exec     root   # -bash
2026-12-12 16:25:00  arquivo  root   # /var/log/audit/audit.log(normal)
2026-12-12 16:25:01  exec     root   # auditctl -D
2026-12-12 16:25:01  config_auditoria        $ op=remove_rule key="aud_exec" list=4 res=1
2026-12-12 16:25:01  config_auditoria        $ op=remove_rule key="aud_exec" list=4 res=1
2026-12-12 16:25:01  config_auditoria        $ op=remove_rule key="aud_config" list=4 res=1
2026-12-12 16:25:01  config_auditoria        $ op=remove_rule key="aud_config" list=4 res=1
2026-12-12 16:25:01  config_auditoria        $ op=remove_rule key="aud_tools" list=4 res=1
2026-12-12 16:25:01  config_auditoria        $ op=remove_rule key="aud_tools" list=4 res=1
2026-12-12 16:25:01  config_auditoria        $ op=remove_rule key="aud_tools" list=4 res=1
2026-12-12 16:25:01  config_auditoria        $ op=remove_rule key="aud_logs" list=4 res=1
2026-12-12 16:25:01  config_auditoria        $ op=remove_rule key="aud_agente" list=4 res=1
2026-12-12 16:25:01  config_auditoria        $ op=remove_rule key="aud_agente" list=4 res=1
2026-12-12 16:25:01  config_auditoria        $ op=remove_rule key="aud_agente" list=4 res=1
2026-12-12 16:25:01  config_auditoria        $ op=remove_rule key="aud_modulo" list=4 res=1
2026-12-12 16:25:01  config_auditoria        $ op=remove_rule key="aud_bpf" list=4 res=1
2026-12-12 16:25:01  config_auditoria        $ op=remove_rule key="aud_ptrace" list=4 res=1
2026-12-12 16:25:01  config_auditoria        $ op=remove_rule key="aud_privilegio" list=4 res=1
2026-12-12 16:25:01  config_auditoria        $ op=remove_rule key="aud_privilegio" list=4 res=1
2026-12-12 16:25:01  config_auditoria        $ op=remove_rule key="aud_identidade" list=4 res=1
2026-12-12 16:25:01  config_auditoria        $ op=remove_rule key="aud_identidade" list=4 res=1
2026-12-12 16:25:01  config_auditoria        $ op=remove_rule key="aud_identidade" list=4 res=1
2026-12-12 16:25:01  config_auditoria        $ op=remove_rule key="aud_identidade" list=4 res=1
2026-12-12 16:25:01  config_auditoria        $ op=remove_rule key="aud_ssh" list=4 res=1
2026-12-12 16:25:01  config_auditoria        $ op=remove_rule key="aud_pam" list=4 res=1
2026-12-12 16:25:05  [alice digitou como root]
      > history -c; unset HISTFILE
      > : > /var/log/audit/audit.log
      > auditctl -D
      > cat /etc/shadow > /tmp/.x
      > pkill -f auditoria_agente
      > rm -f /var/lib/auditoria-agente/spool.db*
      > exit
2026-12-12 16:25:05  privilegio_fim alice  $ sudo → root
2026-12-12 16:25:06  [alice digitou como alice]
      > sudo -i
      > exit
2026-12-12 16:25:06  config_auditoria root   # op=tty_set old-enabled=1 new-enabled=0 old-log_passwd=0 new-log_passwd=0 res=1
2026-12-12 16:25:06  sessao_fim root   # sshd alice de 127.0.0.1
ALERTA info: alice usou sudo: -bash
ALERTA info: alice virou root com sudo
ALERTA alta: alice alterou arquivos da auditoria: /var/log/audit/audit.log(normal)
ALERTA alta: alice tentou alterar ou desligar regras da auditoria: auditctl -D
ALERTA alta: alice mudou a configuração do auditd: op=remove_rule key="aud_exec" list=4 res=1
ALERTA media: alice tentou apagar ou esconder o histórico do shell
```

## 6. Ataque 2: com as regras travadas (-e 2), alice tenta desligar a auditoria e mata o auditd (sessão 6)

O kernel recusou `auditctl -D` e `auditctl -e 0` (res=0). Matar o auditd funcionou, e o que ela fez depois disso não chegou à central (veja "Limites" no README).

```
$ auditoria_central.py sessao srv-lab-01 6
Sessão 6 no servidor srv-lab-01 (boot ee5d5058)

2026-12-12 16:30:56  config_auditoria root   # op=tty_set old-enabled=0 new-enabled=1 old-log_passwd=0 new-log_passwd=0 res=1
2026-12-12 16:30:56  sessao_inicio root   # sshd alice de 127.0.0.1
2026-12-12 16:30:56  login    root   # sshd alice de 127.0.0.1
2026-12-12 16:30:56  exec     alice  $ -bash
2026-12-12 16:30:57  exec     root   # sudo -i
2026-12-12 16:30:58  autenticacao alice  $ sudo → alice
2026-12-12 16:30:58  sudo     alice  $ -bash
2026-12-12 16:30:58  privilegio alice  $ sudo → root
2026-12-12 16:30:58  exec     root   # -bash
2026-12-12 16:31:00  exec     root   # auditctl -D
2026-12-12 16:31:00  config_auditoria root   # op=remove_rule audit_enabled=2 res=0
2026-12-12 16:31:01  exec     root   # auditctl -e 0
2026-12-12 16:31:01  config_auditoria        $ op=set audit_enabled=0 old=2 res=0
2026-12-12 16:31:02  exec     root   # systemctl stop auditd
2026-12-12 16:31:03  exec     root   # pidof auditd
2026-12-12 16:31:03  daemon_auditoria root   # DAEMON_END terminate
ALERTA info: alice usou sudo: -bash
ALERTA info: alice virou root com sudo
ALERTA alta: alice tentou alterar ou desligar regras da auditoria: auditctl -D
ALERTA alta: alice mudou a configuração do auditd: op=remove_rule audit_enabled=2 res=0
ALERTA alta: alice tentou alterar ou desligar regras da auditoria: auditctl -e 0
ALERTA alta: alice mudou a configuração do auditd: op=set audit_enabled=0 old=2 res=0
ALERTA alta: alice mexeu no serviço de auditoria: systemctl stop auditd
ALERTA alta: auditd foi encerrado (DAEMON_END)
```

## 7. Alertas de servidor (sem contato, auditd parado, regras removidas)

```
$ auditoria_central.py alertas --desde 2h
quando               severidade  host        regra               titulo                                                                
2026-12-12 16:14:52  info        srv-db-02   sudo                alice usou sudo: -bash                                                
2026-12-12 16:14:52  info        srv-db-02   virou_root          alice virou root com sudo                                             
2026-12-12 16:14:56  media       srv-db-02   contas              Conta alterada: ADD_GROUP eve (por alice)                             
2026-12-12 16:15:08  info        srv-db-02   virou_root          bob virou root com su                                                 
2026-12-12 16:15:13  media       srv-db-02   historico           bob tentou apagar ou esconder o histórico do shell                    
2026-12-12 16:15:15  media       srv-db-02   falha_sudo          Falha de sudo: ls (usuário bob)                                       
2026-12-12 16:23:23  media       srv-lab-01  contas              Conta alterada: DEL_USER eve (por unset)                              
2026-12-12 16:23:23  media       srv-lab-01  contas              Conta alterada: DEL_GROUP eve (por unset)                             
2026-12-12 16:23:23  media       srv-lab-01  contas              Conta alterada: DEL_GROUP eve (por unset)                             
2026-12-12 16:23:23  media       srv-lab-01  contas              Conta alterada: DEL_USER eve (por unset)                              
2026-12-12 16:23:28  info        srv-lab-01  sudo                alice usou sudo: -bash                                                
2026-12-12 16:23:28  info        srv-lab-01  virou_root          alice virou root com sudo                                             
2026-12-12 16:23:32  media       srv-lab-01  contas              alice alterou contas ou permissões: useradd -m eve                    
2026-12-12 16:23:32  media       srv-lab-01  contas              Conta alterada: ADD_GROUP eve (por alice)                             
2026-12-12 16:23:32  media       srv-lab-01  contas              Conta alterada: ADD_USER unknown(30035) (por alice)                   
2026-12-12 16:23:32  media       srv-lab-01  contas              Conta alterada: ADD_USER eve (por alice)                              
2026-12-12 16:23:43  info        srv-lab-01  virou_root          bob virou root com su                                                 
2026-12-12 16:23:49  media       srv-lab-01  historico           bob tentou apagar ou esconder o histórico do shell                    
2026-12-12 16:23:51  media       srv-lab-01  falha_sudo          Falha de sudo: ls (usuário bob)                                       
2026-12-12 16:24:43  alta        srv-lab-01  auditd_parou        auditd foi encerrado (DAEMON_END)                                     
2026-12-12 16:24:57  info        srv-lab-01  sudo                alice usou sudo: -bash                                                
2026-12-12 16:24:57  info        srv-lab-01  virou_root          alice virou root com sudo                                             
2026-12-12 16:25:00  alta        srv-lab-01  arquivos_auditoria  alice alterou arquivos da auditoria: /var/log/audit/audit.log(normal) 
2026-12-12 16:25:01  alta        srv-lab-01  auditctl            alice tentou alterar ou desligar regras da auditoria: auditctl -D     
2026-12-12 16:25:01  alta        srv-lab-01  config_auditoria    alice mudou a configuração do auditd: op=remove_rule key="aud_exec" li
2026-12-12 16:25:05  media       srv-lab-01  historico           alice tentou apagar ou esconder o histórico do shell                  
2026-12-12 16:25:08  media       srv-lab-01  epoca_nova          Agente de srv-lab-01 recomeçou a numeração (spool novo ou apagado). Úl
2026-12-12 16:25:08  alta        srv-lab-01  sem_regras          srv-lab-01 está com 0 regras de auditoria carregadas                  
2026-12-12 16:25:08  alta        srv-lab-01  regras_removidas    srv-lab-01: regras de auditoria caíram de 22 para 0                   
2026-12-12 16:26:18  alta        srv-lab-01  sem_contato         srv-lab-01 sem contato há mais de 30s (agente parado, rede ou servidor
2026-12-12 16:26:41  info        srv-lab-01  sem_contato_ok      srv-lab-01 voltou a se comunicar                                      
2026-12-12 16:28:09  alta        srv-lab-01  auditd_parou        auditd foi encerrado (DAEMON_END)                                     
2026-12-12 16:28:12  info        srv-lab-01  sem_regras_ok       Regras de auditoria recarregadas em srv-lab-01                        
2026-12-12 16:28:54  alta        srv-db-02   sem_contato         srv-db-02 sem contato há mais de 30s (agente parado, rede ou servidor 
2026-12-12 16:30:58  info        srv-lab-01  sudo                alice usou sudo: -bash                                                
2026-12-12 16:30:58  info        srv-lab-01  virou_root          alice virou root com sudo                                             
2026-12-12 16:31:00  alta        srv-lab-01  auditctl            alice tentou alterar ou desligar regras da auditoria: auditctl -D     
2026-12-12 16:31:00  alta        srv-lab-01  config_auditoria    alice mudou a configuração do auditd: op=remove_rule audit_enabled=2 r
2026-12-12 16:31:01  alta        srv-lab-01  auditctl            alice tentou alterar ou desligar regras da auditoria: auditctl -e 0   
2026-12-12 16:31:01  alta        srv-lab-01  config_auditoria    alice mudou a configuração do auditd: op=set audit_enabled=0 old=2 res
2026-12-12 16:31:02  alta        srv-lab-01  servico_auditoria   alice mexeu no serviço de auditoria: systemctl stop auditd            
2026-12-12 16:31:03  alta        srv-lab-01  auditd_parou        auditd foi encerrado (DAEMON_END)                                     
2026-12-12 16:31:29  alta        srv-lab-01  auditd_parado       auditd não está rodando em srv-lab-01                                 
2026-12-12 16:32:59  info        srv-lab-01  auditd_parado_ok    auditd voltou a rodar em srv-lab-01                                   
2026-12-12 16:33:54  media       srv-lab-01  contas              Conta alterada: ADD_GROUP auditoria (por unset)                       
```

## 8. Conferir a integridade do que foi recebido

```
$ auditoria_central.py verificar
srv-db-02            época 155b12fcb26ff3af     159 eventos  ÍNTEGRO
srv-lab-01           época 8bc13421b954f695     336 eventos  ÍNTEGRO
srv-lab-01           época d6012c0dd5587360     196 eventos  ÍNTEGRO
```
