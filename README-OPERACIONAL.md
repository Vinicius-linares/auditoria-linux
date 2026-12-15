# Auditoria Linux — Guia Operacional

> Versão Management: v1.1.0
> Ambiente validado: Ubuntu 24.04 LTS
> Administração, monitoramento e troubleshooting Linux.

---

## 1. Início rápido

Para acessar o menu interativo:

```bash
cd /opt/git/auditoria-linux
./instalar.sh
```

Para verificar rapidamente a saúde do ambiente:

```bash
auditoria health
```

Para obter um diagnóstico completo:

```bash
auditoria status
```

---

## 2. Comandos administrativos

| Comando | Finalidade |
|---|---|
| auditoria help | Exibir comandos disponíveis |
| auditoria status | Diagnóstico completo |
| auditoria health | Verificar saúde da aplicação |
| auditoria storage | Verificar armazenamento |
| auditoria integridade | Verificação avançada de integridade |
| auditoria verificar | Verificação original dos hashes |
| auditoria backup | Executar backup imediato |
| auditoria timers | Consultar agendamentos |
| auditoria logs | Consultar logs |
| auditoria buscar | Pesquisar eventos |
| auditoria sessoes | Consultar sessões |
| auditoria sessao | Investigar uma sessão |
| auditoria alertas | Consultar alertas |
| auditoria retencao | Apagar agora eventos com mais de `retencao_dias` (padrão 14) |

---

## 3. Checklist diário

```bash
auditoria health
auditoria storage
auditoria integridade
auditoria timers
systemctl --failed
```

Resultado esperado:

- STATUS: HEALTHY
- STATUS: INTEGRITY OK
- Nenhum evento perdido pelo kernel.
- Nenhum serviço com falha.
- Timers de backup e healthcheck ativos.

---

## 4. Serviços da aplicação

| Serviço | Função |
|---|---|
| auditoria-central | Central, API e painel web |
| auditd | Auditoria do kernel Linux |
| auditoria-agente-enviador | Envio de eventos |
| auditoria-backup.service | Backup SQLite |
| auditoria-backup.timer | Agendamento do backup |
| auditoria-healthcheck.service | Verificação de saúde |
| auditoria-healthcheck.timer | Monitoramento automático |

### Verificar serviços

```bash
systemctl is-active auditoria-central
systemctl is-active auditd
systemctl is-active auditoria-agente-enviador
```

### Verificar coletor e enviador

```bash
pgrep -af auditoria_agente.py
```

### Verificar porta HTTPS

```bash
ss -lntp 'sport = :8443'
```

---

## 5. Consultas de auditoria

### Eventos da última hora

```bash
auditoria buscar --desde 1h
```

### Eventos das últimas 24 horas

```bash
auditoria buscar --desde 24h
```

### Consultar um usuário específico

```bash
auditoria buscar --usuario USUARIO --desde 24h
```

### Identificar comandos executados como root

```bash
auditoria buscar --usuario USUARIO --como-root --desde 24h
```

### Consultar um servidor específico

```bash
auditoria buscar --host HOSTNAME --desde 24h
```

### Consultar sessões

```bash
auditoria sessoes --help
```

### Consultar alertas

```bash
auditoria alertas --help
auditoria alertas
```

### Consultar opções disponíveis

```bash
auditoria buscar --help
auditoria sessao --help
```

---

## 6. Painel web

Acesso:

    https://IP-DA-CENTRAL:8443

Principais funcionalidades:

- Visualização de servidores.
- Consulta de atividades.
- Investigação de sessões.
- Identificação do usuário original.
- Identificação de comandos executados como root.
- Consulta de alertas.
- Verificação de integridade.

Utilize uma estação com acesso autorizado à rede da central.

---

## 7. Backup e recuperação

### Executar backup manual

```bash
auditoria backup
```

### Listar backups

```bash
ls -lh /var/backups/auditoria-linux/
```

### Consultar logs do backup

```bash
journalctl -u auditoria-backup.service -n 30 --no-pager
```

### Consultar agendamento

```bash
auditoria timers
```

Configuração padrão:

| Parâmetro | Valor |
|---|---|
| Frequência | Diária |
| Horário | 02:00 no horário do servidor |
| Retenção | 7 dias |
| Validação SQLite | Automática |

Os backups contêm informações sensíveis.
Nunca publicar os arquivos de backup no GitHub.

A restauração completa da aplicação exige procedimento
controlado e não deve sobrescrever o banco ativo.

---

## 8. Monitoramento automático

O healthcheck é executado a cada cinco minutos.

### Consultar últimas verificações

```bash
journalctl -u auditoria-healthcheck.service -n 30 --no-pager
```

### Executar verificação imediatamente

```bash
systemctl start auditoria-healthcheck.service
```

### Consultar falhas

```bash
systemctl --failed
```

### Acompanhar logs em tempo real

```bash
journalctl -u auditoria-healthcheck.service -f
```

### Limites de armazenamento

| Componente | Limite |
|---|---|
| Disco - Warning | 80% |
| Disco - Critical | 90% |
| Central SQLite | 1 GiB |
| Spool do agente | 500 MiB |

---

## 9. Troubleshooting

### Painel web indisponível

```bash
systemctl status auditoria-central --no-pager
ss -lntp 'sport = :8443'
journalctl -u auditoria-central -n 50 --no-pager
```

Verificar também:

- Conectividade entre cliente e servidor.
- Firewall local e corporativo.
- Gateway e rotas.
- Certificado TLS.
- Acesso autorizado à rede.

### Diagnóstico de rede

```bash
ip -br addr
ip route
ip neigh show
```

### Coletor não está rodando

```bash
pgrep -af auditoria_agente.py
systemctl status auditd --no-pager
journalctl -u auditd -n 50 --no-pager
```

Se o plugin estiver corretamente instalado e a alteração
for autorizada, recarregar a configuração:

```bash
auditctl --signal reload
sleep 5
pgrep -af auditoria_agente.py
```

### Eventos não aparecem no painel

```bash
auditctl -s
auditctl -l

python3 /opt/auditoria-agente/auditoria_agente.py status

journalctl -u auditoria-agente-enviador -n 50 --no-pager
```

Verificar:

- Coletor ativo.
- Enviador ativo.
- Regras carregadas.
- Eventos pendentes.
- Comunicação HTTPS.
- Autenticação HMAC.

### Falha de integridade

```bash
auditoria integridade
auditoria verificar
```

Não excluir eventos nem alterar hashes manualmente.

Preservar os registros, realizar backup e investigar
a causa da inconsistência.

---

## 10. Instalação e atualização do Management

A central e o agente devem estar previamente instalados.

### Validar pré-requisitos

```bash
bash instalar-management.sh --check
```

### Instalar ou atualizar

```bash
bash instalar-management.sh --install
```

### Atualizar para a v1.1.1

Veja [CHANGELOG.md](CHANGELOG.md), seção "Como atualizar". Em resumo: copie o agente e as
regras em cada servidor e rode `augenrules --load`; atualize a central e o painel e reinicie
`auditoria-central`. Depois, se quiser fixar a quantidade de regras de cada servidor:

```bash
python3 /opt/auditoria-central/auditoria_central.py -c /etc/auditoria-central/central.conf regras-esperadas NOME auto
```

### Validar após instalação

```bash
auditoria health
auditoria integridade
auditoria storage
auditoria timers
```

---

## 11. Rollback

### Listar versões disponíveis

```bash
./rollback-management.sh --list
```

### Validar backup

```bash
./rollback-management.sh --check ID-DO-BACKUP
```

### Restaurar versão anterior

```bash
./rollback-management.sh --restore ID-DO-BACKUP
```

O rollback é destinado às ferramentas Management.

Não restaura o banco de eventos, a central, o agente
ou as configurações do auditd.

Após a restauração:

```bash
auditoria health
auditoria integridade
auditoria timers
systemctl --failed
```

---

## 12. Diretórios importantes

| Diretório | Finalidade |
|---|---|
| /opt/git/auditoria-linux | Repositório Git |
| /opt/auditoria-central | Aplicação central |
| /opt/auditoria-agente | Aplicação agente |
| /etc/auditoria-central | Configuração da central |
| /etc/auditoria-agente | Configuração do agente |
| /etc/audit/rules.d | Regras de auditoria |
| /etc/audit/plugins.d | Plugins do auditd |
| /var/lib/auditoria-central | Banco SQLite |
| /var/lib/auditoria-agente | Spool do agente |
| /var/log/audit | Logs do auditd |
| /var/backups/auditoria-linux | Backups SQLite |
| /var/backups/auditoria-management | Backups Management |
| /usr/local/sbin | Comandos administrativos |

---

## 13. Códigos de retorno

### Healthcheck

| Código | Significado |
|---|---|
| 0 | Healthy |
| 1 | Unhealthy |

### Storage

| Código | Significado |
|---|---|
| 0 | Healthy |
| 1 | Warning |
| 2 | Critical |

### Integridade

| Código | Significado |
|---|---|
| 0 | Integridade aprovada |
| 1 | Inconsistências encontradas |
| 2 | Erro de verificação ou ausência de eventos |

---

## 14. Git e versionamento

### Verificar situação local

```bash
git status
git branch -vv
git log --oneline -5
```

### Consultar atualizações

```bash
git fetch origin
```

### Executar testes

```bash
python3 -m unittest discover -s testes -v
```

Não publicar arquivos sem revisão e autorização.

Nunca versionar:

- Tokens GitHub.
- Chaves HMAC.
- Senhas.
- Certificados privados.
- Bancos SQLite.
- Logs de auditoria.
- Informações corporativas sensíveis.

---

## 15. Limitações conhecidas

- Versão validada inicialmente em Ubuntu 24.04.
- Compatibilidade SUSE ainda não validada.
- Eventos ficam na central por 14 dias (`retencao_dias`). Para guardar mais tempo, aumente o valor ou mantenha os backups diários em outro lugar.
- Rollback automático em caso de falha não implementado.
- Recuperação completa da aplicação ainda não validada.
- Testes de desempenho sob carga pendentes.
- Central e agente no mesmo servidor não oferecem
  isolamento contra adulterações realizadas pelo root.
- Comandos internos do shell podem não gerar eventos execve.
- Argumentos dos comandos podem conter dados sensíveis.

---

## 16. Resumo operacional

Para a administração diária, utilize:

```bash
auditoria health
auditoria status
auditoria storage
auditoria integridade
auditoria timers
```

Para manutenção:

```bash
auditoria backup
auditoria logs
```

Para investigação:

```bash
auditoria buscar
auditoria sessoes
auditoria alertas
```

Para instalação, atualização e rollback:

```bash
./instalar.sh
```

---

Auditoria Linux Management v1.1.0
Linux Administration | Security | Monitoring | Automation
