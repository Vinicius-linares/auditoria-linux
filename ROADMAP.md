# Auditoria Linux - Roadmap

## v1.1.0 - Management

- Instalador automatizado.
- Menu interativo.
- Backup SQLite.
- Healthcheck automatico.
- Monitoramento de armazenamento.
- Verificacao avancada de integridade.
- Rollback manual.
- Documentacao operacional.

## v1.1.1 - Ajustes depois do uso em producao

- [x] Corrigir falsos positivos de servicos oneshot.
- [x] Configurar quantidade esperada de regras por host.
- [x] Diferenciar leitura de arquivos de alteracoes.
- [x] Melhorar filtros de alertas por periodo.
- [x] Melhorar gerenciamento de alertas reconhecidos.
- [x] Validar funcionalidade TTY em ambiente autorizado (teclas, comandos internos do shell e senha do sudo fora do registro).
- [x] Ampliar testes automatizados.
- [x] Separar comandos digitados de comandos automaticos (login, scripts, cron, o proprio agente).

Detalhes em [CHANGELOG.md](CHANGELOG.md).

## Versoes futuras

- [ ] Compatibilidade com SUSE Linux Enterprise.
- [x] Retencao segura de eventos (14 dias, com ancora de integridade).
- [ ] Rollback automatico.
- [ ] Arquitetura distribuida.
- [ ] Integracao com ferramentas de monitoramento.
