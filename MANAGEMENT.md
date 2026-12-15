# Auditoria Linux Management

## Versao 1.1.0 - LAB

Camada de administracao, monitoramento e automacao
para o projeto Auditoria Linux.

## Funcionalidades

- Diagnostico completo da aplicacao.
- Healthcheck automatizado.
- Monitoramento de armazenamento.
- Backup online do SQLite.
- Retencao de backups por sete dias.
- Verificacao avancada de integridade SHA-256.
- Instalador automatizado.
- Menu interativo.
- Rollback manual das ferramentas administrativas.

## Pre-requisitos

- Linux com systemd.
- Python 3.
- Bash.
- Central e agente previamente instalados.
- Permissoes administrativas.

## Instalacao

    sudo bash instalar-management.sh --check
    sudo bash instalar-management.sh --install

## Menu administrativo

    sudo bash instalar.sh

## Comandos

    auditoria help
    auditoria status
    auditoria health
    auditoria storage
    auditoria integridade
    auditoria backup
    auditoria timers
    auditoria logs
    auditoria buscar
    auditoria sessoes
    auditoria alertas

## Automacoes

- Healthcheck a cada cinco minutos.
- Backup diario as 02:00 no horario do servidor.
- Retencao de backups por sete dias.

## Rollback

    sudo bash rollback-management.sh --list
    sudo bash rollback-management.sh --check ID
    sudo bash rollback-management.sh --restore ID

O rollback preserva a central, o agente, o banco
de eventos, certificados e credenciais.

## Seguranca

Nao versionar bancos de dados, logs, certificados,
chaves privadas, tokens ou configuracoes corporativas.

## Limitacoes

- Validado inicialmente no Ubuntu 24.04 LTS.
- Compatibilidade SUSE pendente.
- Rollback automatico em caso de falha pendente.
- Retencao automatica de eventos nao implementada.
- Validacao sob carga pendente.
- Recuperacao completa da aplicacao pendente.

