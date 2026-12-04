# Android APK Audit Skill

> Auditoria técnica de APKs Android entregues por fornecedores: código, arquitetura, segurança e privacidade/LGPD, com relatórios .docx de achados.

**Segurança mobile · Homologação · Due diligence** · Open source por [Movimento.ai](https://www.movimento.ai)

*English:* Technical audit of vendor-delivered Android APKs (code quality, architecture, security, privacy/LGPD) with .docx findings reports.

## O que faz

- Análise estática do APK: manifesto, permissões, segredos expostos, endpoints, criptografia (`scripts/apk_audit.py`)
- Catálogo com mais de uma centena de verificações mapeadas a OWASP MASVS (`scripts/catalogo.py`)
- Gerador de APK de teste com falhas plantadas para validar a ferramenta (`scripts/gerar_apk_teste.py`)
- Questionário para o fornecedor e roteiro de análise manual em `references/`

## Como usar

Este repositório é uma **Agent Skill** (formato `SKILL.md`), pronta para o Claude e outros agentes compatíveis.

1. Baixe o repositório como `.zip` (ou `git clone`).
2. No Claude, adicione a pasta como skill (Configurações → Capabilities → Skills), ou copie para `~/.claude/skills/` no Claude Code.
3. Peça a tarefa em linguagem natural; a skill é acionada pela descrição no `SKILL.md`.

Os scripts também rodam isoladamente; veja o `SKILL.md` para os comandos e dependências.

## Arquivos

- `SKILL.md`
- `references/analise-manual.md`
- `references/questionario-fornecedor.md`
- `scripts/apk_audit.py`
- `scripts/build_reports.py`
- `scripts/catalogo.py`
- `scripts/gerar_apk_teste.py`

## Privacidade

Todos os exemplos, parâmetros e nomes deste repositório são fictícios ou foram anonimizados. Nenhum dado de cliente está incluído. Substitua os campos de exemplo (`Seu Nome`, `Sua Empresa`, `CLIENTE EXEMPLO`) pelos seus.

## Sobre a Movimento.ai

A [Movimento.ai](https://www.movimento.ai) é uma consultoria de estratégia e implementação de IA: assessment, governança, agentes, skills e treinamento. Quer adaptar esta skill para a sua operação? [Agende uma conversa](https://calendly.com/eniomoraes/30min).

## Licença

[MIT](LICENSE) © 2026 Movimento.ai
