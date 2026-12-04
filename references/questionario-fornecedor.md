# Questionário ao fornecedor

Envie junto com os relatórios. Ele cobre exatamente os achados marcados como
**"requer validação"** — os que não podem ser fechados sem informação que só o fornecedor
tem. Defina um prazo de resposta (10 dias úteis é usual) e trate a ausência de resposta
como manutenção do achado.

Adapte: remova o que não se aplica ao app auditado e acrescente perguntas derivadas dos
achados manuais. Perguntas demais diluem a atenção; envie só as que você vai cobrar.

---

## A. Processo de build e release

1. Qual o conteúdo do bloco `buildTypes.release` do `build.gradle`? Anexar o trecho.
2. `minifyEnabled` e `shrinkResources` estão habilitados no release? Se não, por quê?
3. Qual pipeline de CI gera o artefato publicado? Anexar a definição do pipeline.
4. O artefato entregue foi gerado pelo pipeline ou em máquina de desenvolvedor?
5. Qual commit/tag corresponde exatamente a este APK?
6. Onde a keystore de release é custodiada e quem tem acesso a ela?
7. O Play App Signing está habilitado?

## B. Dependências e composição

8. Enviar o SBOM do build (CycloneDX ou SPDX) ou a saída de `gradlew app:dependencies`.
9. Existe análise de composição (OSV-Scanner, Dependency-Check, Snyk) no pipeline? Enviar
   o último relatório.
10. Qual o processo e a periodicidade de atualização de dependências?
11. Há dependências sem atualização há mais de 18 meses? Quais e por quê?

## C. Segurança da aplicação

12. Como as credenciais usadas pelo app são gerenciadas? Alguma chave é embutida no
    artefato? Se sim, qual o escopo e as restrições dela?
13. O app usa Android Keystore para material criptográfico? Descrever a geração, o
    armazenamento e a rotação das chaves.
14. Quais dados são persistidos localmente e quais deles são criptografados? Enviar a
    lista de chaves de `SharedPreferences` e de tabelas do banco local.
15. Existe certificate pinning? Em quais domínios? Qual o procedimento de rotação de pinos?
16. Existe `TrustManager` ou `HostnameVerifier` customizado? Enviar o código.
17. Quais WebViews existem, o que carregam e qual a configuração de cada uma?
18. Existe verificação de integridade do ambiente (root, emulador, atestação)? Qual?
19. O app já passou por teste de intrusão? Enviar o relatório e o status das correções.
20. Existe processo de resposta a incidente e canal para recebimento de relato de
    vulnerabilidade?

## D. Backend e integrações

21. Toda autorização é validada no servidor, ou há decisão de permissão feita no app?
22. Qual o tempo de vida dos tokens de sessão e como é feita a renovação e a revogação?
23. Existe rate limiting nos endpoints de autenticação e de recuperação de senha?
24. Há endpoints de homologação alcançáveis a partir do build de produção?
25. Existe configuração remota ou kill switch para desligar funcionalidades sem publicar
    nova versão?

## E. Privacidade e LGPD

26. Enviar o Registro de Operações de Tratamento (ROPA) referente ao aplicativo.
27. Para cada permissão declarada: qual a finalidade específica, o dado pessoal acessado
    e a base legal do Art. 7º (ou Art. 11, se sensível)?
28. Lista completa de SDKs de terceiros, com finalidade, dados coletados, país de
    processamento e contrato de operador correspondente.
29. Como e quando o consentimento é coletado? Enviar as telas e os textos exatos.
30. A inicialização dos SDKs de analytics e publicidade respeita o consentimento? Enviar
    o trecho de código que faz esse controle.
31. Como o titular revoga o consentimento dentro do app? Qual o efeito técnico imediato?
32. Existe transferência internacional de dados pessoais? Para quais países, com qual
    hipótese do Art. 33 e quais salvaguardas?
33. Qual o prazo de retenção por categoria de dado, no dispositivo e no backend? Como o
    expurgo é executado e evidenciado?
34. Como o titular exerce os direitos do Art. 18 (acesso, correção, portabilidade,
    exclusão)? Existe caminho no app e caminho web de exclusão de conta?
35. Quem é o Encarregado (DPO) e qual o canal público de contato?
36. Enviar a declaração de Segurança de Dados submetida à loja e a política de privacidade
    vigente, com data da última revisão.
37. Foi elaborado Relatório de Impacto à Proteção de Dados (RIPD)? Enviar.
38. Dados pessoais são registrados em log (app, backend ou SDK de crash)? Qual a política
    de mascaramento e de retenção desses logs?
39. O app trata dados de crianças ou adolescentes? Se sim, como é obtido o consentimento
    de um dos pais ou responsável (Art. 14)?

## F. Qualidade e arquitetura

40. Enviar o diagrama de arquitetura do aplicativo e a descrição das camadas.
41. Qual a cobertura de testes unitários e instrumentados? Enviar relatório (JaCoCo ou
    equivalente).
42. Quais ferramentas de análise estática rodam no pipeline (lint, Detekt, SonarQube)?
    Enviar o último relatório com a lista de issues abertas.
43. Qual o padrão de arquitetura adotado e como ele é verificado em revisão de código?
44. Existe registro de decisões arquiteturais (ADR) ou documento equivalente?
45. Qual o plano de atualização anual do `targetSdkVersion`?
46. Quais itens de dívida técnica já são conhecidos pelo time e qual a priorização deles?

---

## Como tratar as respostas

- Resposta que fecha o achado: anexe a evidência ao dossiê e marque o item como resolvido
  no plano de correção.
- Resposta parcial ou genérica ("seguimos as boas práticas do mercado"): mantenha o
  achado e registre que a evidência solicitada não foi apresentada.
- Sem resposta no prazo: mantenha o achado com a severidade original e escale para a
  gestão do contrato.

Guarde as respostas junto com os relatórios. Elas são a linha de base da reverificação:
na próxima auditoria, o que o fornecedor afirmou aqui vira item a conferir no artefato.
