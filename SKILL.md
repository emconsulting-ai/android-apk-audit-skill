---
name: auditoria-apk
description: "Auditoria técnica completa de um arquivo .apk (Android) entregue por fornecedor, cobrindo qualidade de código, arquitetura, segurança e privacidade/LGPD, com geração de relatórios .docx por área contendo achados, evidências, severidade e recomendações de correção. Use SEMPRE que o usuário mencionar analisar, inspecionar, auditar, revisar ou avaliar um APK, um aplicativo Android, um artefato entregue por fornecedor de app mobile, ou pedir 'relatório de vulnerabilidades do app', 'due diligence do aplicativo', 'checar se o app está adequado à LGPD', 'homologação técnica do app', 'aceite do aplicativo' — mesmo que ele não cite explicitamente segurança ou não anexe o arquivo ainda. Dispare também para pedidos de reverificação de um APK já auditado ou comparação entre versões."
---

# Auditoria de APK — qualidade, arquitetura, segurança e privacidade

Esta skill produz o pacote de documentos que um contratante envia ao fornecedor de um
aplicativo Android para exigir correções antes do aceite. A entrega são seis arquivos
`.docx`: um sumário executivo, quatro relatórios técnicos (um por área) e um plano de
correção consolidado.

O valor está em **evidência específica + recomendação executável**. Um relatório que diz
"o app tem problemas de segurança" não muda nada. Um que diz "a Activity `.SyncService`
está exportada sem permissão, veja a linha do manifesto, e a correção é `android:exported="false"`,
prazo 15 dias" faz o fornecedor agir.

## Fluxo de trabalho

```
1. Confirmar o contexto  →  2. Preparar ambiente  →  3. Rodar o scanner
        ↓
4. Análise manual (a parte que a automação não faz)  →  5. Curar os achados
        ↓
6. Gerar os .docx  →  7. Verificar visualmente  →  8. Entregar
```

### 1. Confirmar o contexto antes de rodar qualquer coisa

Sem esses dados os relatórios saem genéricos. Pergunte (em uma única rodada):

- Nome do aplicativo, do fornecedor e do contratante; número do contrato/projeto, se houver.
- O app trata dados pessoais sensíveis (saúde, biometria, dados de crianças, financeiros)?
  Isso muda a severidade de vários achados.
- Existe política de privacidade publicada, termo de tratamento com o fornecedor, ou
  documentação de arquitetura? Se sim, peça — vários achados de privacidade e arquitetura
  deixam de ser "requer validação" quando você tem o documento.
- O objetivo é bloquear o aceite, negociar correções, ou instruir um processo de melhoria
  contínua? Isso define o tom da conclusão do sumário executivo.

Se o usuário não tiver essas informações à mão, siga mesmo assim — os relatórios marcam
os campos ausentes com "—" e os achados dependentes ficam como "requer validação".

### 2. Preparar o ambiente

```bash
pip install androguard --break-system-packages -q
```

`androguard` lê o `AndroidManifest.xml` binário, os certificados e os recursos. Sem ele o
scanner ainda roda (analisa o pacote e os DEX), mas registra a perda em "limitações" e
vários achados de manifesto não são avaliados — o que enfraquece muito o relatório.
Vale insistir na instalação.

Opcionais, se disponíveis no ambiente: `jadx` (decompilação para Java, essencial para a
análise manual) e `apktool`. Se não houver acesso à rede para baixá-los, a análise manual
se apoia no pool de strings extraído pelo scanner (`evidencias/classes.txt`, `urls.txt`,
`segredos.txt`) — diga isso ao usuário em vez de fingir que leu o código.

### 3. Rodar o scanner

```bash
python3 scripts/apk_audit.py <caminho.apk> --out <dir_trabalho> \
    --app "Nome do App" --fornecedor "Fornecedor Ltda" \
    --cliente "Contratante" --contrato "CT-2026-014"
```

Produz `inventario.json`, `findings.json` e a pasta `evidencias/`. O scanner aplica 70
verificações do catálogo em `scripts/catalogo.py` (30 de segurança, 14 de privacidade,
14 de qualidade, 12 de arquitetura), cada uma já mapeada para OWASP MASVS/MASTG, LGPD e
ISO/IEC 27001/27701.

Leia a saída do terminal: as **limitações registradas** dizem o que não foi analisado, e
isso precisa aparecer no relatório final — omitir limitação é o jeito mais rápido de
perder credibilidade numa reunião com o fornecedor.

Para testar a cadeia sem um APK real: `python3 scripts/gerar_apk_teste.py /tmp/teste.apk`
gera um artefato sintético com defeitos propositais (requer `pip install pyaxml`).

### 4. Análise manual — onde você agrega o que a automação não vê

O scanner detecta sinais; ele não entende o produto. Leia `references/analise-manual.md`
antes desta etapa. Em resumo, três coisas precisam do seu julgamento:

- **Confirmar os indícios.** Achados marcados `indicio` vêm de referências no pool de
  strings do DEX — a presença de `addJavascriptInterface` não prova que existe uma ponte
  JavaScript exposta a conteúdo remoto. Se houver jadx, decompile e confirme. Se não
  houver, mantenha como indício e escreva na nota exatamente o que o fornecedor precisa
  mostrar para encerrar o item.
- **Calibrar severidade ao contexto.** "Ausência de FLAG_SECURE" é baixa num app de
  notícias e alta num app bancário. `PRIV-012` é crítica se o app trata dado de saúde e
  irrelevante se não trata. Ajuste no `findings.json` antes de gerar os documentos.
- **Adicionar o que só um humano vê.** Lógica de negócio no cliente, autorização feita na
  interface, fluxo de autenticação frágil, ausência de rate limiting evidenciada por
  endpoints, textos de consentimento inadequados.

### 5. Curar o findings.json

Edite `findings.json` diretamente antes de gerar os relatórios. Cada achado tem:

```json
{
  "id": "SEC-005", "area": "seguranca", "severidade": "alta",
  "titulo": "…", "confianca": "confirmado|indicio|requer_validacao",
  "evidencias": ["…"], "total_evidencias": 4, "nota": "…"
}
```

- **Remova falsos positivos** sem dó. Um relatório com 60 achados dos quais 15 são ruído
  é pior que um com 45 sólidos: o fornecedor usa o primeiro erro que encontrar para
  desqualificar o documento inteiro.
- **Ajuste `severidade`** conforme o contexto levantado na etapa 1.
- **Enriqueça `evidencias`** com o que você confirmou no código (nome da classe, método,
  trecho). Evidência específica é o que torna o achado inegociável.
- **Adicione achados manuais** usando IDs do catálogo. Para algo fora do catálogo, crie a
  regra em `scripts/catalogo.py` seguindo o formato existente (a função `R(...)`) e
  referencie o novo ID — o gerador de relatórios lê descrição, impacto, recomendação e
  referências normativas de lá.

### 6. Gerar os relatórios

```bash
python3 scripts/build_reports.py \
    --findings <dir_trabalho>/findings.json \
    --inventario <dir_trabalho>/inventario.json \
    --out <dir_saida>
```

Saem seis documentos:

| Arquivo | Público | Conteúdo |
|---|---|---|
| `00_Sumario_Executivo.docx` | Gestão / decisor do aceite | Veredito, índice de risco, top 10 riscos, exposição LGPD, próximos passos |
| `01_Relatorio_Seguranca.docx` | Time técnico do fornecedor | Achados de segurança detalhados |
| `02_Relatorio_Privacidade.docx` | Fornecedor + Encarregado (DPO) | Achados de privacidade com artigos da LGPD |
| `03_Relatorio_Qualidade_de_Codigo.docx` | Time técnico do fornecedor | Build, dependências, dívida técnica |
| `04_Relatorio_Arquitetura.docx` | Arquiteto / tech lead do fornecedor | Camadas, acoplamento, modularização |
| `05_Plano_de_Correcao.docx` | Gestão do contrato | Tabela consolidada para o fornecedor preencher |

Cada achado traz: severidade, área, confiança da evidência, prazo sugerido, referências
normativas, o que foi observado, evidências, por que importa, como corrigir (passo a
passo) e uma linha em branco para a resposta do fornecedor.

O veredito do sumário executivo é derivado automaticamente (crítico → não recomendado;
5+ altos → condicional; etc.). Se o contexto pedir outra conclusão, edite o texto no
documento gerado ou ajuste a lógica em `build_reports.py` — mas só depois de conseguir
justificar a mudança com o que está nos achados.

### 7. Verificar antes de entregar

Não entregue documento que você não olhou. Renderize e leia algumas páginas:

```bash
cd <dir_saida> && soffice --headless --convert-to pdf 00_Sumario_Executivo.docx >/dev/null 2>&1
pdftoppm -jpeg -r 80 -f 1 -l 3 00_Sumario_Executivo.pdf pag
```

Depois leia as imagens geradas. Confira: a capa tem os dados certos, o veredito bate com
os números, nenhuma tabela ficou com texto cortado, e os achados de maior severidade
aparecem no topo. Faça o mesmo com pelo menos um relatório técnico.

### 8. Entregar

Apresente os seis `.docx` ao usuário. No texto da resposta, dê o essencial em poucas
linhas: veredito, contagem por severidade, e os três achados que ele precisa citar
primeiro na conversa com o fornecedor. Não repita o conteúdo dos documentos — ele vai
abri-los.

Ofereça, se fizer sentido: enviar junto o questionário para o fornecedor
(`references/questionario-fornecedor.md`), que cobre exatamente os itens marcados como
"requer validação"; e agendar a reverificação do artefato corrigido.

## Princípios que sustentam a qualidade do laudo

**Evidência ou silêncio.** Todo achado precisa apontar para algo verificável no artefato.
Se você não tem evidência, o campo certo é `confianca: "requer_validacao"` com uma nota
dizendo o que o fornecedor deve apresentar — não uma afirmação inflada.

**Separar defeito de ausência de controle.** "TrustManager permissivo encontrado" é um
defeito. "Nenhuma referência a certificate pinning" é ausência de um controle
recomendável, que pode ser aceitável dependendo do risco do app. Os dois entram no
relatório, com severidade e linguagem diferentes.

**A recomendação tem que ser executável pelo desenvolvedor.** Cada correção do catálogo é
uma sequência de passos concretos, com o nome da API, da flag do Gradle ou do arquivo de
configuração. "Melhore a criptografia" não é recomendação.

**Privacidade não é o mesmo que segurança.** Um app pode ter TLS impecável e ainda violar
a LGPD por coletar localização sem finalidade declarada. O relatório de privacidade
avalia finalidade, necessidade, base legal, transparência e direitos do titular — e deixa
explícito que a caracterização jurídica final é do Encarregado (DPO), não da auditoria
técnica.

**Análise estática tem teto.** Ela não vê o que acontece em execução: qual token vai na
requisição, se o backend valida autorização, se o consentimento realmente bloqueia o SDK.
Registre isso nas limitações e recomende teste dinâmico e teste de intrusão da API quando
o risco justificar.

## Arquivos da skill

- `scripts/catalogo.py` — as 70 regras: severidade, descrição, impacto, recomendação
  passo a passo e mapeamento MASVS/MASTG/LGPD/ISO. Fonte única da verdade; edite aqui
  para mudar o texto de qualquer achado.
- `scripts/apk_audit.py` — scanner estático. Descompacta, analisa manifesto, permissões,
  componentes, certificado, Network Security Config, pool de strings dos DEX, SDKs,
  endpoints, segredos e indícios de dados pessoais. Gera `findings.json`.
- `scripts/build_reports.py` — gera os seis `.docx` a partir do `findings.json`.
- `scripts/gerar_apk_teste.py` — APK sintético com defeitos propositais, para validar a
  cadeia sem usar artefato de cliente.
- `references/analise-manual.md` — roteiro da inspeção manual: o que abrir no jadx, o que
  procurar em cada área, e como transformar o que você achou em item do `findings.json`.
- `references/questionario-fornecedor.md` — questionário a enviar junto com os relatórios,
  cobrindo os itens que dependem de informação do fornecedor.
