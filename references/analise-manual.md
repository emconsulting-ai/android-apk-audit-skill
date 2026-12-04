# Roteiro de análise manual

O scanner entrega sinais. Esta etapa transforma sinal em achado defensável. Reserve o
esforço para os itens que mudam a conversa com o fornecedor: um achado crítico confirmado
vale mais que dez médios genéricos.

## Índice

1. [Preparar o material](#1-preparar-o-material)
2. [Segurança](#2-segurança)
3. [Privacidade e LGPD](#3-privacidade-e-lgpd)
4. [Qualidade de código](#4-qualidade-de-código)
5. [Arquitetura](#5-arquitetura)
6. [Como registrar um achado manual](#6-como-registrar-um-achado-manual)
7. [Calibragem de severidade](#7-calibragem-de-severidade)

---

## 1. Preparar o material

Se `jadx` estiver disponível:

```bash
jadx -d <dir>/jadx --no-res <caminho.apk>       # só código, mais rápido
jadx -d <dir>/jadx-full <caminho.apk>           # com recursos, quando precisar de layouts
```

Se não estiver, trabalhe com o que o scanner extraiu em `evidencias/`:

| Arquivo | Serve para |
|---|---|
| `AndroidManifest.xml` | Ler o manifesto decodificado por inteiro |
| `network_security_config.xml` | Conferir âncoras de confiança e exceções |
| `classes.txt` | Estrutura de pacotes, SDKs, grau de ofuscação |
| `urls.txt` | Endpoints, ambientes de teste vazados, hosts de terceiros |
| `segredos.txt` | Candidatos a credencial, com contexto |
| `conteudo_apk.txt` | Tudo que foi empacotado, com tamanho |
| `strings_recursos.xml` | Textos da UI, links, chaves em `strings.xml` |

Comece pelo `AndroidManifest.xml` inteiro. Ele é curto e responde metade das perguntas.

## 2. Segurança

**Componentes exportados.** Para cada componente que o scanner listou em SEC-005/SEC-006,
abra a classe correspondente e responda: ele lê dados do `Intent` recebido? Usa esses
dados para decidir alguma coisa (navegação, autorização, consulta a banco)? Se sim, o
achado sai de "componente exposto" para "componente exposto que aceita entrada não
confiável" — severidade sobe e a evidência fica concreta.

**WebView.** Procure por `WebView` no código decompilado. Para cada instância: o que ela
carrega (URL fixa própria? URL vinda de `Intent`? conteúdo remoto de terceiro?), qual a
configuração de `WebSettings`, e existe `addJavascriptInterface`. Uma ponte JavaScript
exposta a conteúdo remoto é achado crítico; a mesma ponte sobre um HTML local empacotado
é média.

**TLS.** Localize implementações de `X509TrustManager` e `HostnameVerifier`. Leia o corpo
de `checkServerTrusted`: se o método está vazio ou só faz `return`, é SEC-013 confirmado
crítico. Se valida de fato, remova o achado ou rebaixe para nota.

**Criptografia.** Procure `Cipher.getInstance`, `MessageDigest.getInstance`,
`SecretKeySpec`. Anote: algoritmo, modo, origem da chave, origem do IV. Chave literal no
código é SEC-011 + SEC-030. `AES/ECB` ou IV constante é SEC-012 confirmado. Um `MD5` usado
só para nome de arquivo de cache não é vulnerabilidade — não force.

**Armazenamento.** Rastreie o que é gravado: `getSharedPreferences`, `openFileOutput`,
`SQLiteOpenHelper`, `getExternalFilesDir`. Liste as chaves gravadas. Se aparecer token,
senha, CPF ou coordenada, SEC-028 e PRIV-008 ficam confirmados com evidência nominal —
que é o tipo de achado que o fornecedor não consegue contestar.

**Autorização no cliente.** Procure decisões de permissão feitas no app (`if (user.isAdmin)`,
telas escondidas por flag local, validação de limite só na UI). Isso normalmente não é
detectado por nenhuma ferramenta e costuma ser o achado mais grave de uma auditoria.
Registre como achado manual.

## 3. Privacidade e LGPD

**Matriz de tratamento.** Monte, a partir das permissões, SDKs e endpoints, uma tabela:
dado pessoal → onde é coletado → para onde vai → finalidade declarada → base legal. As
lacunas dessa tabela são os achados de privacidade. Peça ao fornecedor o que faltar
(o questionário em `questionario-fornecedor.md` já cobre isso).

**SDKs.** Para cada SDK identificado em PRIV-003, verifique no código quando ele é
inicializado. Se a inicialização está no `Application.onCreate()` sem checagem de
consentimento, o tratamento começa antes de qualquer manifestação do titular — PRIV-006
vira confirmado, não indício.

**Identificadores.** Rastreie o que é enviado junto dos eventos: se o app correlaciona
Advertising ID com ID de conta ou com identificador de hardware, PRIV-002 sobe de
severidade e vira também um problema de finalidade.

**Textos.** Leia os textos de consentimento e a tela de termos em `strings_recursos.xml`.
Consentimento agrupado ("aceito os termos e o uso dos meus dados para qualquer
finalidade"), pré-marcado, ou condicionado ao uso do serviço não é consentimento válido —
achado PRIV-006 com citação literal do texto.

**Direitos do titular.** Procure telas de conta: existe exclusão? É exclusão real ou
desativação? Existe exportação de dados? Se não houver nada, PRIV-009 confirmado, e vale
lembrar no relatório que as lojas de aplicativos também exigem caminho de exclusão.

## 4. Qualidade de código

**Dependências.** Cruze `META-INF/*.version` (o scanner já extraiu) e as bibliotecas
identificadas com bases públicas de vulnerabilidade. Uma versão exata com CVE conhecida
transforma QUA-003 de "requer validação" em achado confirmado com número de CVE — a
evidência mais forte que existe nessa área. Se não tiver acesso às bases, peça o SBOM ao
fornecedor e registre isso na nota.

**Tratamento de erro.** Amostre 10 a 15 classes das mais relevantes. Conte `catch` vazios,
`catch (Exception)` amplos e `printStackTrace`. Cite classes e métodos específicos —
"padrão observado em X de Y classes amostradas" é honesto e verificável.

**Vestígios.** Cheque as strings de QUA-008 no contexto: `staging` dentro de uma URL ativa
é diferente de `staging` num comentário. Endpoints de homologação alcançáveis a partir do
build de produção merecem virar achado próprio de severidade alta.

**Ofuscação.** Se `classes.txt` mostra nomes legíveis no pacote do fornecedor, o build de
release não passou por R8. Confirme olhando se bibliotecas conhecidas também estão
legíveis (se só as libs estão legíveis mas o código próprio não, houve ofuscação parcial).

## 5. Arquitetura

**Estrutura de pacotes.** `classes.txt` conta a história: um único pacote com 200 classes
é monolito; `ui/`, `domain/`, `data/` separados indicam camadas. Se o código está
ofuscado, a estrutura não é conclusiva — nesse caso não invente, peça o diagrama de
arquitetura e registre como "requer validação".

**Tamanho dos componentes.** Com jadx, ordene as classes por tamanho de arquivo. Uma
Activity com milhares de linhas é ARQ-002 confirmado com nome e contagem. Sem jadx, use a
contagem de métodos por classe se conseguir, ou mantenha como item de validação.

**Onde a rede acontece.** Procure chamadas de `Retrofit`/`OkHttp`/`Volley` dentro de
Activities e Fragments. Se existem, ARQ-005 é confirmado. Verifique também se há
`Thread`/`AsyncTask` ou chamada síncrona na thread principal.

**Configuração.** Endpoints fixos em `Constantes` ou `strings.xml` sem separação por
variante indicam ARQ-008. Verifique se existe algum mecanismo de configuração remota —
sem ele, qualquer correção de emergência exige nova publicação na loja, o que é um risco
operacional que vale destacar no sumário executivo.

## 6. Como registrar um achado manual

Adicione ao array `achados` do `findings.json`:

```json
{
  "id": "SEC-013",
  "area": "seguranca",
  "severidade": "critica",
  "titulo": "Validação de certificado TLS desabilitada ou permissiva",
  "confianca": "confirmado",
  "evidencias": [
    "br.com.fornecedor.appdemo.ApiClient$1.checkServerTrusted() — corpo vazio, aceita qualquer certificado.",
    "br.com.fornecedor.appdemo.ApiClient.build() — instala o TrustManager acima no OkHttpClient de produção."
  ],
  "total_evidencias": 2,
  "nota": "Confirmado por leitura do código decompilado (jadx)."
}
```

Os campos `titulo`, descrição, impacto, recomendação e referências vêm do catálogo pelo
`id` — você só precisa fornecer evidências, severidade, confiança e nota.

Para um achado que não existe no catálogo, adicione a regra em `scripts/catalogo.py`
usando a função `R(...)` e mantenha o padrão de numeração da área (`SEC-`, `PRIV-`,
`QUA-`, `ARQ-`). Escreva a recomendação como passos numerados `1) 2) 3)` — o gerador
converte em lista numerada no documento.

## 7. Calibragem de severidade

A severidade do catálogo é o padrão para um app de risco médio. Ajuste conforme o
contexto:

| Contexto do app | Suba a severidade de | Desça a severidade de |
|---|---|---|
| Financeiro / pagamentos | SEC-014 (pinning), SEC-017 (resiliência), SEC-027 (FLAG_SECURE), SEC-028 | — |
| Saúde / dados sensíveis | PRIV-012, PRIV-008, PRIV-007, SEC-028 | — |
| Público infantil | PRIV-002, PRIV-003, PRIV-006, PRIV-012 | — |
| App interno corporativo (MDM) | — | SEC-007, SEC-008, QUA-013, ARQ-010 |
| Vitrine/conteúdo sem login | — | SEC-027, SEC-028, SEC-017, PRIV-009 |
| Sem backend próprio | — | SEC-014, ARQ-008 |

Registre o motivo do ajuste no campo `nota`. Numa reunião de contestação, "subimos para
crítica porque o app trata dado de saúde, conforme Art. 11 da LGPD" sustenta a posição;
uma severidade sem justificativa não sustenta.
