# -*- coding: utf-8 -*-
"""
Catálogo de verificações da auditoria de APK.

Fonte única da verdade para: título, severidade, descrição, impacto,
recomendação e referências normativas (OWASP MASVS/MASTG, LGPD, ISO 27001/27701).

O scanner (apk_audit.py) instancia achados referenciando o ID da regra e
anexando evidências. O gerador de relatórios (build_reports.py) lê este
catálogo para montar o texto de cada achado.

Regras com "auto": True são detectadas automaticamente pelo scanner.
Regras com "auto": False dependem de análise manual — o SKILL.md orienta
Claude a avaliá-las lendo o código decompilado e a documentação do fornecedor.
"""

AREAS = {
    "seguranca": "Segurança",
    "privacidade": "Privacidade e Proteção de Dados",
    "qualidade": "Qualidade de Código",
    "arquitetura": "Arquitetura e Boas Práticas",
}

# Ordem e peso das severidades (peso usado no cálculo do índice de risco)
SEVERIDADES = ["critica", "alta", "media", "baixa", "info"]
SEV_LABEL = {
    "critica": "Crítica",
    "alta": "Alta",
    "media": "Média",
    "baixa": "Baixa",
    "info": "Informativa",
}
SEV_PESO = {"critica": 10, "alta": 6, "media": 3, "baixa": 1, "info": 0}
SEV_SLA_DIAS = {"critica": 7, "alta": 15, "media": 30, "baixa": 60, "info": None}
SEV_COR = {
    "critica": "C00000",
    "alta": "E36C0A",
    "media": "BF8F00",
    "baixa": "375623",
    "info": "44546A",
}


def R(id, area, titulo, severidade, descricao, impacto, recomendacao,
      masvs=(), mastg=(), lgpd=(), iso=(), auto=True):
    return {
        "id": id, "area": area, "titulo": titulo, "severidade": severidade,
        "descricao": descricao, "impacto": impacto, "recomendacao": recomendacao,
        "refs": {"masvs": list(masvs), "mastg": list(mastg),
                 "lgpd": list(lgpd), "iso": list(iso)},
        "auto": auto,
    }


REGRAS = [

    # ======================= SEGURANÇA =======================
    R("SEC-001", "seguranca", "Aplicação compilada em modo depurável (android:debuggable=\"true\")", "critica",
      "O AndroidManifest.xml declara android:debuggable=\"true\". Isso habilita a conexão de um depurador ao "
      "processo do aplicativo em qualquer dispositivo, não apenas em builds de desenvolvimento.",
      "Qualquer pessoa com acesso físico ou ADB ao dispositivo pode anexar um depurador, inspecionar memória, "
      "ler variáveis com credenciais e tokens, alterar o fluxo de execução e extrair dados do usuário.",
      "1) Remover android:debuggable do manifesto de produção — o Gradle já injeta o valor correto por build type. "
      "2) Garantir que o buildType release use debuggable false e minifyEnabled true. "
      "3) Adicionar verificação no pipeline de CI que rejeita artefatos com a flag ligada (ex.: aapt2 dump badging | grep debuggable). "
      "4) Reenviar o artefato assinado em modo release.",
      masvs=["MASVS-RESILIENCE-2"], mastg=["MASTG-TEST-0224"],
      iso=["ISO/IEC 27001 A.8.31 (separação de ambientes)"]),

    R("SEC-002", "seguranca", "Backup de dados do aplicativo habilitado sem restrições", "alta",
      "android:allowBackup está habilitado (ou não foi desabilitado) e não há regras de exclusão declaradas "
      "(android:fullBackupContent / android:dataExtractionRules).",
      "Os dados privados do app (bancos SQLite, SharedPreferences, tokens de sessão) podem ser extraídos via "
      "adb backup ou pelo backup em nuvem e restaurados em outro dispositivo, permitindo sequestro de sessão "
      "e vazamento de dados pessoais.",
      "1) Definir android:allowBackup=\"false\" quando não houver requisito de negócio para backup. "
      "2) Se o backup for necessário, declarar android:dataExtractionRules (API 31+) e android:fullBackupContent "
      "(API 23-30) excluindo explicitamente diretórios com credenciais, tokens e dados pessoais. "
      "3) Nunca persistir tokens de sessão em armazenamento incluído no backup; usar Android Keystore. "
      "4) Validar com adb backup em ambiente de teste que nenhum dado sensível é exportado.",
      masvs=["MASVS-STORAGE-2"], mastg=["MASTG-TEST-0009"],
      lgpd=["Art. 46 (segurança dos dados)", "Art. 6º, VII (segurança)"],
      iso=["ISO/IEC 27001 A.8.13", "ISO/IEC 27701 6.5.2"]),

    R("SEC-003", "seguranca", "Tráfego em texto claro (HTTP) permitido", "alta",
      "O aplicativo permite comunicação em texto claro, seja por android:usesCleartextTraffic=\"true\", "
      "por ausência de Network Security Config em minSdk < 28, ou por domínios com cleartextTrafficPermitted=\"true\".",
      "Dados trafegados em HTTP podem ser lidos e alterados por qualquer atacante na mesma rede (Wi-Fi público, "
      "rede corporativa comprometida, operadora). Credenciais, tokens e dados pessoais ficam expostos a interceptação "
      "e a ataques de manipulação de resposta.",
      "1) Definir android:usesCleartextTraffic=\"false\" no manifesto. "
      "2) Criar res/xml/network_security_config.xml com <base-config cleartextTrafficPermitted=\"false\"> e referenciá-lo "
      "em android:networkSecurityConfig. "
      "3) Migrar todos os endpoints para HTTPS com TLS 1.2 ou superior. "
      "4) Se algum host legado exigir HTTP temporariamente, documentar exceção com prazo de remoção e restringir por domínio. "
      "5) Validar com um proxy interceptador que nenhuma requisição sai em texto claro.",
      masvs=["MASVS-NETWORK-1"], mastg=["MASTG-TEST-0019"],
      lgpd=["Art. 46", "Art. 47"], iso=["ISO/IEC 27001 A.8.24", "ISO/IEC 27001 A.5.14"]),

    R("SEC-004", "seguranca", "Network Security Config permissivo", "alta",
      "O arquivo de Network Security Config contém configurações que enfraquecem a validação de TLS: confiança em "
      "âncoras de certificado do usuário (<certificates src=\"user\"/>), <debug-overrides> presentes no build de produção "
      "ou exceções amplas de domínio.",
      "Confiar em CAs instaladas pelo usuário permite que um atacante com acesso ao dispositivo (ou um MDM malicioso) "
      "instale um certificado e intercepte todo o tráfego TLS do app, incluindo autenticação e dados pessoais.",
      "1) Remover <certificates src=\"user\"/> da base-config de produção. "
      "2) Remover <debug-overrides> do artefato de release ou garantir que só existam no source set de debug. "
      "3) Manter apenas <certificates src=\"system\"/> e, quando aplicável, pinos declarados em <pin-set>. "
      "4) Revisar exceções por domínio e eliminar as que não tiverem justificativa documentada.",
      masvs=["MASVS-NETWORK-1", "MASVS-NETWORK-2"], mastg=["MASTG-TEST-0020"],
      iso=["ISO/IEC 27001 A.8.24"]),

    R("SEC-005", "seguranca", "Componentes exportados sem proteção de permissão", "alta",
      "Activities, Services ou BroadcastReceivers estão exportados (android:exported=\"true\" ou por possuírem "
      "intent-filter) sem exigir permissão de assinatura ou validação de chamador.",
      "Qualquer outro aplicativo instalado no dispositivo pode invocar esses componentes, disparando fluxos internos, "
      "acionando ações privilegiadas, injetando Intents maliciosos ou extraindo dados retornados pelo componente.",
      "1) Para cada componente, avaliar se realmente precisa ser acessível por outros apps; se não, definir android:exported=\"false\". "
      "2) Para os que precisam ser expostos, exigir android:permission com protectionLevel=\"signature\" quando o consumidor for "
      "app da mesma organização. "
      "3) Validar toda entrada recebida via Intent (extras, dados, ação) antes de usar. "
      "4) Para Activities sensíveis, verificar o chamador com getCallingActivity()/getCallingPackage(). "
      "5) Nunca confiar em dados vindos de Intent para decisões de autorização.",
      masvs=["MASVS-PLATFORM-1"], mastg=["MASTG-TEST-0029", "MASTG-TEST-0030"],
      iso=["ISO/IEC 27001 A.8.3 (restrição de acesso à informação)"]),

    R("SEC-006", "seguranca", "ContentProvider exposto ou com concessão ampla de URI", "alta",
      "Há ContentProvider exportado, ou com android:grantUriPermissions=\"true\" sem restrição de caminhos, "
      "ou com <path-permission> ausente.",
      "Provedores de conteúdo expostos permitem que aplicativos de terceiros consultem, insiram ou apaguem registros "
      "do banco interno do app, e são um vetor clássico de path traversal e de vazamento de arquivos privados.",
      "1) Definir android:exported=\"false\" para provedores de uso interno (obrigatório declarar explicitamente a partir do targetSdk 31). "
      "2) Quando o compartilhamento for necessário, usar FileProvider com <paths> restritos aos diretórios estritamente necessários. "
      "3) Conceder acesso pontual via FLAG_GRANT_READ_URI_PERMISSION em vez de grantUriPermissions global. "
      "4) Sanitizar o parâmetro de caminho contra sequências \"../\" e canonizar o path antes de abrir arquivos. "
      "5) Parametrizar todas as consultas do provider (selectionArgs) para evitar injeção de SQL.",
      masvs=["MASVS-PLATFORM-1", "MASVS-STORAGE-1"], mastg=["MASTG-TEST-0031"],
      lgpd=["Art. 46"], iso=["ISO/IEC 27001 A.8.3"]),

    R("SEC-007", "seguranca", "minSdkVersion baixo expõe o app a dispositivos sem mitigações modernas", "media",
      "O minSdkVersion declarado permite instalação em versões antigas do Android que não recebem mais correções "
      "de segurança e não suportam recursos como Network Security Config, criptografia de arquivos por padrão e "
      "escopo de armazenamento.",
      "Usuários em versões antigas ficam sem proteções de plataforma que o app assume existirem, ampliando a superfície "
      "de ataque e tornando ineficazes vários controles implementados no código.",
      "1) Elevar minSdkVersion para 26 (Android 8.0) ou superior, alinhado à base instalada real do produto. "
      "2) Levantar a distribuição de versões dos usuários no Play Console antes de decidir o corte. "
      "3) Se for necessário manter suporte a versões antigas, documentar os controles compensatórios adotados. "
      "4) Garantir que Network Security Config e criptografia estejam configurados também no caminho legado.",
      masvs=["MASVS-PLATFORM-3"], mastg=["MASTG-TEST-0224"],
      iso=["ISO/IEC 27001 A.8.8 (gestão de vulnerabilidades técnicas)"]),

    R("SEC-008", "seguranca", "targetSdkVersion desatualizado", "media",
      "O targetSdkVersion está abaixo do nível exigido/recomendado pela plataforma, fazendo o app operar em modo de "
      "compatibilidade e escapar de restrições de segurança e privacidade mais recentes.",
      "O aplicativo não recebe automaticamente proteções como escopo de armazenamento, exigência de declaração explícita "
      "de exported, restrições de PendingIntent mutável e limitação de acesso a identificadores — o que mantém "
      "comportamentos inseguros ativos e pode bloquear futuras atualizações na loja.",
      "1) Elevar targetSdkVersion para o nível atual exigido pela Google Play. "
      "2) Executar a bateria de testes de regressão de comportamento documentada pela plataforma para cada nível pulado. "
      "3) Ajustar os pontos afetados: armazenamento com escopo, PendingIntent com FLAG_IMMUTABLE, declaração explícita de exported. "
      "4) Incluir a atualização anual de targetSdk no roadmap de manutenção do contrato.",
      masvs=["MASVS-PLATFORM-3"], mastg=["MASTG-TEST-0224"],
      iso=["ISO/IEC 27001 A.8.8"]),

    R("SEC-009", "seguranca", "Esquema de assinatura do APK insuficiente", "alta",
      "O artefato não está assinado com os esquemas v2/v3 (assinatura de bloco APK), dependendo apenas do esquema v1 "
      "baseado em JAR, ou não pôde ser verificado.",
      "A assinatura v1 é vulnerável a manipulações do tipo Janus e não protege a integridade de todo o arquivo. "
      "Um atacante pode injetar código em um APK assinado apenas com v1 mantendo a assinatura válida, e distribuir "
      "uma versão trojanizada do aplicativo.",
      "1) Assinar o artefato com APK Signature Scheme v2 e v3 (v3.1/v4 quando aplicável) usando apksigner. "
      "2) Manter v1 apenas se ainda houver suporte a Android 6 ou anterior. "
      "3) Verificar com: apksigner verify --verbose --print-certs app-release.apk. "
      "4) Guardar a keystore de release em HSM ou cofre de segredos, com acesso auditado, e habilitar o Play App Signing.",
      masvs=["MASVS-RESILIENCE-1"], mastg=["MASTG-TEST-0224"],
      iso=["ISO/IEC 27001 A.8.28", "ISO/IEC 27001 A.5.23"]),

    R("SEC-010", "seguranca", "Certificado de assinatura fraco ou inadequado", "alta",
      "O certificado usado para assinar o APK apresenta problemas: algoritmo de hash obsoleto (SHA-1/MD5), chave RSA "
      "menor que 2048 bits, validade curta, ou indícios de ser um certificado de depuração (CN=Android Debug).",
      "Certificados fracos permitem ataques de colisão e falsificação de assinatura; certificados de debug indicam que "
      "o artefato não passou pelo pipeline de release, e não podem ser publicados nem garantem a cadeia de custódia do software.",
      "1) Gerar uma keystore de release com RSA 2048+ (ou EC P-256) e assinatura SHA-256. "
      "2) Definir validade de no mínimo 25 anos, conforme recomendação da plataforma. "
      "3) Nunca assinar artefatos de homologação/produção com o certificado de debug. "
      "4) Custodiar a chave privada em cofre com duplo controle e registrar quem assina cada release.",
      masvs=["MASVS-RESILIENCE-1"], mastg=["MASTG-TEST-0224"],
      iso=["ISO/IEC 27001 A.8.24", "ISO/IEC 27001 A.5.23"]),

    R("SEC-011", "seguranca", "Segredos embutidos no artefato (chaves, tokens, senhas)", "critica",
      "Foram identificadas credenciais em texto claro no código, nos recursos ou nos assets do APK — chaves de API, "
      "tokens de acesso, senhas, chaves privadas ou strings de conexão.",
      "Todo APK é publicamente extraível e descompilável. Qualquer segredo embutido deve ser considerado comprometido: "
      "permite acesso direto a serviços de backend, consumo de cotas pagas, acesso a buckets de armazenamento e, "
      "dependendo do escopo da chave, acesso a dados pessoais de toda a base de usuários.",
      "1) Rotacionar imediatamente todas as credenciais identificadas — considerá-las vazadas. "
      "2) Remover os segredos do repositório e do histórico de versionamento (git filter-repo/BFG). "
      "3) Mover a lógica que exige segredo para o backend; o app deve chamar um endpoint autenticado, nunca portar a chave do provedor. "
      "4) Quando uma chave de cliente for inevitável (ex.: chaves de SDK), restringi-la por package name + assinatura + escopo mínimo e monitorar uso. "
      "5) Adotar Android Keystore para material criptográfico gerado em runtime. "
      "6) Adicionar varredura de segredos (gitleaks/trufflehog) como gate obrigatório no pipeline de CI.",
      masvs=["MASVS-CRYPTO-2", "MASVS-STORAGE-1"], mastg=["MASTG-TEST-0012"],
      lgpd=["Art. 46", "Art. 48 (comunicação de incidente)"],
      iso=["ISO/IEC 27001 A.5.17", "ISO/IEC 27001 A.8.24"]),

    R("SEC-012", "seguranca", "Uso de algoritmos ou modos criptográficos fracos", "alta",
      "O código faz uso de primitivas criptográficas obsoletas ou mal configuradas: MD5, SHA-1, DES/3DES, RC4, "
      "AES em modo ECB, IV fixo/previsível, ou derivação de chave sem KDF adequado.",
      "Dados considerados protegidos podem ser recuperados. AES-ECB preserva padrões do texto claro; IV fixo permite "
      "correlação de mensagens; MD5/SHA-1 permitem colisão; senhas sem KDF são quebradas por força bruta em minutos.",
      "1) Substituir hashes por SHA-256 ou superior; para senhas usar Argon2id, scrypt ou PBKDF2 com custo calibrado. "
      "2) Substituir cifras por AES-256-GCM (AEAD), gerando IV/nonce aleatório único por operação com SecureRandom. "
      "3) Eliminar DES, 3DES, RC4 e o modo ECB. "
      "4) Derivar chaves com HKDF/PBKDF2 e armazená-las no Android Keystore com setUserAuthenticationRequired quando aplicável. "
      "5) Documentar o inventário criptográfico do app (algoritmo, tamanho de chave, finalidade, rotação).",
      masvs=["MASVS-CRYPTO-1", "MASVS-CRYPTO-2"], mastg=["MASTG-TEST-0014", "MASTG-TEST-0015"],
      lgpd=["Art. 46"], iso=["ISO/IEC 27001 A.8.24"]),

    R("SEC-013", "seguranca", "Validação de certificado TLS desabilitada ou permissiva", "critica",
      "Foram identificadas implementações de TrustManager que aceitam qualquer certificado, HostnameVerifier que "
      "retorna sempre verdadeiro, ou uso de ALLOW_ALL_HOSTNAME_VERIFIER.",
      "A criptografia TLS torna-se decorativa: um atacante na rede consegue interceptar e alterar todo o tráfego do "
      "aplicativo com um certificado autoassinado, capturando credenciais, tokens de sessão e dados pessoais, e "
      "injetando respostas maliciosas.",
      "1) Remover qualquer TrustManager customizado que não faça validação real da cadeia. "
      "2) Usar a validação padrão da plataforma; se precisar de CA privada, declará-la via Network Security Config, não em código. "
      "3) Remover HostnameVerifier permissivo e manter o verificador padrão. "
      "4) Se o código permissivo existir apenas para ambiente de teste, isolá-lo no source set de debug e provar que não está no artefato de release. "
      "5) Validar com proxy interceptador: o app deve recusar a conexão com certificado não confiável.",
      masvs=["MASVS-NETWORK-1"], mastg=["MASTG-TEST-0021"],
      lgpd=["Art. 46"], iso=["ISO/IEC 27001 A.8.24"]),

    R("SEC-014", "seguranca", "Ausência de certificate pinning nos endpoints críticos", "media",
      "Não foram identificados pinos de certificado ou chave pública (Network Security Config <pin-set>, "
      "OkHttp CertificatePinner ou equivalente) para os domínios que tratam autenticação e dados pessoais.",
      "Sem pinning, o comprometimento de qualquer CA pública confiável — ou a instalação de uma CA corporativa no "
      "dispositivo — permite interceptar o tráfego do aplicativo sem que o usuário perceba.",
      "1) Implementar pinning por chave pública (SPKI) nos domínios críticos, via Network Security Config <pin-set> ou OkHttp CertificatePinner. "
      "2) Publicar sempre ao menos um pino de backup para permitir rotação sem quebrar o app em campo. "
      "3) Definir expiration-date no pin-set e um processo documentado de rotação antes do vencimento. "
      "4) Prever mecanismo de atualização remota de configuração para emergências. "
      "5) Testar o comportamento do app com certificado divergente antes de publicar.",
      masvs=["MASVS-NETWORK-2"], mastg=["MASTG-TEST-0022"],
      iso=["ISO/IEC 27001 A.8.24"]),

    R("SEC-015", "seguranca", "WebView com configuração insegura", "alta",
      "Foram identificadas configurações de WebView que ampliam a superfície de ataque: JavaScript habilitado em "
      "conteúdo remoto, addJavascriptInterface exposto, setAllowFileAccess/setAllowFileAccessFromFileURLs/"
      "setAllowUniversalAccessFromFileURLs habilitados, ou onReceivedSslError com proceed().",
      "Uma página maliciosa carregada no WebView pode executar código com os privilégios do app, ler arquivos privados "
      "do sandbox via file://, invocar métodos Java expostos pela ponte JavaScript e exfiltrar dados do usuário.",
      "1) Manter setJavaScriptEnabled(false) por padrão; habilitar apenas em telas que carregam conteúdo próprio e confiável. "
      "2) Eliminar addJavascriptInterface; se indispensável, expor a menor superfície possível, anotar com @JavascriptInterface e validar toda entrada. "
      "3) Definir setAllowFileAccess(false), setAllowFileAccessFromFileURLs(false) e setAllowUniversalAccessFromFileURLs(false). "
      "4) Nunca chamar handler.proceed() em onReceivedSslError — cancelar a carga. "
      "5) Restringir a navegação com shouldOverrideUrlLoading validando o domínio contra uma allowlist. "
      "6) Preferir Custom Tabs para conteúdo web de terceiros.",
      masvs=["MASVS-PLATFORM-2", "MASVS-CODE-4"], mastg=["MASTG-TEST-0033", "MASTG-TEST-0035"],
      iso=["ISO/IEC 27001 A.8.26"]),

    R("SEC-016", "seguranca", "Geração de aleatoriedade insegura para fins de segurança", "media",
      "O código usa java.util.Random, Math.random() ou sementes fixas em contextos que exigem imprevisibilidade "
      "(tokens, IVs, salts, identificadores de sessão, códigos OTP).",
      "Valores gerados por PRNG não criptográfico são previsíveis a partir de poucas amostras, permitindo que um "
      "atacante antecipe tokens, forje identificadores de sessão ou quebre a proteção criptográfica que depende do IV/salt.",
      "1) Substituir por java.security.SecureRandom (sem semente explícita) em todo contexto de segurança. "
      "2) Remover chamadas a setSeed com valor fixo. "
      "3) Revisar geração de IVs, salts, nonces e tokens para garantir tamanho adequado (mín. 128 bits). "
      "4) Onde possível, delegar a geração de tokens ao backend.",
      masvs=["MASVS-CRYPTO-1"], mastg=["MASTG-TEST-0017"],
      iso=["ISO/IEC 27001 A.8.24"]),

    R("SEC-017", "seguranca", "Ausência de verificações de integridade do ambiente e do artefato", "baixa",
      "Não foram identificados mecanismos de detecção de root, de emulador, de depurador anexado, de hooking "
      "(Frida/Xposed) ou de verificação da assinatura em runtime.",
      "Em dispositivos comprometidos ou em análise adversarial, o app roda sem qualquer resistência: é possível "
      "instrumentar funções, contornar validações de cliente, extrair chaves da memória e redistribuir versões modificadas.",
      "1) Avaliar a criticidade do app; para apps financeiros ou com dados sensíveis, implementar defesa em profundidade. "
      "2) Adotar Play Integrity API para atestação do dispositivo e do artefato no backend. "
      "3) Verificar a assinatura do pacote em runtime e reagir de forma degradada (não apenas encerrar). "
      "4) Tratar essas verificações como camada complementar — a autorização real deve permanecer no servidor.",
      masvs=["MASVS-RESILIENCE-1", "MASVS-RESILIENCE-2", "MASVS-RESILIENCE-3"],
      mastg=["MASTG-TEST-0223"], iso=["ISO/IEC 27001 A.8.7"]),

    R("SEC-018", "seguranca", "Código sem ofuscação/minificação no artefato de produção", "media",
      "A proporção de nomes de classes e métodos legíveis indica que o artefato foi publicado sem R8/ProGuard, "
      "ou com regras que preservam quase todo o código.",
      "Sem ofuscação, a engenharia reversa do aplicativo é trivial: a lógica de negócio, os fluxos de autenticação, "
      "os endpoints internos e eventuais controles de cliente ficam completamente legíveis para um atacante.",
      "1) Habilitar minifyEnabled true e shrinkResources true no buildType release. "
      "2) Revisar as regras de keep para manter apenas o estritamente necessário (modelos de serialização, reflexão, JNI). "
      "3) Publicar o mapping.txt no Play Console para desofuscar stack traces, sem distribuí-lo com o app. "
      "4) Validar por testes de regressão que a minificação não quebrou reflexão/serialização. "
      "5) Tratar ofuscação como dificultador, nunca como controle de segurança primário.",
      masvs=["MASVS-RESILIENCE-3"], mastg=["MASTG-TEST-0225"],
      iso=["ISO/IEC 27001 A.8.28"]),

    R("SEC-019", "seguranca", "Bibliotecas nativas sem hardening ou com conteúdo sensível", "media",
      "Foram encontradas bibliotecas nativas (.so) no artefato. Bibliotecas nativas exigem verificação de flags de "
      "compilação de segurança e podem conter strings sensíveis ou dependências desatualizadas.",
      "Bibliotecas nativas compiladas sem PIE, RELRO, stack canaries ou FORTIFY_SOURCE ampliam o impacto de "
      "vulnerabilidades de memória; segredos escondidos em .so são recuperáveis com ferramentas triviais.",
      "1) Compilar com -fPIE -pie, -Wl,-z,relro,-z,now, -fstack-protector-strong e -D_FORTIFY_SOURCE=2. "
      "2) Verificar as flags com checksec/readelf em cada release. "
      "3) Manter inventário de versões das dependências nativas (OpenSSL, SQLite, curl) e acompanhar CVEs. "
      "4) Não usar código nativo como esconderijo de segredos — a extração é trivial. "
      "5) Remover arquiteturas não suportadas para reduzir superfície e tamanho.",
      masvs=["MASVS-CODE-4", "MASVS-RESILIENCE-3"], mastg=["MASTG-TEST-0225"],
      iso=["ISO/IEC 27001 A.8.28"]),

    R("SEC-020", "seguranca", "Permissões perigosas declaradas em excesso", "media",
      "O manifesto declara permissões classificadas como dangerous ou signature/privilegiadas em quantidade "
      "superior ao necessário para as funcionalidades observadas.",
      "Permissões excessivas ampliam o impacto de um comprometimento do app e violam o princípio do menor privilégio; "
      "também aumentam o risco regulatório por coleta não justificada e reduzem a taxa de aceitação pelos usuários.",
      "1) Mapear cada permissão declarada para a funcionalidade que a exige e remover as sem justificativa. "
      "2) Verificar permissões herdadas de SDKs de terceiros com o manifest merger report e suprimir as indesejadas com tools:node=\"remove\". "
      "3) Solicitar permissões em runtime no momento de uso, com justificativa contextual ao usuário. "
      "4) Preferir alternativas sem permissão (ex.: Photo Picker, Storage Access Framework, Companion Device Manager). "
      "5) Registrar a justificativa de cada permissão na documentação do produto e no formulário de Segurança de Dados da loja.",
      masvs=["MASVS-PLATFORM-1", "MASVS-PRIVACY-1"], mastg=["MASTG-TEST-0024"],
      lgpd=["Art. 6º, III (necessidade)", "Art. 6º, I (finalidade)"],
      iso=["ISO/IEC 27701 7.2.2", "ISO/IEC 27001 A.5.15"]),

    R("SEC-021", "seguranca", "Deep links e Intents implícitos sem validação", "media",
      "Existem intent-filters com esquemas customizados ou App Links sem verificação (android:autoVerify ausente), "
      "ou PendingIntents criados sem FLAG_IMMUTABLE.",
      "Deep links não verificados podem ser sequestrados por outro app instalado, permitindo phishing dentro do fluxo "
      "do aplicativo e captura de parâmetros sensíveis da URL. PendingIntents mutáveis permitem que um app malicioso "
      "reescreva o Intent e execute ações com a identidade do app vítima.",
      "1) Migrar esquemas customizados para App Links (https) com android:autoVerify=\"true\" e assetlinks.json publicado. "
      "2) Validar host, path e todos os parâmetros do deep link antes de usá-los; nunca aceitar URLs de destino sem allowlist. "
      "3) Não transportar tokens ou dados pessoais em parâmetros de deep link. "
      "4) Criar todo PendingIntent com FLAG_IMMUTABLE (obrigatório a partir do targetSdk 31). "
      "5) Exigir reautenticação para ações sensíveis acionadas por deep link.",
      masvs=["MASVS-PLATFORM-1", "MASVS-PLATFORM-3"], mastg=["MASTG-TEST-0028"],
      iso=["ISO/IEC 27001 A.8.26"]),

    R("SEC-022", "seguranca", "Registro de log verboso habilitado em produção", "media",
      "Foram identificadas chamadas a android.util.Log (níveis d/v/i) e/ou printStackTrace em volume compatível com "
      "logging de desenvolvimento mantido no artefato de release.",
      "Logs do app são legíveis por ferramentas de diagnóstico e, em dispositivos comprometidos, por outros processos. "
      "Logs verbosos costumam expor tokens, respostas de API, identificadores de usuário e detalhes internos úteis a um atacante.",
      "1) Remover logs de depuração no release via regra do R8 (-assumenosideeffects para android.util.Log). "
      "2) Adotar um wrapper de log que respeite BuildConfig.DEBUG e nunca registre dados pessoais ou credenciais. "
      "3) Substituir printStackTrace por tratamento explícito com telemetria controlada. "
      "4) Definir e documentar uma política de logging (o que pode e o que não pode ser registrado). "
      "5) Revisar o SDK de crash reporting para garantir que não capture conteúdo sensível.",
      masvs=["MASVS-STORAGE-2", "MASVS-PRIVACY-3"], mastg=["MASTG-TEST-0003"],
      lgpd=["Art. 46", "Art. 6º, VII"], iso=["ISO/IEC 27001 A.8.15", "ISO/IEC 27701 6.9.4"]),

    R("SEC-023", "seguranca", "Arquivos indevidos empacotados no artefato", "critica",
      "O APK contém arquivos que não deveriam ser distribuídos: keystores, chaves privadas, arquivos .env, dumps de "
      "banco, mapping.txt, arquivos de configuração interna, artefatos de controle de versão ou backups.",
      "Esses arquivos entregam ao atacante material de autenticação, configuração de infraestrutura interna e o mapa "
      "completo do código ofuscado, acelerando drasticamente a exploração do aplicativo e do backend.",
      "1) Remover imediatamente os arquivos identificados do source set e republicar o artefato. "
      "2) Rotacionar qualquer credencial contida nesses arquivos. "
      "3) Revisar o packagingOptions/sourceSets do Gradle para excluir diretórios internos de assets. "
      "4) Adicionar verificação no CI que lista o conteúdo do APK e falha ao encontrar padrões proibidos. "
      "5) Revisar o .gitignore e o histórico do repositório para os mesmos arquivos.",
      masvs=["MASVS-STORAGE-1", "MASVS-CRYPTO-2"], mastg=["MASTG-TEST-0012"],
      lgpd=["Art. 46", "Art. 48"], iso=["ISO/IEC 27001 A.5.17", "ISO/IEC 27001 A.8.28"]),

    R("SEC-024", "seguranca", "Construção dinâmica de consultas SQL", "media",
      "Foram identificados indícios de rawQuery/execSQL com concatenação de strings em vez de consultas parametrizadas.",
      "Se algum trecho concatenado receber entrada externa (deep link, ContentProvider exportado, resposta de API), "
      "um atacante pode alterar a semântica da consulta, ler tabelas inteiras do banco local ou corromper dados.",
      "1) Substituir concatenação por consultas parametrizadas (selectionArgs / bindings). "
      "2) Preferir Room, que gera consultas verificadas em tempo de compilação. "
      "3) Validar e tipar toda entrada externa antes de chegar à camada de dados. "
      "4) Adicionar regra de lint/CI que sinalize rawQuery com concatenação. "
      "5) Considerar SQLCipher se o banco local armazenar dados pessoais.",
      masvs=["MASVS-CODE-4"], mastg=["MASTG-TEST-0019"],
      iso=["ISO/IEC 27001 A.8.28"]),

    R("SEC-025", "seguranca", "Uso de modos de arquivo world-readable/world-writable", "alta",
      "O código usa MODE_WORLD_READABLE ou MODE_WORLD_WRITEABLE, modos depreciados que tornam arquivos do app "
      "acessíveis a outros aplicativos.",
      "Arquivos com esses modos podem ser lidos ou alterados por qualquer app no dispositivo, expondo dados do usuário "
      "e permitindo manipulação de configurações e cache do aplicativo.",
      "1) Substituir por MODE_PRIVATE em todas as chamadas. "
      "2) Para compartilhamento legítimo entre apps, usar FileProvider com permissão temporária de URI. "
      "3) Para dados sensíveis, usar EncryptedFile/EncryptedSharedPreferences com chave no Android Keystore. "
      "4) Revisar diretórios em armazenamento externo, que não têm controle de acesso por app.",
      masvs=["MASVS-STORAGE-1"], mastg=["MASTG-TEST-0001"],
      lgpd=["Art. 46"], iso=["ISO/IEC 27001 A.8.3"]),

    R("SEC-026", "seguranca", "Carregamento dinâmico de código", "alta",
      "Foram identificados usos de DexClassLoader, PathClassLoader com caminho externo, System.load com caminho "
      "arbitrário ou carregamento de código a partir de download.",
      "Código carregado em runtime não passa pela verificação da loja nem pela assinatura do APK. Se a origem puder ser "
      "manipulada (armazenamento externo, HTTP, servidor comprometido), um atacante consegue executar código arbitrário "
      "com todos os privilégios do aplicativo.",
      "1) Eliminar o carregamento dinâmico sempre que possível — usar Play Feature Delivery para modularização. "
      "2) Se for indispensável, carregar apenas de armazenamento interno privado do app. "
      "3) Verificar assinatura/hash do artefato baixado antes de carregar, com chave pública embutida. "
      "4) Transportar exclusivamente por HTTPS com pinning. "
      "5) Documentar a justificativa e submeter a revisão de segurança dedicada.",
      masvs=["MASVS-CODE-4", "MASVS-RESILIENCE-3"], mastg=["MASTG-TEST-0026"],
      iso=["ISO/IEC 27001 A.8.28", "ISO/IEC 27001 A.8.19"]),

    R("SEC-027", "seguranca", "Telas sensíveis sem proteção contra captura", "baixa",
      "Não foi identificado uso de WindowManager.LayoutParams.FLAG_SECURE nas telas que exibem dados sensíveis "
      "(autenticação, dados financeiros, documentos, saúde).",
      "Sem FLAG_SECURE, o conteúdo aparece em screenshots, na miniatura de aplicativos recentes e em gravações/"
      "espelhamento de tela, podendo vazar dados pessoais para outros apps e para quem tiver acesso posterior ao dispositivo.",
      "1) Aplicar FLAG_SECURE nas Activities que exibem dados sensíveis. "
      "2) Ocultar o conteúdo no onPause para não aparecer na tela de recentes. "
      "3) Mascarar campos de senha e dados de cartão por padrão. "
      "4) Avaliar detecção de gravação de tela em fluxos críticos.",
      masvs=["MASVS-PLATFORM-3", "MASVS-PRIVACY-1"], mastg=["MASTG-TEST-0009"],
      lgpd=["Art. 46"], iso=["ISO/IEC 27001 A.7.7"]),

    R("SEC-028", "seguranca", "Dados sensíveis em armazenamento local sem criptografia", "alta",
      "Indícios de persistência de credenciais, tokens ou dados pessoais em SharedPreferences, arquivos ou SQLite "
      "sem uso de EncryptedSharedPreferences, EncryptedFile, SQLCipher ou Android Keystore.",
      "Em dispositivos com root, via backup, ou por meio de outra falha do app, esses dados são recuperáveis em texto "
      "claro, permitindo sequestro de sessão e acesso a dados pessoais do titular.",
      "1) Não persistir credenciais no dispositivo; preferir tokens de curta duração renovados pelo backend. "
      "2) Quando a persistência for necessária, usar EncryptedSharedPreferences/EncryptedFile (Jetpack Security) com chave no Android Keystore. "
      "3) Proteger o banco local com SQLCipher quando houver dados pessoais. "
      "4) Exigir autenticação do usuário (BiometricPrompt) para liberar a chave em fluxos críticos. "
      "5) Definir política de expiração e limpeza dos dados no logout e na desinstalação.",
      masvs=["MASVS-STORAGE-1", "MASVS-CRYPTO-2"], mastg=["MASTG-TEST-0001", "MASTG-TEST-0011"],
      lgpd=["Art. 46", "Art. 6º, VII"], iso=["ISO/IEC 27001 A.8.24", "ISO/IEC 27701 6.5.2"]),

    R("SEC-029", "seguranca", "Permissões customizadas com nível de proteção fraco", "media",
      "O app declara permissões customizadas com android:protectionLevel=\"normal\" ou \"dangerous\" para proteger "
      "componentes internos, em vez de \"signature\".",
      "Permissões de nível normal são concedidas automaticamente a qualquer app que as solicite, tornando a proteção "
      "do componente inexistente na prática.",
      "1) Alterar para protectionLevel=\"signature\" as permissões que protegem comunicação entre apps da mesma organização. "
      "2) Usar um prefixo de namespace próprio para evitar colisão de nomes com outros apps. "
      "3) Revisar quais componentes realmente precisam ser expostos. "
      "4) Validar o chamador em runtime além da permissão declarada.",
      masvs=["MASVS-PLATFORM-1"], mastg=["MASTG-TEST-0024"],
      iso=["ISO/IEC 27001 A.8.3"]),

    R("SEC-030", "seguranca", "Material criptográfico fora do Android Keystore", "alta",
      "Indícios de chaves simétricas ou privadas geradas/armazenadas em código, arquivos ou preferências, sem uso do "
      "Android Keystore (KeyGenParameterSpec / KeyStore \"AndroidKeyStore\").",
      "Chaves fora do Keystore são extraíveis por engenharia reversa ou por leitura do armazenamento, anulando a "
      "proteção criptográfica de todos os dados que dependem delas.",
      "1) Gerar chaves com KeyGenParameterSpec no provider \"AndroidKeyStore\", com setUserAuthenticationRequired quando aplicável. "
      "2) Nunca exportar a chave — operar via objetos Cipher fornecidos pelo Keystore. "
      "3) Usar StrongBox (setIsStrongBoxBacked) quando o dispositivo suportar. "
      "4) Definir política de rotação e de invalidação em mudança de biometria. "
      "5) Remover do código qualquer chave estática remanescente e rotacioná-la.",
      masvs=["MASVS-CRYPTO-2"], mastg=["MASTG-TEST-0013"],
      lgpd=["Art. 46"], iso=["ISO/IEC 27001 A.8.24"]),

    # ======================= PRIVACIDADE =======================
    R("PRIV-001", "privacidade", "Permissões de acesso a dados pessoais sem finalidade demonstrada", "alta",
      "O app solicita permissões que dão acesso direto a dados pessoais (localização precisa, contatos, câmera, "
      "microfone, telefonia, SMS, calendário, arquivos) sem que a funcionalidade correspondente tenha sido evidenciada.",
      "Coleta sem finalidade específica e necessidade demonstrada contraria os princípios da LGPD e expõe a organização "
      "a sanções administrativas, além de aumentar o volume de dados sob risco em caso de incidente.",
      "1) Documentar, para cada permissão, a finalidade específica, a base legal e o dado pessoal acessado. "
      "2) Remover permissões sem finalidade demonstrada. "
      "3) Trocar localização precisa por aproximada onde a funcionalidade permitir. "
      "4) Solicitar a permissão apenas no momento de uso, com explicação contextual (priming) ao titular. "
      "5) Refletir a coleta no Registro de Operações de Tratamento (ROPA) e na seção de Segurança de Dados da loja.",
      masvs=["MASVS-PRIVACY-1"], mastg=["MASTG-TEST-0024"],
      lgpd=["Art. 6º, I (finalidade)", "Art. 6º, II (adequação)", "Art. 6º, III (necessidade)", "Art. 37 (registro)"],
      iso=["ISO/IEC 27701 7.2.1", "ISO/IEC 27701 7.2.2", "ISO/IEC 27701 7.3.3"]),

    R("PRIV-002", "privacidade", "Coleta de identificadores persistentes do dispositivo", "alta",
      "Foram identificados acessos a identificadores persistentes — IMEI/getDeviceId, Serial, endereço MAC, "
      "ANDROID_ID, Advertising ID — que permitem rastrear o usuário de forma duradoura.",
      "Identificadores persistentes são dados pessoais sob a LGPD por permitirem singularizar o titular. Quando não são "
      "reinicializáveis, impedem o exercício do direito de oposição e a desvinculação do perfil publicitário.",
      "1) Substituir identificadores de hardware por um identificador próprio, aleatório, gerado na instalação e "
      "reinicializável pelo usuário. "
      "2) Se houver finalidade publicitária, usar exclusivamente o Advertising ID e respeitar a escolha do usuário de limitar rastreamento. "
      "3) Não correlacionar o identificador publicitário com identificadores permanentes ou com a conta do usuário sem base legal e consentimento. "
      "4) Declarar a coleta na política de privacidade e no formulário de Segurança de Dados. "
      "5) Definir prazo de retenção e mecanismo de expurgo do identificador.",
      masvs=["MASVS-PRIVACY-1", "MASVS-PRIVACY-2"], mastg=["MASTG-TEST-0244"],
      lgpd=["Art. 5º, I (dado pessoal)", "Art. 6º, III", "Art. 18 (direitos do titular)"],
      iso=["ISO/IEC 27701 7.4.5", "ISO/IEC 27701 7.3.1"]),

    R("PRIV-003", "privacidade", "SDKs de terceiros com finalidade de rastreamento ou publicidade", "alta",
      "Foram identificadas bibliotecas de analytics, atribuição, publicidade ou monitoramento embarcadas no app.",
      "Cada SDK é um operador de tratamento com acesso potencial a dados de uso, identificadores e, dependendo da "
      "integração, a dados pessoais do titular. Sem contrato, avaliação e controle de consentimento, a organização "
      "responde solidariamente por tratamento irregular e por transferências não previstas.",
      "1) Inventariar todos os SDKs, com finalidade, dados coletados, país de processamento e responsável. "
      "2) Formalizar contrato de operador com cláusulas de proteção de dados para cada fornecedor. "
      "3) Inicializar SDKs de analytics/publicidade apenas após consentimento válido do titular (opt-in), com opt-out acessível. "
      "4) Desabilitar coleta automática de eventos e de identificadores por padrão. "
      "5) Realizar avaliação de impacto (RIPD) quando houver tratamento de alto risco ou perfilamento. "
      "6) Remover SDKs sem finalidade ativa de negócio.",
      masvs=["MASVS-PRIVACY-1", "MASVS-PRIVACY-3"], mastg=["MASTG-TEST-0243"],
      lgpd=["Art. 6º", "Art. 7º, IX", "Art. 39 (operador)", "Art. 38 (RIPD)"],
      iso=["ISO/IEC 27701 7.2.6", "ISO/IEC 27701 7.5.1", "ISO/IEC 27001 A.5.19"]),

    R("PRIV-004", "privacidade", "Transferência internacional de dados sem salvaguardas evidenciadas", "media",
      "Os endpoints e SDKs identificados indicam envio de dados para infraestrutura fora do Brasil, sem evidência de "
      "salvaguardas contratuais ou de decisão de adequação.",
      "A transferência internacional de dados pessoais sem base legal específica e sem salvaguardas é irregular sob a "
      "LGPD e pode ensejar sanção, além de dificultar o atendimento a requisições de titulares e de autoridade.",
      "1) Mapear todos os destinos de dados (país, empresa, finalidade) a partir do inventário de endpoints e SDKs. "
      "2) Adotar cláusulas contratuais padrão da ANPD ou outra hipótese do Art. 33 para cada transferência. "
      "3) Informar as transferências na política de privacidade, com identificação dos países. "
      "4) Avaliar a possibilidade de manter dados pessoais de titulares brasileiros em infraestrutura no país. "
      "5) Registrar as transferências no ROPA.",
      masvs=["MASVS-PRIVACY-2"], lgpd=["Art. 33", "Art. 34", "Art. 35", "Art. 9º, V"],
      iso=["ISO/IEC 27701 7.5.1", "ISO/IEC 27701 7.5.2", "ISO/IEC 27701 7.5.4"], auto=True),

    R("PRIV-005", "privacidade", "Política de privacidade ausente ou não acessível no aplicativo", "alta",
      "Não foi identificada referência a uma política de privacidade acessível dentro do app (link, tela ou recurso), "
      "nem aviso de tratamento no primeiro uso.",
      "O titular não recebe as informações obrigatórias sobre finalidade, base legal, compartilhamento, retenção e "
      "canal de contato do encarregado, o que descumpre o dever de transparência e invalida eventual consentimento coletado.",
      "1) Publicar política de privacidade específica do aplicativo, em português, com finalidade, bases legais, dados "
      "coletados, compartilhamentos, transferências internacionais, prazo de retenção e direitos do titular. "
      "2) Tornar a política acessível na primeira execução e permanentemente em um menu do app, sem exigir login. "
      "3) Identificar o Encarregado (DPO) e o canal de atendimento ao titular. "
      "4) Versionar a política e comunicar alterações relevantes aos titulares. "
      "5) Manter a política da loja e a do app sincronizadas.",
      masvs=["MASVS-PRIVACY-4"], lgpd=["Art. 6º, VI (transparência)", "Art. 9º", "Art. 41 (encarregado)"],
      iso=["ISO/IEC 27701 7.3.2", "ISO/IEC 27701 7.3.3"], auto=True),

    R("PRIV-006", "privacidade", "Ausência de gestão de consentimento e de opt-out", "alta",
      "Não foram identificados mecanismos de coleta de consentimento granular nem de revogação para tratamentos que "
      "dependem dessa base legal (publicidade, analytics comportamental, geolocalização para fins secundários).",
      "Consentimento tácito ou agrupado não é válido sob a LGPD. Sem registro e sem via de revogação tão simples quanto "
      "a de concessão, todo o tratamento apoiado nessa base legal fica sem fundamento.",
      "1) Implementar tela de consentimento granular por finalidade, com opção clara de recusa e sem pré-marcação. "
      "2) Registrar evidência do consentimento (finalidade, versão do texto, data/hora, identificador do titular). "
      "3) Disponibilizar revogação nas configurações do app, com efeito imediato sobre os SDKs correspondentes. "
      "4) Bloquear a inicialização de SDKs dependentes de consentimento até a manifestação do titular. "
      "5) Não condicionar o uso do serviço ao consentimento para finalidades secundárias.",
      masvs=["MASVS-PRIVACY-4"], lgpd=["Art. 7º, I", "Art. 8º", "Art. 8º, §5º (revogação)", "Art. 9º, §1º"],
      iso=["ISO/IEC 27701 7.2.3", "ISO/IEC 27701 7.2.4", "ISO/IEC 27701 7.3.5"], auto=True),

    R("PRIV-007", "privacidade", "Dados pessoais potencialmente registrados em log", "alta",
      "Há chamadas de log em pontos do código que manipulam dados pessoais (identificadores, e-mail, telefone, "
      "localização, documentos, resposta de APIs de usuário).",
      "Logs com dados pessoais criam cópias não governadas fora do ciclo de vida previsto: não são cobertos por "
      "políticas de retenção, podem ser lidos por SDKs de crash e diagnóstico e escapam do atendimento a pedidos "
      "de exclusão do titular.",
      "1) Proibir por política o registro de dados pessoais em log e implementar wrapper com mascaramento automático. "
      "2) Remover os logs identificados e revisar o SDK de crash reporting quanto a captura de contexto. "
      "3) Aplicar pseudonimização quando o log for necessário para diagnóstico. "
      "4) Definir retenção máxima e expurgo automático dos logs no backend. "
      "5) Incluir a verificação em revisão de código e no pipeline de CI.",
      masvs=["MASVS-PRIVACY-3", "MASVS-STORAGE-2"], mastg=["MASTG-TEST-0003"],
      lgpd=["Art. 6º, VII", "Art. 15", "Art. 16", "Art. 46"],
      iso=["ISO/IEC 27701 6.9.4", "ISO/IEC 27701 7.4.5", "ISO/IEC 27001 A.8.15"]),

    R("PRIV-008", "privacidade", "Dados pessoais armazenados localmente em texto claro", "alta",
      "Indícios de persistência de dados pessoais (CPF, e-mail, telefone, endereço, localização, dados de saúde ou "
      "financeiros) em SharedPreferences, arquivos, cache ou SQLite sem criptografia.",
      "O titular perde a garantia de confidencialidade: os dados são recuperáveis via backup, root, ou por outra falha "
      "do app, caracterizando incidente de segurança com dever de comunicação à ANPD e aos titulares.",
      "1) Minimizar: não persistir localmente o que puder ser obtido do backend sob demanda. "
      "2) Criptografar o que precisar ser persistido, com EncryptedSharedPreferences/EncryptedFile/SQLCipher e chave no Keystore. "
      "3) Aplicar pseudonimização e truncamento (ex.: exibir apenas os últimos dígitos). "
      "4) Limpar cache e dados locais no logout e definir expiração automática. "
      "5) Documentar o inventário de dados persistidos localmente no ROPA.",
      masvs=["MASVS-STORAGE-1", "MASVS-PRIVACY-2"], mastg=["MASTG-TEST-0001"],
      lgpd=["Art. 46", "Art. 6º, VII", "Art. 13 (pseudonimização)"],
      iso=["ISO/IEC 27701 6.5.2", "ISO/IEC 27701 7.4.5", "ISO/IEC 27001 A.8.24"]),

    R("PRIV-009", "privacidade", "Ausência de mecanismo para exercício dos direitos do titular", "alta",
      "Não foi identificado no app um canal para o titular acessar, corrigir, portar, revogar consentimento ou "
      "solicitar exclusão da conta e dos dados.",
      "O titular tem direito a resposta em prazo legal. Sem canal no próprio aplicativo, a organização descumpre o "
      "Art. 18 da LGPD e as políticas de exclusão de conta das lojas de aplicativos, com risco de remoção do app.",
      "1) Criar no app uma área \"Privacidade\" com: acesso aos dados, correção, portabilidade, revogação de consentimento "
      "e exclusão da conta. "
      "2) Implementar exclusão efetiva (não apenas desativação) com propagação para backups e operadores, respeitando "
      "obrigações legais de retenção. "
      "3) Publicar também um caminho web de exclusão de conta, conforme exigência das lojas. "
      "4) Definir SLA interno de atendimento compatível com o prazo legal e registrar cada solicitação. "
      "5) Exibir o contato do Encarregado.",
      masvs=["MASVS-PRIVACY-4"], lgpd=["Art. 18", "Art. 16", "Art. 8º, §5º", "Art. 41"],
      iso=["ISO/IEC 27701 7.3.1", "ISO/IEC 27701 7.3.6", "ISO/IEC 27701 7.3.8"], auto=True),

    R("PRIV-010", "privacidade", "Retenção local sem política de expiração", "media",
      "Não foram identificados mecanismos de expiração ou expurgo de cache, banco local e arquivos temporários "
      "contendo dados pessoais.",
      "A manutenção de dados além do necessário para a finalidade viola o princípio da necessidade e amplia o impacto "
      "de qualquer incidente no dispositivo.",
      "1) Definir prazo de retenção por categoria de dado e implementar expurgo automático no app. "
      "2) Limpar cache, banco e arquivos temporários no logout e na troca de usuário. "
      "3) Usar WorkManager para rotina periódica de limpeza. "
      "4) Documentar os prazos no ROPA e na política de privacidade.",
      masvs=["MASVS-PRIVACY-2"], lgpd=["Art. 6º, III", "Art. 15", "Art. 16"],
      iso=["ISO/IEC 27701 7.4.7", "ISO/IEC 27701 7.4.8"], auto=True),

    R("PRIV-011", "privacidade", "Declaração de Segurança de Dados da loja incompleta ou não evidenciada", "media",
      "A coleta observada no artefato (permissões, SDKs, endpoints) não pôde ser conciliada com uma declaração de "
      "Segurança de Dados / Data Safety consistente.",
      "Divergência entre o comportamento do app e a declaração pública é motivo de suspensão pela loja e evidência de "
      "falta de transparência perante o titular e a autoridade.",
      "1) Preencher o formulário de Segurança de Dados a partir do inventário técnico real, não de estimativa. "
      "2) Incluir os dados coletados pelos SDKs de terceiros, não apenas pelo código próprio. "
      "3) Revisar a declaração a cada release que altere permissões, SDKs ou endpoints. "
      "4) Manter rastreabilidade entre ROPA, política de privacidade e declaração da loja.",
      masvs=["MASVS-PRIVACY-4"], lgpd=["Art. 6º, VI", "Art. 9º"],
      iso=["ISO/IEC 27701 7.3.2", "ISO/IEC 27701 7.2.8"], auto=True),

    R("PRIV-012", "privacidade", "Tratamento de dados pessoais sensíveis sem base legal evidenciada", "critica",
      "Foram identificados indícios de tratamento de dados sensíveis (saúde, biometria, dado genético, origem racial, "
      "convicção religiosa, filiação sindical, vida sexual, dados de crianças e adolescentes) sem evidência de base legal específica.",
      "Dados sensíveis exigem hipóteses legais próprias e, em regra, consentimento específico e destacado. Tratamento "
      "irregular expõe a organização às sanções mais severas da LGPD e a risco reputacional elevado.",
      "1) Mapear precisamente quais dados sensíveis são tratados e para qual finalidade. "
      "2) Definir e documentar a base legal do Art. 11 aplicável a cada finalidade. "
      "3) Coletar consentimento específico e destacado quando essa for a base, com texto separado do aceite geral. "
      "4) Elaborar Relatório de Impacto à Proteção de Dados (RIPD). "
      "5) Aplicar controles reforçados: criptografia, segregação, acesso mínimo e log de acesso. "
      "6) Se houver dados de crianças e adolescentes, aplicar o Art. 14 com consentimento específico de um dos pais ou responsável.",
      masvs=["MASVS-PRIVACY-1"], lgpd=["Art. 11", "Art. 13", "Art. 14", "Art. 38"],
      iso=["ISO/IEC 27701 7.2.2", "ISO/IEC 27701 7.2.5", "ISO/IEC 27701 7.4.9"], auto=True),

    R("PRIV-013", "privacidade", "Visibilidade ampla de aplicativos instalados no dispositivo", "alta",
      "O manifesto declara QUERY_ALL_PACKAGES ou consultas amplas de pacotes instalados.",
      "A lista de aplicativos instalados é altamente reveladora (saúde, religião, orientação política, finanças) e "
      "permite perfilamento comportamental. A permissão é restrita pela loja e exige justificativa de funcionalidade essencial.",
      "1) Remover QUERY_ALL_PACKAGES se não houver função essencial que a exija. "
      "2) Substituir por declarações <queries> específicas apenas dos pacotes/intents realmente necessários. "
      "3) Se a permissão for indispensável, documentar a justificativa exigida pela loja. "
      "4) Não transmitir a lista de apps instalados para servidores nem para SDKs de terceiros.",
      masvs=["MASVS-PRIVACY-1"], lgpd=["Art. 6º, I", "Art. 6º, III", "Art. 11"],
      iso=["ISO/IEC 27701 7.2.2", "ISO/IEC 27701 7.4.1"]),

    R("PRIV-014", "privacidade", "Uso de recursos de alto risco de captura de dados do usuário", "media",
      "Foram identificados usos que podem capturar dados fora do escopo do app: serviços de acessibilidade, leitura de "
      "área de transferência, captura de tela, sobreposição de janela (SYSTEM_ALERT_WINDOW) ou notificações de terceiros.",
      "Esses recursos dão acesso a conteúdo digitado e exibido em outros aplicativos. Além do risco de vazamento, seu "
      "uso indevido é tratado como comportamento malicioso pelas lojas e como tratamento excessivo pela LGPD.",
      "1) Remover o uso de serviços de acessibilidade que não sirvam a usuários com deficiência. "
      "2) Não ler a área de transferência sem ação explícita do usuário. "
      "3) Justificar e restringir SYSTEM_ALERT_WINDOW e acesso a notificações. "
      "4) Documentar cada uso na política de privacidade e na declaração da loja. "
      "5) Aplicar minimização: capturar apenas o campo estritamente necessário, nunca o conteúdo integral da tela.",
      masvs=["MASVS-PRIVACY-1", "MASVS-PLATFORM-3"],
      lgpd=["Art. 6º, I", "Art. 6º, III", "Art. 46"],
      iso=["ISO/IEC 27701 7.4.1", "ISO/IEC 27001 A.8.3"]),

    # ======================= QUALIDADE DE CÓDIGO =======================
    R("QUA-001", "qualidade", "Build de release sem minificação e redução de recursos", "media",
      "O artefato não apresenta indícios de processamento por R8/ProGuard: nomes de símbolos preservados, código não "
      "utilizado presente e recursos não referenciados embarcados.",
      "Além do impacto de segurança, a ausência de minificação aumenta o tamanho do artefato, o tempo de download, o "
      "uso de armazenamento no dispositivo e a taxa de abandono na instalação. Indica também pipeline de build imaturo.",
      "1) Habilitar minifyEnabled e shrinkResources no buildType release. "
      "2) Configurar regras de keep mínimas e documentadas. "
      "3) Publicar mapping.txt no console da loja para desofuscação de crashes. "
      "4) Medir o tamanho antes/depois e incluir o tamanho do artefato como métrica acompanhada por release. "
      "5) Adotar Android App Bundle para entrega otimizada por dispositivo.",
      iso=["ISO/IEC 27001 A.8.28", "ISO/IEC 27001 A.8.31"]),

    R("QUA-002", "qualidade", "Artefato inflado por recursos e código não utilizados", "baixa",
      "O tamanho do APK e a proporção de assets/recursos indicam material não utilizado embarcado — imagens em "
      "resoluções redundantes, fontes, vídeos, bibliotecas nativas de arquiteturas desnecessárias.",
      "Artefatos grandes reduzem a taxa de instalação e conclusão de atualização, consomem dados do usuário e "
      "aumentam o tempo de build e de release.",
      "1) Executar a análise do APK (Analyze APK do Android Studio) e listar os maiores contribuintes. "
      "2) Migrar imagens para WebP/vetor e remover densidades redundantes. "
      "3) Remover ABIs não suportadas e usar App Bundle com splits por ABI, densidade e idioma. "
      "4) Habilitar shrinkResources e remover assets órfãos. "
      "5) Definir um orçamento de tamanho por release e monitorá-lo no CI.",
      iso=["ISO/IEC 27001 A.8.31"]),

    R("QUA-003", "qualidade", "Dependências de terceiros desatualizadas ou com vulnerabilidade conhecida", "alta",
      "Foram identificadas bibliotecas de terceiros embarcadas cujas versões precisam ser confrontadas com bases de "
      "vulnerabilidades conhecidas (CVE/OSV/GitHub Advisory).",
      "Vulnerabilidades em dependências são hoje o vetor mais comum de comprometimento de aplicações. Uma biblioteca "
      "desatualizada pode introduzir execução remota de código, desserialização insegura ou falhas de TLS sem que "
      "haja um único erro no código próprio.",
      "1) Gerar e manter um SBOM (CycloneDX) a cada build. "
      "2) Rodar análise de composição (OWASP Dependency-Check, OSV-Scanner, Snyk) no pipeline, com gate por severidade. "
      "3) Atualizar as bibliotecas identificadas para versões sem vulnerabilidade conhecida e registrar as evidências. "
      "4) Estabelecer política de atualização periódica de dependências e SLA de correção por severidade. "
      "5) Remover bibliotecas sem uso efetivo no código.",
      masvs=["MASVS-CODE-3"], mastg=["MASTG-TEST-0042"],
      iso=["ISO/IEC 27001 A.8.8", "ISO/IEC 27001 A.5.21", "ISO/IEC 27001 A.8.29"]),

    R("QUA-004", "qualidade", "Bibliotecas concorrentes ou duplicadas para a mesma finalidade", "media",
      "Foram identificadas múltiplas bibliotecas que resolvem o mesmo problema (mais de um cliente HTTP, mais de uma "
      "biblioteca de imagem, de injeção de dependência ou de serialização).",
      "Duplicação aumenta o tamanho do artefato, a superfície de vulnerabilidades a acompanhar, o custo de manutenção "
      "e produz comportamentos inconsistentes entre módulos (timeouts, cache, tratamento de erro).",
      "1) Definir e documentar a stack padrão do projeto (um cliente HTTP, uma biblioteca de imagem, um DI, um serializador). "
      "2) Migrar os usos remanescentes e remover as bibliotecas redundantes. "
      "3) Centralizar versões com um version catalog / BOM para evitar divergência. "
      "4) Adicionar verificação de dependências duplicadas no CI.",
      iso=["ISO/IEC 27001 A.8.28"]),

    R("QUA-005", "qualidade", "Complexidade estrutural elevada (contagem de métodos e classes)", "baixa",
      "A contagem total de métodos e classes indica um artefato de complexidade elevada, próximo ou acima dos limites "
      "que exigem multidex e que dificultam manutenção.",
      "Alta complexidade correlaciona-se com maior densidade de defeitos, tempo de build elevado, dificuldade de "
      "onboarding de novos desenvolvedores e maior custo de cada alteração.",
      "1) Medir a contribuição por biblioteca e por módulo e atacar os maiores ofensores. "
      "2) Habilitar R8 para eliminar código não alcançado. "
      "3) Modularizar por feature para permitir compilação e teste independentes. "
      "4) Adotar métricas de complexidade (ciclomática, acoplamento) no pipeline com limites acordados.",
      iso=["ISO/IEC 27001 A.8.28"]),

    R("QUA-006", "qualidade", "Classes com responsabilidade excessiva (god classes)", "media",
      "Foram identificadas classes com número de métodos muito acima da mediana do projeto, indicando concentração "
      "de responsabilidades.",
      "Classes com muitas responsabilidades são o principal foco de regressões: qualquer alteração afeta múltiplos "
      "fluxos, os testes ficam frágeis e o entendimento do código depende de poucas pessoas.",
      "1) Decompor as classes identificadas por responsabilidade (princípio da responsabilidade única). "
      "2) Extrair regras de negócio para casos de uso testáveis, separados de Activity/Fragment. "
      "3) Cobrir com testes antes de refatorar. "
      "4) Definir limite de tamanho de classe/método na configuração de lint estática e monitorá-lo.",
      iso=["ISO/IEC 27001 A.8.28"]),

    R("QUA-007", "qualidade", "Tratamento de exceções genérico ou silencioso", "media",
      "Indícios de captura ampla de exceções (catch de Exception/Throwable) e de blocos sem tratamento efetivo, "
      "além de uso de printStackTrace.",
      "Erros silenciados escondem falhas em produção, produzem estados inconsistentes difíceis de reproduzir e "
      "impedem que a telemetria capte a causa raiz — o que aumenta o tempo médio de correção.",
      "1) Capturar exceções específicas e tratar cada caso de forma explícita. "
      "2) Nunca engolir exceção sem, no mínimo, registrar com contexto e reportar à telemetria. "
      "3) Substituir printStackTrace por logging estruturado e crash reporting. "
      "4) Definir política de erro por camada (o que propaga, o que degrada, o que é exibido ao usuário). "
      "5) Adicionar regra de lint que sinalize catch vazio.",
      iso=["ISO/IEC 27001 A.8.28", "ISO/IEC 27001 A.8.16"]),

    R("QUA-008", "qualidade", "Vestígios de desenvolvimento no artefato de produção", "baixa",
      "Foram encontradas marcações típicas de trabalho em andamento no artefato: TODO, FIXME, HACK, XXX, referências "
      "a ambientes de teste, credenciais de exemplo ou telas de debug.",
      "Indica ausência de critério de pronto claro e de revisão de código antes do release. Além do ruído, referências "
      "a ambientes internos entregam informação de infraestrutura a quem analisa o artefato.",
      "1) Resolver ou registrar formalmente como dívida técnica os pontos marcados. "
      "2) Remover telas e menus de debug do build de release por variante de build. "
      "3) Remover referências a hosts internos e ambientes de homologação do artefato de produção. "
      "4) Incluir no Definition of Done a verificação de vestígios de desenvolvimento.",
      iso=["ISO/IEC 27001 A.8.31", "ISO/IEC 27001 A.8.28"]),

    R("QUA-009", "qualidade", "Evidências de automação de testes não observáveis no artefato", "info",
      "Não é possível avaliar a cobertura de testes a partir do APK. Este item existe para que o fornecedor apresente "
      "evidências do processo de qualidade.",
      "Sem evidência de testes automatizados e de pipeline de qualidade, não há garantia de que correções entregues "
      "não introduzam regressões — o que compromete a confiabilidade de todo o plano de correção acordado.",
      "1) Apresentar relatório de cobertura de testes unitários e instrumentados (JaCoCo). "
      "2) Apresentar a configuração do pipeline de CI: build, lint, testes, análise estática e verificação de dependências. "
      "3) Definir metas de cobertura para módulos críticos (autenticação, pagamento, dados pessoais). "
      "4) Incluir testes de regressão para cada achado corrigido nesta auditoria.",
      iso=["ISO/IEC 27001 A.8.29", "ISO/IEC 27001 A.8.31"]),

    R("QUA-010", "qualidade", "Metadados de versionamento inconsistentes ou pouco informativos", "baixa",
      "versionCode/versionName apresentam padrão inconsistente, valor de desenvolvimento, ou não permitem "
      "rastrear o artefato até um commit.",
      "Sem versionamento rastreável, é impossível correlacionar um incidente em produção com o código exato que o "
      "gerou, nem confirmar que a correção acordada foi de fato publicada.",
      "1) Adotar versionamento semântico no versionName e incremento monotônico no versionCode. "
      "2) Embutir o hash do commit e o identificador do build nos metadados do artefato. "
      "3) Manter changelog por release, vinculado aos itens corrigidos. "
      "4) Etiquetar (tag) o repositório a cada release publicado.",
      iso=["ISO/IEC 27001 A.8.32", "ISO/IEC 27001 A.8.9"]),

    R("QUA-011", "qualidade", "Recursos duplicados ou mal organizados", "baixa",
      "Foram identificados recursos duplicados, assets muito grandes ou estrutura de recursos sem organização "
      "consistente.",
      "Duplicação de recursos gera inconsistência visual, aumenta o artefato e cria retrabalho a cada mudança de "
      "identidade visual ou de conteúdo.",
      "1) Consolidar recursos duplicados e padronizar a nomenclatura. "
      "2) Centralizar cores, dimensões e estilos em temas, evitando valores literais espalhados. "
      "3) Comprimir e converter mídias pesadas; considerar entrega sob demanda para conteúdo grande. "
      "4) Rodar lint de recursos não utilizados a cada release.",
      iso=["ISO/IEC 27001 A.8.28"]),

    R("QUA-012", "qualidade", "Uso de APIs depreciadas ou substituídas", "media",
      "Foram identificados usos de APIs depreciadas da plataforma ou de bibliotecas (por exemplo, gerenciadores e "
      "componentes substituídos em versões recentes do Android).",
      "APIs depreciadas deixam de receber correções, podem ser removidas em versões futuras e frequentemente têm "
      "substitutas com melhores garantias de segurança e privacidade — manter o uso cria risco de quebra em campo.",
      "1) Listar os usos depreciados a partir dos avisos de compilação e do lint. "
      "2) Migrar para as APIs recomendadas, priorizando as ligadas a segurança, permissões e armazenamento. "
      "3) Tratar avisos de depreciação como erro no build para novos códigos. "
      "4) Planejar a migração dos casos remanescentes com prazo definido.",
      iso=["ISO/IEC 27001 A.8.8", "ISO/IEC 27001 A.8.28"]),

    R("QUA-013", "qualidade", "Textos fixos no código e internacionalização incompleta", "baixa",
      "Indícios de textos de interface embutidos no código em vez de recursos de string, ou ausência de conjunto de "
      "recursos localizados coerente com o público-alvo.",
      "Textos fixos impedem tradução, revisão de conteúdo por não desenvolvedores e ajustes de comunicação (inclusive "
      "de avisos legais e de privacidade) sem alteração de código.",
      "1) Mover todos os textos de interface para res/values/strings.xml. "
      "2) Manter o conjunto de idiomas suportados coerente com o público (mínimo pt-BR). "
      "3) Externalizar também mensagens de erro e textos legais, para permitir atualização por conteúdo. "
      "4) Habilitar o lint de hardcoded text.",
      iso=["ISO/IEC 27001 A.8.28"]),

    R("QUA-014", "qualidade", "Configuração de build de depuração presente no artefato", "media",
      "Há indícios de configuração de depuração no artefato de release: BuildConfig.DEBUG verdadeiro, arquivos de "
      "mapping, símbolos de depuração, ou dependências de teste embarcadas.",
      "Configuração de debug em produção altera comportamento (validações relaxadas, endpoints de teste, logs verbosos) "
      "e entrega informação estrutural do código a quem analisa o artefato.",
      "1) Separar rigorosamente buildTypes debug e release, com endpoints e flags por variante. "
      "2) Garantir que dependências de teste usem apenas testImplementation/androidTestImplementation. "
      "3) Remover símbolos de depuração de bibliotecas nativas no release (strip). "
      "4) Adicionar verificação no CI que inspeciona o conteúdo do artefato antes da publicação.",
      iso=["ISO/IEC 27001 A.8.31", "ISO/IEC 27001 A.8.28"]),

    # ======================= ARQUITETURA =======================
    R("ARQ-001", "arquitetura", "Ausência de separação em camadas na estrutura de pacotes", "media",
      "A estrutura de pacotes do código próprio não evidencia separação entre apresentação, domínio e dados "
      "(ou equivalente), com classes de responsabilidades distintas convivendo nos mesmos pacotes.",
      "Sem fronteiras claras, regras de negócio ficam presas à interface e ao framework, tornando o código difícil de "
      "testar isoladamente, caro de evoluir e arriscado de alterar — cada mudança tem alcance imprevisível.",
      "1) Adotar uma arquitetura de camadas explícita (por exemplo, apresentação / domínio / dados) refletida na estrutura de pacotes. "
      "2) Isolar as regras de negócio em uma camada de domínio sem dependência do framework Android. "
      "3) Definir a direção das dependências (apresentação → domínio ← dados) e verificá-la automaticamente. "
      "4) Refatorar incrementalmente por feature, começando pelas de maior criticidade. "
      "5) Documentar a arquitetura alvo e os critérios de aceitação de novos módulos.",
      masvs=["MASVS-CODE-4"], iso=["ISO/IEC 27001 A.8.27"]),

    R("ARQ-002", "arquitetura", "Lógica de negócio concentrada em componentes de interface", "media",
      "Activities, Fragments ou equivalentes concentram volume de código muito acima do restante do projeto, "
      "indicando regra de negócio, acesso a dados e orquestração dentro da camada de interface.",
      "Regras de negócio acopladas ao ciclo de vida do Android não podem ser testadas sem dispositivo, são duplicadas "
      "entre telas e quebram com mudanças de configuração — é uma das principais fontes de defeito em apps Android.",
      "1) Extrair estado e orquestração para ViewModels e as regras para casos de uso puros. "
      "2) Manter Activities/Fragments responsáveis apenas por renderizar estado e encaminhar eventos. "
      "3) Cobrir os casos de uso extraídos com testes unitários sem dependência de Android. "
      "4) Estabelecer limite de tamanho para componentes de UI verificado por análise estática.",
      masvs=["MASVS-CODE-4"], iso=["ISO/IEC 27001 A.8.27"]),

    R("ARQ-003", "arquitetura", "Ausência de inversão de dependências", "baixa",
      "Não foram identificados indícios de um mecanismo de injeção de dependências, sugerindo instanciação direta de "
      "colaboradores dentro das classes.",
      "Dependências instanciadas internamente impedem substituição por dublês em teste, criam acoplamento rígido a "
      "implementações concretas e dificultam a troca de fornecedores de serviço (rede, storage, analytics).",
      "1) Adotar um framework de injeção (Hilt/Dagger/Koin) ou, no mínimo, injeção por construtor consistente. "
      "2) Programar contra interfaces nas fronteiras entre camadas. "
      "3) Configurar módulos de teste que substituam rede e persistência por implementações fake. "
      "4) Migrar incrementalmente, priorizando os fluxos críticos.",
      iso=["ISO/IEC 27001 A.8.27"]),

    R("ARQ-004", "arquitetura", "Coexistência de tecnologias concorrentes para a mesma responsabilidade", "media",
      "Foram identificadas tecnologias sobrepostas na mesma responsabilidade — por exemplo, mais de um cliente HTTP, "
      "mais de um mecanismo de persistência, ou UI mista sem estratégia declarada de migração.",
      "A sobreposição fragmenta o comportamento do app (políticas de timeout, cache, retry, tratamento de erro), "
      "duplica a superfície de manutenção e sinaliza ausência de decisão arquitetural registrada.",
      "1) Definir a tecnologia padrão por responsabilidade e registrar a decisão (ADR). "
      "2) Estabelecer plano de migração com prazo para eliminar a tecnologia legada. "
      "3) Enquanto coexistirem, centralizar configuração (timeouts, interceptors, política de erro) em um único ponto. "
      "4) Impedir a entrada de novas dependências concorrentes via revisão de arquitetura.",
      iso=["ISO/IEC 27001 A.8.27", "ISO/IEC 27001 A.8.30"]),

    R("ARQ-005", "arquitetura", "Acesso a rede ou banco de dados a partir da camada de interface", "alta",
      "Há indícios de chamadas de rede ou de acesso direto a banco realizadas dentro de componentes de interface, "
      "possivelmente na thread principal.",
      "Além do problema estrutural, operações de I/O na thread principal causam travamentos (ANR) e má experiência; "
      "a falta de uma camada de dados única impede aplicar de forma consistente autenticação, cache, retry e "
      "tratamento de dados pessoais.",
      "1) Criar uma camada de repositório como único ponto de acesso a rede e persistência. "
      "2) Executar I/O em dispatchers apropriados (Coroutines/RxJava), nunca na thread principal. "
      "3) Centralizar interceptors de autenticação, logging seguro e política de retry no cliente HTTP único. "
      "4) Adicionar StrictMode em debug para detectar I/O na main thread. "
      "5) Monitorar ANR e travamentos por release.",
      masvs=["MASVS-CODE-4"], iso=["ISO/IEC 27001 A.8.27", "ISO/IEC 27001 A.8.6"]),

    R("ARQ-006", "arquitetura", "Ausência de camada de abstração para persistência", "media",
      "Indícios de acesso direto a SQLite/SharedPreferences espalhado pelo código, sem uma camada de persistência única.",
      "Sem um ponto único, é impossível garantir de forma verificável que dados pessoais sejam criptografados, "
      "expirados e apagados — o que compromete tanto a segurança quanto o atendimento aos direitos do titular.",
      "1) Adotar Room (ou equivalente) e concentrar o acesso a dados em DAOs/repositórios. "
      "2) Encapsular preferências em uma abstração única, com variante criptografada para dados sensíveis. "
      "3) Implementar em um único lugar as rotinas de limpeza no logout e de expurgo por retenção. "
      "4) Versionar o esquema do banco com migrações testadas.",
      lgpd=["Art. 46", "Art. 18"], iso=["ISO/IEC 27001 A.8.27", "ISO/IEC 27701 7.4.7"]),

    R("ARQ-007", "arquitetura", "Aplicação predominantemente híbrida sem endurecimento da camada web", "media",
      "O artefato indica uso significativo de WebView ou de framework híbrido/cross-platform, o que desloca parte "
      "relevante da lógica e da superfície de ataque para a camada web.",
      "Em apps híbridos, falhas típicas de web (XSS, injeção de conteúdo, carregamento de recurso remoto não confiável) "
      "passam a ter consequências nativas, e a atualização de conteúdo remoto escapa do controle de versão da loja.",
      "1) Definir política de Content Security Policy e allowlist de domínios para todo conteúdo carregado. "
      "2) Servir os assets web localmente e usar WebViewAssetLoader em vez de carregar de origem remota. "
      "3) Aplicar as recomendações de endurecimento de WebView (ver achados de segurança correlatos). "
      "4) Manter o runtime/framework híbrido sempre atualizado e incluído no processo de gestão de vulnerabilidades. "
      "5) Documentar quais funcionalidades nativas estão expostas à camada web e por quê.",
      masvs=["MASVS-PLATFORM-2", "MASVS-CODE-4"], iso=["ISO/IEC 27001 A.8.26", "ISO/IEC 27001 A.8.27"]),

    R("ARQ-008", "arquitetura", "Endpoints e configuração de ambiente embutidos no código", "media",
      "URLs de serviços e parâmetros de configuração aparecem fixos no código/recursos, sem separação por ambiente "
      "nem mecanismo de configuração remota.",
      "Configuração embutida impede corrigir um endpoint ou desligar uma funcionalidade sem publicar nova versão — "
      "o que, em um incidente de segurança ou privacidade, alonga o tempo de resposta de horas para dias.",
      "1) Externalizar endpoints por variante de build (buildConfigField/flavor). "
      "2) Adotar configuração remota assinada para parâmetros operacionais e feature flags. "
      "3) Implementar kill switch para desligar funcionalidades críticas remotamente. "
      "4) Nunca expor endpoints internos/administrativos no artefato público. "
      "5) Validar a integridade da configuração remota antes de aplicá-la.",
      masvs=["MASVS-CODE-4"], iso=["ISO/IEC 27001 A.8.9", "ISO/IEC 27001 A.8.32"]),

    R("ARQ-009", "arquitetura", "Ausência de modularização", "baixa",
      "A estrutura do artefato sugere um único módulo monolítico, sem separação por feature ou por biblioteca interna.",
      "Monolitos aumentam o tempo de build, impedem times de trabalhar em paralelo sem conflito e dificultam a "
      "reutilização e a substituição de partes do sistema.",
      "1) Extrair módulos por feature e módulos de infraestrutura compartilhada (core, design system, networking). "
      "2) Definir contratos explícitos entre módulos via interfaces. "
      "3) Avaliar Play Feature Delivery para funcionalidades sob demanda. "
      "4) Medir o ganho de tempo de build e de isolamento de testes após a modularização.",
      iso=["ISO/IEC 27001 A.8.27"]),

    R("ARQ-010", "arquitetura", "Dimensão do artefato acima do saudável para a categoria", "baixa",
      "O tamanho do APK está acima do recomendado, o que costuma refletir acúmulo de dependências e ausência de "
      "estratégia de entrega otimizada.",
      "Artefatos grandes reduzem instalação e atualização, aumentam custo de dados para o usuário e sinalizam falta de "
      "governança sobre dependências.",
      "1) Publicar via Android App Bundle com splits por ABI, densidade e idioma. "
      "2) Mover conteúdo pesado para entrega sob demanda (Play Asset Delivery). "
      "3) Reavaliar dependências pesadas e substituí-las por alternativas enxutas. "
      "4) Estabelecer orçamento de tamanho monitorado a cada release.",
      iso=["ISO/IEC 27001 A.8.27"]),

    R("ARQ-011", "arquitetura", "Amplitude excessiva entre minSdk e targetSdk sem estratégia de compatibilidade", "media",
      "A diferença entre minSdkVersion e targetSdkVersion é grande, exigindo múltiplos caminhos de código com "
      "comportamentos distintos de permissão, armazenamento e segurança.",
      "Cada nível de API adiciona ramificações condicionais; sem estratégia e sem testes por nível, o app apresenta "
      "comportamento divergente em campo — inclusive nos controles de segurança e privacidade, que passam a valer "
      "apenas para parte da base.",
      "1) Elevar o minSdk até o ponto suportado pela base real de usuários. "
      "2) Centralizar as diferenças de comportamento por versão em uma camada de compatibilidade única. "
      "3) Executar a suíte de testes instrumentados em, no mínimo, o menor, um intermediário e o maior nível suportado. "
      "4) Documentar quais controles de segurança não se aplicam aos níveis mais antigos e quais compensações existem.",
      masvs=["MASVS-PLATFORM-3"], iso=["ISO/IEC 27001 A.8.27"]),

    R("ARQ-012", "arquitetura", "Fronteira entre código nativo e gerenciado sem delimitação clara", "baixa",
      "Há bibliotecas nativas no artefato sem indicação de uma fronteira JNI bem delimitada e documentada.",
      "Fronteiras JNI difusas espalham risco de memória e dificultam auditar quais dados cruzam para o lado nativo, "
      "onde as garantias da JVM não valem.",
      "1) Concentrar as chamadas JNI em uma camada fina e documentada. "
      "2) Validar e sanitizar todo dado que cruza a fronteira, nos dois sentidos. "
      "3) Documentar o motivo de cada componente nativo e avaliar substituição por equivalente gerenciado. "
      "4) Incluir o código nativo no escopo de análise estática e de testes.",
      masvs=["MASVS-CODE-4"], iso=["ISO/IEC 27001 A.8.27", "ISO/IEC 27001 A.8.28"]),
]

REGRAS_POR_ID = {r["id"]: r for r in REGRAS}


def get(id):
    return REGRAS_POR_ID.get(id)


def regras_da_area(area):
    return [r for r in REGRAS if r["area"] == area]


if __name__ == "__main__":
    import collections
    c = collections.Counter((r["area"], r["severidade"]) for r in REGRAS)
    print("Total de regras:", len(REGRAS))
    for area in AREAS:
        n = len(regras_da_area(area))
        auto = len([r for r in regras_da_area(area) if r["auto"]])
        print(f"  {AREAS[area]:<40} {n:>3} regras ({auto} automatizadas)")
