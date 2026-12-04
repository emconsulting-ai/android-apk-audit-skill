#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Scanner estático de APK — auditoria de qualidade, arquitetura, segurança e privacidade.

Uso:
    python3 apk_audit.py <caminho.apk> --out <diretorio_saida> [--fornecedor "Nome"] [--app "Nome do app"]

Produz em <diretorio_saida>:
    inventario.json        — identificação do artefato, manifest, permissões, SDKs, endpoints, métricas
    findings.json          — achados instanciados (ID da regra + evidências), prontos para build_reports.py
    evidencias/            — manifest.xml, network_security_config.xml, strings suspeitas, listas completas

O scanner é conservador: quando um sinal é ambíguo, ele registra o achado com
confianca="indicio" e descreve exatamente o que foi observado, para que a análise
manual confirme antes de cobrar o fornecedor. Nunca invente evidência — se um
módulo falhar, o campo "limitacoes" do inventário registra o que não foi analisado.
"""

import argparse
import hashlib
import json
import os
import re
import struct
import sys
import time
import zipfile
from collections import Counter, defaultdict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import catalogo  # noqa: E402

NS = "{http://schemas.android.com/apk/res/android}"

# --------------------------------------------------------------------------
# Listas de referência
# --------------------------------------------------------------------------

PERM_PERIGOSAS = {
    "READ_CALENDAR", "WRITE_CALENDAR", "CAMERA", "READ_CONTACTS", "WRITE_CONTACTS",
    "GET_ACCOUNTS", "ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION",
    "ACCESS_BACKGROUND_LOCATION", "RECORD_AUDIO", "READ_PHONE_STATE",
    "READ_PHONE_NUMBERS", "CALL_PHONE", "ANSWER_PHONE_CALLS", "READ_CALL_LOG",
    "WRITE_CALL_LOG", "ADD_VOICEMAIL", "USE_SIP", "PROCESS_OUTGOING_CALLS",
    "BODY_SENSORS", "BODY_SENSORS_BACKGROUND", "SEND_SMS", "RECEIVE_SMS",
    "READ_SMS", "RECEIVE_WAP_PUSH", "RECEIVE_MMS", "READ_EXTERNAL_STORAGE",
    "WRITE_EXTERNAL_STORAGE", "ACCESS_MEDIA_LOCATION", "ACTIVITY_RECOGNITION",
    "READ_MEDIA_IMAGES", "READ_MEDIA_VIDEO", "READ_MEDIA_AUDIO",
    "BLUETOOTH_SCAN", "BLUETOOTH_CONNECT", "BLUETOOTH_ADVERTISE",
    "POST_NOTIFICATIONS", "NEARBY_WIFI_DEVICES",
}

# Permissões que caracterizam acesso direto a dados pessoais (foco LGPD)
PERM_DADOS_PESSOAIS = {
    "ACCESS_FINE_LOCATION": "Localização precisa",
    "ACCESS_COARSE_LOCATION": "Localização aproximada",
    "ACCESS_BACKGROUND_LOCATION": "Localização em segundo plano",
    "READ_CONTACTS": "Agenda de contatos",
    "WRITE_CONTACTS": "Agenda de contatos (escrita)",
    "GET_ACCOUNTS": "Contas do dispositivo",
    "CAMERA": "Imagem/vídeo do usuário",
    "RECORD_AUDIO": "Áudio do ambiente",
    "READ_SMS": "Conteúdo de mensagens SMS",
    "RECEIVE_SMS": "Recebimento de SMS",
    "READ_CALL_LOG": "Histórico de chamadas",
    "READ_PHONE_STATE": "Identificadores de telefonia",
    "READ_PHONE_NUMBERS": "Número de telefone",
    "READ_CALENDAR": "Agenda/compromissos",
    "BODY_SENSORS": "Dados de sensores corporais (saúde)",
    "BODY_SENSORS_BACKGROUND": "Sensores corporais em segundo plano (saúde)",
    "ACTIVITY_RECOGNITION": "Atividade física do usuário (saúde)",
    "READ_EXTERNAL_STORAGE": "Arquivos pessoais do dispositivo",
    "READ_MEDIA_IMAGES": "Fotos do usuário",
    "READ_MEDIA_VIDEO": "Vídeos do usuário",
    "READ_MEDIA_AUDIO": "Áudios do usuário",
    "ACCESS_MEDIA_LOCATION": "Geolocalização embutida em mídias",
}

PERM_SENSIVEIS_LGPD = {
    "BODY_SENSORS", "BODY_SENSORS_BACKGROUND", "ACTIVITY_RECOGNITION",
    "USE_BIOMETRIC", "USE_FINGERPRINT",
}

PERM_ALTO_RISCO_PRIVACIDADE = {
    "QUERY_ALL_PACKAGES": "Leitura da lista completa de aplicativos instalados",
    "SYSTEM_ALERT_WINDOW": "Sobreposição sobre outros aplicativos",
    "BIND_ACCESSIBILITY_SERVICE": "Serviço de acessibilidade (lê conteúdo de outros apps)",
    "BIND_NOTIFICATION_LISTENER_SERVICE": "Leitura de notificações de outros aplicativos",
    "PACKAGE_USAGE_STATS": "Estatísticas de uso de outros aplicativos",
    "REQUEST_INSTALL_PACKAGES": "Instalação de outros pacotes",
    "MANAGE_EXTERNAL_STORAGE": "Acesso irrestrito ao armazenamento",
}

# SDKs de terceiros: prefixo de pacote -> (nome, categoria)
SDKS = {
    "com/google/firebase/analytics": ("Firebase Analytics", "analytics"),
    "com/google/android/gms/measurement": ("Google Analytics for Firebase", "analytics"),
    "com/google/android/gms/ads": ("Google Mobile Ads (AdMob)", "publicidade"),
    "com/google/firebase/crashlytics": ("Firebase Crashlytics", "diagnostico"),
    "com/crashlytics": ("Crashlytics (legado)", "diagnostico"),
    "com/facebook/appevents": ("Meta App Events", "analytics"),
    "com/facebook/ads": ("Meta Audience Network", "publicidade"),
    "com/facebook/login": ("Meta Login", "identidade"),
    "com/appsflyer": ("AppsFlyer", "atribuicao"),
    "io/branch": ("Branch", "atribuicao"),
    "com/adjust/sdk": ("Adjust", "atribuicao"),
    "com/kochava": ("Kochava", "atribuicao"),
    "com/singular": ("Singular", "atribuicao"),
    "com/amplitude": ("Amplitude", "analytics"),
    "com/mixpanel": ("Mixpanel", "analytics"),
    "com/segment": ("Segment", "analytics"),
    "com/onesignal": ("OneSignal", "engajamento"),
    "com/clevertap": ("CleverTap", "engajamento"),
    "com/braze": ("Braze", "engajamento"),
    "com/appboy": ("Braze (legado)", "engajamento"),
    "com/moengage": ("MoEngage", "engajamento"),
    "com/urbanairship": ("Airship", "engajamento"),
    "com/leanplum": ("Leanplum", "engajamento"),
    "io/sentry": ("Sentry", "diagnostico"),
    "com/newrelic": ("New Relic", "diagnostico"),
    "com/dynatrace": ("Dynatrace", "diagnostico"),
    "com/instabug": ("Instabug", "diagnostico"),
    "com/flurry": ("Flurry", "analytics"),
    "com/inmobi": ("InMobi", "publicidade"),
    "com/applovin": ("AppLovin", "publicidade"),
    "com/chartboost": ("Chartboost", "publicidade"),
    "com/vungle": ("Vungle", "publicidade"),
    "com/unity3d/ads": ("Unity Ads", "publicidade"),
    "com/ironsource": ("ironSource", "publicidade"),
    "com/mopub": ("MoPub", "publicidade"),
    "com/yandex/metrica": ("Yandex AppMetrica", "analytics"),
    "com/umeng": ("Umeng", "analytics"),
    "com/bytedance": ("ByteDance/Pangle", "publicidade"),
    "com/pangle": ("Pangle", "publicidade"),
    "com/smartlook": ("Smartlook (gravação de sessão)", "gravacao_sessao"),
    "com/fullstory": ("FullStory (gravação de sessão)", "gravacao_sessao"),
    "com/uxcam": ("UXCam (gravação de sessão)", "gravacao_sessao"),
    "com/contentsquare": ("Contentsquare", "gravacao_sessao"),
    "com/hotjar": ("Hotjar", "gravacao_sessao"),
    "com/microsoft/clarity": ("Microsoft Clarity", "gravacao_sessao"),
    "com/huawei/hms": ("Huawei Mobile Services", "plataforma"),
    "com/tencent": ("Tencent SDK", "plataforma"),
    "com/google/android/play/core": ("Google Play Core", "plataforma"),
}

FRAMEWORKS = {
    "retrofit2": ("Retrofit", "rede"),
    "okhttp3": ("OkHttp", "rede"),
    "com/android/volley": ("Volley", "rede"),
    "com/loopj/android/http": ("android-async-http (descontinuada)", "rede"),
    "org/apache/http": ("Apache HttpClient (removida do Android)", "rede"),
    "com/squareup/picasso": ("Picasso", "imagem"),
    "com/bumptech/glide": ("Glide", "imagem"),
    "coil": ("Coil", "imagem"),
    "com/nostra13/universalimageloader": ("UniversalImageLoader (descontinuada)", "imagem"),
    "dagger": ("Dagger", "injecao_dependencia"),
    "dagger/hilt": ("Hilt", "injecao_dependencia"),
    "org/koin": ("Koin", "injecao_dependencia"),
    "javax/inject": ("javax.inject", "injecao_dependencia"),
    "com/google/gson": ("Gson", "serializacao"),
    "com/fasterxml/jackson": ("Jackson", "serializacao"),
    "kotlinx/serialization": ("kotlinx.serialization", "serializacao"),
    "com/squareup/moshi": ("Moshi", "serializacao"),
    "androidx/room": ("Room", "persistencia"),
    "io/realm": ("Realm", "persistencia"),
    "org/greenrobot/greendao": ("greenDAO", "persistencia"),
    "net/sqlcipher": ("SQLCipher", "persistencia_cifrada"),
    "androidx/security/crypto": ("Jetpack Security (EncryptedSharedPreferences)", "seguranca"),
    "io/reactivex": ("RxJava", "concorrencia"),
    "kotlinx/coroutines": ("Kotlin Coroutines", "concorrencia"),
    "androidx/compose": ("Jetpack Compose", "ui"),
    "androidx/lifecycle/ViewModel": ("ViewModel (arquitetura)", "arquitetura"),
    "org/apache/cordova": ("Apache Cordova (híbrido)", "hibrido"),
    "com/facebook/react": ("React Native (híbrido)", "hibrido"),
    "io/flutter": ("Flutter (híbrido)", "hibrido"),
    "com/unity3d/player": ("Unity (motor)", "hibrido"),
    "mono/android": ("Xamarin (híbrido)", "hibrido"),
    "io/ionic": ("Ionic (híbrido)", "hibrido"),
    "com/getcapacitor": ("Capacitor (híbrido)", "hibrido"),
}

# Padrões de segredo. (nome, regex, severidade_hint)
PADROES_SEGREDO = [
    ("Chave de API Google", r"AIza[0-9A-Za-z_\-]{35}"),
    ("Access Key ID AWS", r"\b(?:AKIA|ASIA|ABIA|ACCA|A3T[A-Z0-9])[A-Z0-9]{16}\b"),
    ("Chave privada (PEM)", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY"),
    ("Token JWT", r"eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}"),
    ("Token Slack", r"xox[baprs]-[0-9A-Za-z\-]{10,}"),
    ("Chave Stripe", r"\b(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{16,}"),
    ("Token GitHub", r"\bgh[pousr]_[A-Za-z0-9]{36}\b"),
    ("Chave SendGrid", r"SG\.[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{30,}"),
    ("Credencial Twilio", r"\bAC[0-9a-fA-F]{32}\b"),
    ("Chave Mapbox secreta", r"sk\.eyJ[A-Za-z0-9_\-]{20,}"),
    ("Conta de serviço Google (JSON)", r'"type"\s*:\s*"service_account"'),
    ("URL Firebase Realtime DB", r"https://[a-z0-9\-]+\.firebaseio\.com"),
    ("Credencial embutida em URL", r"https?://[A-Za-z0-9._%\-]+:[^@\s/]{3,}@[A-Za-z0-9.\-]+"),
    ("String de conexão JDBC", r"jdbc:[a-z]+://[^\s\"']+"),
    ("Chave privada PKCS#8 base64", r"MII[A-Za-z0-9+/=]{80,}"),
    ("Atribuição de segredo em texto claro",
     r"(?i)\b(?:password|passwd|senha|secret|api[_\-]?key|apikey|access[_\-]?token|"
     r"client[_\-]?secret|private[_\-]?key|auth[_\-]?token)\b\s*[:=]\s*[\"']?[^\s\"'{}<>]{8,}"),
]

PLACEHOLDERS = re.compile(
    r"(?i)(your[_\-]?|xxx|example|changeme|placeholder|dummy|sample|<[a-z_]+>|"
    r"\$\{|@string/|todo|insert[_\-]?here|null|none|test[_\-]?key|000000|123456|abcdef)"
)

# Indicadores de API buscados no pool de strings do DEX
INDICADORES = {
    # segurança
    "cripto_fraca": ["MD5", "SHA-1", "SHA1", "DES/", "DESede", "RC4", "AES/ECB", "/ECB/",
                     "PBEWithMD5", "MD2", "RC2", "Blowfish"],
    "cripto_getinstance": ["Ljavax/crypto/Cipher;", "getInstance"],
    "trust_permissivo": ["ALLOW_ALL_HOSTNAME_VERIFIER", "AllowAllHostnameVerifier",
                         "NullHostNameVerifier", "checkServerTrusted", "X509TrustManager",
                         "TrustAllX509TrustManager", "setDefaultHostnameVerifier"],
    "pinning": ["CertificatePinner", "pin-set", "sha256/", "PinningTrustManager",
                "network_security_config"],
    "webview": ["setJavaScriptEnabled", "addJavascriptInterface", "setAllowFileAccess",
                "setAllowFileAccessFromFileURLs", "setAllowUniversalAccessFromFileURLs",
                "onReceivedSslError", "setWebContentsDebuggingEnabled",
                "setMixedContentMode", "loadDataWithBaseURL"],
    "random_inseguro": ["Ljava/util/Random;", "java/util/Random", "setSeed"],
    "secure_random": ["Ljava/security/SecureRandom;", "SecureRandom"],
    "keystore": ["AndroidKeyStore", "KeyGenParameterSpec", "Landroid/security/keystore/"],
    "cripto_armazenamento": ["EncryptedSharedPreferences", "EncryptedFile",
                             "net/sqlcipher", "MasterKey", "MasterKeys"],
    "log": ["Landroid/util/Log;", "printStackTrace", "System.out.println",
            "Ljava/io/PrintStream;"],
    "world_mode": ["MODE_WORLD_READABLE", "MODE_WORLD_WRITEABLE"],
    "carga_dinamica": ["DexClassLoader", "PathClassLoader", "BaseDexClassLoader",
                       "InMemoryDexClassLoader", "loadLibrary", "Ljava/lang/Runtime;->exec"],
    "sql_raw": ["rawQuery", "execSQL", "SQLiteDatabase"],
    "flag_secure": ["FLAG_SECURE"],
    "root_detect": ["/system/app/Superuser.apk", "su binary", "RootBeer", "isDeviceRooted",
                    "test-keys", "PlayIntegrity", "SafetyNet", "IntegrityManager"],
    "biometria": ["BiometricPrompt", "FingerprintManager"],
    "prefs": ["SharedPreferences", "getSharedPreferences", "openFileOutput"],
    # privacidade
    "identificadores": ["getDeviceId", "getImei", "getMeid", "getSubscriberId",
                        "getSimSerialNumber", "getLine1Number", "android_id", "ANDROID_ID",
                        "getMacAddress", "AdvertisingIdClient", "getAdvertisingIdInfo",
                        "getSerial", "Landroid/os/Build;->SERIAL", "getAndroidId",
                        "getBluetoothAddress"],
    "clipboard": ["ClipboardManager", "getPrimaryClip"],
    "acessibilidade": ["AccessibilityService", "AccessibilityNodeInfo"],
    "captura_tela": ["MediaProjection", "createScreenCaptureIntent"],
    "consentimento": ["ConsentInformation", "ConsentForm", "UserMessagingPlatform",
                      "setAnalyticsCollectionEnabled", "setConsent", "optOut", "opt_out",
                      "consentimento", "consent"],
    "politica_privacidade": ["privacy", "privacidade", "politica-de-privacidade",
                             "privacy-policy", "privacy_policy", "termos", "terms"],
    "exclusao_conta": ["deleteAccount", "delete_account", "excluir_conta", "excluirConta",
                       "removeAccount", "encerrar_conta"],
    # qualidade / arquitetura
    "vestigios_dev": ["TODO", "FIXME", "HACK:", "XXX:", "localhost", "10.0.2.2",
                      "192.168.", "homolog", "staging", "sandbox", "-dev.", ".test.",
                      "debug_", "BuildConfig"],
    "depreciado": ["Landroid/preference/PreferenceActivity;", "Landroid/app/Fragment;",
                   "Landroid/os/AsyncTask;", "Lorg/apache/http/", "Landroid/net/wifi/WifiManager;->getScanResults",
                   "Landroid/telephony/TelephonyManager;->getDeviceId"],
    "arquitetura_camadas": ["/ui/", "/presentation/", "/domain/", "/data/", "/repository/",
                            "/usecase/", "/interactor/", "/viewmodel/", "/model/", "/network/",
                            "/di/", "/feature/"],
}

CHAVES_PII = [
    "cpf", "cnpj", "rg", "passaporte", "nis", "pis", "cns", "titulo_eleitor",
    "data_nascimento", "birthdate", "dateofbirth", "nome_completo", "fullname",
    "email", "e_mail", "telefone", "celular", "phone_number", "msisdn",
    "endereco", "logradouro", "cep", "zipcode", "latitude", "longitude",
    "numero_cartao", "card_number", "cardnumber", "cvv", "senha", "password",
    "salario", "renda", "score", "biometria", "digital", "face_id",
    "prontuario", "diagnostico", "cid10", "medicamento", "genero", "raca",
    "religiao", "orientacao_sexual", "filiacao_sindical",
]

ARQUIVOS_PROIBIDOS = [
    (r"(?i)\.(?:jks|keystore|bks|p12|pfx|pem|key)$", "Armazém de chaves ou chave privada"),
    (r"(?i)(^|/)\.env(\..*)?$", "Arquivo de variáveis de ambiente"),
    (r"(?i)(^|/)mapping\.txt$", "Mapa de desofuscação do R8/ProGuard"),
    (r"(?i)(^|/)\.git/", "Metadados de controle de versão"),
    (r"(?i)(^|/)(id_rsa|id_dsa|id_ecdsa|id_ed25519)$", "Chave SSH privada"),
    (r"(?i)\.(?:sql|dump|bak|backup|old|orig|swp)$", "Dump ou backup de dados"),
    (r"(?i)(^|/)(config|credentials|secrets?|application)\.(?:json|ya?ml|properties|ini|xml)$",
     "Arquivo de configuração possivelmente interno"),
    (r"(?i)(^|/)google-services\.json$", "Configuração Firebase com identificadores de projeto"),
    (r"(?i)\.(?:apk|aab|jar)$", "Artefato executável aninhado"),
    (r"(?i)(^|/)local\.properties$", "Configuração local de build"),
    (r"(?i)\.(?:log|har)$", "Log ou captura de tráfego"),
]


# --------------------------------------------------------------------------
# Utilidades
# --------------------------------------------------------------------------

def sha(path, algo="sha256"):
    h = hashlib.new(algo)
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def uleb128(data, off):
    result = 0
    shift = 0
    while True:
        b = data[off]
        off += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            break
        shift += 7
    return result, off


def dex_strings(data):
    """Extrai o pool de strings de um classes.dex (inclui descritores de tipo,
    nomes de método e de campo — o que permite detectar uso de API sem descompilar)."""
    out = []
    try:
        if data[:4] not in (b"dex\n", b"dey\n"):
            return out
        string_ids_size, string_ids_off = struct.unpack_from("<II", data, 56)
        if string_ids_size > 5_000_000:
            return out
        offsets = struct.unpack_from("<%dI" % string_ids_size, data, string_ids_off)
        for off in offsets:
            try:
                _len, doff = uleb128(data, off)
                end = data.index(b"\x00", doff)
                out.append(data[doff:end].decode("utf-8", errors="replace"))
            except Exception:
                continue
    except Exception:
        pass
    return out


def dex_metricas(data):
    """Contagens do cabeçalho DEX, sem descompilar."""
    try:
        return {
            "strings": struct.unpack_from("<I", data, 56)[0],
            "tipos": struct.unpack_from("<I", data, 64)[0],
            "campos": struct.unpack_from("<I", data, 80)[0],
            "metodos": struct.unpack_from("<I", data, 88)[0],
            "classes": struct.unpack_from("<I", data, 96)[0],
        }
    except Exception:
        return {}


def limpar(s, limite=220):
    s = re.sub(r"\s+", " ", str(s)).strip()
    return s[:limite] + ("…" if len(s) > limite else "")


# --------------------------------------------------------------------------
# Coleta
# --------------------------------------------------------------------------

class Auditoria:
    def __init__(self, apk_path, out_dir, meta):
        self.apk = apk_path
        self.out = out_dir
        self.ev = os.path.join(out_dir, "evidencias")
        os.makedirs(self.ev, exist_ok=True)
        self.meta = meta
        self.inv = {"limitacoes": [], "meta": meta}
        self.findings = []
        self.strings = []
        self.classes = set()
        self.manifest_root = None
        self.manifest_txt = ""
        self.nsc_txt = ""
        self.a = None

    # -------------------- achados --------------------
    def add(self, regra_id, evidencias, confianca="confirmado", nota=None, severidade=None):
        regra = catalogo.get(regra_id)
        if not regra:
            return
        if isinstance(evidencias, str):
            evidencias = [evidencias]
        self.findings.append({
            "id": regra_id,
            "area": regra["area"],
            "severidade": severidade or regra["severidade"],
            "titulo": regra["titulo"],
            "confianca": confianca,          # confirmado | indicio | requer_validacao
            "evidencias": [limpar(e, 400) for e in evidencias][:25],
            "total_evidencias": len(evidencias),
            "nota": nota,
        })

    def limitacao(self, txt):
        self.inv["limitacoes"].append(txt)

    # -------------------- etapas --------------------
    def coletar_arquivo(self):
        st = os.stat(self.apk)
        self.inv["artefato"] = {
            "arquivo": os.path.basename(self.apk),
            "tamanho_bytes": st.st_size,
            "tamanho_mb": round(st.st_size / 1048576, 2),
            "sha256": sha(self.apk, "sha256"),
            "sha1": sha(self.apk, "sha1"),
            "md5": sha(self.apk, "md5"),
            "data_analise": time.strftime("%Y-%m-%d %H:%M:%S"),
        }

    def coletar_zip(self):
        entradas = []
        proibidos = []
        nativas = defaultdict(list)
        libs_version = {}
        with zipfile.ZipFile(self.apk) as z:
            for i in z.infolist():
                entradas.append({"nome": i.filename, "tamanho": i.file_size,
                                 "comprimido": i.compress_size})
                for pat, desc in ARQUIVOS_PROIBIDOS:
                    if re.search(pat, i.filename):
                        # META-INF de assinatura e recursos legítimos não contam
                        if i.filename.startswith("META-INF/") and i.filename.endswith(
                                (".RSA", ".DSA", ".EC", ".SF", ".MF")):
                            continue
                        proibidos.append({"arquivo": i.filename, "motivo": desc,
                                          "tamanho": i.file_size})
                        break
                if i.filename.startswith("lib/") and i.filename.endswith(".so"):
                    abi = i.filename.split("/")[1]
                    nativas[abi].append(os.path.basename(i.filename))
                if i.filename.startswith("META-INF/") and i.filename.endswith(".version"):
                    try:
                        nome = os.path.basename(i.filename)[:-len(".version")]
                        libs_version[nome] = z.read(i).decode("utf-8", "replace").strip()
                    except Exception:
                        pass
            # tipos de conteúdo
            por_tipo = Counter()
            tamanho_tipo = Counter()
            for e in entradas:
                ext = os.path.splitext(e["nome"])[1].lower() or "(sem extensão)"
                por_tipo[ext] += 1
                tamanho_tipo[ext] += e["tamanho"]
            self.inv["conteudo"] = {
                "total_entradas": len(entradas),
                "maiores": sorted(entradas, key=lambda x: -x["tamanho"])[:20],
                "por_extensao": por_tipo.most_common(20),
                "tamanho_por_extensao_mb": [(k, round(v / 1048576, 2))
                                            for k, v in tamanho_tipo.most_common(15)],
                "bibliotecas_nativas": {k: sorted(v) for k, v in nativas.items()},
                "versoes_declaradas": dict(sorted(libs_version.items())),
            }
        self.inv["arquivos_proibidos"] = proibidos
        with open(os.path.join(self.ev, "conteudo_apk.txt"), "w") as f:
            for e in sorted(entradas, key=lambda x: x["nome"]):
                f.write(f"{e['tamanho']:>12}  {e['nome']}\n")

    def coletar_manifest(self):
        try:
            from androguard.core.apk import APK
        except ImportError:
            self.limitacao("androguard indisponível: manifesto, permissões, componentes e "
                           "certificado não foram analisados. Instale com "
                           "'pip install androguard --break-system-packages'.")
            return
        try:
            self.a = APK(self.apk)
        except Exception as e:
            self.limitacao(f"Falha ao abrir o APK com androguard: {e}. "
                           "Manifesto e certificado não analisados.")
            return

        a = self.a
        try:
            from lxml import etree
            self.manifest_root = a.get_android_manifest_xml()
            self.manifest_txt = etree.tostring(
                self.manifest_root, pretty_print=True, encoding="utf-8").decode("utf-8", "replace")
            with open(os.path.join(self.ev, "AndroidManifest.xml"), "w") as f:
                f.write(self.manifest_txt)
        except Exception as e:
            self.limitacao(f"Não foi possível serializar o AndroidManifest: {e}")

        def g(fn, default=None):
            try:
                v = fn()
                return v if v is not None else default
            except Exception:
                return default

        self.inv["identificacao"] = {
            "pacote": g(a.get_package),
            "nome_app": g(a.get_app_name),
            "versao_nome": g(a.get_androidversion_name),
            "versao_codigo": g(a.get_androidversion_code),
            "min_sdk": g(a.get_min_sdk_version),
            "target_sdk": g(a.get_target_sdk_version),
            "max_sdk": g(a.get_max_sdk_version),
        }

        perms = sorted(set(g(a.get_permissions, []) or []))
        curtas = [p.split(".")[-1] for p in perms]
        self.inv["permissoes"] = {
            "todas": perms,
            "perigosas": sorted([p for p, c in zip(perms, curtas) if c in PERM_PERIGOSAS]),
            "dados_pessoais": {p: PERM_DADOS_PESSOAIS[c]
                               for p, c in zip(perms, curtas) if c in PERM_DADOS_PESSOAIS},
            "alto_risco_privacidade": {p: PERM_ALTO_RISCO_PRIVACIDADE[c]
                                       for p, c in zip(perms, curtas)
                                       if c in PERM_ALTO_RISCO_PRIVACIDADE},
            "sensiveis_lgpd": [p for p, c in zip(perms, curtas) if c in PERM_SENSIVEIS_LGPD],
            "declaradas_pelo_app": g(a.get_declared_permissions, []) or [],
            "detalhes_declaradas": g(a.get_declared_permissions_details, {}) or {},
        }

        # flags da tag <application>
        appflags = {}
        if self.manifest_root is not None:
            for app in self.manifest_root.iter("application"):
                for k, v in app.attrib.items():
                    appflags[k.replace(NS, "android:")] = v
                break
        self.inv["application"] = appflags

        # componentes
        comps = self.analisar_componentes()
        self.inv["componentes"] = comps

        # certificado
        self.inv["assinatura"] = self.analisar_assinatura()

        # network security config
        self.nsc_txt = self.extrair_nsc()
        self.inv["network_security_config_presente"] = bool(self.nsc_txt)

        # recursos de string (podem conter segredos e URLs)
        try:
            arsc = a.get_android_resources()
            if arsc:
                xml = arsc.get_strings_resources()
                if xml:
                    txt = xml.decode("utf-8", "replace") if isinstance(xml, bytes) else str(xml)
                    with open(os.path.join(self.ev, "strings_recursos.xml"), "w") as f:
                        f.write(txt)
                    self.strings.extend(re.findall(r">([^<>]{4,300})<", txt))
        except Exception as e:
            self.limitacao(f"Recursos de string (resources.arsc) não extraídos: {e}")

    def analisar_componentes(self):
        res = {"activity": [], "activity-alias": [], "service": [],
               "receiver": [], "provider": []}
        if self.manifest_root is None:
            return res
        min_sdk = self.inv.get("identificacao", {}).get("min_sdk")
        try:
            min_sdk = int(min_sdk)
        except (TypeError, ValueError):
            min_sdk = 0
        for tipo in list(res.keys()):
            for el in self.manifest_root.iter(tipo):
                nome = el.get(NS + "name") or "(sem nome)"
                exported_attr = el.get(NS + "exported")
                permission = el.get(NS + "permission")
                filtros = [f for f in el.iter("intent-filter")]
                acoes = [ac.get(NS + "name") for f in filtros for ac in f.iter("action")]
                esquemas = sorted({d.get(NS + "scheme") for f in filtros
                                   for d in f.iter("data") if d.get(NS + "scheme")})
                autoverify = any(f.get(NS + "autoVerify") == "true" for f in filtros)
                if exported_attr is not None:
                    exported = exported_attr.lower() == "true"
                    explicito = True
                else:
                    explicito = False
                    if tipo == "provider":
                        exported = min_sdk < 17
                    else:
                        exported = bool(filtros)
                item = {
                    "nome": nome, "exported": exported, "exported_explicito": explicito,
                    "permission": permission, "acoes": [a for a in acoes if a][:8],
                    "esquemas": esquemas, "autoVerify": autoverify,
                }
                if tipo == "provider":
                    item["grantUriPermissions"] = el.get(NS + "grantUriPermissions")
                    item["authorities"] = el.get(NS + "authorities")
                    item["path_permissions"] = len([p for p in el.iter("path-permission")])
                res[tipo].append(item)
        return res

    def analisar_assinatura(self):
        a = self.a
        info = {"v1": None, "v2": None, "v3": None, "certificados": []}
        for k, fn in (("v1", "is_signed_v1"), ("v2", "is_signed_v2"), ("v3", "is_signed_v3")):
            try:
                info[k] = bool(getattr(a, fn)())
            except Exception:
                info[k] = None
        try:
            for c in a.get_certificates():
                try:
                    pub = c.public_key
                    tam = getattr(pub, "bit_size", None)
                except Exception:
                    tam = None
                info["certificados"].append({
                    "sujeito": str(getattr(c, "subject", {}).human_friendly
                                   if hasattr(getattr(c, "subject", None), "human_friendly")
                                   else getattr(c, "subject", "")),
                    "emissor": str(getattr(c, "issuer", {}).human_friendly
                                   if hasattr(getattr(c, "issuer", None), "human_friendly")
                                   else getattr(c, "issuer", "")),
                    "algoritmo_hash": str(getattr(c, "hash_algo", "")),
                    "algoritmo_assinatura": str(getattr(c, "signature_algo", "")),
                    "bits_chave": tam,
                    "valido_de": str(getattr(c, "not_valid_before", "")),
                    "valido_ate": str(getattr(c, "not_valid_after", "")),
                    "sha256": getattr(c, "sha256_fingerprint", "").replace(" ", "")
                    if isinstance(getattr(c, "sha256_fingerprint", ""), str) else "",
                })
        except Exception as e:
            self.limitacao(f"Certificados não extraídos: {e}")
        return info

    def extrair_nsc(self):
        """Localiza e decodifica o Network Security Config (AXML) dentro de res/xml."""
        try:
            from androguard.core.axml import AXMLPrinter
        except ImportError:
            return ""
        achados = []
        try:
            with zipfile.ZipFile(self.apk) as z:
                for nome in z.namelist():
                    if not (nome.startswith("res/") and nome.endswith(".xml")):
                        continue
                    if "network" not in nome and "security" not in nome and "xml/" not in nome:
                        continue
                    try:
                        data = z.read(nome)
                        if not data.startswith(b"\x03\x00"):
                            continue
                        txt = AXMLPrinter(data).get_xml().decode("utf-8", "replace")
                    except Exception:
                        continue
                    if "network-security-config" in txt:
                        achados.append((nome, txt))
        except Exception as e:
            self.limitacao(f"Network Security Config não inspecionado: {e}")
        if not achados:
            return ""
        with open(os.path.join(self.ev, "network_security_config.xml"), "w") as f:
            for nome, txt in achados:
                f.write(f"<!-- {nome} -->\n{txt}\n\n")
        return "\n".join(t for _, t in achados)

    def coletar_dex(self):
        total = dict(strings=0, tipos=0, campos=0, metodos=0, classes=0)
        n_dex = 0
        with zipfile.ZipFile(self.apk) as z:
            for nome in z.namelist():
                if not re.fullmatch(r"classes\d*\.dex", nome):
                    continue
                n_dex += 1
                data = z.read(nome)
                m = dex_metricas(data)
                for k in total:
                    total[k] += m.get(k, 0)
                self.strings.extend(dex_strings(data))
        self.inv["dex"] = {"arquivos": n_dex, **total}
        if n_dex == 0:
            self.limitacao("Nenhum classes.dex encontrado — o artefato pode ser um bundle, "
                           "estar corrompido ou usar empacotamento nativo/protetor de código.")
        # classes (descritores de tipo)
        self.classes = {s[1:-1] for s in self.strings
                        if len(s) > 3 and s.startswith("L") and s.endswith(";") and "/" in s}
        with open(os.path.join(self.ev, "classes.txt"), "w") as f:
            for c in sorted(self.classes):
                f.write(c + "\n")

    # -------------------- análises derivadas --------------------
    def tem(self, *termos):
        """Retorna as strings que contêm qualquer um dos termos."""
        if not hasattr(self, "_sset"):
            self._sset = self.strings
        res = []
        for t in termos:
            for s in self._sset:
                if t in s:
                    res.append(s)
                    if len(res) > 200:
                        return res
        return res

    def indicador(self, chave):
        return self.tem(*INDICADORES[chave])

    def analisar_sdks(self):
        encontrados = {}
        for prefixo, (nome, cat) in SDKS.items():
            n = sum(1 for c in self.classes if c.startswith(prefixo))
            if n:
                encontrados[nome] = {"categoria": cat, "classes": n, "pacote": prefixo}
        self.inv["sdks_terceiros"] = dict(sorted(encontrados.items()))

        frames = {}
        for prefixo, (nome, cat) in FRAMEWORKS.items():
            n = sum(1 for c in self.classes if c.startswith(prefixo))
            if n:
                frames[nome] = {"categoria": cat, "classes": n, "pacote": prefixo}
        self.inv["frameworks"] = dict(sorted(frames.items()))

    def analisar_pacote_proprio(self):
        pkg = (self.inv.get("identificacao", {}) or {}).get("pacote") or ""
        raiz = pkg.replace(".", "/")
        proprias = [c for c in self.classes if raiz and c.startswith(raiz)]
        # se o pacote não bater (ex.: applicationId diferente), usa o prefixo mais comum
        if len(proprias) < 5 and self.classes:
            top = Counter("/".join(c.split("/")[:3]) for c in self.classes).most_common(1)
            if top:
                raiz = top[0][0]
                proprias = [c for c in self.classes if c.startswith(raiz)]
        curtas = [c for c in proprias if len(c.split("/")[-1].split("$")[0]) <= 2]
        camadas = Counter()
        for c in proprias:
            for camada in ("ui", "presentation", "view", "activity", "fragment", "domain",
                           "usecase", "interactor", "data", "repository", "network", "api",
                           "db", "database", "model", "entity", "di", "viewmodel", "util",
                           "service", "feature", "core"):
                if f"/{camada}/" in c.lower() or c.lower().endswith("/" + camada):
                    camadas[camada] += 1
        self.inv["codigo_proprio"] = {
            "raiz": raiz,
            "classes": len(proprias),
            "classes_nome_curto": len(curtas),
            "razao_ofuscacao": round(len(curtas) / len(proprias), 3) if proprias else 0.0,
            "camadas_detectadas": dict(camadas.most_common()),
            "profundidade_media_pacote": round(
                sum(c.count("/") for c in proprias) / len(proprias), 2) if proprias else 0,
            "componentes_ui": sum(1 for c in proprias
                                  if re.search(r"(?i)(activity|fragment)$", c.split("/")[-1])),
        }

    def analisar_rede(self):
        urls = set()
        for s in self.strings:
            for m in re.finditer(r"https?://[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]{4,}", s):
                urls.add(m.group(0))
        http = sorted({u for u in urls if u.lower().startswith("http://")
                       and not re.match(r"(?i)http://(localhost|127\.0\.0\.1|schemas\.|www\.w3\.org|"
                                        r"xmlpull\.org|java\.sun\.com|apache\.org|ns\.adobe)", u)})
        hosts = Counter()
        for u in urls:
            m = re.match(r"https?://([^/:?#]+)", u)
            if m:
                hosts[m.group(1).lower()] += 1
        br = sorted([h for h in hosts if h.endswith(".br")])
        self.inv["rede"] = {
            "total_urls": len(urls),
            "hosts": hosts.most_common(80),
            "urls_http": http[:80],
            "hosts_br": br,
        }
        with open(os.path.join(self.ev, "urls.txt"), "w") as f:
            for u in sorted(urls):
                f.write(u + "\n")

    def analisar_segredos(self):
        achados = []
        vistos = set()
        for s in self.strings:
            if len(s) < 8 or len(s) > 4000:
                continue
            for nome, pat in PADROES_SEGREDO:
                for m in re.finditer(pat, s):
                    trecho = m.group(0)
                    if PLACEHOLDERS.search(trecho) and nome.startswith("Atribuição"):
                        continue
                    chave = (nome, trecho[:60])
                    if chave in vistos:
                        continue
                    vistos.add(chave)
                    achados.append({"tipo": nome,
                                    "trecho": trecho[:120],
                                    "contexto": limpar(s, 200)})
                    break
        self.inv["segredos"] = achados
        with open(os.path.join(self.ev, "segredos.txt"), "w") as f:
            for a in achados:
                f.write(f"[{a['tipo']}] {a['trecho']}\n    contexto: {a['contexto']}\n")
        return achados

    def analisar_pii(self):
        chaves = Counter()
        for s in self.strings:
            sl = s.lower()
            if len(sl) > 60:
                continue
            for k in CHAVES_PII:
                if sl == k or sl.replace("-", "_") == k or (k in sl and len(sl) <= 30):
                    chaves[k] += 1
        self.inv["indicios_pii"] = chaves.most_common()
        return chaves


# --------------------------------------------------------------------------
# Regras
# --------------------------------------------------------------------------

def avaliar(au: Auditoria):
    inv = au.inv
    ident = inv.get("identificacao", {}) or {}
    app = inv.get("application", {}) or {}
    comps = inv.get("componentes", {}) or {}
    perms = inv.get("permissoes", {}) or {}
    dexinfo = inv.get("dex", {}) or {}
    proprio = inv.get("codigo_proprio", {}) or {}

    def i(v, d=0):
        try:
            return int(v)
        except (TypeError, ValueError):
            return d

    min_sdk, target_sdk = i(ident.get("min_sdk")), i(ident.get("target_sdk"))

    # ---------- SEC-001 debuggable ----------
    if app.get("android:debuggable", "").lower() == "true":
        au.add("SEC-001", ["AndroidManifest.xml: <application android:debuggable=\"true\">"])

    # ---------- SEC-002 backup ----------
    backup = app.get("android:allowBackup")
    regras_backup = app.get("android:fullBackupContent") or app.get("android:dataExtractionRules")
    if backup is None or backup.lower() == "true":
        ev = [f"AndroidManifest.xml: android:allowBackup={backup if backup else '(não declarado — padrão true)'}"]
        if not regras_backup:
            ev.append("Não há android:fullBackupContent nem android:dataExtractionRules declarados.")
        au.add("SEC-002", ev,
               confianca="confirmado" if not regras_backup else "indicio",
               nota=None if not regras_backup else
               "Há regras de backup declaradas; validar se excluem tokens e dados pessoais.")

    # ---------- SEC-003 / SEC-004 cleartext e NSC ----------
    cleartext = app.get("android:usesCleartextTraffic")
    nsc = au.nsc_txt
    ev3 = []
    if cleartext and cleartext.lower() == "true":
        ev3.append("AndroidManifest.xml: android:usesCleartextTraffic=\"true\"")
    if nsc and re.search(r'cleartextTrafficPermitted\s*=\s*"true"', nsc):
        ev3.append("network_security_config.xml: cleartextTrafficPermitted=\"true\"")
    if not nsc and not app.get("android:networkSecurityConfig") and min_sdk and min_sdk < 28:
        ev3.append(f"Sem Network Security Config e minSdk={min_sdk} (< 28): "
                   "o padrão da plataforma permite tráfego em texto claro.")
    urls_http = inv.get("rede", {}).get("urls_http", [])
    if urls_http:
        ev3.append(f"{len(urls_http)} URL(s) http:// encontradas no artefato, por exemplo: "
                   + "; ".join(urls_http[:5]))
    if ev3:
        au.add("SEC-003", ev3,
               confianca="confirmado" if len(ev3) > 1 or urls_http else "indicio")

    if nsc:
        ev4 = []
        if re.search(r'<certificates[^>]*src\s*=\s*"user"', nsc):
            ev4.append("network_security_config.xml: <certificates src=\"user\"/> — "
                       "o app confia em CAs instaladas pelo usuário.")
        if "<debug-overrides" in nsc:
            ev4.append("network_security_config.xml: bloco <debug-overrides> presente no artefato analisado.")
        if ev4:
            au.add("SEC-004", ev4)

    # ---------- SEC-005 / SEC-006 componentes ----------
    expostos = []
    for tipo in ("activity", "activity-alias", "service", "receiver"):
        for c in comps.get(tipo, []):
            if c["exported"] and not c.get("permission"):
                expostos.append(f"{tipo}: {c['nome']}"
                                + ("" if c["exported_explicito"] else " (exported implícito por intent-filter)")
                                + (f" — ações: {', '.join(c['acoes'][:3])}" if c["acoes"] else ""))
    if expostos:
        au.add("SEC-005", expostos, nota=f"{len(expostos)} componente(s) exposto(s) sem permissão declarada.")

    prov = []
    for c in comps.get("provider", []):
        if c["exported"] and not c.get("permission"):
            prov.append(f"provider: {c['nome']} (authorities={c.get('authorities')})")
        if str(c.get("grantUriPermissions", "")).lower() == "true" and not c.get("path_permissions"):
            prov.append(f"provider: {c['nome']} com grantUriPermissions=\"true\" sem <path-permission>")
    if prov:
        au.add("SEC-006", prov)

    # ---------- SEC-007 / SEC-008 SDK ----------
    if min_sdk and min_sdk < 26:
        au.add("SEC-007", [f"minSdkVersion={min_sdk} (recomendado ≥ 26)"])
    if target_sdk and target_sdk < 34:
        au.add("SEC-008", [f"targetSdkVersion={target_sdk} — abaixo do nível atualmente exigido "
                           "pela Google Play para novas publicações e atualizações."])

    # ---------- SEC-009 / SEC-010 assinatura ----------
    asg = inv.get("assinatura", {}) or {}
    if asg.get("v2") is False and asg.get("v3") is False:
        au.add("SEC-009", ["Artefato assinado apenas com o esquema v1 (JAR). "
                           "Esquemas v2/v3 ausentes."])
    elif asg.get("v2") is None and asg.get("v3") is None and asg.get("v1") is None:
        au.add("SEC-009", ["Não foi possível verificar os esquemas de assinatura do artefato."],
               confianca="requer_validacao")
    for c in asg.get("certificados", []):
        ev = []
        h = (c.get("algoritmo_hash") or "").lower()
        if h in ("sha1", "md5", "md2"):
            ev.append(f"Certificado com algoritmo de hash {h.upper()}")
        bits = c.get("bits_chave")
        if isinstance(bits, int) and bits and bits < 2048:
            ev.append(f"Chave de {bits} bits (mínimo recomendado: 2048 para RSA)")
        subj = (c.get("sujeito") or "") + (c.get("emissor") or "")
        if re.search(r"(?i)android\s*debug|CN=Android Debug", subj):
            ev.append(f"Certificado de depuração: {limpar(c.get('sujeito'))}")
        if ev:
            au.add("SEC-010", ev)

    # ---------- SEC-011 segredos ----------
    seg = inv.get("segredos", [])
    if seg:
        graves = [s for s in seg if not s["tipo"].startswith("Atribuição")]
        ev = [f"{s['tipo']}: {s['trecho']}" for s in (graves or seg)]
        au.add("SEC-011", ev,
               confianca="confirmado" if graves else "indicio",
               nota=(f"{len(seg)} ocorrência(s) no total. Lista completa em "
                     "evidencias/segredos.txt. Toda credencial identificada deve ser "
                     "considerada comprometida e rotacionada."))

    # ---------- SEC-012 cripto fraca ----------
    fracas = sorted(set(au.indicador("cripto_fraca")))
    fracas = [f for f in fracas if len(f) < 60]
    if fracas:
        au.add("SEC-012", [f"Referência a primitiva fraca no pool de strings do DEX: \"{f}\""
                           for f in fracas[:15]],
               confianca="indicio",
               nota="Confirmar em qual chamada de Cipher/MessageDigest cada primitiva é usada "
                    "e se protege dado sensível.")

    # ---------- SEC-013 TLS permissivo ----------
    tls = sorted(set(au.tem("ALLOW_ALL_HOSTNAME_VERIFIER", "AllowAllHostnameVerifier",
                            "NullHostNameVerifier", "TrustAllX509TrustManager",
                            "NoopHostnameVerifier")))
    tm = sorted(set(au.tem("checkServerTrusted", "X509TrustManager")))
    if tls:
        au.add("SEC-013", [f"Referência encontrada: \"{t}\"" for t in tls[:10]])
    elif tm:
        au.add("SEC-013", [f"Implementação de TrustManager encontrada: \"{t}\"" for t in tm[:10]],
               confianca="indicio",
               nota="A presença de TrustManager próprio não é por si um defeito. "
                    "Verificar no código decompilado se checkServerTrusted valida de fato a cadeia.")

    # ---------- SEC-014 pinning ----------
    if not au.indicador("pinning"):
        au.add("SEC-014", ["Nenhuma referência a CertificatePinner, <pin-set> ou pinos SHA-256 "
                           "foi encontrada no artefato."], confianca="indicio")

    # ---------- SEC-015 WebView ----------
    web = sorted(set(au.indicador("webview")))
    if web:
        criticos = [w for w in web if w in ("addJavascriptInterface",
                                            "setAllowUniversalAccessFromFileURLs",
                                            "setAllowFileAccessFromFileURLs",
                                            "onReceivedSslError",
                                            "setWebContentsDebuggingEnabled")]
        au.add("SEC-015", [f"API de WebView referenciada: {w}" for w in web[:15]],
               confianca="confirmado" if criticos else "indicio",
               nota="Verificar no código decompilado quais WebViews carregam conteúdo remoto "
                    "e qual a configuração efetiva de cada uma.")

    # ---------- SEC-016 aleatoriedade ----------
    if au.indicador("random_inseguro") and not au.indicador("secure_random"):
        au.add("SEC-016", ["java.util.Random referenciado e nenhuma referência a "
                           "java.security.SecureRandom no artefato."])
    elif au.indicador("random_inseguro"):
        au.add("SEC-016", ["java.util.Random referenciado (SecureRandom também está presente)."],
               confianca="indicio",
               nota="Confirmar que java.util.Random não é usado para tokens, IVs, salts ou identificadores de sessão.")

    # ---------- SEC-017 resiliência ----------
    if not au.indicador("root_detect"):
        au.add("SEC-017", ["Nenhuma referência a verificação de root, emulador, atestação "
                           "(Play Integrity/SafetyNet) ou verificação de assinatura em runtime."],
               confianca="indicio")

    # ---------- SEC-018 / QUA-001 ofuscação ----------
    razao = proprio.get("razao_ofuscacao", 0)
    nclasses = proprio.get("classes", 0)
    if nclasses >= 20 and razao < 0.30:
        ev = [f"Código próprio ({proprio.get('raiz')}): {nclasses} classes, "
              f"{proprio.get('classes_nome_curto')} com nome curto "
              f"(razão de ofuscação {razao:.0%} — artefatos minificados costumam ficar acima de 60%)."]
        au.add("SEC-018", ev, confianca="indicio")
        au.add("QUA-001", ev + [
            f"Tamanho do artefato: {inv['artefato']['tamanho_mb']} MB; "
            f"{dexinfo.get('metodos', 0)} métodos em {dexinfo.get('arquivos', 0)} arquivo(s) DEX."],
            confianca="indicio")

    # ---------- SEC-019 nativas ----------
    nativas = inv.get("conteudo", {}).get("bibliotecas_nativas", {})
    if nativas:
        ev = [f"ABI {abi}: {len(libs)} biblioteca(s) — {', '.join(sorted(libs)[:8])}"
              for abi, libs in sorted(nativas.items())]
        au.add("SEC-019", ev, confianca="requer_validacao",
               nota="Executar checksec/readelf sobre cada .so para verificar PIE, RELRO, "
                    "stack canary e FORTIFY_SOURCE; solicitar ao fornecedor a versão de cada dependência nativa.")

    # ---------- SEC-020 permissões ----------
    perig = perms.get("perigosas", [])
    if len(perig) >= 4:
        au.add("SEC-020", [f"{len(perig)} permissões perigosas declaradas: " + ", ".join(perig)],
               confianca="indicio",
               nota="Solicitar ao fornecedor a matriz permissão × funcionalidade × base legal.")
    elif perig:
        au.add("SEC-020", ["Permissões perigosas declaradas: " + ", ".join(perig)],
               confianca="requer_validacao", severidade="baixa",
               nota="Volume compatível com um app comum; ainda assim, exigir justificativa documentada de cada uma.")

    # ---------- SEC-021 deep links / PendingIntent ----------
    ev21 = []
    for tipo in ("activity", "activity-alias"):
        for c in comps.get(tipo, []):
            if c["esquemas"] and not c["autoVerify"]:
                custom = [e for e in c["esquemas"] if e not in ("http", "https")]
                ev21.append(f"{c['nome']}: esquemas {', '.join(c['esquemas'])}"
                            + (" (esquema customizado, sem android:autoVerify)" if custom else
                               " (sem android:autoVerify)"))
    if au.tem("FLAG_MUTABLE") and not au.tem("FLAG_IMMUTABLE"):
        ev21.append("PendingIntent com FLAG_MUTABLE e sem referência a FLAG_IMMUTABLE.")
    if ev21:
        au.add("SEC-021", ev21, confianca="indicio")

    # ---------- SEC-022 logs ----------
    logs = au.indicador("log")
    if logs:
        pst = len([s for s in au.strings if s == "printStackTrace"])
        au.add("SEC-022", [
            "Referências a android.util.Log presentes no artefato de release.",
            f"printStackTrace referenciado ({pst} ocorrência(s) no pool de strings)." if pst else
            "printStackTrace não encontrado.",
        ], confianca="indicio",
            nota="A minificação com -assumenosideeffects remove as chamadas de log; a presença "
                 "das strings indica que isso não foi aplicado.")

    # ---------- SEC-023 arquivos proibidos ----------
    proib = inv.get("arquivos_proibidos", [])
    if proib:
        au.add("SEC-023", [f"{p['arquivo']} — {p['motivo']} ({p['tamanho']} bytes)"
                           for p in proib])

    # ---------- SEC-024 SQL ----------
    if au.tem("rawQuery") or au.tem("execSQL"):
        au.add("SEC-024", ["Uso de rawQuery/execSQL identificado no artefato."],
               confianca="requer_validacao",
               nota="Verificar no código decompilado se há concatenação de strings na montagem "
                    "das consultas e se algum parâmetro vem de fonte externa.")

    # ---------- SEC-025 world mode ----------
    if au.indicador("world_mode"):
        au.add("SEC-025", ["Referência a MODE_WORLD_READABLE/MODE_WORLD_WRITEABLE encontrada."])

    # ---------- SEC-026 carga dinâmica ----------
    cd = sorted(set(au.tem("DexClassLoader", "InMemoryDexClassLoader", "BaseDexClassLoader")))
    if cd:
        au.add("SEC-026", [f"Referência a carregador de classes dinâmico: {c}" for c in cd[:10]],
               confianca="indicio",
               nota="Verificar a origem do código carregado e se há validação de assinatura/hash.")

    # ---------- SEC-027 FLAG_SECURE ----------
    if not au.indicador("flag_secure"):
        au.add("SEC-027", ["Nenhuma referência a FLAG_SECURE encontrada no artefato."],
               confianca="indicio",
               nota="Aplicável se o app exibe dados sensíveis (autenticação, financeiro, saúde, documentos).")

    # ---------- SEC-028 / SEC-030 armazenamento e chaves ----------
    tem_prefs = bool(au.indicador("prefs"))
    tem_cripto_store = bool(au.indicador("cripto_armazenamento"))
    tem_keystore = bool(au.indicador("keystore"))
    if tem_prefs and not tem_cripto_store:
        au.add("SEC-028", ["SharedPreferences/openFileOutput em uso e nenhuma referência a "
                           "EncryptedSharedPreferences, EncryptedFile ou SQLCipher."],
               confianca="indicio",
               nota="Confirmar quais dados são persistidos localmente antes de classificar a criticidade.")
    if not tem_keystore:
        au.add("SEC-030", ["Nenhuma referência ao provider \"AndroidKeyStore\" ou a "
                           "KeyGenParameterSpec foi encontrada."],
               confianca="indicio",
               nota="Se o app faz criptografia local, as chaves provavelmente estão fora do Keystore.")

    # ---------- SEC-029 permissões customizadas ----------
    for nome, det in (perms.get("detalhes_declaradas") or {}).items():
        nivel = ""
        if isinstance(det, dict):
            nivel = str(det.get("protectionLevel") or det.get("permissionLevel") or "")
        elif isinstance(det, (list, tuple)) and det:
            nivel = str(det[0])
        if nivel and "signature" not in nivel.lower():
            au.add("SEC-029", [f"Permissão customizada {nome} com protectionLevel={nivel}"],
                   confianca="indicio")

    # ================= PRIVACIDADE =================
    dp = perms.get("dados_pessoais", {})
    if dp:
        au.add("PRIV-001", [f"{p} — {desc}" for p, desc in sorted(dp.items())],
               confianca="requer_validacao",
               nota="Solicitar ao fornecedor a matriz: permissão × finalidade × base legal × "
                    "dado pessoal acessado × prazo de retenção.")

    idents = sorted(set(au.indicador("identificadores")))
    if idents:
        au.add("PRIV-002", [f"API de identificador referenciada: {x}" for x in idents[:15]],
               confianca="indicio")

    sdks = inv.get("sdks_terceiros", {})
    rastreadores = {k: v for k, v in sdks.items()
                    if v["categoria"] in ("analytics", "publicidade", "atribuicao",
                                          "gravacao_sessao", "engajamento")}
    if rastreadores:
        au.add("PRIV-003", [f"{nome} ({v['categoria']}, {v['classes']} classes — pacote {v['pacote']})"
                            for nome, v in sorted(rastreadores.items())],
               nota="Para cada SDK: exigir contrato de operador, finalidade, dados coletados, "
                    "país de processamento e evidência de que a inicialização respeita o consentimento.")
        gravacao = [k for k, v in rastreadores.items() if v["categoria"] == "gravacao_sessao"]
        if gravacao:
            au.add("PRIV-014", [f"SDK de gravação de sessão identificado: {g}" for g in gravacao],
                   severidade="alta",
                   nota="Gravação de sessão captura interação e, se mal configurada, conteúdo de "
                        "campos com dados pessoais. Exigir prova de mascaramento e base legal.")

    hosts = [h for h, _ in inv.get("rede", {}).get("hosts", [])]
    estrangeiros = [h for h in hosts if not h.endswith(".br") and "." in h][:40]
    if rastreadores or estrangeiros:
        au.add("PRIV-004", ["Hosts contatados que indicam processamento fora do Brasil: "
                            + ", ".join(estrangeiros[:20])] if estrangeiros else
               ["SDKs de terceiros com processamento tipicamente no exterior: "
                + ", ".join(sorted(rastreadores))],
               confianca="requer_validacao",
               nota="Confirmar com o fornecedor o país de processamento de cada destino e a "
                    "hipótese do Art. 33 da LGPD adotada.")

    if not au.indicador("politica_privacidade"):
        au.add("PRIV-005", ["Nenhuma referência a política de privacidade / termos de uso "
                            "encontrada nas strings do artefato."], confianca="indicio")
    else:
        au.add("PRIV-005", ["Há referência textual a política de privacidade, mas não foi "
                            "possível confirmar acessibilidade, conteúdo e atualidade a partir do artefato."],
               confianca="requer_validacao", severidade="media",
               nota="Validar em execução: link acessível sem login, em português, com finalidade, "
                    "bases legais, compartilhamentos, retenção, direitos e contato do Encarregado.")

    if rastreadores and not au.indicador("consentimento"):
        au.add("PRIV-006", ["SDKs de analytics/publicidade presentes e nenhuma referência a "
                            "mecanismo de consentimento (ConsentInformation, UserMessagingPlatform, "
                            "setAnalyticsCollectionEnabled, opt-out)."], confianca="indicio")
    elif rastreadores:
        au.add("PRIV-006", ["Há referência a mecanismo de consentimento; é necessário validar "
                            "granularidade, ausência de pré-marcação, registro de evidência e revogação."],
               confianca="requer_validacao", severidade="media")

    pii = inv.get("indicios_pii", [])
    if pii and au.indicador("log"):
        au.add("PRIV-007", ["Chaves com semântica de dado pessoal presentes no artefato: "
                            + ", ".join(f"{k} ({n})" for k, n in pii[:20]),
                            "Chamadas de log presentes no mesmo artefato."],
               confianca="indicio",
               nota="Verificar no código decompilado se algum log recebe essas variáveis.")

    if pii and not tem_cripto_store:
        au.add("PRIV-008", ["Indícios de manipulação de dados pessoais: "
                            + ", ".join(f"{k}" for k, _ in pii[:20]),
                            "Nenhuma referência a armazenamento local criptografado."],
               confianca="indicio")

    if not au.indicador("exclusao_conta"):
        au.add("PRIV-009", ["Nenhuma referência a fluxo de exclusão de conta/dados encontrada "
                            "no artefato."], confianca="indicio",
               nota="Validar em execução se existe caminho no app e caminho web de exclusão, "
                    "conforme exigido pelas lojas e pelo Art. 18 da LGPD.")

    au.add("PRIV-010", ["Não foi possível evidenciar, a partir do artefato, rotinas de expiração "
                        "ou expurgo de cache e banco local."], confianca="requer_validacao",
           nota="Solicitar ao fornecedor a política de retenção por categoria de dado e a "
                "evidência técnica do expurgo.")

    au.add("PRIV-011", ["A declaração de Segurança de Dados da loja precisa ser conciliada com o "
                        f"inventário técnico observado: {len(perms.get('todas', []))} permissões, "
                        f"{len(sdks)} SDKs de terceiros, {len(set(hosts))} hosts distintos."],
           confianca="requer_validacao")

    sens = perms.get("sensiveis_lgpd", [])
    pii_sens = [k for k, _ in pii if k in ("biometria", "digital", "face_id", "prontuario",
                                           "diagnostico", "cid10", "medicamento", "raca",
                                           "religiao", "orientacao_sexual", "filiacao_sindical")]
    if sens or pii_sens or au.indicador("biometria"):
        ev = []
        if sens:
            ev.append("Permissões relacionadas a dados de saúde/sensores: " + ", ".join(sens))
        if pii_sens:
            ev.append("Chaves com semântica de dado sensível: " + ", ".join(pii_sens))
        if au.indicador("biometria"):
            ev.append("Uso de API biométrica identificado.")
        au.add("PRIV-012", ev, confianca="indicio",
               nota="Se confirmado o tratamento de dado sensível, exigir base legal do Art. 11, "
                    "consentimento específico e destacado quando aplicável, e RIPD.")

    ar = perms.get("alto_risco_privacidade", {})
    if ar:
        for p, desc in sorted(ar.items()):
            if p.endswith("QUERY_ALL_PACKAGES"):
                au.add("PRIV-013", [f"{p} — {desc}"])
            else:
                au.add("PRIV-014", [f"{p} — {desc}"])
    if au.indicador("clipboard") or au.indicador("acessibilidade") or au.indicador("captura_tela"):
        ev = []
        if au.indicador("clipboard"):
            ev.append("Uso de ClipboardManager identificado.")
        if au.indicador("acessibilidade"):
            ev.append("Referência a AccessibilityService/AccessibilityNodeInfo identificada.")
        if au.indicador("captura_tela"):
            ev.append("Referência a MediaProjection (captura de tela) identificada.")
        au.add("PRIV-014", ev, confianca="indicio")

    # ================= QUALIDADE =================
    versoes = inv.get("conteudo", {}).get("versoes_declaradas", {})
    frameworks = inv.get("frameworks", {})
    if versoes or frameworks:
        ev = []
        if versoes:
            ev.append(f"{len(versoes)} componentes com versão declarada em META-INF/*.version — "
                      "amostra: " + "; ".join(f"{k}={v}" for k, v in list(versoes.items())[:12]))
        if frameworks:
            ev.append("Bibliotecas de terceiros identificadas por pacote: "
                      + ", ".join(sorted(frameworks)[:20]))
        obsoletas = [n for n in frameworks if "descontinuada" in n or "removida" in n]
        if obsoletas:
            ev.append("Bibliotecas descontinuadas/removidas da plataforma em uso: " + ", ".join(obsoletas))
        au.add("QUA-003", ev,
               confianca="confirmado" if obsoletas else "requer_validacao",
               nota="Exigir SBOM (CycloneDX) do build e relatório de análise de composição (OSV/"
                    "Dependency-Check) com as versões exatas de cada dependência.")

    # QUA-004 bibliotecas concorrentes
    por_cat = defaultdict(list)
    for nome, v in frameworks.items():
        por_cat[v["categoria"]].append(nome)
    dup = {c: n for c, n in por_cat.items() if len(n) > 1 and c in
           ("rede", "imagem", "serializacao", "persistencia", "injecao_dependencia", "hibrido")}
    if dup:
        au.add("QUA-004", [f"{cat}: {', '.join(sorted(nomes))}" for cat, nomes in sorted(dup.items())])
        au.add("ARQ-004", [f"{cat}: {', '.join(sorted(nomes))}" for cat, nomes in sorted(dup.items())],
               confianca="indicio")

    # QUA-002 / ARQ-010 tamanho
    mb = inv["artefato"]["tamanho_mb"]
    grandes = [e for e in inv.get("conteudo", {}).get("maiores", []) if e["tamanho"] > 2_000_000]
    if mb > 60 or grandes:
        ev = [f"Tamanho do artefato: {mb} MB."]
        if grandes:
            ev += [f"{e['nome']} — {round(e['tamanho']/1048576,2)} MB" for e in grandes[:10]]
        abis = list(inv.get("conteudo", {}).get("bibliotecas_nativas", {}))
        if len(abis) > 2:
            ev.append(f"{len(abis)} ABIs empacotadas no mesmo artefato: {', '.join(abis)}")
        au.add("QUA-002", ev, confianca="indicio")
        if mb > 100:
            au.add("ARQ-010", [f"Tamanho do artefato: {mb} MB."], confianca="indicio")

    # QUA-005 complexidade
    met = dexinfo.get("metodos", 0)
    if met > 60000:
        au.add("QUA-005", [f"{met} referências de método e {dexinfo.get('classes',0)} classes "
                           f"em {dexinfo.get('arquivos',0)} arquivo(s) DEX."], confianca="indicio")

    # QUA-006 / ARQ-002 componentes de UI
    ui = proprio.get("componentes_ui", 0)
    if nclasses and ui and (ui / max(nclasses, 1)) > 0.30:
        au.add("ARQ-002", [f"{ui} de {nclasses} classes do código próprio são Activity/Fragment "
                           f"({ui/nclasses:.0%}) — proporção alta sugere lógica concentrada na camada de interface."],
               confianca="indicio",
               nota="Confirmar lendo as maiores Activities/Fragments no código decompilado.")
    if nclasses >= 20:
        au.add("QUA-006", [f"Analisar as maiores classes do pacote {proprio.get('raiz')} "
                           f"({nclasses} classes próprias identificadas)."],
               confianca="requer_validacao",
               nota="Requer contagem de métodos por classe no código decompilado (jadx) ou "
                    "acesso ao repositório. Solicitar relatório de análise estática (Detekt/SonarQube).")

    # QUA-007
    if au.tem("printStackTrace"):
        au.add("QUA-007", ["printStackTrace referenciado no artefato de release."],
               confianca="indicio",
               nota="Solicitar relatório de análise estática apontando catch vazios e captura "
                    "ampla de Exception/Throwable.")

    # QUA-008 vestígios
    vest = sorted(set(s for s in au.indicador("vestigios_dev") if len(s) < 120))
    filtrados = [v for v in vest if re.search(r"(?i)(todo|fixme|hack:|xxx:|localhost|10\.0\.2\.2|"
                                              r"192\.168\.|homolog|staging|sandbox|-dev\.|\.test\.)", v)]
    if filtrados:
        au.add("QUA-008", [f"String encontrada: \"{v}\"" for v in filtrados[:20]],
               confianca="indicio")

    au.add("QUA-009", ["Cobertura de testes e maturidade do pipeline não são observáveis a partir "
                       "do artefato compilado."], confianca="requer_validacao")

    vn, vc = ident.get("versao_nome"), ident.get("versao_codigo")
    if not vn or not vc or re.search(r"(?i)(snapshot|dev|debug|test|0\.0\.0|1\.0\.0-)", str(vn)):
        au.add("QUA-010", [f"versionName={vn!r}, versionCode={vc!r}"], confianca="indicio")

    # QUA-012 APIs depreciadas
    dep = sorted(set(au.indicador("depreciado")))
    if dep:
        au.add("QUA-012", [f"API depreciada referenciada: {d}" for d in dep[:15]],
               confianca="indicio")

    # QUA-014 build de debug
    if app.get("android:debuggable", "").lower() == "true" or \
       any(re.search(r"(?i)mapping\.txt", p["arquivo"]) for p in proib) or \
       au.tem("androidx/test/", "org/junit/", "org/mockito/"):
        ev = []
        if app.get("android:debuggable", "").lower() == "true":
            ev.append("android:debuggable=\"true\" no manifesto.")
        if au.tem("org/junit/", "org/mockito/"):
            ev.append("Classes de framework de teste (JUnit/Mockito) presentes no artefato de produção.")
        if any(re.search(r"(?i)mapping\.txt", p["arquivo"]) for p in proib):
            ev.append("mapping.txt empacotado no artefato.")
        if ev:
            au.add("QUA-014", ev)

    # ================= ARQUITETURA =================
    camadas = proprio.get("camadas_detectadas", {})
    essenciais = {"domain", "usecase", "interactor", "repository", "data"}
    if nclasses >= 30 and not (set(camadas) & essenciais):
        au.add("ARQ-001", [f"Pacotes do código próprio ({proprio.get('raiz')}) não apresentam "
                           "camadas de domínio/dados. Segmentos detectados: "
                           + (", ".join(f"{k} ({v})" for k, v in camadas.items()) or "nenhum")],
               confianca="indicio",
               nota="Se o código estiver ofuscado, a estrutura de pacotes não é conclusiva — "
                    "nesse caso solicitar o diagrama de arquitetura ao fornecedor.")

    di = [n for n, v in frameworks.items() if v["categoria"] == "injecao_dependencia"]
    if nclasses >= 30 and not di:
        au.add("ARQ-003", ["Nenhum framework de injeção de dependência identificado "
                           "(Dagger/Hilt/Koin/javax.inject)."], confianca="indicio")

    if nclasses >= 30 and "viewmodel" not in camadas and \
            "ViewModel (arquitetura)" not in frameworks:
        au.add("ARQ-005", ["Não foram identificados ViewModels nem uma camada de repositório; "
                           "há indícios de acesso a rede/persistência diretamente na camada de interface."],
               confianca="indicio",
               nota="Confirmar no código decompilado se há chamadas de rede/banco dentro de "
                    "Activity/Fragment e se ocorrem na thread principal.")

    persist = [n for n, v in frameworks.items() if v["categoria"] in ("persistencia", "persistencia_cifrada")]
    if tem_prefs and not persist:
        au.add("ARQ-006", ["Uso de SharedPreferences/SQLite direto sem camada de abstração "
                           "(Room ou equivalente) identificada."], confianca="indicio")

    hibridos = [n for n, v in frameworks.items() if v["categoria"] == "hibrido"]
    if hibridos or (web and len(au.indicador("webview")) >= 3):
        ev = []
        if hibridos:
            ev.append("Framework híbrido identificado: " + ", ".join(hibridos))
        if web:
            ev.append("APIs de WebView em uso: " + ", ".join(sorted(set(web))[:8]))
        au.add("ARQ-007", ev, confianca="indicio")

    hosts_set = sorted(set(hosts))
    if hosts_set:
        au.add("ARQ-008", [f"{len(hosts_set)} host(s) referenciados diretamente no artefato: "
                           + ", ".join(hosts_set[:20])], confianca="indicio",
               nota="Verificar se há separação por variante de build e se existe configuração "
                    "remota/kill switch para desligar funcionalidades sem nova publicação.")

    if dexinfo.get("arquivos", 0) and nclasses and not any(
            "/feature/" in c or "/features/" in c for c in au.classes):
        au.add("ARQ-009", ["Não foram identificados módulos de feature na estrutura de pacotes."],
               confianca="indicio")

    if min_sdk and target_sdk and (target_sdk - min_sdk) >= 12:
        au.add("ARQ-011", [f"minSdk={min_sdk}, targetSdk={target_sdk} — {target_sdk - min_sdk} "
                           "níveis de API de diferença."], confianca="indicio")

    if nativas:
        au.add("ARQ-012", [f"Bibliotecas nativas presentes: "
                           + ", ".join(sorted({n for v in nativas.values() for n in v})[:12])],
               confianca="requer_validacao")


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------

def main():
    p = argparse.ArgumentParser(description="Auditoria estática de APK")
    p.add_argument("apk")
    p.add_argument("--out", required=True)
    p.add_argument("--fornecedor", default="")
    p.add_argument("--app", default="")
    p.add_argument("--cliente", default="")
    p.add_argument("--contrato", default="")
    args = p.parse_args()

    if not os.path.isfile(args.apk):
        sys.exit(f"Arquivo não encontrado: {args.apk}")
    os.makedirs(args.out, exist_ok=True)

    meta = {"fornecedor": args.fornecedor, "app": args.app,
            "cliente": args.cliente, "contrato": args.contrato}
    au = Auditoria(args.apk, args.out, meta)

    etapas = [
        ("identificação do arquivo", au.coletar_arquivo),
        ("inventário do pacote", au.coletar_zip),
        ("manifesto, permissões e assinatura", au.coletar_manifest),
        ("pool de strings do DEX", au.coletar_dex),
        ("SDKs e bibliotecas", au.analisar_sdks),
        ("estrutura do código próprio", au.analisar_pacote_proprio),
        ("endpoints de rede", au.analisar_rede),
        ("segredos embutidos", au.analisar_segredos),
        ("indícios de dados pessoais", au.analisar_pii),
    ]
    for nome, fn in etapas:
        t0 = time.time()
        try:
            fn()
            print(f"  [ok]   {nome} ({time.time()-t0:.1f}s)", file=sys.stderr)
        except Exception as e:
            au.limitacao(f"Etapa '{nome}' falhou: {type(e).__name__}: {e}")
            print(f"  [erro] {nome}: {e}", file=sys.stderr)

    try:
        avaliar(au)
    except Exception as e:
        au.limitacao(f"Avaliação de regras interrompida: {type(e).__name__}: {e}")
        print(f"  [erro] avaliação de regras: {e}", file=sys.stderr)

    # consolida achados repetidos da mesma regra (evidências somadas, maior severidade e
    # menor grau de dúvida prevalecem) — um relatório não deve listar o mesmo ID duas vezes
    ordem_sev = {s: i for i, s in enumerate(catalogo.SEVERIDADES)}
    ordem_conf = {"confirmado": 0, "indicio": 1, "requer_validacao": 2}
    agrupado = {}
    for f in au.findings:
        alvo = agrupado.get(f["id"])
        if not alvo:
            agrupado[f["id"]] = dict(f)
            continue
        for e in f["evidencias"]:
            if e not in alvo["evidencias"]:
                alvo["evidencias"].append(e)
        alvo["total_evidencias"] = max(alvo["total_evidencias"], 0) + f["total_evidencias"]
        if ordem_sev.get(f["severidade"], 9) < ordem_sev.get(alvo["severidade"], 9):
            alvo["severidade"] = f["severidade"]
        if ordem_conf.get(f["confianca"], 9) < ordem_conf.get(alvo["confianca"], 9):
            alvo["confianca"] = f["confianca"]
        notas = [n for n in (alvo.get("nota"), f.get("nota")) if n]
        alvo["nota"] = " ".join(dict.fromkeys(notas)) or None
    au.findings = list(agrupado.values())

    # resumo
    sev = Counter(f["severidade"] for f in au.findings)
    area = Counter(f["area"] for f in au.findings)
    risco = sum(catalogo.SEV_PESO.get(s, 0) * n for s, n in sev.items())
    au.inv["resumo"] = {
        "total_achados": len(au.findings),
        "por_severidade": {s: sev.get(s, 0) for s in catalogo.SEVERIDADES},
        "por_area": dict(area),
        "indice_risco": risco,
    }

    with open(os.path.join(args.out, "inventario.json"), "w") as f:
        json.dump(au.inv, f, ensure_ascii=False, indent=2, default=str)
    with open(os.path.join(args.out, "findings.json"), "w") as f:
        json.dump({"meta": meta, "artefato": au.inv.get("artefato"),
                   "identificacao": au.inv.get("identificacao", {}),
                   "resumo": au.inv["resumo"],
                   "limitacoes": au.inv["limitacoes"],
                   "achados": au.findings}, f, ensure_ascii=False, indent=2, default=str)

    print(f"\nAchados: {len(au.findings)} | índice de risco: {risco}", file=sys.stderr)
    for s in catalogo.SEVERIDADES:
        if sev.get(s):
            print(f"  {catalogo.SEV_LABEL[s]:<12} {sev[s]}", file=sys.stderr)
    if au.inv["limitacoes"]:
        print("\nLimitações registradas:", file=sys.stderr)
        for l in au.inv["limitacoes"]:
            print(f"  - {l}", file=sys.stderr)
    print(f"\nSaída em: {args.out}", file=sys.stderr)


if __name__ == "__main__":
    main()
