#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Gera um APK sintético "ruim de propósito" para validar o scanner e o gerador de relatórios
sem precisar de um artefato real de cliente.

Uso:  python3 gerar_apk_teste.py /tmp/app_teste.apk

Requer: pip install pyaxml --break-system-packages
O artefato produzido não é instalável — serve apenas para exercitar as regras.
"""

import struct
import sys
import zipfile

MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="br.com.fornecedor.appdemo" android:versionCode="7" android:versionName="1.0.0-SNAPSHOT">
  <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="31"/>
  <uses-permission android:name="android.permission.INTERNET"/>
  <uses-permission android:name="android.permission.ACCESS_FINE_LOCATION"/>
  <uses-permission android:name="android.permission.ACCESS_BACKGROUND_LOCATION"/>
  <uses-permission android:name="android.permission.READ_CONTACTS"/>
  <uses-permission android:name="android.permission.CAMERA"/>
  <uses-permission android:name="android.permission.RECORD_AUDIO"/>
  <uses-permission android:name="android.permission.READ_PHONE_STATE"/>
  <uses-permission android:name="android.permission.READ_EXTERNAL_STORAGE"/>
  <uses-permission android:name="android.permission.BODY_SENSORS"/>
  <uses-permission android:name="android.permission.QUERY_ALL_PACKAGES"/>
  <uses-permission android:name="android.permission.SYSTEM_ALERT_WINDOW"/>
  <permission android:name="br.com.fornecedor.appdemo.PERM_INTERNA" android:protectionLevel="normal"/>
  <application android:label="App Demo" android:debuggable="true" android:allowBackup="true"
      android:usesCleartextTraffic="true" android:networkSecurityConfig="@xml/network_security_config">
    <activity android:name=".MainActivity" android:exported="true">
      <intent-filter>
        <action android:name="android.intent.action.MAIN"/>
        <category android:name="android.intent.category.LAUNCHER"/>
      </intent-filter>
    </activity>
    <activity android:name=".DeepLinkActivity">
      <intent-filter>
        <action android:name="android.intent.action.VIEW"/>
        <data android:scheme="appdemo" android:host="pagamento"/>
      </intent-filter>
    </activity>
    <service android:name=".SyncService" android:exported="true"/>
    <receiver android:name=".BootReceiver" android:exported="true">
      <intent-filter><action android:name="android.intent.action.BOOT_COMPLETED"/></intent-filter>
    </receiver>
    <provider android:name=".DataProvider" android:authorities="br.com.fornecedor.appdemo.data"
        android:exported="true" android:grantUriPermissions="true"/>
  </application>
</manifest>
"""

NSC = """<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
  <base-config cleartextTrafficPermitted="true">
    <trust-anchors>
      <certificates src="system"/>
      <certificates src="user"/>
    </trust-anchors>
  </base-config>
  <debug-overrides>
    <trust-anchors><certificates src="user"/></trust-anchors>
  </debug-overrides>
</network-security-config>
"""

STRINGS_DEX = [
    # classes próprias (pouca ofuscação, tudo em um pacote, muitas Activities)
    "Lbr/com/fornecedor/appdemo/MainActivity;",
    "Lbr/com/fornecedor/appdemo/DeepLinkActivity;",
    "Lbr/com/fornecedor/appdemo/LoginActivity;",
    "Lbr/com/fornecedor/appdemo/PagamentoActivity;",
    "Lbr/com/fornecedor/appdemo/PerfilFragment;",
    "Lbr/com/fornecedor/appdemo/HistoricoFragment;",
    "Lbr/com/fornecedor/appdemo/SyncService;",
    "Lbr/com/fornecedor/appdemo/BootReceiver;",
    "Lbr/com/fornecedor/appdemo/DataProvider;",
    "Lbr/com/fornecedor/appdemo/DatabaseHelper;",
    "Lbr/com/fornecedor/appdemo/ApiClient;",
    "Lbr/com/fornecedor/appdemo/Utils;",
    "Lbr/com/fornecedor/appdemo/Constantes;",
    "Lbr/com/fornecedor/appdemo/CryptoUtils;",
    "Lbr/com/fornecedor/appdemo/SessionManager;",
    "Lbr/com/fornecedor/appdemo/PushHandler;",
    "Lbr/com/fornecedor/appdemo/WebViewActivity;",
    "Lbr/com/fornecedor/appdemo/SplashActivity;",
    "Lbr/com/fornecedor/appdemo/CadastroActivity;",
    "Lbr/com/fornecedor/appdemo/ConfiguracoesActivity;",
    "Lbr/com/fornecedor/appdemo/SuporteActivity;",
    "Lbr/com/fornecedor/appdemo/TermosActivity;",
    "Lbr/com/fornecedor/appdemo/Analytics;",
    "Lbr/com/fornecedor/appdemo/LocationTracker;",
    "Lbr/com/fornecedor/appdemo/BiometriaHelper;",
    # SDKs de terceiros
    "Lcom/google/firebase/analytics/FirebaseAnalytics;",
    "Lcom/google/firebase/crashlytics/FirebaseCrashlytics;",
    "Lcom/google/android/gms/ads/MobileAds;",
    "Lcom/facebook/appevents/AppEventsLogger;",
    "Lcom/appsflyer/AppsFlyerLib;",
    "Lcom/onesignal/OneSignal;",
    "Lcom/uxcam/UXCam;",
    # frameworks
    "Lretrofit2/Retrofit;", "Lokhttp3/OkHttpClient;", "Lcom/android/volley/RequestQueue;",
    "Lcom/google/gson/Gson;", "Lcom/squareup/picasso/Picasso;",
    "Lcom/bumptech/glide/Glide;", "Lorg/json/JSONObject;",
    # APIs sensíveis
    "Ljavax/crypto/Cipher;", "AES/ECB/PKCS5Padding", "MD5", "SHA-1", "DESede",
    "Ljava/util/Random;", "setSeed",
    "X509TrustManager", "checkServerTrusted", "ALLOW_ALL_HOSTNAME_VERIFIER",
    "setJavaScriptEnabled", "addJavascriptInterface", "setAllowFileAccess",
    "setAllowUniversalAccessFromFileURLs", "onReceivedSslError",
    "Landroid/util/Log;", "printStackTrace",
    "getSharedPreferences", "openFileOutput", "rawQuery", "execSQL",
    "getDeviceId", "getSubscriberId", "android_id", "getMacAddress",
    "AdvertisingIdClient", "getAdvertisingIdInfo",
    "ClipboardManager", "getPrimaryClip",
    "Landroid/preference/PreferenceActivity;", "Landroid/os/AsyncTask;",
    "DexClassLoader", "MODE_WORLD_READABLE",
    "BiometricPrompt",
    # dados pessoais
    "cpf", "email", "telefone", "data_nascimento", "endereco", "latitude", "longitude",
    "numero_cartao", "senha", "diagnostico", "biometria",
    # segredos
    "AIzaSyD9x1kQwErTyUiOpAsDfGhJkLzXcVbNmQw",  # chave FALSA, só para teste
    "AKIAIOSFODNN7EXAMPLE",
    "api_key=8f3d2b1a9c7e4d6f0b5a2c8e1d4f7a9b",
    "senha=Fornecedor@2024!",
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk",
    # rede
    "http://api-homolog.fornecedor.com.br/v1/", "https://api.fornecedor.com.br/v1/",
    "https://graph.facebook.com/", "https://firebaseinstallations.googleapis.com/",
    "http://10.0.2.2:8080/debug", "https://appdemo.firebaseio.com",
    # vestígios de desenvolvimento
    "TODO: revisar antes do release", "FIXME: token fixo", "staging", "BuildConfig",
    # ausências propositais: nenhuma referência a AndroidKeyStore, EncryptedSharedPreferences,
    # CertificatePinner, FLAG_SECURE, consentimento ou exclusão de conta.
]


def build_dex(strings):
    """Monta um classes.dex mínimo (apenas cabeçalho + pool de strings)."""
    header = bytearray(112)
    header[0:8] = b"dex\n035\x00"
    n = len(strings)
    string_ids_off = 112
    data_off = string_ids_off + 4 * n
    blobs = []
    offsets = []
    cur = data_off
    for s in strings:
        b = s.encode("utf-8")
        item = bytes([len(b) & 0x7F]) + b + b"\x00" if len(b) < 128 else \
            bytes([(len(b) & 0x7F) | 0x80, (len(b) >> 7) & 0x7F]) + b + b"\x00"
        offsets.append(cur)
        blobs.append(item)
        cur += len(item)
    struct.pack_into("<II", header, 56, n, string_ids_off)      # string_ids
    struct.pack_into("<II", header, 64, 900, data_off)          # type_ids
    struct.pack_into("<II", header, 72, 2000, data_off)         # proto_ids
    struct.pack_into("<II", header, 80, 4200, data_off)         # field_ids
    struct.pack_into("<II", header, 88, 68000, data_off)        # method_ids
    struct.pack_into("<II", header, 96, 1400, data_off)         # class_defs
    struct.pack_into("<I", header, 32, cur)                     # file_size
    struct.pack_into("<I", header, 36, 112)                     # header_size
    struct.pack_into("<I", header, 40, 0x12345678)              # endian_tag
    return bytes(header) + b"".join(struct.pack("<I", o) for o in offsets) + b"".join(blobs)


def compilar_axml(xml_texto):
    import pyaxml
    from lxml import etree
    axml = pyaxml.AXML()
    axml.from_xml(etree.fromstring(xml_texto.encode("utf-8")))
    return axml.pack()


def main():
    destino = sys.argv[1] if len(sys.argv) > 1 else "/tmp/app_teste.apk"
    with zipfile.ZipFile(destino, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("AndroidManifest.xml", compilar_axml(MANIFEST))
        z.writestr("res/xml/network_security_config.xml", compilar_axml(NSC))
        z.writestr("classes.dex", build_dex(STRINGS_DEX))
        z.writestr("classes2.dex", build_dex(STRINGS_DEX[:40]))
        z.writestr("lib/arm64-v8a/libnative-lib.so", b"\x7fELF" + b"\x00" * 4096)
        z.writestr("lib/armeabi-v7a/libnative-lib.so", b"\x7fELF" + b"\x00" * 4096)
        z.writestr("lib/x86/libnative-lib.so", b"\x7fELF" + b"\x00" * 4096)
        z.writestr("assets/.env", "API_SECRET=abc123supersecret\nDB_PASSWORD=Prod@2024\n")
        z.writestr("assets/release.keystore", b"\xfe\xed\xfe\xed" + b"\x00" * 512)
        z.writestr("assets/config.json", '{"endpoint":"https://interno.fornecedor.local"}')
        z.writestr("mapping.txt", "br.com.fornecedor.appdemo.MainActivity -> a.a.a:\n")
        z.writestr("META-INF/androidx.room_room-runtime.version", "2.4.2")
        z.writestr("META-INF/androidx.core_core.version", "1.7.0")
        z.writestr("META-INF/com.google.android.material_material.version", "1.5.0")
        z.writestr("res/drawable/splash.png", b"\x89PNG" + b"\x00" * (3 * 1024 * 1024))
        z.writestr("resources.arsc", b"\x02\x00\x0c\x00" + b"\x00" * 256)
    print(destino)


if __name__ == "__main__":
    main()
