"""Generates rules/static.json. Raw strings keep the regexes readable; the JSON is what ships."""
import json
import sys

CODE = [".js", ".jsx", ".ts", ".tsx", ".dart", ".kt", ".java", ".swift", ".m", ".mm"]
JVM = [".kt", ".java"]
JS = [".js", ".jsx", ".ts", ".tsx"]
PLIST = [".plist"]
GUARD = "high"

R = []


def rule(**kw):
    kw.setdefault("sure", "likely")
    R.append(kw)


# ------------------------------------------------------------------ network: certificate validation
TRUST_FIX = ("Delete the override and let the platform check certificates. If a test server has a self-signed certificate, trust it only in debug builds "
             "through a debug-only network security config or a separate build flavour, never in release.")
TRUST_RISK = "Anyone on the same Wi-Fi, or any proxy, can read and change the app's traffic, including login tokens, without the app noticing."
rule(id="trust-dart", rule="tls-trust-all", check="network", severity="critical", guard_to=GUARD, sure="confirmed", ext=[".dart"],
     title="Certificate checks are switched off (badCertificateCallback returns true)",
     pattern=r"badCertificateCallback\s*=\s*\(\s*[^)]*\)\s*(?:=>\s*true\b|\{\s*return\s+true\s*;?\s*\})",
     proof="On line {line} the HTTP client accepts every certificate, valid or not.", risk=TRUST_RISK, fix=TRUST_FIX)
rule(id="trust-manager-empty", rule="tls-trust-all", check="network", severity="critical", guard_to=GUARD, sure="confirmed", ext=JVM,
     title="Custom TrustManager accepts every certificate",
     pattern=r"checkServerTrusted\s*\([^)]*\)\s*(?::\s*Unit\s*)?(?:throws\s+[\w.]+\s*)?\{\s*(?://[^\n]*\s*|/\*.*?\*/\s*)*\}", flags="s",
     proof="checkServerTrusted on line {line} has an empty body, so no certificate is ever rejected.", risk=TRUST_RISK, fix=TRUST_FIX)
rule(id="hostname-any", rule="tls-trust-all", check="network", severity="critical", guard_to=GUARD, sure="confirmed", ext=JVM,
     title="Hostname check accepts any server",
     pattern=r"ALLOW_ALL_HOSTNAME_VERIFIER|NoopHostnameVerifier|AllowAllHostnameVerifier|hostnameVerifier\s*(?:\(\s*)?\{?\s*\(?\s*_?\w*\s*,\s*_?\w*\s*\)?\s*->\s*true|boolean\s+verify\s*\(\s*(?:final\s+)?String\s+\w+\s*,\s*(?:final\s+)?SSLSession\s+\w+\s*\)\s*\{\s*return\s+true\s*;\s*\}|override\s+fun\s+verify\s*\([^)]*\)\s*(?::\s*Boolean)?\s*(?:=\s*true|\{\s*return\s+true\s*\})",
     proof="On line {line} the hostname verifier returns true for every host.", risk=TRUST_RISK,
     fix="Remove the custom verifier. OkHttp and HttpsURLConnection already check that the certificate belongs to the host.")
rule(id="webview-ssl-proceed", rule="tls-trust-all", check="network", severity="critical", guard_to=GUARD, sure="confirmed", ext=JVM,
     title="WebView ignores certificate errors",
     pattern=r"onReceivedSslError\s*\([^)]*\)[^{]*\{(?:(?!\n\s*(?:override\s+)?(?:public|fun|void)\b).){0,600}?\.proceed\s*\(\s*\)", flags="s",
     proof="onReceivedSslError on line {line} calls proceed(), so pages load over broken or forged certificates.", risk=TRUST_RISK,
     fix="Call handler.cancel() in onReceivedSslError, or remove the override. Google Play rejects apps that call proceed() unconditionally.")
rule(id="flutter-webview-proceed", rule="tls-trust-all", check="network", severity="critical", guard_to=GUARD, ext=[".dart"],
     title="WebView ignores certificate errors",
     pattern=r"onReceivedServerTrustAuthRequest[\s\S]{0,500}?ServerTrustAuthResponseAction\.PROCEED",
     proof="The WebView's certificate handler on line {line} answers PROCEED.", risk=TRUST_RISK,
     fix="Return ServerTrustAuthResponseAction.CANCEL, or remove the handler.")
rule(id="node-reject-unauthorized", rule="tls-trust-all", check="network", severity="critical", guard_to=GUARD, ext=JS, skip_server=False,
     title="TLS certificate checks disabled in JavaScript",
     pattern=r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0|strictSSL\s*:\s*false",
     proof="Line {line} turns off certificate verification.", risk=TRUST_RISK,
     fix="Remove the option. If a server uses a private CA, pass that CA explicitly (ca: ...) instead of turning checks off.")
rule(id="ios-trust-any", rule="tls-trust-all", check="network", severity="critical", guard_to=GUARD, ext=[".swift", ".m", ".mm"],
     title="iOS accepts the server's certificate without checking it",
     pattern=r"\.useCredential\s*,\s*URLCredential\s*\(\s*trust\s*:|NSURLSessionAuthChallengeUseCredential\s*,\s*\[NSURLCredential\s+credentialForTrust|allowsAnyHTTPSCertificateForHost|setAllowsAnyHTTPSCertificate",
     unless_file=r"SecTrustEvaluate|SecTrustEvaluateWithError|pinnedCertificates|TrustKit|SecPolicyCreateSSL|SecCertificateCopyData|SecTrustCopyKey|evaluate\(\s*for\s*:",
     proof="On line {line} an authentication challenge is answered with the server's own trust object, and no evaluation call (SecTrustEvaluateWithError, pinning) is in the file.",
     risk=TRUST_RISK,
     fix="Call SecTrustEvaluateWithError on the server trust and use the credential only if it succeeds, or answer .performDefaultHandling and let iOS decide.")

# ------------------------------------------------------------------ network: TLS versions and ATS
rule(id="tls-old-code", rule="tls-old", check="network", severity="high", guard_to="medium", sure="confirmed", ext=CODE,
     title="Old TLS or SSL version allowed in code",
     pattern=r"SSLContext\.getInstance\s*\(\s*\"(?:SSL|SSLv2|SSLv3|TLSv1|TLSv1\.1)\"\s*\)|TlsVersion\.(?:TLS_1_0|TLS_1_1|SSL_3_0)\b|tls_protocol_version_t\.(?:TLSv10|TLSv11)\b|\.tlsProtocol1(?:1)?\b|kTLSProtocol1(?:1)?\b|kSSLProtocol(?:2|3|All)\b|minVersion\s*:\s*['\"]TLSv1(?:\.1)?['\"]|secureProtocol\s*:\s*['\"](?:TLSv1_method|TLSv1_1_method|SSLv3_method)",
     proof="Line {line} enables a protocol version that has known attacks.", risk="Traffic can be downgraded and decrypted by someone on the network path.",
     fix="Use the platform default (TLS 1.2 and 1.3). Remove explicit protocol versions.")
rule(id="ats-weak-tls", rule="ats-weak-tls", check="network", severity="high", sure="confirmed", ext=PLIST,
     title="ATS exception allows TLS 1.0 or 1.1",
     pattern=r"<key>NS(?:Temporary)?ExceptionMinimumTLSVersion</key>\s*<string>\s*TLSv1\.[01]\s*</string>",
     proof="Info.plist line {line} lowers the minimum TLS version for a domain.", risk="Traffic to that domain can be downgraded and read.",
     fix="Remove NSExceptionMinimumTLSVersion, or set it to TLSv1.2, and upgrade the server.")
rule(id="ats-insecure-http", rule="ats-insecure-exception", check="network", severity="medium", sure="confirmed", ext=PLIST,
     title="ATS exception allows plain HTTP to a domain",
     pattern=r"<key>NS(?:Temporary)?ExceptionAllowsInsecureHTTPLoads</key>\s*<true\s*/>",
     proof="Info.plist line {line} lets one domain use plain HTTP.", risk="Traffic to that domain can be read and changed on the network.",
     fix="Serve the domain over HTTPS and delete the exception. If it is a local test server, add the exception only in a debug configuration.")
rule(id="ats-no-forward-secrecy", rule="ats-insecure-exception", check="network", severity="low", sure="confirmed", ext=PLIST,
     title="ATS exception turns off forward secrecy",
     pattern=r"<key>NSExceptionRequiresForwardSecrecy</key>\s*<false\s*/>",
     proof="Info.plist line {line} allows ciphers without forward secrecy for a domain.", risk="A stolen server key would decrypt recorded traffic.",
     fix="Enable ECDHE ciphers on the server and remove the exception.")

# ------------------------------------------------------------------ network: intents, providers, WebViews
rule(id="pendingintent-mutable", rule="pendingintent-mutable", check="network", severity="medium", ext=JVM,
     title="PendingIntent created without FLAG_IMMUTABLE",
     pattern=r"PendingIntent\.get(?:Activity|Activities|Service|Broadcast|ForegroundService)\s*\(",
     call_args_unless=r"FLAG_IMMUTABLE",
     proof="The PendingIntent on line {line} is mutable or has no flags.", risk="Another app that receives it can change where it goes and act with your app's identity.",
     fix="Add PendingIntent.FLAG_IMMUTABLE. Use FLAG_MUTABLE only when a system API requires it, and then give the Intent an explicit component.")
rule(id="implicit-intent-sensitive", rule="implicit-intent-sensitive", check="network", severity="medium", ext=JVM, flags="i",
     title="Sensitive data sent in an implicit Intent",
     pattern=r"putExtra\s*\(\s*\"[^\"]*(?:token|password|passwd|session|secret|auth|otp|card|jwt)[^\"]*\"",
     near={"pattern": r"sendBroadcast\s*\(|sendOrderedBroadcast\s*\(|startActivity\s*\(|startService\s*\(", "window": 500},
     unless_near={"pattern": r"setPackage\s*\(|setComponent\s*\(|setClass\s*\(|Intent\s*\(\s*(?:this|context|requireContext\(\)|applicationContext|getApplicationContext\(\)|\w+Activity\.this|this@\w+|\w+\s*,\s*\w+::class|\w+\s*,\s*\w+\.class)\s*,|LocalBroadcastManager", "window": 600},
     proof="Line {line} puts a sensitive value into an Intent that is not tied to your own app.", risk="Any app that registers for the same action receives the value.",
     fix="Make the Intent explicit (setPackage or setComponent), or keep the value inside the app and pass an id instead.")
rule(id="fileprovider-root", rule="fileprovider-broad", check="network", severity="high", sure="confirmed", ext=[".xml"], requires_file=r"<paths\b",
     title="FileProvider shares the whole device storage",
     pattern=r"<root-path\b",
     proof="The FileProvider paths file has a root-path entry on line {line}.", risk="A content URI from your app can point to any file your app can read, including its private databases.",
     fix="Replace root-path with narrow entries such as <cache-path name=\"shared\" path=\"shared/\" />, limited to the folder you actually share.")
rule(id="fileprovider-external-all", rule="fileprovider-broad", check="network", severity="medium", sure="confirmed", ext=[".xml"], requires_file=r"<paths\b",
     title="FileProvider shares a whole storage area",
     pattern=r"<(?:external-path|files-path|external-files-path|cache-path)\b[^>]*\bpath\s*=\s*\"(?:\.|/|)\"",
     proof="Line {line} shares the top of a storage folder instead of one subfolder.", risk="Other apps can be handed files you did not mean to share.",
     fix="Set path to the one subfolder you share, for example path=\"exports/\".")
rule(id="safebrowsing-off", rule="safebrowsing-off", check="network", severity="medium", sure="confirmed", ext=JVM + [".xml", ".dart"] + JS,
     title="WebView Safe Browsing turned off",
     pattern=r"setSafeBrowsingEnabled\s*\(\s*false|safeBrowsingEnabled\s*[:=]\s*false|android\.webkit\.WebView\.EnableSafeBrowsing\"[^>]*android:value\s*=\s*\"false\"",
     proof="Line {line} disables Safe Browsing in the WebView.", risk="Users are not warned about known phishing and malware pages opened inside the app.",
     fix="Remove the setting. Safe Browsing is on by default.")
rule(id="webview-url-from-intent", rule="webview-untrusted-url", check="network", severity="medium", ext=JVM,
     title="WebView loads a URL taken from an Intent or link",
     pattern=r"loadUrl\s*\([^;\n]*(?:getStringExtra|getQueryParameter|getIntent\(\)\.getData|intent\??\.data|\.dataString|getDataString)",
     proof="Line {line} opens a URL that another app or a link controls.", risk="Any app or web page can make your WebView open its own page, with your bridges and cookies.",
     fix="Check the host against an allow-list of your own domains before loading, and open anything else in the browser.")
rule(id="webview-url-from-route-rn", rule="webview-untrusted-url", check="network", severity="medium", ext=JS,
     title="WebView loads a URL taken from navigation params",
     pattern=r"source\s*=\s*\{\{\s*uri\s*:\s*(?:route\.params|params|props\.route\.params|searchParams|useLocalSearchParams\(\)|navigation\.getParam)\??\.?\w*",
     proof="Line {line} passes a URL from route params straight into the WebView.", risk="A deep link can make the WebView open any page.",
     fix="Check the URL's host against an allow-list before rendering the WebView. Set originWhitelist to your own domains.")
rule(id="webview-url-from-route-dart", rule="webview-untrusted-url", check="network", severity="medium", ext=[".dart"],
     title="WebView loads a URL taken from a link",
     pattern=r"(?:loadRequest|loadUrl)\s*\([^;]*(?:queryParameters|state\.uri|GoRouterState|pathParameters|ModalRoute\.of)",
     proof="Line {line} opens a URL that comes from a deep link.", risk="A link can make the WebView open any page.",
     fix="Check the host against an allow-list of your own domains before loading.")

# ------------------------------------------------------------------ crypto
rule(id="weak-cipher", rule="weak-cipher", check="crypto", severity="high", sure="confirmed", ext=CODE,
     title="Broken encryption algorithm",
     pattern=r"Cipher\.getInstance\s*\(\s*\"(?:DES|DESede|TripleDES|RC4|ARCFOUR|RC2|Blowfish)\b|CryptoJS\.(?:DES|TripleDES|RC4|RC4Drop|Rabbit)\b|kCCAlgorithm(?:DES|3DES|RC4|RC2|Blowfish)\b|createCipheriv\s*\(\s*['\"](?:des|des-ede3?|rc4|rc2|bf)[^'\"]*['\"]|\bDESedeEngine\b|\bRC4Engine\b|Encrypter\s*\(\s*Salsa20",
     proof="Line {line} uses DES, 3DES, RC4, RC2 or Blowfish.", risk="Data encrypted this way can be decrypted without the key.",
     fix="Use AES-GCM (or ChaCha20-Poly1305) with a random 12-byte nonce, and keep the key in the Android Keystore or iOS Keychain.")
rule(id="ecb-mode", rule="ecb-mode", check="crypto", severity="high", sure="confirmed", ext=CODE,
     title="Encryption in ECB mode",
     pattern=r"Cipher\.getInstance\s*\(\s*\"AES\"\s*\)|Cipher\.getInstance\s*\(\s*\"[A-Za-z0-9]+/ECB/|CryptoJS\.mode\.ECB|kCCOptionECBMode|AESMode\.ecb|\bECBBlockCipher\b|createCipheriv\s*\(\s*['\"]aes-\d+-ecb['\"]",
     proof="Line {line} encrypts in ECB mode (Cipher.getInstance(\"AES\") alone also means ECB on Android).",
     risk="Equal blocks of data encrypt to equal output, so patterns and repeated values show through.",
     fix="Use AES/GCM/NoPadding with a fresh random IV for every message.")
rule(id="weak-hash-password", rule="weak-hash", check="crypto", severity="medium", ext=CODE, flags="",
     title="MD5 or SHA-1 used on passwords",
     pattern=r"MessageDigest\.getInstance\s*\(\s*\"(?:MD5|SHA-?1)\"|\bmd5\.convert\s*\(|\bsha1\.convert\s*\(|CryptoJS\.(?:MD5|SHA1)\s*\(|Insecure\.(?:MD5|SHA1)\b|\bCC_MD5\s*\(|\bCC_SHA1\s*\(|createHash\s*\(\s*['\"](?:md5|sha1)['\"]",
     near={"pattern": r"password|passwd|passcode|\bpin\b|secret", "window": 250},
     proof="Line {line} hashes a password-like value with MD5 or SHA-1.", risk="These hashes are cracked in seconds with lookup tables.",
     fix="Do not hash passwords in the app; send them over TLS and let the server hash with Argon2, bcrypt or scrypt. For integrity checks use SHA-256.")
rule(id="insecure-random", rule="insecure-random", check="crypto", severity="medium", ext=CODE,
     title="Predictable random numbers used for a secret value",
     pattern=r"\bnew\s+Random\s*\(|Math\.random\s*\(\s*\)|(?<![\w.])Random\s*\(\s*\d*\s*\)(?!\s*\.secure)|\bRandom\.next(?:Int|Long|Bytes|Double)\s*\(|kotlin\.random\.Random\b|\bsrand\s*\(|\brand\s*\(\s*\)",
     near={"pattern": r"token|\botp\b|nonce|salt|\biv\b|password|passcode|secret|session|verification|\bkey\b|uuid|invite|reset", "window": 160},
     proof="Line {line} uses a non-cryptographic random generator next to a token, code, key or password.",
     risk="Values from these generators can be predicted, so codes and tokens can be guessed.",
     fix="Use SecureRandom (Android), Random.secure() (Dart), crypto.getRandomValues or expo-crypto (JavaScript), SecRandomCopyBytes (iOS). Better: let the server create tokens and codes.")
rule(id="hardcoded-key-jvm", rule="hardcoded-key", check="crypto", severity="high", sure="confirmed", show_match=False, ext=JVM,
     title="Encryption key written in the code",
     pattern=r"SecretKeySpec\s*\(\s*(?:\"[^\"]{4,}\"|'[^']{4,}'|new\s+byte\s*\[\s*\]\s*\{|byteArrayOf\s*\()|SecretKeySpec\s*\(\s*\"[^\"]+\"\s*\.(?:toByteArray|getBytes)",
     proof="Line {line} builds a SecretKeySpec from a value written in the code. The value is not shown.",
     risk="Anyone who unpacks the app has the key and can decrypt or forge the data.",
     fix="Generate the key in the Android Keystore (KeyGenerator with AndroidKeyStore) so it never leaves secure hardware, or derive it from the user's password with PBKDF2 and a random salt.")
rule(id="hardcoded-key-dart", rule="hardcoded-key", check="crypto", severity="high", sure="confirmed", show_match=False, ext=[".dart"],
     title="Encryption key written in the code",
     pattern=r"\bKey\.from(?:Utf8|Base64|Base16)\s*\(\s*['\"]",
     proof="Line {line} creates an encryption key from a string in the code. The value is not shown.",
     risk="Anyone who unpacks the app has the key and can decrypt or forge the data.",
     fix="Generate a random key once (Key.fromSecureRandom(32)) and store it with flutter_secure_storage, which uses the Keystore and Keychain.")
rule(id="hardcoded-key-js", rule="hardcoded-key", check="crypto", severity="high", sure="likely", show_match=False, ext=JS,
     title="Encryption key written in the code",
     pattern=r"CryptoJS\.(?:AES|DES|TripleDES|Rabbit|RC4)\.(?:encrypt|decrypt)\s*\([^,()]+,\s*['\"][^'\"]{4,}['\"]|createCipheriv\s*\(\s*['\"][^'\"]+['\"]\s*,\s*['\"][^'\"]{8,}['\"]|CryptoJS\.enc\.(?:Utf8|Hex|Base64)\.parse\s*\(\s*['\"][^'\"]{8,}['\"]\s*\)",
     near={"pattern": r"key|secret|encrypt|decrypt|cipher", "window": 120},
     proof="Line {line} encrypts with a key or passphrase written in the code. The value is not shown.",
     risk="Anyone who reads the JavaScript bundle has the key.",
     fix="Do not encrypt with a fixed key in the app. Generate a key per install and keep it in expo-secure-store or react-native-keychain, or do the encryption on the server.")
rule(id="hardcoded-key-swift", rule="hardcoded-key", check="crypto", severity="high", sure="confirmed", show_match=False, ext=[".swift"],
     title="Encryption key written in the code",
     pattern=r"SymmetricKey\s*\(\s*data\s*:\s*(?:Data\s*\(\s*)?\"|SymmetricKey\s*\(\s*data\s*:\s*\"[^\"]+\"\s*\.data",
     proof="Line {line} creates a SymmetricKey from a string in the code. The value is not shown.",
     risk="Anyone who unpacks the app has the key.",
     fix="Create the key with SymmetricKey(size: .bits256) once and store it in the Keychain, or use a Secure Enclave key.")
rule(id="static-iv", rule="static-iv", check="crypto", severity="high", sure="confirmed", show_match=False, ext=CODE,
     title="Fixed or all-zero IV used for encryption",
     pattern=r"IvParameterSpec\s*\(\s*new\s+byte\s*\[\s*\d+\s*\]\s*\)|IvParameterSpec\s*\(\s*ByteArray\s*\(\s*\d+\s*\)\s*\)|IvParameterSpec\s*\(\s*(?:\"[^\"]*\"|'[^']*')|\bIV\.fromLength\s*\(|\bIV\.from(?:Utf8|Base64|Base16)\s*\(\s*['\"]|\biv\s*:\s*CryptoJS\.enc\.\w+\.parse\s*\(\s*['\"]",
     proof="Line {line} uses an IV that is the same every time (IV.fromLength gives all zeros). The value is not shown.",
     risk="Reusing an IV with the same key leaks information about the data, and with GCM it breaks the encryption entirely.",
     fix="Create a new random IV for every encryption (IV.fromSecureRandom(16) in Dart, SecureRandom on Android) and store it next to the ciphertext.")

# ------------------------------------------------------------------ device: storage, clipboard
rule(id="external-storage", rule="external-storage", check="device", severity="medium", ext=CODE,
     title="App writes to shared external storage",
     pattern=r"getExternalStorageDirectory\s*\(|getExternalStoragePublicDirectory\s*\(|Environment\.DIRECTORY_(?:DOWNLOADS|DOCUMENTS)|RNFS\.(?:ExternalStorageDirectoryPath|DownloadDirectoryPath|ExternalDirectoryPath)|Directory\.(?:ExternalStorage|External|Documents)\b(?=[^;\n]*(?:Filesystem|writeFile))|getExternalStorageDirectories\s*\(|getDownloadsDirectory\s*\(",
     proof="Line {line} uses a storage folder that other apps, or the user over USB, can read.", risk="Anything written there can be read by other apps on older Android versions and by anyone with the phone.",
     fix="Write app data to private storage (getFilesDir, getApplicationDocumentsDirectory, RNFS.DocumentDirectoryPath). Use the system file picker or MediaStore when the user really exports a file.")
rule(id="manifest-storage-permission", rule="broad-storage-permission", check="device", severity="medium", sure="confirmed", names=["AndroidManifest.xml"],
     title="App asks for broad storage access",
     pattern=r"<uses-permission\b(?![^>]*tools:node\s*=\s*\"remove\")(?![^>]*android:maxSdkVersion\s*=\s*\"(?:1\d|2\d)\")[^>]*android\.permission\.(?:WRITE_EXTERNAL_STORAGE|MANAGE_EXTERNAL_STORAGE)[^>]*>",
     proof="The manifest requests shared storage access on line {line}.", risk="Broad storage access lets the app read other apps' files and makes your own exported files readable by them. MANAGE_EXTERNAL_STORAGE is restricted on Google Play.",
     fix="Remove the permission. Use the Storage Access Framework or MediaStore for user files; app data needs no permission in private storage.")
rule(id="clipboard-sensitive", rule="clipboard-sensitive", check="device", severity="medium", ext=CODE, flags="",
     title="Sensitive value copied to the clipboard",
     pattern=r"Clipboard\.setString(?:Async)?\s*\(|Clipboard\.setData\s*\(|setPrimaryClip\s*\(|UIPasteboard\.general\.(?:string|strings|items|setItems|setValue)\b|navigator\.clipboard\.writeText\s*\(|FlutterClipboard\.copy\s*\(",
     near={"pattern": r"token|password|passwd|\botp\b|card|cvv|iban|account[_\s]?number|accountNumber|seed|mnemonic|private[_\s]?key|secret|recovery|wallet|api[_\s]?key", "window": 220},
     unless_near={"pattern": r"localOnly|expirationDate|EXTRA_IS_SENSITIVE|IS_SENSITIVE", "window": 400},
     proof="Line {line} copies a token, password, card or key-like value to the general clipboard with no expiry.",
     risk="Every app can read the clipboard, and keyboards and clipboard managers keep a history of it.",
     fix="Avoid copying it. If you must: on Android 13+ mark the clip with ClipDescription.EXTRA_IS_SENSITIVE; on iOS use setItems with .localOnly and .expirationDate; clear the clipboard after a short time.")

rule(id="notification-sensitive", rule="notification-sensitive", check="device", severity="medium", ext=JVM, flags="i",
     title="Sensitive text shown in a notification on the lock screen",
     pattern=r"setContentText\s*\([^;\n]*(?:otp|code|password|passcode|balance|amount|token|card|message|body)",
     unless_file=r"VISIBILITY_PRIVATE|VISIBILITY_SECRET|setPublicVersion",
     proof="Line {line} puts a code, balance or message into a notification, and no lock-screen visibility is set in the file.",
     risk="Anyone holding the locked phone can read it, and so can apps with notification access.",
     fix="Call setVisibility(NotificationCompat.VISIBILITY_PRIVATE) and give a setPublicVersion with neutral text, or leave the sensitive value out of the notification.")

# ------------------------------------------------------------------ resilience: StrictMode, biometrics
rule(id="strictmode-release", rule="strictmode", check="resilience", severity="low", guard_to="skip", sure="likely", ext=JVM,
     title="StrictMode is set outside a debug check",
     pattern=r"StrictMode\.set(?:Thread|Vm)Policy\s*\(",
     proof="Line {line} turns on StrictMode with no BuildConfig.DEBUG check before it.", risk="StrictMode logs details about file and network access, which helps someone studying the app, and can slow or crash release builds.",
     fix="Wrap StrictMode setup in if (BuildConfig.DEBUG) { ... }.")
BIO_RISK = "A yes/no answer from the biometric prompt can be flipped with a hooking tool, so the check can be skipped without a fingerprint."
rule(id="bio-android-no-crypto", rule="biometric-no-crypto", check="resilience", severity="medium", ext=JVM,
     title="Biometric prompt is not tied to a key",
     pattern=r"\.authenticate\s*\(\s*\w+\s*\)", requires_file=r"BiometricPrompt", unless_file=r"CryptoObject",
     proof="Line {line} shows the biometric prompt without a CryptoObject, so success only means the callback ran.", risk=BIO_RISK,
     fix="Create a Keystore key with setUserAuthenticationRequired(true), pass a Cipher for it in a BiometricPrompt.CryptoObject, and use that cipher to unlock the secret. Then the secret is only available after a real fingerprint.")
rule(id="bio-flutter", rule="biometric-no-crypto", check="resilience", severity="low", ext=[".dart"],
     title="Biometric check is a yes/no answer",
     pattern=r"\.authenticate\s*\(\s*localizedReason", requires_file=r"local_auth",
     proof="Line {line} uses local_auth, which returns true or false and does not unlock a key.", risk=BIO_RISK,
     fix="For anything that protects money or health data, keep the secret in flutter_secure_storage with biometric access control, or verify on your server after the prompt.")
rule(id="bio-rn", rule="biometric-no-crypto", check="resilience", severity="low", ext=JS,
     title="Biometric check is a yes/no answer",
     pattern=r"authenticateAsync\s*\(|\.simplePrompt\s*\(|TouchID\.authenticate\s*\(",
     proof="Line {line} shows a biometric prompt that returns success or failure and does not unlock a key.", risk=BIO_RISK,
     fix="Store the secret with expo-secure-store requireAuthentication: true or react-native-keychain accessControl BIOMETRY_CURRENT_SET, so the secret itself is locked behind the fingerprint.")
rule(id="bio-ios-no-keychain", rule="biometric-no-crypto", check="resilience", severity="low", ext=[".swift", ".m"],
     title="Biometric check is a yes/no answer",
     pattern=r"evaluatePolicy\s*\(", unless_file=r"SecAccessControlCreateWithFlags|kSecAccessControl|kSecUseAuthenticationContext",
     proof="Line {line} calls LAContext.evaluatePolicy and nothing in the file ties the result to a Keychain item.", risk=BIO_RISK,
     fix="Store the secret in the Keychain with SecAccessControlCreateWithFlags(.biometryCurrentSet) and read it with an LAContext; iOS then releases it only after a real Face ID or Touch ID match.")
rule(id="bio-fallback", rule="biometric-fallback", check="resilience", severity="low", sure="confirmed", ext=CODE,
     title="Biometric prompt falls back to the device PIN",
     pattern=r"setDeviceCredentialAllowed\s*\(\s*true|setAllowedAuthenticators\s*\([^)]*DEVICE_CREDENTIAL|LAPolicy\.deviceOwnerAuthentication\b(?!WithBiometrics)|biometricOnly\s*:\s*false|disableDeviceFallback\s*:\s*false",
     proof="Line {line} lets the user pass with the phone's PIN or passcode instead of a fingerprint or face.",
     risk="Someone who has seen the PIN can approve the action. For payments that may be more than you want.",
     fix="For sensitive actions use biometrics only (BIOMETRIC_STRONG, .deviceOwnerAuthenticationWithBiometrics, biometricOnly: true, disableDeviceFallback: true), and offer the PIN path through your own re-login instead.")
rule(id="bio-enrollment", rule="biometric-enrollment", check="resilience", severity="medium", sure="confirmed", ext=CODE,
     title="Key stays valid after a new fingerprint or face is added",
     pattern=r"setInvalidatedByBiometricEnrollment\s*\(\s*false|\.biometryAny\b|kSecAccessControlBiometryAny|kSecAccessControlTouchIDAny|BIOMETRY_ANY\b",
     proof="Line {line} keeps the key usable when someone enrols a new fingerprint or face.",
     risk="Anyone who knows the phone's PIN can add their own fingerprint and then pass your app's biometric check.",
     fix="Use setInvalidatedByBiometricEnrollment(true) on Android and .biometryCurrentSet on iOS (BIOMETRY_CURRENT_SET in react-native-keychain), and ask the user to log in again when the key is invalidated.")

json.dump({"_note": "Generated pattern rules. Each rule's MASTG and MASWE ids are in standards.json under its check.rule name.", "rules": R}, sys.stdout, indent=1)
sys.stdout.write("\n")
