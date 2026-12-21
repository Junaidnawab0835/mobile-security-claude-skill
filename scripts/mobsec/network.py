"""Network and entry-point checks on source: cleartext, WebView bridges, deep links, pinning, AI direct calls."""
import os
import re

from .model import Finding

_CLEARTEXT_MANIFEST = re.compile(r'android:usesCleartextTraffic\s*=\s*"true"')
_CLEARTEXT_NSC = re.compile(r'cleartextTrafficPermitted\s*=\s*"true"')
_TRUST_USER_CERTS = re.compile(r'<certificates\s+src\s*=\s*"user"')
_ATS_ARBITRARY = re.compile(r"<key>NSAllowsArbitraryLoads</key>\s*<true\s*/>")
_ATS_ARBITRARY_WEB = re.compile(r"<key>NSAllowsArbitraryLoadsInWebContent</key>\s*<true\s*/>")
_HTTP_URL = re.compile(r"""['"`]http://(?!localhost|127\.0\.0\.1|10\.0\.2\.2|0\.0\.0\.0|192\.168\.|10\.|schemas\.|www\.w3\.org|ns\.adobe|xmlpull|apache\.org|example\.com|purl\.org|json-schema)[A-Za-z0-9.\-]+""")
_JS_INTERFACE = re.compile(r"addJavascriptInterface\s*\(")
_FILE_ACCESS = re.compile(r"setAllow(?:Universal|)FileAccessFromFileURLs\s*\(\s*true|setAllowFileAccess\s*\(\s*true")
_WEBVIEW_DEBUG = re.compile(r"setWebContentsDebuggingEnabled\s*\(\s*true")
_CAP_WEBVIEW_DEBUG = re.compile(r"webContentsDebuggingEnabled\s*:\s*true")
_WEBVIEW_REMOTE = re.compile(r"loadUrl\s*\(|source\s*=\s*\{\{\s*uri|WebView\s*\(|InAppWebView|WKWebView|webview_flutter")
_INTENT_FILTER_HTTP = re.compile(r"<intent-filter(?![^>]*android:autoVerify\s*=\s*\"true\")[^>]*>(?:(?!</intent-filter>).)*<data[^>]*android:scheme\s*=\s*\"https?\"", re.S)
_CUSTOM_SCHEME = re.compile(r"<data[^>]*android:scheme\s*=\s*\"(?!(?:https?|content|file|mailto|tel|sms|smsto|mms|geo|market)\")([a-z][a-z0-9+.\-]*)\"")
_QUERIES_BLOCK = re.compile(r"(?s)<queries>.*?</queries>")
_OAUTH_IN_SCHEME = re.compile(r"(?i)(?:redirect(?:Uri|Url|_uri|_url)|callback)\s*[:=]\s*['\"]([a-z][a-z0-9+.\-]*)://")
_PINNING = re.compile(r"CertificatePinner|NSPinnedDomains|TrustKit|ssl_pinning|sslPinning|pinnedCertificates|SecTrustEvaluate|setTrustedCertificatesBytes|SecurityContext\(\s*withTrustedRoots\s*:\s*false|<pin-set|react-native-ssl-pinning|http_certificate_pinning|ssl_pinning_plugin")
_AI_HOSTS = re.compile(r"https://(?:api\.openai\.com|api\.anthropic\.com|generativelanguage\.googleapis\.com|api\.mistral\.ai|api\.groq\.com|api\.cohere\.ai|api\.replicate\.com)")
_AI_SDK_CLIENT = re.compile(r"new\s+(?:OpenAI|Anthropic|GoogleGenerativeAI|Mistral|Groq)\s*\(|dangerouslyAllowBrowser\s*:\s*true|OpenAI\.apiKey\s*=|GenerativeModel\s*\(")

APP_SOURCE_EXT = {".js", ".jsx", ".ts", ".tsx", ".dart", ".kt", ".java", ".swift", ".m", ".vue"}
SERVER_HINTS = ("/api/", "/server/", "/backend/", "/functions/", "supabase/functions", "/pages/api/", "/app/api/", "netlify/", "worker")


def _is_server_path(rel_path):
    p = "/" + rel_path.lower()
    return any(h in p for h in SERVER_HINTS)


def scan_text_for_network(text, rel_path, ext, framework):
    out = []
    base = os.path.basename(rel_path)
    retest = "/mobsec:network"

    if base == "AndroidManifest.xml" and "/build/" not in rel_path:
        out.extend(_source_manifest_components(text, rel_path))
        if _CLEARTEXT_MANIFEST.search(text):
            line = _line_of(text, _CLEARTEXT_MANIFEST)
            out.append(Finding("network", "cleartext", "high", "App allows plain HTTP (usesCleartextTraffic)", "%s:%d" % (rel_path, line),
                               "android:usesCleartextTraffic=\"true\" in the manifest.",
                               "Remove the attribute. Android 9 and later block HTTP by default. Fix the server's certificate instead of allowing HTTP.",
                               risk="Anyone on the same Wi-Fi can read and change the app's traffic, including login tokens.",
                               retest=retest, path=rel_path, line=line, fp_source="cleartext-manifest"))
        for m in _INTENT_FILTER_HTTP.finditer(text):
            line = text.count("\n", 0, m.start()) + 1
            out.append(Finding("network", "applink-unverified", "medium", "https deep link without App Links verification", "%s:%d" % (rel_path, line),
                               "An intent-filter handles http(s) links but has no android:autoVerify=\"true\".",
                               "Add android:autoVerify=\"true\" and host assetlinks.json at /.well-known/ on your domain, so other apps cannot claim your links.",
                               sure="likely", risk="Another app can register the same link and receive tokens or codes sent to it.",
                               retest=retest, path=rel_path, line=line, fp_source="applink|%d" % line))
        queries = [(q.start(), q.end()) for q in _QUERIES_BLOCK.finditer(text)]
        for m in _CUSTOM_SCHEME.finditer(text):
            if any(a <= m.start() < b for a, b in queries):
                continue  # <queries> declares what the app may open, not what it receives
            scheme = m.group(1)
            line = text.count("\n", 0, m.start()) + 1
            out.append(Finding("network", "custom-scheme", "low", "Custom URL scheme %s://" % scheme, "%s:%d" % (rel_path, line),
                               "Any app can register the same scheme. If login or payment results come back through it, they can be stolen.",
                               "Use verified App Links (Android) and Universal Links (iOS) for OAuth and payment callbacks, or PKCE so an intercepted code is useless.",
                               sure="likely", risk="Only a risk when tokens or codes travel through the scheme.",
                               retest=retest, path=rel_path, line=line, fp_source="scheme|%s" % scheme))
    if base == "network_security_config.xml" or (ext == ".xml" and "network_security" in base):
        if _CLEARTEXT_NSC.search(text):
            line = _line_of(text, _CLEARTEXT_NSC)
            out.append(Finding("network", "cleartext", "high", "Network security config allows plain HTTP", "%s:%d" % (rel_path, line),
                               "cleartextTrafficPermitted=\"true\" in the network security config.",
                               "Set it to false, or limit it to a localhost domain-config for development builds only.",
                               risk="Anyone on the same Wi-Fi can read and change the app's traffic.",
                               retest=retest, path=rel_path, line=line, fp_source="cleartext-nsc"))
        if _TRUST_USER_CERTS.search(text):
            line = _line_of(text, _TRUST_USER_CERTS)
            out.append(Finding("network", "user-certs-trusted", "medium", "App trusts user-installed certificates", "%s:%d" % (rel_path, line),
                               "<certificates src=\"user\" /> in the network security config.",
                               "Remove it from the release config. Keep it only in a debug-overrides block.",
                               risk="Anyone who installs a certificate on the phone can read the app's HTTPS traffic.",
                               retest=retest, path=rel_path, line=line, fp_source="user-certs"))
    if base == "Info.plist":
        if _ATS_ARBITRARY.search(text):
            line = _line_of(text, _ATS_ARBITRARY)
            out.append(Finding("network", "cleartext", "high", "iOS allows plain HTTP (NSAllowsArbitraryLoads)", "%s:%d" % (rel_path, line),
                               "NSAllowsArbitraryLoads is true in Info.plist.",
                               "Remove it. If one legacy host needs HTTP, add an NSExceptionDomains entry for that host only.",
                               risk="Anyone on the same Wi-Fi can read and change the app's traffic.",
                               retest=retest, path=rel_path, line=line, fp_source="ats-arbitrary"))
        elif _ATS_ARBITRARY_WEB.search(text):
            line = _line_of(text, _ATS_ARBITRARY_WEB)
            out.append(Finding("network", "cleartext-webcontent", "low", "iOS allows HTTP in web views", "%s:%d" % (rel_path, line),
                               "NSAllowsArbitraryLoadsInWebContent is true.",
                               "Keep only if the web view must load third-party HTTP pages; never for your own content.",
                               risk="Web content can be tampered with on the network.", retest=retest, path=rel_path, line=line, fp_source="ats-web"))

    if ext in APP_SOURCE_EXT and not _is_server_path(rel_path):
        if _JS_INTERFACE.search(text) and _WEBVIEW_REMOTE.search(text):
            line = _line_of(text, _JS_INTERFACE)
            out.append(Finding("network", "webview-bridge", "high", "WebView exposes native functions to web pages", "%s:%d" % (rel_path, line),
                               "addJavascriptInterface is used in a file that also loads remote content.",
                               "Only expose the interface when loading your own bundled HTML, and check the URL origin before every bridge call.",
                               sure="likely", risk="Any page the WebView loads, including one swapped on the network, can call your native code.",
                               retest=retest, path=rel_path, line=line, fp_source="jsinterface"))
        if _FILE_ACCESS.search(text):
            line = _line_of(text, _FILE_ACCESS)
            out.append(Finding("network", "webview-file-access", "medium", "WebView allows file access from URLs", "%s:%d" % (rel_path, line),
                               "setAllowFileAccess / setAllowUniversalAccessFromFileURLs set to true.",
                               "Set them to false unless you load local files, and never together with remote content.",
                               risk="A malicious page can read the app's private files.", retest=retest, path=rel_path, line=line, fp_source="fileaccess"))
        if _WEBVIEW_DEBUG.search(text):
            line = _line_of(text, _WEBVIEW_DEBUG)
            guarded = bool(re.search(r"BuildConfig\.DEBUG|isDebuggable|__DEV__", text[max(0, _pos_of(text, _WEBVIEW_DEBUG) - 300): _pos_of(text, _WEBVIEW_DEBUG)]))
            out.append(Finding("device", "webview-debug", "low" if guarded else "medium", "WebView remote debugging turned on in code", "%s:%d" % (rel_path, line),
                               "setWebContentsDebuggingEnabled(true)%s." % (" behind a debug check" if guarded else " with no debug check"),
                               "Wrap it in `if (BuildConfig.DEBUG)` so release builds never enable it.",
                               sure="likely" if guarded else "confirmed",
                               risk="Anyone with USB access can inspect and run JavaScript inside the app's web views.",
                               retest="/mobsec:device", path=rel_path, line=line, fp_source="webviewdebug"))
        for m in _HTTP_URL.finditer(text):
            line = text.count("\n", 0, m.start()) + 1
            out.append(Finding("network", "http-url", "medium", "Plain http:// URL in app code", "%s:%d" % (rel_path, line),
                               "A hard-coded http:// address on line %d." % line,
                               "Use https://. If this is a dev server, move it behind a __DEV__ or kDebugMode check.",
                               sure="likely", risk="Data sent to this address can be read on the network.",
                               retest=retest, path=rel_path, line=line, fp_source="http|%s|%d" % (rel_path, line)))
            break
        if _AI_HOSTS.search(text) or _AI_SDK_CLIENT.search(text):
            pat = _AI_HOSTS if _AI_HOSTS.search(text) else _AI_SDK_CLIENT
            line = _line_of(text, pat)
            out.append(Finding("network", "ai-direct-call", "high", "App calls an AI provider directly", "%s:%d" % (rel_path, line),
                               "An AI provider host or SDK client is used in app code, not server code.",
                               "Create one endpoint on your server that holds the provider key, checks the user's login token, and applies a rate limit and spend cap. The app calls that endpoint.",
                               sure="likely", risk="The provider key must be in the app for this to work, and anyone can extract it and spend on your account.",
                               retest=retest, path=rel_path, line=line, fp_source="aidirect"))
        for m in _OAUTH_IN_SCHEME.finditer(text):
            line = text.count("\n", 0, m.start()) + 1
            out.append(Finding("network", "oauth-custom-scheme", "medium", "OAuth or callback redirect uses a custom scheme", "%s:%d" % (rel_path, line),
                               "Redirect URI uses the %s:// scheme." % m.group(1),
                               "Use PKCE (most auth SDKs do by default) and prefer App Links or Universal Links for the redirect.",
                               sure="likely", risk="Another app registering the same scheme can catch the authorisation code.",
                               retest=retest, path=rel_path, line=line, fp_source="oauthscheme|%s" % m.group(1)))
            break
    return out


_COMPONENT = re.compile(r"<(activity|activity-alias|service|receiver|provider)\b([^>]*?)(/>|>(.*?)</\1>)", re.S)
_ATTR = re.compile(r'android:(\w+)\s*=\s*"([^"]*)"')
_ALLOW_BACKUP_TRUE = re.compile(r'android:allowBackup\s*=\s*"true"')
_DEBUGGABLE_TRUE = re.compile(r'android:debuggable\s*=\s*"true"')


def _source_manifest_components(text, rel_path):
    """Exported components and backup flag read from a source AndroidManifest.xml."""
    out = []
    for m in _COMPONENT.finditer(text):
        kind, attr_text, _, body = m.group(1), m.group(2), m.group(3), m.group(4) or ""
        attrs = dict(_ATTR.findall(attr_text))
        name = attrs.get("name", "")
        if attrs.get("exported") != "true" or attrs.get("permission") or attrs.get("readPermission") or attrs.get("writePermission"):
            continue
        if "android.intent.action.MAIN" in body or "android.intent.action.VIEW" in body:
            continue
        if any(s in name for s in ("com.google.", "androidx.", "com.facebook.", "expo.modules.", "io.flutter.")):
            continue
        line = text.count("\n", 0, m.start()) + 1
        sev = "high" if kind == "provider" else "medium"
        out.append(Finding("device", "exported-%s" % kind, sev, "%s %s is exported without a permission" % (kind.capitalize(), name.rsplit(".", 1)[-1] or "?"),
                           "%s:%d" % (rel_path, line), "android:exported=\"true\" and no permission attribute in the source manifest.",
                           "Set android:exported=\"false\" unless another app must start it. If it must be exported, protect it with a permission and validate every input.",
                           sure="likely", risk="Any app on the phone can start it and feed it data.", retest="/mobsec:device", path=rel_path, line=line, fp_source="exported-src|%s" % name))
    if _DEBUGGABLE_TRUE.search(text):
        line = _line_of(text, _DEBUGGABLE_TRUE)
        out.append(Finding("reverse", "debuggable", "critical", "Manifest sets debuggable=true", "%s:%d" % (rel_path, line), "android:debuggable=\"true\" in the source manifest applies to every build type.",
                           "Remove the attribute. Gradle sets it for debug builds automatically.", risk="Release builds will be debuggable.", retest="/mobsec:reverse", path=rel_path, line=line, fp_source="debuggable-src"))
    if _ALLOW_BACKUP_TRUE.search(text):
        line = _line_of(text, _ALLOW_BACKUP_TRUE)
        out.append(Finding("device", "backup-allowed", "low", "allowBackup is explicitly true", "%s:%d" % (rel_path, line), "android:allowBackup=\"true\" in the source manifest.",
                           "Set it to false if the app stores tokens, or add dataExtractionRules that exclude them. The built-app scan rates this by target SDK.",
                           sure="likely", risk="App data may be included in backups; on targets below Android 12, adb backup can pull it.", retest="/mobsec:device", path=rel_path, line=line, fp_source="allowbackup-src"))
    return out


def pinning_present(all_text_sample):
    return bool(_PINNING.search(all_text_sample))


def _pos_of(text, pat):
    m = pat.search(text)
    return m.start() if m else 0


def _line_of(text, pat):
    m = pat.search(text)
    return text.count("\n", 0, m.start()) + 1 if m else 0
