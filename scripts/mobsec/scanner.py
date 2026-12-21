"""Source scan orchestration: walks the project once and feeds every check."""
import os
import re

from . import backend as backend_mod
from . import production as production_mod
from . import privacy as privacy_mod
from . import resilience as resilience_mod
from . import platform_checks
from . import static_rules
from .detect import dependencies
from .keys import scan_text_for_keys, scan_file_name, scan_expo_extra
from .logs import scan_text_for_logs
from .model import Finding, NotTested
from .network import scan_text_for_network, pinning_present
from .strings import extract_strings
from .walker import Walker, TEXT_EXTENSIONS

CODE_EXT = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".kt", ".kts", ".java", ".dart", ".swift", ".m", ".vue", ".svelte"}
_FLAG_SECURE = re.compile(r"FLAG_SECURE|preventScreenCaptureAsync|usePreventScreenCapture|FlutterWindowManager|ScreenProtector|screen_protector|isCaptured|userDidTakeScreenshotNotification|secureTextEntry.*captur|ScreenCaptureProtection|react-native-screen-capture|react-native-prevent-screenshot")
_PLAIN_STORAGE_TOKEN = re.compile(r"(?i)(?:AsyncStorage\.setItem|SharedPreferences|getSharedPreferences|UserDefaults(?:\.standard)?\.set|NSUserDefaults\s+standardUserDefaults\]\s*setObject|localStorage\.setItem|Hive\.box|\bbox\.put|prefs\.setString|sharedPreferences\.setString|GetStorage\(\)\.write|\bstorage\.write|MMKV[^;\n]{0,40}\.(?:set|encode)|Preferences\.set|@AppStorage|dataStore\.edit|edit\(\)\s*\.putString)\s*\(?[^;\n]{0,120}?\b(?:token|jwt|session|password|refresh|secret|api[_-]?key)\b")
_SECURE_STORAGE = re.compile(r"(?i)expo-secure-store|SecureStore\.|flutter_secure_storage|EncryptedSharedPreferences|react-native-keychain|Keychain\.|SecItemAdd|KeychainAccess|react-native-encrypted-storage|EncryptedStorage")
_ROOT_CHECK = re.compile(r"(?i)jail-?monkey|RootBeer|isJailBroken|isRooted|flutter_jailbreak_detection|freerasp|safe_device|detectJailbreak")


class SourceScan:
    def __init__(self, root, config, framework, backends, profiles, stores):
        self.root = os.path.abspath(root)
        self.config = config
        self.framework = framework
        self.backends = backends
        self.profiles = profiles
        self.stores = stores
        self.findings = []
        self.not_tested = []
        self.not_scanned = []
        self.stats = {"files": 0, "text_files": 0, "bytes": 0}
        self.backend_state = backend_mod.BackendState()
        self.production_state = production_mod.ProductionState()
        self.sample = []
        self.sample_size = 0
        self.plain_storage_hits = []
        self.secure_storage_seen = False
        self.flag_secure_seen = False
        self.root_check_seen = False
        self.sensitive_screen_files = []
        self.privacy_state = privacy_mod.PrivacyState()
        self.resilience_state = resilience_mod.ResilienceState()
        self.platform_state = platform_checks.PlatformState()
        self.data_declarations = []
        self.resilience_summary = None

    def _sample(self, text):
        if self.sample_size < 2 * 1024 * 1024:
            self.sample.append(text)
            self.sample_size += len(text)

    def run(self, checks):
        walker = Walker(self.root, ignore_paths=self.config.ignore_paths)
        do_keys = "keys" in checks
        do_logs = "logs" in checks
        do_network = "network" in checks
        do_backend = "backend" in checks
        do_production = "production" in checks
        do_device = "device" in checks
        do_crypto = "crypto" in checks
        do_resilience = "resilience" in checks
        rule_checks = {c for c in ("network", "crypto", "device", "resilience", "logs", "production") if c in checks}
        for full, rel in walker.files():
            self.stats["files"] += 1
            ext = os.path.splitext(rel)[1].lower()
            base = os.path.basename(rel)
            if do_keys:
                self.findings.extend(scan_file_name(rel))
            text, mode = walker.read_text(full)
            if mode == "strings":
                if do_keys and ext not in (".png", ".jpg", ".jpeg", ".gif", ".webp", ".mp4", ".mp3", ".ttf", ".otf", ".woff", ".woff2", ".zip", ".jar", ".aar", ".apk", ".aab", ".ipa", ".pdf"):
                    data = walker.read_bytes(full, 16 * 1024 * 1024)
                    for s, _ in extract_strings(data, min_len=16, limit=50000):
                        self.findings.extend(scan_text_for_keys(s, rel, in_build=False))
                continue
            if text is None:
                continue
            self.stats["text_files"] += 1
            self.stats["bytes"] += len(text)
            if ext in CODE_EXT:
                self._sample(text)
            if do_keys:
                self.findings.extend(scan_text_for_keys(text, rel, in_build=False, context_text=rel))
                if base in ("app.json", "app.config.js", "app.config.ts", "app.config.mjs"):
                    self.findings.extend(scan_expo_extra(text, rel))
            if do_logs and ext in CODE_EXT and not backend_mod.is_server_file(rel, ext):
                self.findings.extend(scan_text_for_logs(text, rel, ext))
            if do_network:
                self.findings.extend(scan_text_for_network(text, rel, ext, self.framework))
            if do_backend:
                if ext == ".sql":
                    backend_mod.scan_sql(text, rel, self.backend_state)
                elif ext == ".rules" or base in ("firestore.rules", "storage.rules"):
                    backend_mod.scan_firebase_rules(text, rel, self.backend_state)
                elif base in ("database.rules.json",) or (base.endswith(".json") and "rules" in base and '".read"' in text):
                    backend_mod.scan_rtdb_rules(text, rel, self.backend_state)
                elif backend_mod.is_server_file(rel, ext):
                    backend_mod.scan_server_code(text, rel, self.backend_state)
            if rule_checks:
                self.findings.extend(static_rules.scan_text(text, rel, ext, rule_checks))
            if (do_network or do_device) and (ext in CODE_EXT or ext in (".xml", ".plist")):
                self.platform_state.observe(text, rel, ext, base)
            if do_resilience and (ext in CODE_EXT or base in ("package.json", "pubspec.yaml", "build.gradle", "build.gradle.kts", "Podfile")):
                self.resilience_state.observe(text)
            if do_device and (ext in CODE_EXT or ext == ".xml"):
                self.findings.extend(static_rules.scan_inputs(text, rel, ext))
            if do_production:
                self.privacy_state.observe(rel, text, base)
                production_mod.scan_general(text, rel, ext, self.production_state)
                if base in ("build.gradle", "build.gradle.kts"):
                    production_mod.scan_gradle(text, rel, self.production_state)
                if base == "AndroidManifest.xml":
                    production_mod.scan_manifest_production(text, rel, self.production_state)
                production_mod.scan_lockfile_vulns(self.root, rel, text, self.production_state)
            if do_device and ext in CODE_EXT:
                if _SECURE_STORAGE.search(text):
                    self.secure_storage_seen = True
                if _FLAG_SECURE.search(text):
                    self.flag_secure_seen = True
                if _ROOT_CHECK.search(text):
                    self.root_check_seen = True
                m = _PLAIN_STORAGE_TOKEN.search(text)
                if m and not backend_mod.is_server_file(rel, ext):
                    self.plain_storage_hits.append((rel, text.count("\n", 0, m.start()) + 1, m.group(0)[:100]))
                low = base.lower()
                if any(w in low for w in ("login", "signin", "payment", "checkout", "card", "wallet", "balance", "player", "video", "chat", "message", "record", "health")):
                    self.sensitive_screen_files.append(rel)
        if walker.hit_limit:
            self.not_tested.append(NotTested("source", "size-limit", "stopped reading text after 500 MB"))
        self.not_scanned = [(p, r) for p, r in walker.skipped if r in ("ignore_paths", "symlink")]
        if do_backend:
            self.findings.extend(self.backend_state.finish(self.backends))
            if "supabase" in self.backends and not self.backend_state.saw_sql:
                self.not_tested.append(NotTested("backend-supabase", "rules-in-dashboard", "no .sql migrations in the repo; export RLS policies with `supabase db dump` or write migrations"))
            if "firebase" in self.backends and not self.backend_state.saw_firebase_rules:
                self.not_tested.append(NotTested("backend-firebase", "rules-in-dashboard", "no firestore.rules, storage.rules or database.rules.json in the repo; deploy rules from files"))
            if "custom-api" in self.backends and not self.backend_state.saw_api:
                self.not_tested.append(NotTested("backend-api", "no-source", "no server code found under api/, server/, backend/ or functions/"))
        if do_production:
            self.findings.extend(self.production_state.finish(self.framework, self.stores))
            deps = dependencies(self.root)
            self.findings.extend(privacy_mod.finish(self.privacy_state, deps, self.stores, self.framework))
            self.data_declarations = privacy_mod.data_declarations(deps)
            vulns, nt = privacy_mod.dependency_vulns(self.root, self.privacy_state.lockfiles)
            self.findings.extend(vulns)
            self.not_tested.extend(nt)
        if do_device:
            self._device_static()
        if do_network or do_device:
            wanted = {c for c in ("network", "device") if c in checks}
            self.findings.extend(f for f in self.platform_state.finish(self.profiles, self.stores, self.framework) if f.check in wanted)
        if do_resilience:
            self.findings.extend(self.resilience_state.finish(self.profiles))
            self.resilience_summary = self.resilience_state.summary()
        if do_network:
            blob = "\n".join(self.sample)
            own_api = bool(set(self.backends or []) - {"none", "revenuecat", "stripe-only"})
            if blob and own_api and not pinning_present(blob) and any(p in self.profiles for p in ("payments", "health")):
                self.findings.append(Finding("network", "pinning-missing", "medium", "No certificate pinning on a payments or health app", "project",
                                             "No pinning library or configuration found in the code.",
                                             "Pin your API's certificate or public key (OkHttp CertificatePinner, NSPinnedDomains, TrustKit, react-native-ssl-pinning, http_certificate_pinning). Plan for certificate rotation.",
                                             sure="likely", risk="A user who installs a root certificate, or a compromised CA, can read API traffic.", retest="/mobsec:network", path="project", fp_source="pinning"))
        return self

    def _device_static(self):
        for rel, line, snippet in self.plain_storage_hits[:10]:
            self.findings.append(Finding("device", "plain-token-storage", "high", "Token or password saved in plain storage", "%s:%d" % (rel, line),
                                         "Plain storage call with a token-like value: %s" % snippet,
                                         "Use expo-secure-store, react-native-keychain, flutter_secure_storage, EncryptedSharedPreferences or the iOS Keychain for tokens.",
                                         sure="likely", risk="On a rooted phone, a debuggable build, or via backup, the token is readable and reusable.",
                                         retest="/mobsec:device", path=rel, line=line, fp_source="plainstore|%s|%d" % (rel, line)))
        if self.sensitive_screen_files and not self.flag_secure_seen:
            sev = "high" if any(p in self.profiles for p in ("video", "payments", "health")) else "low"
            names = ", ".join(os.path.basename(f) for f in self.sensitive_screen_files[:4])
            self.findings.append(Finding("device", "screen-capture-allowed", sev, "Sensitive screens allow screenshots and recording", self.sensitive_screen_files[0],
                                         "Screens such as %s exist and no screen-capture protection call was found anywhere in the code." % names,
                                         "Android: set FLAG_SECURE on the activity or use expo-screen-capture / a Flutter screen-protect plugin. iOS: detect UIScreen.isCaptured and hide content; use DRM for paid video.",
                                         sure="likely", risk="Screen recorders and other apps with capture permission can copy what is on screen%s." % (" , which matters for paid content and payments" if sev == "high" else ""),
                                         retest="/mobsec:device", path=self.sensitive_screen_files[0], fp_source="flagsecure"))
