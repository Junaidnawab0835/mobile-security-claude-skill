"""Production readiness: store requirements, release config hygiene, dependencies, leftovers."""
import json
import os
import re

from .model import Finding

RETEST = "/mobsec:release"

# Google Play target SDK requirement. Update yearly. 35 = Android 15, required for new apps and updates from Aug 31, 2025.
PLAY_MIN_TARGET_SDK = 35

_TARGET_SDK = re.compile(r"targetSdk(?:Version)?\s*[=(]?\s*(\d{2})")
_VERSION_CODE = re.compile(r"versionCode\s*[=(]?\s*(\d+)")
_DEBUGGABLE_RELEASE = re.compile(r"(?s)release\s*\{[^}]*debuggable\s*(?:=|\s)\s*true")
_MINIFY_RELEASE_OFF = re.compile(r"(?s)release\s*\{[^}]*(?:minifyEnabled|isMinifyEnabled)\s*(?:=|\s)\s*false")
_ABI_FILTERS = re.compile(r"abiFilters?\s*[\(\+=]*\s*['\"](?:armeabi-v7a|x86)['\"]\s*\)?\s*$", re.M)
_SIGNING_DEBUG_FOR_RELEASE = re.compile(r"(?s)release\s*\{[^}]*signingConfig\s*(?:=|\s)\s*signingConfigs\.debug")
_STAGING_URL = re.compile(r"(?i)https?://(?:[a-z0-9-]+\.)?(?:(?:staging|stage|dev|test|sandbox|localhost)(?=[.:/]|$)|[a-z0-9-]+\.ngrok(?:-free)?\.(?:app|io)|[a-z0-9-]+\.loca\.lt|[a-z0-9-]+\.trycloudflare\.com|10\.0\.2\.2)[a-z0-9./:-]*")
_MOCK_FLAGS = re.compile(r"(?i)\b(?:USE_MOCK|MOCK_API|ENABLE_MOCK|useMock|mockMode|isMock|DEMO_MODE|demoMode|SKIP_AUTH|skipAuth|BYPASS_AUTH|bypassAuth)\b\s*[:=]\s*(?:true|1|['\"]true['\"])")
_DEMO_ACCOUNT = re.compile(r"(?i)\b(?:demo|test)[_-]?(?:user|account|email)\b\s*[:=]\s*['\"][^'\"]+@")
_PRIVACY_URL = re.compile(r"(?i)privacy[_-]?(?:policy)?[_-]?(?:url|link)?\s*[:=]\s*['\"]https?://[^'\"]+")
_PRIVACY_WORD = re.compile(r"(?i)privacy\s*policy")
_DELETE_ACCOUNT = re.compile(r"(?i)delete\s*(?:my\s*)?account|deleteAccount|delete_account|removeAccount|account\s*deletion|deleteUser\(|auth\.admin\.deleteUser|user\.delete\(\)")
_SIGNUP = re.compile(r"(?i)signUp|createUserWithEmailAndPassword|register(?:User)?\(|sign_up|createAccount")
_CRASH_SDK = re.compile(r"(?i)sentry|crashlytics|bugsnag|@datadog|instabug|firebase_crashlytics|react-native-exception-handler")
_ANDROID_PERMISSION = re.compile(r'<uses-permission[^>]*android:name="android\.permission\.([A-Z_]+)"')
_IOS_USAGE_KEYS = {
    "NSCameraUsageDescription": ("camera", re.compile(r"(?i)expo-camera|react-native-camera|react-native-vision-camera|camera\b|AVCaptureDevice|image_picker|ImagePicker")),
    "NSPhotoLibraryUsageDescription": ("photo library", re.compile(r"(?i)expo-image-picker|react-native-image-picker|PHPhotoLibrary|image_picker|ImagePicker|photo_manager")),
    "NSMicrophoneUsageDescription": ("microphone", re.compile(r"(?i)expo-av|Audio\.Recording|AVAudioRecorder|record\b|microphone|flutter_sound")),
    "NSLocationWhenInUseUsageDescription": ("location", re.compile(r"(?i)expo-location|navigator\.geolocation|@react-native-community/geolocation|CLLocationManager|\bgeolocator\b|\blocation:\s*\^|FusedLocationProviderClient|LocationManager\b|requestLocationPermission|ACCESS_FINE_LOCATION|ACCESS_COARSE_LOCATION")),
    "NSContactsUsageDescription": ("contacts", re.compile(r"(?i)expo-contacts|react-native-contacts|CNContactStore|flutter_contacts")),
    "NSUserTrackingUsageDescription": ("tracking", re.compile(r"(?i)ATTrackingManager|expo-tracking-transparency|app_tracking_transparency|facebook|admob|adjust|appsflyer")),
}
PERMISSION_USE_HINTS = {
    "CAMERA": re.compile(r"(?i)camera|CameraX|ImagePicker|image_picker|vision"),
    "RECORD_AUDIO": re.compile(r"(?i)record|audio|microphone|MediaRecorder"),
    "ACCESS_FINE_LOCATION": re.compile(r"(?i)location|geolocat|FusedLocation"),
    "ACCESS_COARSE_LOCATION": re.compile(r"(?i)location|geolocat"),
    "ACCESS_BACKGROUND_LOCATION": re.compile(r"(?i)background.*location|location.*background"),
    "READ_CONTACTS": re.compile(r"(?i)contacts"),
    "READ_SMS": re.compile(r"(?i)sms|otp|SmsRetriever"),
    "RECEIVE_SMS": re.compile(r"(?i)sms|otp|SmsRetriever"),
    "READ_CALL_LOG": re.compile(r"(?i)call ?log"),
    "READ_PHONE_STATE": re.compile(r"(?i)telephony|phone ?state|imei"),
    "READ_EXTERNAL_STORAGE": re.compile(r"(?i)storage|file|download|gallery"),
    "WRITE_EXTERNAL_STORAGE": re.compile(r"(?i)storage|file|download|gallery"),
    "SYSTEM_ALERT_WINDOW": re.compile(r"(?i)overlay|alert window|draw over"),
    "REQUEST_INSTALL_PACKAGES": re.compile(r"(?i)install|apk"),
    "QUERY_ALL_PACKAGES": re.compile(r"(?i)packageManager|getInstalledPackages|installed apps"),
}
DANGEROUS = set(PERMISSION_USE_HINTS)


class ProductionState:
    def __init__(self):
        self.findings = []
        self.privacy_seen = False
        self.delete_account_seen = False
        self.signup_seen = False
        self.crash_sdk_seen = False
        self.android_permissions = {}   # name -> (rel, line)
        self.ios_plist = {}             # rel -> text
        self.source_sample = []
        self.sample_size = 0
        self.app_json_seen = False
        self.staging_hits = []
        self.lockfiles = []

    def add_sample(self, text):
        if self.sample_size < 3 * 1024 * 1024:
            self.source_sample.append(text)
            self.sample_size += len(text)

    def finish(self, framework, stores):
        out = list(self.findings)
        blob = "\n".join(self.source_sample)
        if self.signup_seen and not self.delete_account_seen:
            out.append(Finding("production", "account-deletion-missing", "high", "No account deletion path found", "project",
                               "Sign-up code exists but no delete-account code was found.",
                               "Add an in-app way to delete the account and its data. Google Play and the App Store both require it for apps with account creation.",
                               sure="likely", risk="Store review rejects or removes the app.", retest=RETEST, path="project", fp_source="account-deletion"))
        if not self.privacy_seen:
            out.append(Finding("production", "privacy-policy-missing", "medium", "No privacy policy link found in the project", "project",
                               "No URL or screen mentioning a privacy policy was found in code or config.",
                               "Publish a privacy policy page and link it from the app and the store listing. Both stores require one.",
                               sure="likely", risk="Store review rejects the app.", retest=RETEST, path="project", fp_source="privacy"))
        if not self.crash_sdk_seen:
            out.append(Finding("production", "crash-reporting-missing", "low", "No crash reporting SDK found", "project",
                               "No Sentry, Crashlytics, Bugsnag or similar dependency.",
                               "Add a crash reporter so you learn about crashes in release. Scrub emails and names from reports.",
                               sure="likely", risk="Crashes in production go unnoticed.", retest=RETEST, path="project", fp_source="crash"))
        for perm, (rel, line) in self.android_permissions.items():
            if perm not in DANGEROUS:
                continue
            hint = PERMISSION_USE_HINTS[perm]
            if not hint.search(blob):
                out.append(Finding("production", "permission-unused", "medium", "Permission %s declared but no code seems to use it" % perm, "%s:%d" % (rel, line),
                                   "uses-permission %s in the manifest, with no matching code found in the project." % perm,
                                   "Remove the permission, or justify it in the store's data safety and permissions declarations.",
                                   sure="likely", risk="Store review questions and user distrust. Some permissions need a declaration form.",
                                   retest=RETEST, path=rel, line=line, fp_source="perm|%s" % perm))
        for rel, text in self.ios_plist.items():
            for key, (label, usage) in _IOS_USAGE_KEYS.items():
                if usage.search(blob) and key not in text and framework not in ("expo",):
                    out.append(Finding("production", "ios-usage-string-missing", "medium", "Info.plist lacks %s" % key, rel,
                                       "Code uses the %s but Info.plist has no purpose string for it." % label,
                                       "Add %s with a sentence that says why the app needs the %s. Apple rejects builds without it." % (key, label),
                                       sure="likely", risk="App Store rejection, or a crash when the permission is requested.",
                                       retest=RETEST, path=rel, fp_source="usage|%s" % key))
        return out


def scan_gradle(text, rel_path, state):
    if "/build/" in rel_path or not rel_path.endswith(("build.gradle", "build.gradle.kts")):
        return
    if "app/" not in rel_path and "android/app" not in rel_path and not os.path.basename(os.path.dirname(rel_path)) == "app":
        return
    m = _TARGET_SDK.search(text)
    if m and not re.search(r"targetSdk(?:Version)?\s*[=(]?\s*(?:rootProject|project|libs|flutter\.|findProperty)", text):
        sdk = int(m.group(1))
        if sdk < PLAY_MIN_TARGET_SDK:
            line = text.count("\n", 0, m.start()) + 1
            state.findings.append(Finding("production", "target-sdk-low", "high", "targetSdk %d is below the Google Play minimum (%d)" % (sdk, PLAY_MIN_TARGET_SDK), "%s:%d" % (rel_path, line),
                                          "targetSdk %d in %s." % (sdk, os.path.basename(rel_path)),
                                          "Raise targetSdk to %d and test the behaviour changes. Play refuses new uploads below the yearly minimum." % PLAY_MIN_TARGET_SDK,
                                          risk="Play rejects the upload.", retest=RETEST, path=rel_path, line=line, fp_source="targetsdk"))
    if _DEBUGGABLE_RELEASE.search(text):
        m2 = _DEBUGGABLE_RELEASE.search(text)
        line = text.count("\n", 0, m2.start()) + 1
        state.findings.append(Finding("reverse", "debuggable", "critical", "Release build type is debuggable", "%s:%d" % (rel_path, line),
                                      "debuggable true inside the release block.", "Remove `debuggable true` from the release block.",
                                      risk="Anyone with USB access can read the app's private files and attach a debugger.", retest="/mobsec:reverse", path=rel_path, line=line, fp_source="debuggable-gradle"))
    if _MINIFY_RELEASE_OFF.search(text):
        m2 = _MINIFY_RELEASE_OFF.search(text)
        line = text.count("\n", 0, m2.start()) + 1
        state.findings.append(Finding("reverse", "r8-off", "low", "R8 is off for release", "%s:%d" % (rel_path, line),
                                      "minifyEnabled false in the release block.", "Set `isMinifyEnabled = true` (Kotlin DSL) or `minifyEnabled true`, with `proguard-android-optimize.txt`. This only renames Java and Kotlin code.",
                                      risk="Class and method names are readable. Strings are readable either way.", retest="/mobsec:reverse", path=rel_path, line=line, fp_source="r8off"))
    if _SIGNING_DEBUG_FOR_RELEASE.search(text):
        m2 = _SIGNING_DEBUG_FOR_RELEASE.search(text)
        line = text.count("\n", 0, m2.start()) + 1
        state.findings.append(Finding("reverse", "debug-signing", "high", "Release build signed with the debug keystore", "%s:%d" % (rel_path, line),
                                      "signingConfig signingConfigs.debug inside the release block.",
                                      "Create an upload keystore, store its passwords outside the repo, and sign release with it.",
                                      risk="Play refuses the upload, and anyone can sign an update that installs over your app on test devices.",
                                      retest="/mobsec:reverse", path=rel_path, line=line, fp_source="debugsign"))


def scan_manifest_production(text, rel_path, state):
    if "/build/" in rel_path:
        return
    for m in _ANDROID_PERMISSION.finditer(text):
        state.android_permissions.setdefault(m.group(1), (rel_path, text.count("\n", 0, m.start()) + 1))


CODE_SAMPLE_EXT = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".kt", ".kts", ".java", ".dart", ".swift", ".m", ".vue", ".json", ".yaml", ".yml", ".gradle"}


def scan_general(text, rel_path, ext, state):
    if ext in CODE_SAMPLE_EXT and os.path.basename(rel_path) != "AndroidManifest.xml":
        state.add_sample(text)
    if _PRIVACY_URL.search(text) or _PRIVACY_WORD.search(text):
        state.privacy_seen = True
    if _DELETE_ACCOUNT.search(text):
        state.delete_account_seen = True
    if _SIGNUP.search(text):
        state.signup_seen = True
    if _CRASH_SDK.search(text) and os.path.basename(rel_path) in ("package.json", "pubspec.yaml", "Podfile", "build.gradle", "build.gradle.kts", "app.json"):
        state.crash_sdk_seen = True
    if os.path.basename(rel_path) == "Info.plist":
        state.ios_plist[rel_path] = text
    if ext in (".js", ".ts", ".tsx", ".jsx", ".dart", ".kt", ".java", ".swift", ".json", ".env", ".xml", ".plist") and "test" not in rel_path.lower():
        for m in _STAGING_URL.finditer(text):
            line = text.count("\n", 0, m.start()) + 1
            guarded = bool(re.search(r"__DEV__|kDebugMode|BuildConfig\.DEBUG|NODE_ENV|#if DEBUG", text[max(0, m.start() - 400): m.start()]))
            if guarded:
                break
            state.findings.append(Finding("production", "staging-url", "medium", "Development or staging address in app code", "%s:%d" % (rel_path, line),
                                          "A staging, dev, localhost or tunnel URL on line %d with no debug guard nearby." % line,
                                          "Pick the URL from the build type: __DEV__, kDebugMode, BuildConfig.DEBUG or an EAS build profile.",
                                          sure="likely", risk="Release users hit your staging server, or the app breaks when the tunnel closes.",
                                          retest=RETEST, path=rel_path, line=line, fp_source="staging|%s" % rel_path))
            break
        m = _MOCK_FLAGS.search(text)
        if m:
            line = text.count("\n", 0, m.start()) + 1
            state.findings.append(Finding("production", "mock-flag", "high", "Mock, demo or skip-auth flag set to true", "%s:%d" % (rel_path, line),
                                          "A flag such as USE_MOCK or SKIP_AUTH is true.", "Set it from the build type, and make sure release builds cannot turn it on.",
                                          sure="likely", risk="Release users may bypass login or see fake data.", retest=RETEST, path=rel_path, line=line, fp_source="mock|%s" % rel_path))
        m = _DEMO_ACCOUNT.search(text)
        if m:
            line = text.count("\n", 0, m.start()) + 1
            state.findings.append(Finding("production", "demo-account", "medium", "Demo or test account in code", "%s:%d" % (rel_path, line),
                                          "A test account email is hard-coded.", "Remove it from release builds. Test accounts should live only in your test tooling.",
                                          sure="likely", risk="Anyone can log in as the test account.", retest=RETEST, path=rel_path, line=line, fp_source="demoacct|%s" % rel_path))


def scan_lockfile_vulns(root, rel_path, text, state):
    """Record lockfiles; the actual vulnerability check calls npm audit / pub outdated only when available."""
    base = os.path.basename(rel_path)
    if base in ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "pubspec.lock", "Podfile.lock", "bun.lockb"):
        state.lockfiles.append(rel_path)
