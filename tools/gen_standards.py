"""Generates rules/standards.json from OWASP MASTG and MASWE metadata.

Usage: python3 tools/gen_standards.py <mastg_meta.json> > rules/standards.json
The metadata file is produced by reading the frontmatter of every test in a clone of
github.com/OWASP/mastg (tests/ and tests-beta/) and every weakness in github.com/OWASP/maswe.
"""
import json
import sys

meta = json.load(open(sys.argv[1]))
T = meta["tests"]

# check.rule -> MASTG test numbers, extra MASWE ids, OWASP API Security Top 10 (2023) item
RULES = {
    "keys.*": {"maswe": ["MASWE-0004"]},
    "logs.*": {"mastg": ["0231", "0297"]},
    "reverse.debuggable": {"mastg": ["0226", "0261"]},
    "reverse.test-only": {"maswe": ["MASWE-0063"]},
    "reverse.debug-compile": {"maswe": ["MASWE-0063"]},
    "reverse.dev-bundle": {"maswe": ["MASWE-0063"]},
    "reverse.flutter-debug": {"maswe": ["MASWE-0063"]},
    "reverse.source-map": {"maswe": ["MASWE-0061"]},
    "reverse.r8-off": {"mastg": ["0368"]},
    "reverse.flutter-not-obfuscated": {"mastg": ["0368"]},
    "reverse.plain-js-bundle": {"maswe": ["MASWE-0059"]},
    "reverse.bundled-database": {"maswe": ["MASWE-0004"]},
    "reverse.debug-certificate": {"mastg": ["0224"]},
    "reverse.debug-signing": {"mastg": ["0224"]},
    "device.webview-debug": {"mastg": ["0227"]},
    "device.backup-allowed": {"mastg": ["0262"]},
    "device.plain-token-storage": {"mastg": ["0287", "0300"]},
    "device.screen-capture-allowed": {"mastg": ["0291"]},
    "device.root-detection-missing": {"mastg": ["0324", "0240"]},
    "device.file-sharing": {"mastg": ["0303"]},
    "device.exported-activity": {"mastg": ["0364"]},
    "device.exported-service": {"mastg": ["0365"]},
    "device.exported-receiver": {"mastg": ["0366"]},
    "device.exported-provider": {"mastg": ["0355", "0357"]},
    "device.external-storage": {"mastg": ["0202"]},
    "device.broad-storage-permission": {"mastg": ["0202"]},
    "device.clipboard-sensitive": {"mastg": ["0276", "0278", "0279", "0280"], "maswe": ["MASWE-0030"]},
    "device.password-unmasked": {"mastg": ["0316", "0346"]},
    "device.keyboard-cache": {"mastg": ["0258", "0313"]},
    "device.notification-sensitive": {"mastg": ["0315"]},
    "network.cleartext": {"mastg": ["0235", "0322"]},
    "network.cleartext-webcontent": {"mastg": ["0322"]},
    "network.http-url": {"mastg": ["0233", "0321"]},
    "network.user-certs-trusted": {"mastg": ["0286", "0285"]},
    "network.pinning-missing": {"mastg": ["0242", "0385"]},
    "network.webview-bridge": {"mastg": ["0334", "0376"]},
    "network.webview-file-access": {"mastg": ["0252"]},
    "network.applink-unverified": {"mastg": ["0393"]},
    "network.custom-scheme": {"mastg": ["0394", "0370"]},
    "network.oauth-custom-scheme": {"maswe": ["MASWE-0029"]},
    "network.ai-direct-call": {"maswe": ["MASWE-0004"]},
    "network.tls-trust-all": {"mastg": ["0282", "0283", "0284", "0396", "0397"]},
    "network.tls-old": {"mastg": ["0217", "0343"]},
    "network.ats-weak-tls": {"mastg": ["0342"]},
    "network.ats-insecure-exception": {"mastg": ["0322", "0342"]},
    "network.pendingintent-mutable": {"mastg": ["0381"]},
    "network.implicit-intent-sensitive": {"mastg": ["0374"]},
    "network.fileprovider-broad": {"mastg": ["0357"]},
    "network.safebrowsing-off": {"mastg": ["0399"]},
    "network.webview-untrusted-url": {"mastg": ["0398", "0332"]},
    "crypto.weak-cipher": {"mastg": ["0221", "0210"]},
    "crypto.ecb-mode": {"mastg": ["0232", "0317"]},
    "crypto.weak-hash": {"mastg": ["0211"]},
    "crypto.insecure-random": {"mastg": ["0204", "0311"]},
    "crypto.hardcoded-key": {"mastg": ["0212", "0213", "0214"]},
    "crypto.static-iv": {"maswe": ["MASWE-0007"]},
    "production.permission-unused": {"mastg": ["0254"]},
    "production.ios-usage-string-missing": {"mastg": ["0360"]},
    "production.target-sdk-low": {"maswe": ["MASWE-0042"]},
    "production.privacy-policy-missing": {"maswe": ["MASWE-0072"]},
    "production.account-deletion-missing": {"maswe": ["MASWE-0076"]},
    "production.staging-url": {"maswe": ["MASWE-0061"]},
    "production.mock-flag": {"maswe": ["MASWE-0061"]},
    "production.demo-account": {"maswe": ["MASWE-0061"]},
    "production.deps-vulnerable": {"mastg": ["0272", "0273", "0274", "0275"]},
    "production.att-missing": {"maswe": ["MASWE-0078"]},
    "production.privacy-manifest-missing": {"mastg": ["0281"]},
    "production.privacy-manifest-tracking": {"mastg": ["0281"]},
    "resilience.root-detection-missing": {"mastg": ["0324", "0240"]},
    "resilience.debugger-detection-missing": {"mastg": ["0352", "0401"]},
    "resilience.hook-detection-missing": {"maswe": ["MASWE-0065"]},
    "resilience.emulator-detection-missing": {"maswe": ["MASWE-0053"]},
    "resilience.attestation-missing": {"maswe": ["MASWE-0054", "MASWE-0056"]},
    "resilience.integrity-check-missing": {"mastg": ["0338", "0387"]},
    "resilience.apk-v1-only": {"mastg": ["0224"]},
    "resilience.weak-signing-key": {"mastg": ["0225"]},
    "resilience.native-debug-symbols": {"mastg": ["0288", "0219"]},
    "resilience.native-no-pie": {"mastg": ["0222", "0228"]},
    "resilience.native-no-canary": {"mastg": ["0223", "0229"]},
    "resilience.no-arc": {"mastg": ["0230"]},
    "resilience.strictmode": {"mastg": ["0265"]},
    "resilience.screen-lock-check-missing": {"mastg": ["0247", "0248"]},
    "resilience.biometric-no-crypto": {"mastg": ["0327", "0266"]},
    "resilience.biometric-fallback": {"mastg": ["0326", "0268"]},
    "resilience.biometric-enrollment": {"mastg": ["0328", "0270"]},
    "crypto.short-key": {"mastg": ["0208", "0209"]},
    "crypto.key-multi-purpose": {"mastg": ["0307"]},
    "crypto.explicit-provider": {"mastg": ["0312"]},
    "network.sslsocket-no-hostname": {"mastg": ["0234"]},
    "network.pin-expired": {"mastg": ["0243"]},
    "network.webview-content-access": {"mastg": ["0250"]},
    "network.security-provider-not-updated": {"mastg": ["0295"]},
    "network.uiwebview": {"mastg": ["0331"]},
    "network.unsafe-deserialization": {"mastg": ["0337"]},
    "network.provider-sql-injection": {"mastg": ["0339"]},
    "network.url-scheme-source": {"mastg": ["0371"]},
    "network.webview-js-world": {"mastg": ["0379"]},
    "production.min-sdk-old": {"mastg": ["0245"]},
    "device.backup-exclusion-hint": {"mastg": ["0215"]},
    "device.ios-documents-shared": {"mastg": ["0303"]},
    "device.overlay-protection-missing": {"mastg": ["0340"]},
    "logs.analytics-email": {"mastg": ["0318"]},
    "logs.crash-user-data": {"mastg": ["0318"]},
    "logs.implementation-details": {"mastg": ["0358"]},
    "resilience.biometric-no-confirmation": {"mastg": ["0329"]},
    "resilience.biometric-validity": {"mastg": ["0330"]},
    "resilience.code-signature-old": {"mastg": ["0220"]},
    "backend.rls-missing": {"api": "API1:2023 Broken Object Level Authorization"},
    "backend.rls-disabled": {"api": "API1:2023 Broken Object Level Authorization"},
    "backend.rls-no-policy": {"api": "API1:2023 Broken Object Level Authorization"},
    "backend.rls-policy-true": {"api": "API1:2023 Broken Object Level Authorization"},
    "backend.grant-anon-write": {"api": "API1:2023 Broken Object Level Authorization"},
    "backend.firebase-open": {"api": "API1:2023 Broken Object Level Authorization"},
    "backend.firebase-any-user": {"api": "API1:2023 Broken Object Level Authorization"},
    "backend.ownership-missing": {"api": "API1:2023 Broken Object Level Authorization"},
    "backend.route-no-auth": {"api": "API2:2023 Broken Authentication"},
    "backend.rate-limit-missing": {"api": "API4:2023 Unrestricted Resource Consumption"},
    "backend.purchase-client-trusted": {"api": "API6:2023 Unrestricted Access to Sensitive Business Flows"},
}

# Tests that need a running app, a proxy or instrumentation. Listed as not tested, by profile.
NEEDS_TESTER = [
    ("0236", "Watch real traffic for plain HTTP", "all"),
    ("0218", "Watch real traffic for old TLS versions (Android)", "all"),
    ("0348", "Watch real traffic for old TLS versions (iOS)", "all"),
    ("0244", "Confirm pinning holds against an intercepting proxy", ["payments", "health"]),
    ("0206", "Capture traffic and compare personal data sent with what the privacy labels declare", "all"),
    ("0207", "Read the app sandbox on a rooted device after use and look for unencrypted personal data", ["payments", "health", "social"]),
    ("0302", "Same check on iOS: files in the app container after use", ["payments", "health", "social"]),
    ("0216", "Make a backup and look inside it", ["payments", "health"]),
    ("0289", "Background the app on Android and check the recents screenshot", ["payments", "health", "video"]),
    ("0290", "Background the app on iOS and check the app switcher snapshot", ["payments", "health", "video"]),
    ("0325", "Run the app on a rooted device and confirm root detection reacts", ["payments", "health"]),
    ("0341", "Attach Frida and confirm hook detection reacts", ["payments", "health"]),
    ("0353", "Attach a debugger and confirm detection reacts", ["payments", "health"]),
    ("0404", "Check what accessibility services can read on sensitive screens", ["payments", "health"]),
]

used = set()
rules = {}
for key, v in RULES.items():
    tests = ["MASTG-TEST-%s" % t for t in v.get("mastg", [])]
    maswe = list(v.get("maswe", []))
    for t in v.get("mastg", []):
        for w in T[t]["maswe"]:
            if w not in maswe:
                maswe.append(w)
        used.add(t)
    entry = {"mastg": tests, "maswe": maswe}
    if v.get("api"):
        entry["api"] = v["api"]
    rules[key] = entry
for t, _, _ in NEEDS_TESTER:
    used.add(t)

tests = {}
for t in sorted(used):
    o = T[t]
    tests["MASTG-TEST-%s" % t] = {"title": o["title"], "platform": o["platform"], "maswe": o["maswe"], "status": o.get("status") or "current"}

def kind(o):
    t = o.get("type") or ""
    st = o.get("status") or ""
    if st in ("deprecated", "placeholder"):
        return st
    if "dynamic" in t and "static" not in t:
        return "dynamic"
    if "manual" in t:
        return "manual"
    return "static"


catalog = {"MASTG-TEST-%s" % t: [o["platform"], kind(o)] for t, o in sorted(T.items())}

out = {
    "_source": "OWASP MASTG (github.com/OWASP/mastg) and MASWE (github.com/OWASP/maswe), CC BY-SA 4.0. Ids and titles read from the test and weakness files.",
    "totals": {"mastg_tests": len(T), "android": sum(1 for o in T.values() if o["platform"] == "android"),
               "ios": sum(1 for o in T.values() if o["platform"] == "ios"), "maswe": len(meta["maswe"])},
    "rules": rules,
    "tests": tests,
    "maswe": meta["maswe"],
    "catalog": catalog,
    "needs_tester": [{"test": "MASTG-TEST-%s" % t, "what": w, "profiles": p} for t, w, p in NEEDS_TESTER],
}
json.dump(out, sys.stdout, indent=1)
sys.stdout.write("\n")
