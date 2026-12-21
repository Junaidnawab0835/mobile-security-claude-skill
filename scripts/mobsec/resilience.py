"""Resilience: which tamper and reverse-engineering protections the app has, read from source.

OWASP treats these controls as defence in depth: they slow an attacker down, they do not stop one.
So missing controls are reported only for app types where they matter (payments, health, video and
paid content), and never above medium unless a profile raises them.
"""
import re

from .model import Finding

# A RASP SDK covers several controls at once.
_RASP = re.compile(r"(?i)freerasp|talsec|appdome|dexguard|ixguard|promon|guardsquare|approov|zimperium|appsealing|liapp|jscrambler")

CONTROLS = [
    {"rule": "root-detection-missing", "label": "Root and jailbreak detection",
     "pattern": r"(?i)jail-?monkey|RootBeer|isJailBroken|isJailbroken|isRooted|flutter_jailbreak_detection|safe_device|detectJailbreak|/system/xbin/su|/Applications/Cydia\.app|cydia://|react-native-root-detection|IOSSecuritySuite|amIJailbroken|trust_fall",
     "fix": "Add root and jailbreak detection (RootBeer, IOSSecuritySuite, flutter_jailbreak_detection, jail-monkey, or a RASP SDK such as freeRASP) and decide what the app does: warn, limit features, or report to your server.",
     "risk": "On a rooted or jailbroken phone, other apps and tools can read your app's files and change it while it runs."},
    {"rule": "debugger-detection-missing", "label": "Debugger detection",
     "pattern": r"Debug\.isDebuggerConnected|Debug\.waitingForDebugger|PT_DENY_ATTACH|P_TRACED|amIDebugged|isDebuggerAttached|isDebugged\b|denyDebugger|kinfo_proc",
     "fix": "Check for an attached debugger at start and before sensitive actions (Debug.isDebuggerConnected on Android, sysctl with P_TRACED on iOS), or use a RASP SDK.",
     "risk": "A debugger can pause the app, read keys from memory and skip checks such as the paid-feature gate."},
    {"rule": "hook-detection-missing", "label": "Hook detection (Frida, Xposed, Substrate)",
     "pattern": r"(?i)frida|xposed|substrate|libsubstrate|isHooked|amIReverseEngineered|amIRuntimeHooked|lsposed|magisk",
     "fix": "Detect instrumentation frameworks (Frida, Xposed, Substrate) with a RASP SDK or IOSSecuritySuite's amIReverseEngineered, and react on the server side.",
     "risk": "Hooking tools change what the app's functions return, for example turning a failed purchase check into a success."},
    {"rule": "emulator-detection-missing", "label": "Emulator detection",
     "pattern": r"(?i)ro\.kernel\.qemu|Build\.FINGERPRINT[^\n]{0,40}generic|goldfish|ranchu|isEmulator|isPhysicalDevice|amIRunInEmulator|targetEnvironment\(simulator\)|TARGET_OS_SIMULATOR|react-native-device-info",
     "fix": "Detect emulators for sensitive flows (device_info_plus isPhysicalDevice, react-native-device-info isEmulator, IOSSecuritySuite) and pair it with server-side attestation.",
     "risk": "Attackers automate fraud and analysis on emulators."},
    {"rule": "attestation-missing", "label": "App and device attestation (Play Integrity, App Attest, App Check)",
     "pattern": r"(?i)play[:_-]?integrity|IntegrityManager|StandardIntegrityManager|app_integrity|DCAppAttestService|DCDevice|DeviceCheck|firebase_app_check|app-check|FirebaseAppCheck|AppCheck|react-native-google-play-integrity|expo-app-integrity|safetynet",
     "fix": "Use Play Integrity on Android and App Attest on iOS (or Firebase App Check, which wraps both), and have your server reject requests without a valid token.",
     "risk": "Your server cannot tell your real app from a modified copy or a script calling your API."},
    {"rule": "integrity-check-missing", "label": "Signature and tamper checks",
     "pattern": r"GET_SIGNING_CERTIFICATES|GET_SIGNATURES|signingInfo|apkContentsSigners|getInstallerPackageName|getInstallSourceInfo|SecCodeCheckValidity|amITampered|checkSignature|package_info_plus[^\n]{0,80}buildSignature|buildSignature",
     "fix": "Check at runtime that the app is signed with your certificate and was installed from the store, or rely on Play Integrity and App Attest verdicts checked on your server.",
     "risk": "A repackaged copy of your app, with checks removed or malware added, runs without noticing."},
]
_COMPILED = [(c, re.compile(c["pattern"])) for c in CONTROLS]
_SCREEN_LOCK = re.compile(r"isDeviceSecure|isKeyguardSecure|deviceOwnerAuthentication|canEvaluatePolicy|isDeviceSupported|canAuthenticate|hasHardwareAsync|isEnrolledAsync|getEnrolledLevelAsync")
APPLIES_TO = ("payments", "health", "video")


class ResilienceState(object):
    def __init__(self):
        self.seen = set()
        self.rasp = None
        self.screen_lock = False

    def observe(self, text):
        if self.rasp is None:
            m = _RASP.search(text)
            if m:
                self.rasp = m.group(0)
        for c, rx in _COMPILED:
            if c["rule"] not in self.seen and rx.search(text):
                self.seen.add(c["rule"])
        if not self.screen_lock and _SCREEN_LOCK.search(text):
            self.screen_lock = True

    def summary(self):
        return {"rasp_sdk": self.rasp, "present": sorted(self.seen)}

    def finish(self, profiles):
        if not any(p in APPLIES_TO for p in profiles or []):
            return []
        if self.rasp:
            return []  # a RASP SDK covers these controls; its configuration is out of scope
        out = []
        which = ", ".join(p for p in profiles if p in APPLIES_TO)
        for c in CONTROLS:
            if c["rule"] in self.seen:
                continue
            out.append(Finding("resilience", c["rule"], "low", "No %s found" % c["label"].lower(), "project",
                               "No code or library for %s was found. Reported because the app type is %s." % (c["label"].lower(), which),
                               c["fix"], sure="likely", risk=c["risk"] + " This slows attackers down; server-side checks matter more.",
                               retest="/mobsec:resilience", path="project", fp_source="res|%s" % c["rule"]))
        if ("payments" in profiles or "health" in profiles) and not self.screen_lock:
            out.append(Finding("resilience", "screen-lock-check-missing", "low", "App does not check that the phone has a screen lock", "project",
                               "No call such as KeyguardManager.isDeviceSecure or LAContext.canEvaluatePolicy was found.",
                               "Check that a screen lock is set before showing payment or health data, and ask the user to set one if not.",
                               sure="likely", risk="On a phone without a lock, anyone who picks it up sees the data.", retest="/mobsec:resilience",
                               path="project", fp_source="res|screenlock"))
        return out
