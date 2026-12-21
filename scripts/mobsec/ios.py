"""IPA scanning without external tools: Info.plist, provisioning profile, Mach-O encryption flag, bundles and assets."""
import io
import os
import plistlib
import re
import struct
import zipfile

from .keys import scan_text_for_keys, scan_file_name
from .model import Finding, NotTested
from .strings import extract_strings, looks_binary

MAX_ENTRY = 64 * 1024 * 1024
HERMES_MAGIC = b"\xc6\x03\xc6\x03\xc6\x03\x19\x1f"
PREMIUM_WORDS = re.compile(r"(?i)\b(?:isPremium|is_premium|isPro\b|isProUser|hasPremium|unlockAll|isSubscribed|hasSubscription|premiumUnlocked|isPaid|bypassPaywall|isAdmin)\b")
TEXT_EXT = (".json", ".xml", ".txt", ".js", ".html", ".css", ".plist", ".strings", ".env", ".yaml", ".yml", ".md", ".pem", ".key")

LC_ENCRYPTION_INFO = 0x21
LC_ENCRYPTION_INFO_64 = 0x2C


class IpaResult:
    def __init__(self, path):
        self.path = path
        self.kind = "ipa"
        self.bundle_id = None
        self.version = None
        self.framework = "ios"
        self.findings = []
        self.not_tested = []
        self.info = {}
        self.encrypted = None
        self.strings_sample = []

    def add(self, f):
        self.findings.append(f)


def macho_encryption(data):
    """Return cryptid (0/1) from LC_ENCRYPTION_INFO, or None if not found. Handles fat binaries (first arm64 slice)."""
    if len(data) < 32:
        return None
    magic = struct.unpack_from(">I", data, 0)[0]
    offset = 0
    if magic in (0xcafebabe, 0xcafebabf):
        nfat = struct.unpack_from(">I", data, 4)[0]
        best = None
        for i in range(min(nfat, 8)):
            cputype, cpusub, off, size = struct.unpack_from(">IIII", data, 8 + i * 20)[:4]
            if best is None or cputype == 0x0100000c:   # arm64
                best = off
        if best is None:
            return None
        offset = best
    magic = struct.unpack_from("<I", data, offset)[0]
    if magic == 0xfeedfacf:
        ncmds = struct.unpack_from("<I", data, offset + 16)[0]
        p = offset + 32
    elif magic == 0xfeedface:
        ncmds = struct.unpack_from("<I", data, offset + 16)[0]
        p = offset + 28
    else:
        return None
    for _ in range(min(ncmds, 200)):
        if p + 8 > len(data):
            break
        cmd, cmdsize = struct.unpack_from("<II", data, p)
        if cmd in (LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64) and p + 20 <= len(data):
            cryptid = struct.unpack_from("<I", data, p + 16)[0]
            return cryptid
        if cmdsize == 0:
            break
        p += cmdsize
    return 0


def _resilience_ios(res, bdata, rel):
    from .binaries import macho_info
    mi = macho_info(bdata)
    if not mi:
        return
    res.info["macho"] = mi
    retest = "/mobsec:resilience <build>"
    if not mi["pie"]:
        res.add(Finding("resilience", "native-no-pie", "medium", "App binary is not position independent", rel,
                        "The MH_PIE flag is not set in the main binary.", "Build with the default Xcode settings (Generate Position-Dependent Code = No).",
                        sure="confirmed", risk="Without PIE the binary always loads at the same address, which makes memory attacks easier.", retest=retest, path=rel, fp_source="iospie"))
    if mi["objc"] and not mi["stack_chk"]:
        res.add(Finding("resilience", "native-no-canary", "low", "Objective-C or C code built without stack protection", rel,
                        "The binary calls Objective-C but imports neither ___stack_chk_guard nor ___stack_chk_fail.",
                        "Keep the default -fstack-protector flags in Other C Flags; remove any -fno-stack-protector.",
                        sure="likely", risk="A memory bug in C or Objective-C code is easier to turn into an exploit.", retest=retest, path=rel, fp_source="ioscanary"))
    if mi["objc"] and not mi["arc"]:
        res.add(Finding("resilience", "no-arc", "low", "Objective-C code built without ARC", rel,
                        "The binary calls Objective-C but imports no ARC runtime functions such as objc_release.",
                        "Set Objective-C Automatic Reference Counting to Yes in Build Settings.",
                        sure="likely", risk="Manual memory management leads to use-after-free bugs.", retest=retest, path=rel, fp_source="iosarc"))
    sig = mi.get("signature")
    if sig and sig.get("cd_version") and (sig["cd_version"] < 0x20400 or (sig["entitlements"] and not sig["der_entitlements"])):
        res.add(Finding("resilience", "code-signature-old", "medium", "App is signed with an old code signature format", rel,
                        "CodeDirectory version 0x%x%s." % (sig["cd_version"], "" if sig["der_entitlements"] or not sig["entitlements"] else ", and the entitlements have no DER copy"),
                        "Re-sign with a current Xcode (codesign from Xcode 12 or later writes version 0x20400 and DER entitlements). Rebuild and export the IPA again.",
                        sure="confirmed", risk="Older formats lack protections iOS now expects; iOS 15 and later refuse to launch apps without DER entitlements.",
                        retest="/mobsec:resilience <build>", path=rel, fp_source="iossig"))
    if mi["stabs"] > 50:
        res.add(Finding("resilience", "native-debug-symbols", "low", "App binary ships with debug symbols", rel,
                        "%d debug (stab) symbols in the main binary." % mi["stabs"],
                        "Set Strip Debug Symbols During Copy and Strip Linked Product to Yes for Release, and upload the dSYM to your crash tool.",
                        sure="confirmed", risk="Debug symbols name every function, which makes the binary easier to read and patch.", retest=retest, path=rel, fp_source="iosstabs"))


def _plist(data):
    try:
        return plistlib.loads(data)
    except Exception:
        return {}


def _provision(data):
    start = data.find(b"<?xml")
    end = data.find(b"</plist>")
    if start == -1 or end == -1:
        return {}
    return _plist(data[start:end + 8])


def scan_ipa(path, project_bundle=None):
    res = IpaResult(path)
    build_name = os.path.basename(path)
    try:
        raw = open(path, "rb").read()
        zf = zipfile.ZipFile(io.BytesIO(raw))
    except (OSError, zipfile.BadZipFile) as e:
        res.not_tested.append(NotTested("reverse", "unsupported", "cannot open IPA: %s" % e))
        return res
    names = zf.namelist()
    app_dirs = sorted({n.split("/")[1] for n in names if n.startswith("Payload/") and n.count("/") >= 2 and n.split("/")[1].endswith(".app")})
    if not app_dirs:
        res.not_tested.append(NotTested("reverse", "unsupported", "no Payload/*.app inside the IPA"))
        return res
    app = "Payload/%s/" % app_dirs[0]
    where_plist = "%s!%sInfo.plist" % (build_name, app)
    info = _plist(zf.read(app + "Info.plist")) if app + "Info.plist" in names else {}
    res.bundle_id = info.get("CFBundleIdentifier")
    res.version = "%s (%s)" % (info.get("CFBundleShortVersionString"), info.get("CFBundleVersion"))
    executable = info.get("CFBundleExecutable")
    if project_bundle and res.bundle_id and project_bundle != res.bundle_id:
        res.info["bundle_mismatch"] = True
    # ATS
    ats = info.get("NSAppTransportSecurity") or {}
    if ats.get("NSAllowsArbitraryLoads") is True:
        res.add(Finding("network", "cleartext", "high", "iOS allows plain HTTP (NSAllowsArbitraryLoads)", where_plist, "NSAllowsArbitraryLoads is true in the built Info.plist.",
                        "Remove it. Add NSExceptionDomains for one legacy host if you must.", risk="Anyone on the same Wi-Fi can read and change the app's traffic.",
                        retest="/mobsec:network", path=where_plist, fp_source="ats"))
    if info.get("UIFileSharingEnabled") is True:
        res.add(Finding("device", "file-sharing", "medium", "iTunes/Finder file sharing is enabled", where_plist, "UIFileSharingEnabled is true, so the Documents folder is readable over USB.",
                        "Turn it off unless users must export files, and never store tokens or databases in Documents.", risk="Anyone with the unlocked phone and a cable can copy the Documents folder.",
                        retest="/mobsec:device", path=where_plist, fp_source="filesharing"))
    # Provisioning profile and debug flag
    prov_name = app + "embedded.mobileprovision"
    if prov_name in names:
        prov = _provision(zf.read(prov_name))
        ents = prov.get("Entitlements") or {}
        res.info["profile_name"] = prov.get("Name")
        if ents.get("get-task-allow") is True:
            res.add(Finding("reverse", "debuggable", "critical", "iOS build allows a debugger (get-task-allow)", "%s!%s" % (build_name, prov_name),
                            "The embedded provisioning profile has get-task-allow = true, which is a development build.",
                            "Export with an App Store or Ad Hoc distribution profile (Xcode: Product > Archive > Distribute).",
                            risk="A debugger can attach to the app and read its memory. The App Store rejects this build.",
                            retest="/mobsec:reverse <build>", path=prov_name, fp_source="gettaskallow"))
        if prov.get("ProvisionedDevices") and ents.get("get-task-allow") is not True:
            res.add(Finding("reverse", "adhoc-profile", "info", "Ad Hoc build (device list in profile)", "%s!%s" % (build_name, prov_name),
                            "%d provisioned devices. Fine for testing; the store build will use a distribution profile." % len(prov.get("ProvisionedDevices") or []),
                            "No action. Scan the App Store archive export before you submit if you can.", risk="None.", retest="/mobsec:reverse <build>", path=prov_name, fp_source="adhoc"))
        if ents.get("aps-environment") == "development":
            res.add(Finding("reverse", "push-dev", "medium", "Push notifications use the development environment", "%s!%s" % (build_name, prov_name),
                            "aps-environment is development.", "Export a distribution build; it switches aps-environment to production.", risk="Push will not work for store users.", retest="/mobsec:release", path=prov_name, fp_source="apsdev"))
    else:
        res.not_tested.append(NotTested("reverse-ios-debug", "unsupported", "no embedded.mobileprovision; App Store exports strip it, so the debug flag cannot be checked"))
    # Main binary: encryption and strings
    if executable and app + executable in names:
        bdata = zf.read(app + executable)
        crypt = macho_encryption(bdata)
        res.encrypted = crypt == 1
        res.info["cryptid"] = crypt
        _resilience_ios(res, bdata, "%s!%s%s" % (build_name, app, executable))
        if crypt == 1:
            res.not_tested.append(NotTested("reverse-ios-code", "encrypted", "the main binary is FairPlay-encrypted (App Store IPA); only resources were scanned"))
        else:
            rel = "%s!%s%s" % (build_name, app, executable)
            for s, _ in extract_strings(bdata, min_len=16, limit=400000):
                for f in scan_text_for_keys(s, rel, in_build=True):
                    res.add(f)
                if PREMIUM_WORDS.search(s) and len(res.strings_sample) < 20:
                    res.strings_sample.append(s[:80])
    # Bundles
    js = app + "main.jsbundle"
    if js in names:
        data = zf.read(js)
        rel = "%s!%s" % (build_name, js)
        res.framework = "react-native"
        if data.startswith(HERMES_MAGIC) or data[:4] == b"\xc6\x03\xc6\x03":
            res.add(Finding("reverse", "hermes-bytecode", "info", "JavaScript is compiled to Hermes bytecode", rel, "Code is not readable as text; strings are.", "No action for the code. Keep secrets on the server.",
                            risk="None beyond readable strings.", retest="/mobsec:reverse <build>", path=rel, fp_source="hermes-ios"))
        else:
            res.add(Finding("reverse", "plain-js-bundle", "medium", "JavaScript bundle is plain text", rel, "main.jsbundle is readable JavaScript.",
                            "Turn Hermes on for iOS (default in recent React Native and Expo) and build the release configuration.",
                            risk="Anyone can read your app logic and endpoints.", retest="/mobsec:reverse <build>", path=rel, fp_source="plainjs-ios"))
        _scan_blob(res, data, rel)
    flutter_app = app + "Frameworks/App.framework/App"
    if flutter_app in names:
        res.framework = "flutter"
        data = zf.read(flutter_app)
        rel = "%s!%s" % (build_name, flutter_app)
        if macho_encryption(data) == 1:
            res.not_tested.append(NotTested("reverse-ios-code", "encrypted", "App.framework is encrypted"))
        else:
            pkg = 0
            for s, _ in extract_strings(data, min_len=8, limit=400000):
                if s.startswith("package:") and not s.startswith(("package:flutter/", "package:flutter_")):
                    pkg += 1
                if len(s) >= 16:
                    for f in scan_text_for_keys(s, rel, in_build=True):
                        res.add(f)
            if pkg > 5:
                res.add(Finding("reverse", "flutter-not-obfuscated", "low", "Dart library and class names are readable", rel, "%d package: names visible; built without --obfuscate." % pkg,
                                "Build with `flutter build ipa --obfuscate --split-debug-info=build/symbols`.", risk="Names make the app easier to read.", retest="/mobsec:reverse <build>", path=rel, fp_source="flutterobf-ios"))
    if any(n.startswith(app + "public/") for n in names) and any("capacitor" in n.lower() for n in names):
        res.framework = "capacitor"
    # Other resources
    for n in names:
        if not n.startswith(app) or n.endswith("/"):
            continue
        zi = zf.getinfo(n)
        if zi.file_size > MAX_ENTRY:
            continue
        low = n.lower()
        if low.endswith(".map"):
            rel = "%s!%s" % (build_name, n)
            res.add(Finding("reverse", "source-map", "medium", "Source map shipped inside the app", rel, "A .map file maps minified code back to your source.",
                            "Turn off source maps for release or upload them privately to your crash tool.", risk="Anyone can read your original source.", retest="/mobsec:reverse <build>", path=rel, fp_source="map|%s" % n))
            continue
        if low.endswith(".dsym") or "/dsyms/" in low:
            continue
        base = os.path.basename(n)
        if base in ("GoogleService-Info.plist",):
            rel = "%s!%s" % (build_name, n)
            res.add(Finding("keys", "firebase-config", "info", "Firebase config file shipped in the app", rel, "Public by design.", "No action. Check Firebase rules (backend check).", risk="None by itself.", retest="/mobsec:backend", path=rel, fp_source="fbconfig-ios"))
        if low.endswith(TEXT_EXT) or "/.env" in low or base.startswith(".env") or base.endswith((".db", ".sqlite", ".realm")):
            data = zf.read(n)
            rel = "%s!%s" % (build_name, n)
            if base.endswith((".db", ".sqlite", ".realm")):
                res.add(Finding("reverse", "bundled-database", "medium", "Database file shipped in the app", rel, "%s is bundled." % base, "Ship only seed data that is safe to be public, or download it after login.",
                                sure="likely", risk="Anything in it is readable.", retest="/mobsec:reverse <build>", path=rel, fp_source="db|%s" % n))
            _scan_blob(res, data, rel, n)
    if res.strings_sample:
        res.add(Finding("reverse", "premium-client-only", "medium", "Premium or admin flags found in app code", build_name, "%d strings such as isPremium appear in the binary." % len(res.strings_sample),
                        "Decide access on the server and return entitlements with each request.", sure="likely", risk="A flag alone can be flipped in a modified build.", retest="/mobsec:reverse <build>", path=build_name, fp_source="premium-ios"))
    zf.close()
    return res


def _scan_blob(res, data, rel, name=""):
    if looks_binary(data[:4096]):
        for s, _ in extract_strings(data, min_len=16, limit=200000):
            for f in scan_text_for_keys(s, rel, in_build=True):
                res.add(f)
    else:
        for f in scan_text_for_keys(data.decode("utf-8", "replace"), rel, in_build=True, context_text=name):
            res.add(f)
    if name:
        for f in scan_file_name(name, in_build=True):
            f.where = rel
            f.path = rel
            res.add(f)
