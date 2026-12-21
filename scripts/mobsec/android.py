"""APK and AAB scanning without external tools.

Readers implemented here: zip container, binary Android manifest (AXML), AAB protobuf
manifest, DEX string and type tables, R8 marker, signing certificate (v1 META-INF and
the v2/v3 signing block), Hermes and plain JavaScript bundles, Flutter snapshots and
general asset strings. Nothing is extracted to disk.
"""
import io
import os
import re
import struct
import zipfile

from .keys import scan_text_for_keys, scan_file_name
from .model import Finding, NotTested
from .strings import extract_strings, looks_binary

MAX_ENTRY = 64 * 1024 * 1024
MAX_TOTAL = 2 * 1024 * 1024 * 1024

# Android attribute resource ids, used when the manifest's attribute names are stripped.
ATTR_IDS = {
    0x01010003: "name", 0x01010006: "permission", 0x0101000f: "debuggable", 0x01010010: "exported",
    0x0101001b: "grantUriPermissions", 0x01010024: "value", 0x01010027: "scheme", 0x01010028: "host",
    0x0101020c: "minSdkVersion", 0x01010270: "targetSdkVersion", 0x01010272: "testOnly", 0x01010280: "allowBackup",
    0x0101021b: "versionCode", 0x0101021c: "versionName", 0x010104ec: "usesCleartextTraffic",
    0x010104ee: "autoVerify", 0x01010527: "networkSecurityConfig", 0x01010001: "label", 0x0101001e: "authorities",
    0x01010025: "pathPrefix", 0x0101002a: "mimeType", 0x01010002: "icon", 0x0101000e: "process", 0x0101000c: "enabled",
    0x0101020d: "launchMode", 0x010103f9: "hardwareAccelerated", 0x01010017: "readPermission", 0x01010018: "writePermission",
    0x0101054f: "extractNativeLibs", 0x01010604: "allowAudioPlaybackCapture", 0x01010603: "requestLegacyExternalStorage",
    0x0101063c: "dataExtractionRules", 0x010105ed: "fullBackupContent", 0x010105d7: "fullBackupOnly",
    0x0101000a: "theme", 0x010105a8: "preserveLegacyExternalStorage",
}

HERMES_MAGIC = b"\xc6\x03\xc6\x03\xc6\x03\x19\x1f"
PLAIN_JS_STARTS = (b"var ", b"!function", b"(function", b"__d(", b"__BUNDLE_START_TIME__", b"(()=>", b"\"use strict\"", b"'use strict'", b"/*", b"//", b"(function(")
PREMIUM_WORDS = re.compile(r"(?i)\b(?:isPremium|is_premium|isPro\b|isProUser|hasPremium|unlockAll|unlock_all|isSubscribed|hasSubscription|premiumUnlocked|isPaid|is_paid|bypassPaywall|skipPaywall|isAdmin|is_admin)\b")
TEXT_EXT = (".json", ".xml", ".txt", ".js", ".html", ".htm", ".css", ".properties", ".env", ".yaml", ".yml", ".md", ".ini", ".cfg", ".conf", ".pem", ".key", ".crt", ".sql")


# ---------------------------------------------------------------------------
# Manifest model
# ---------------------------------------------------------------------------
class Element:
    def __init__(self, name):
        self.name = name
        self.attrs = {}
        self.children = []

    def find_all(self, name):
        out = []
        for c in self.children:
            if c.name == name:
                out.append(c)
            out.extend(c.find_all(name))
        return out

    def first(self, name):
        hits = self.find_all(name)
        return hits[0] if hits else None


# ---------------------------------------------------------------------------
# AXML (binary XML) reader
# ---------------------------------------------------------------------------
class AxmlError(Exception):
    pass


def _read_string_pool(data, off):
    (ctype, hsize, csize, scount, stcount, flags, sstart, ststart) = struct.unpack_from("<HHIIIIII", data, off)
    if ctype != 0x0001:
        raise AxmlError("string pool expected")
    utf8 = bool(flags & (1 << 8))
    offsets = struct.unpack_from("<%dI" % scount, data, off + 28)
    base = off + sstart
    strings = []
    for so in offsets:
        p = base + so
        try:
            if utf8:
                clen = data[p]
                p += 1
                if clen & 0x80:
                    p += 1
                blen = data[p]
                p += 1
                if blen & 0x80:
                    blen = ((blen & 0x7f) << 8) | data[p]
                    p += 1
                strings.append(data[p:p + blen].decode("utf-8", "replace"))
            else:
                ulen = struct.unpack_from("<H", data, p)[0]
                p += 2
                if ulen & 0x8000:
                    ulen = ((ulen & 0x7fff) << 16) | struct.unpack_from("<H", data, p)[0]
                    p += 2
                strings.append(data[p:p + ulen * 2].decode("utf-16-le", "replace"))
        except (IndexError, struct.error):
            strings.append("")
    return strings, off + csize


def parse_axml(data):
    """Parse binary AndroidManifest.xml into an Element tree."""
    if len(data) < 8 or struct.unpack_from("<H", data, 0)[0] != 0x0003:
        raise AxmlError("not binary XML")
    file_size = struct.unpack_from("<I", data, 4)[0]
    off = 8
    strings = []
    resmap = []
    root = Element("__root__")
    stack = [root]
    end = min(file_size, len(data))
    while off + 8 <= end:
        ctype, hsize, csize = struct.unpack_from("<HHI", data, off)
        if csize < 8:
            break
        if ctype == 0x0001:
            strings, _ = _read_string_pool(data, off)
        elif ctype == 0x0180:
            n = (csize - hsize) // 4
            resmap = list(struct.unpack_from("<%dI" % n, data, off + hsize))
        elif ctype == 0x0102:
            name_idx = struct.unpack_from("<I", data, off + 20)[0]
            attr_start, attr_size, attr_count = struct.unpack_from("<HHH", data, off + 24)
            name = strings[name_idx] if name_idx < len(strings) else ""
            el = Element(name)
            p = off + 16 + attr_start
            for i in range(attr_count):
                if p + 20 > end:
                    break
                ns_i, name_i, raw_i, tsize, res0, dtype, tdata = struct.unpack_from("<IIIHBBI", data, p)
                aname = strings[name_i] if name_i < len(strings) else ""
                if (not aname) and name_i < len(resmap) and resmap[name_i] in ATTR_IDS:
                    aname = ATTR_IDS[resmap[name_i]]
                elif name_i < len(resmap) and resmap[name_i] in ATTR_IDS:
                    aname = ATTR_IDS[resmap[name_i]]
                if dtype == 0x03:
                    val = strings[tdata] if tdata < len(strings) else (strings[raw_i] if raw_i < len(strings) else "")
                elif dtype == 0x12:
                    val = "true" if tdata != 0 else "false"
                elif dtype in (0x10, 0x11):
                    val = str(tdata)
                elif dtype == 0x01:
                    val = "@0x%08x" % tdata
                else:
                    val = strings[raw_i] if raw_i < len(strings) else str(tdata)
                el.attrs[aname] = val
                p += max(attr_size, 20)
            stack[-1].children.append(el)
            stack.append(el)
        elif ctype == 0x0103:
            if len(stack) > 1:
                stack.pop()
        off += csize
    return root


# ---------------------------------------------------------------------------
# Protobuf manifest reader (AAB)
# ---------------------------------------------------------------------------
def _varint(data, p):
    shift = 0
    result = 0
    while True:
        b = data[p]
        p += 1
        result |= (b & 0x7f) << shift
        if not b & 0x80:
            return result, p
        shift += 7


def _pb_fields(data):
    """Yield (field_number, wire_type, value) for one message."""
    p = 0
    n = len(data)
    while p < n:
        tag, p = _varint(data, p)
        fnum, wtype = tag >> 3, tag & 7
        if wtype == 0:
            val, p = _varint(data, p)
        elif wtype == 1:
            val = data[p:p + 8]
            p += 8
        elif wtype == 2:
            ln, p = _varint(data, p)
            val = data[p:p + ln]
            p += ln
        elif wtype == 5:
            val = data[p:p + 4]
            p += 4
        else:
            return
        yield fnum, wtype, val


def _pb_item_value(item):
    """aapt2 Item message -> string value."""
    for fnum, wtype, val in _pb_fields(item):
        if fnum == 2 and wtype == 2:      # String { value = 1 }
            for f2, w2, v2 in _pb_fields(val):
                if f2 == 1:
                    return v2.decode("utf-8", "replace")
        if fnum == 3 and wtype == 2:      # RawString
            for f2, w2, v2 in _pb_fields(val):
                if f2 == 1:
                    return v2.decode("utf-8", "replace")
        if fnum == 7 and wtype == 2:      # Primitive
            for f2, w2, v2 in _pb_fields(val):
                if f2 == 8:
                    return "true" if v2 else "false"
                if f2 in (6, 7):
                    return str(v2)
        if fnum == 1 and wtype == 2:      # Reference
            for f2, w2, v2 in _pb_fields(val):
                if f2 == 2:
                    return "@0x%08x" % v2
    return ""


def _pb_element(data):
    el = Element("")
    for fnum, wtype, val in _pb_fields(data):
        if fnum == 3 and wtype == 2:
            el.name = val.decode("utf-8", "replace")
        elif fnum == 4 and wtype == 2:
            aname, avalue, compiled = "", None, None
            for f2, w2, v2 in _pb_fields(val):
                if f2 == 2:
                    aname = v2.decode("utf-8", "replace")
                elif f2 == 3:
                    avalue = v2.decode("utf-8", "replace")
                elif f2 == 6:
                    compiled = v2
            if compiled is not None and not avalue:
                avalue = _pb_item_value(compiled)
            el.attrs[aname] = avalue if avalue is not None else ""
        elif fnum == 5 and wtype == 2:
            child = _pb_node(val)
            if child is not None:
                el.children.append(child)
    return el


def _pb_node(data):
    for fnum, wtype, val in _pb_fields(data):
        if fnum == 1 and wtype == 2:
            return _pb_element(val)
    return None


def parse_proto_manifest(data):
    root = Element("__root__")
    node = _pb_node(data)
    if node is not None:
        root.children.append(node)
    return root


# ---------------------------------------------------------------------------
# DEX reader
# ---------------------------------------------------------------------------
def _uleb128(data, p):
    return _varint(data, p)


def dex_strings_and_types(data, max_strings=400000):
    """Return (strings list, type descriptors list) from a DEX file."""
    if not data.startswith(b"dex\n"):
        return [], []
    try:
        str_count, str_off = struct.unpack_from("<II", data, 0x38)
        type_count, type_off = struct.unpack_from("<II", data, 0x40)
    except struct.error:
        return [], []
    strings = []
    str_count = min(str_count, max_strings)
    for i in range(str_count):
        try:
            off = struct.unpack_from("<I", data, str_off + i * 4)[0]
            _, p = _uleb128(data, off)
            end = data.index(b"\x00", p)
            strings.append(data[p:end].decode("utf-8", "replace"))
        except (struct.error, ValueError, IndexError):
            strings.append("")
    types = []
    for i in range(min(type_count, 200000)):
        try:
            idx = struct.unpack_from("<I", data, type_off + i * 4)[0]
            if idx < len(strings):
                types.append(strings[idx])
        except struct.error:
            break
    return strings, types


def r8_marker(strings):
    for s in strings:
        if s.startswith(("~~R8{", "~~D8{")):
            return s
    return None


def obfuscation_ratio(types, app_package):
    """Share of app classes whose simple name is one or two characters."""
    pkg_prefix = "L" + (app_package or "").replace(".", "/")
    total = 0
    short = 0
    for t in types:
        if not (t.startswith("L") and t.endswith(";")):
            continue
        if t.startswith(("Landroid/", "Landroidx/", "Ljava/", "Lkotlin/", "Lcom/google/", "Lcom/facebook/", "Lio/flutter/", "Lorg/", "Lokhttp3/", "Lokio/", "Lcom/squareup/")):
            continue
        if app_package and not t.startswith(pkg_prefix):
            continue
        simple = t[1:-1].rsplit("/", 1)[-1]
        simple = simple.split("$")[0]
        total += 1
        if len(simple) <= 2:
            short += 1
    return (short / float(total)) if total else None, total


# ---------------------------------------------------------------------------
# Signing
# ---------------------------------------------------------------------------
def signing_info(zf, raw):
    """Return dict: schemes present, debug_cert bool or None (unknown)."""
    info = {"v1": False, "v2": False, "v3": False, "debug_cert": None, "cert_source": None}
    for name in zf.namelist():
        if name.startswith("META-INF/") and name.upper().endswith((".RSA", ".DSA", ".EC")):
            info["v1"] = True
            try:
                blob = zf.read(name)
                info["debug_cert"] = b"Android Debug" in blob
                info["cert_source"] = name
            except (KeyError, zipfile.BadZipFile):
                pass
    # Signing block sits just before the central directory.
    eocd = raw.rfind(b"PK\x05\x06")
    if eocd != -1 and eocd + 20 <= len(raw):
        cd_off = struct.unpack_from("<I", raw, eocd + 16)[0]
        if 24 <= cd_off <= len(raw) and raw[cd_off - 16: cd_off] == b"APK Sig Block 42":
            size = struct.unpack_from("<Q", raw, cd_off - 24)[0]
            start = cd_off - size - 8
            if 0 <= start < cd_off:
                block = raw[start: cd_off]
                p = 8
                while p + 12 <= len(block) - 24:
                    pair_len = struct.unpack_from("<Q", block, p)[0]
                    pid = struct.unpack_from("<I", block, p + 8)[0]
                    if pid == 0x7109871a:
                        info["v2"] = True
                    elif pid == 0xf05368c0:
                        info["v3"] = True
                    p += 8 + pair_len
                    if pair_len == 0:
                        break
                if info["debug_cert"] is None:
                    info["debug_cert"] = b"Android Debug" in block
                    info["cert_source"] = "signing block"
    return info


def _cert_bytes(zf, raw):
    """DER bytes that contain the signing certificate: the v1 signature file, else the APK Signing Block."""
    for name in zf.namelist():
        if name.startswith("META-INF/") and name.upper().endswith((".RSA", ".DSA", ".EC")):
            try:
                return zf.read(name)
            except (KeyError, zipfile.BadZipFile):
                return b""
    eocd = raw.rfind(b"PK\x05\x06")
    if eocd != -1 and eocd + 20 <= len(raw):
        cd_off = struct.unpack_from("<I", raw, eocd + 16)[0]
        if 24 <= cd_off <= len(raw) and raw[cd_off - 16: cd_off] == b"APK Sig Block 42":
            size = struct.unpack_from("<Q", raw, cd_off - 24)[0]
            return raw[max(0, cd_off - size - 8): cd_off]
    return b""


_NO_CANARY_EXPECTED = ("libapp.so",)   # Dart AOT output: no C code, no stack protector by design


def _resilience_android(res, zf, raw, names, lib_prefix, build_name, is_aab):
    from .binaries import elf_info, public_key_info
    retest = "/mobsec:resilience <build>"
    sig = res.info.get("signing") or signing_info(zf, raw)
    if not is_aab and sig.get("v1") and not sig.get("v2") and not sig.get("v3"):
        res.add(Finding("resilience", "apk-v1-only", "medium", "APK is signed with the old v1 scheme only", build_name,
                        "No APK Signature Scheme v2 or v3 block was found; only the JAR signature is present.",
                        "Sign with apksigner (v2 and v3 are on by default) or let Android Gradle Plugin sign the release build.",
                        sure="confirmed", risk="v1 signatures do not protect the whole file, so a modified APK can still pass verification on older Android versions.",
                        retest=retest, path=build_name, fp_source="v1only"))
    key = public_key_info(_cert_bytes(zf, raw))
    if key:
        res.info["signing_key"] = key
        if key["type"] == "RSA" and key.get("bits") and key["bits"] < 2048:
            res.add(Finding("resilience", "weak-signing-key", "medium", "Signing key is shorter than 2048 bits", build_name,
                            "The %s certificate uses a %d-bit RSA key." % ("upload" if is_aab else "signing", key["bits"]),
                            "Create a new 3072- or 4096-bit key. For Play, request an upload key reset; for an APK outside Play, plan a key rotation with APK Signature Scheme v3.",
                            sure="confirmed", risk="Short RSA keys can be broken, which would let someone sign updates as you.",
                            retest=retest, path=build_name, fp_source="keysize"))
    debug_libs, symtab_libs, textrel_libs, nocanary_libs = [], [], [], []
    seen = set()
    for n in names:
        if not (n.startswith(lib_prefix) and n.endswith(".so")):
            continue
        base = n.rsplit("/", 1)[-1]
        if base in seen:
            continue
        info = zf.getinfo(n)
        if info.file_size > 300 * 1024 * 1024:
            continue
        seen.add(base)
        ei = elf_info(zf.read(n))
        if not ei:
            continue
        if ei["debug_info"]:
            debug_libs.append(base)
        elif ei["symtab"]:
            symtab_libs.append(base)
        if ei["textrel"]:
            textrel_libs.append(base)
        if ei["c_code"] and not ei["stack_chk"] and base not in _NO_CANARY_EXPECTED:
            nocanary_libs.append(base)
    res.info["native_libs"] = sorted(seen)
    if debug_libs or symtab_libs:
        libs = debug_libs + symtab_libs
        res.add(Finding("resilience", "native-debug-symbols", "medium" if debug_libs else "low",
                        "Native libraries ship with %s" % ("debug information" if debug_libs else "symbol names"), build_name,
                        "%s: %s." % ("DWARF debug sections" if debug_libs else "A .symtab section", ", ".join(libs[:6]) + (" and %d more" % (len(libs) - 6) if len(libs) > 6 else "")),
                        "Strip native libraries in release (Android Gradle Plugin does this unless keepDebugSymbols or doNotStrip is set; for Flutter build with --split-debug-info). Upload symbols to your crash tool instead.",
                        sure="confirmed", risk="Function names and source details make the native code much easier to read and patch.",
                        retest=retest, path=build_name, fp_source="nativesyms|%s" % ",".join(sorted(libs))))
    if textrel_libs:
        res.add(Finding("resilience", "native-no-pie", "medium", "Native code is not position independent", build_name,
                        "Text relocations in: %s." % ", ".join(textrel_libs[:6]),
                        "Rebuild the library with -fPIC (the NDK default). If it is a third-party library, update it.",
                        sure="confirmed", risk="Code that is not position independent weakens address randomisation and is rejected by modern Android versions.",
                        retest=retest, path=build_name, fp_source="textrel|%s" % ",".join(sorted(textrel_libs))))
    if nocanary_libs:
        res.add(Finding("resilience", "native-no-canary", "low", "Native C code built without stack protection", build_name,
                        "These libraries use C string or memory functions but do not import __stack_chk_fail: %s." % ", ".join(nocanary_libs[:6]),
                        "Build with -fstack-protector-strong (the NDK default). For third-party libraries, update them or ask the vendor.",
                        sure="likely", risk="A memory bug in that code is easier to turn into an exploit.",
                        retest=retest, path=build_name, fp_source="canary|%s" % ",".join(sorted(nocanary_libs))))


# ---------------------------------------------------------------------------
# Scan
# ---------------------------------------------------------------------------
class BuildResult:
    def __init__(self, path):
        self.path = path
        self.kind = None
        self.package = None
        self.version_code = None
        self.version_name = None
        self.target_sdk = None
        self.framework = "android"
        self.manifest = None
        self.findings = []
        self.not_tested = []
        self.info = {}
        self.permissions = []
        self.strings_sample = []   # masked later; used for premium words only

    def add(self, f):
        self.findings.append(f)


def _manifest_checks(res, root, build_name):
    app = root.first("application")
    manifest = root.first("manifest")
    if manifest is not None:
        res.package = manifest.attrs.get("package") or res.package
        res.version_code = manifest.attrs.get("versionCode")
        res.version_name = manifest.attrs.get("versionName")
    uses_sdk = root.first("uses-sdk")
    if uses_sdk is not None:
        try:
            res.target_sdk = int(uses_sdk.attrs.get("targetSdkVersion") or 0) or None
        except ValueError:
            pass
    res.permissions = [p.attrs.get("name", "") for p in root.find_all("uses-permission")]
    where = "%s!AndroidManifest.xml" % build_name
    if app is None:
        return
    if app.attrs.get("debuggable") == "true":
        res.add(Finding("reverse", "debuggable", "critical", "Release build is debuggable", where,
                        "android:debuggable=\"true\" in the built app's manifest.",
                        "Build the release variant without debuggable. In Gradle, remove `debuggable true` from the release block. Rebuild and rescan.",
                        risk="Anyone with USB access can read the app's private files, attach a debugger and change behaviour. Stores reject debuggable apps.",
                        retest="/mobsec:reverse <build>", path=where, fp_source="debuggable"))
    if app.attrs.get("testOnly") == "true":
        res.add(Finding("reverse", "test-only", "high", "Build is marked testOnly", where, "android:testOnly=\"true\".",
                        "Build from the release task, not from Android Studio's Run button.", risk="Play refuses the upload.", retest="/mobsec:reverse <build>", path=where, fp_source="testonly"))
    if app.attrs.get("usesCleartextTraffic") == "true":
        res.add(Finding("network", "cleartext", "high", "App allows plain HTTP (usesCleartextTraffic)", where,
                        "android:usesCleartextTraffic=\"true\" in the built manifest.",
                        "Remove the attribute. Android 9 and later block HTTP by default. Fix the server certificate instead.",
                        risk="Anyone on the same Wi-Fi can read and change the app's traffic.", retest="/mobsec:network", path=where, fp_source="cleartext-build"))
    allow_backup = app.attrs.get("allowBackup")
    if allow_backup != "false":
        tsdk = res.target_sdk or 0
        if tsdk and tsdk <= 30:
            res.add(Finding("device", "backup-allowed", "high", "adb backup can pull the app's private data", where,
                            "allowBackup is not false and the app targets Android %d (API %d), where `adb backup` includes app data." % (11 if tsdk == 30 else tsdk, tsdk),
                            "Set android:allowBackup=\"false\", or raise targetSdk above 30 and add dataExtractionRules excluding token files.",
                            risk="Anyone with USB debugging access can copy the app's private files, including tokens, without root.",
                            retest="/mobsec:device", path=where, fp_source="allowbackup"))
        else:
            has_rules = bool(app.attrs.get("dataExtractionRules") or app.attrs.get("fullBackupContent"))
            res.add(Finding("device", "backup-allowed", "low", "App data is included in backups", where,
                            "allowBackup is not false%s. On Android 12 and later, adb backup skips app data unless the app is debuggable, so this only affects cloud and device-to-device backup." % ("" if has_rules else " and no dataExtractionRules are set"),
                            "Set android:allowBackup=\"false\" if the app stores tokens, or add dataExtractionRules that exclude them.",
                            risk="Tokens may travel in the user's cloud backup.", retest="/mobsec:device", path=where, fp_source="allowbackup-low"))
    # Exported components
    launcher_names = set()
    for act in root.find_all("activity") + root.find_all("activity-alias"):
        for itf in act.find_all("intent-filter"):
            acts = [a.attrs.get("name", "") for a in itf.find_all("action")]
            cats = [c.attrs.get("name", "") for c in itf.find_all("category")]
            if "android.intent.action.MAIN" in acts and "android.intent.category.LAUNCHER" in cats:
                launcher_names.add(act.attrs.get("name", ""))
    for kind in ("activity", "activity-alias", "service", "receiver", "provider"):
        for comp in root.find_all(kind):
            name = comp.attrs.get("name", "")
            exported = comp.attrs.get("exported")
            has_filter = bool(comp.find_all("intent-filter"))
            is_exported = exported == "true" or (exported is None and has_filter and (res.target_sdk or 0) < 31)
            if not is_exported or name in launcher_names:
                continue
            if comp.attrs.get("permission") or comp.attrs.get("readPermission") or comp.attrs.get("writePermission"):
                continue
            # Known safe exports: Firebase messaging, Expo updates, splash, deep-link activities handled below.
            if any(s in name for s in ("com.google.firebase", "com.google.android.gms", "androidx.", "com.facebook.", "expo.modules.", "com.swmansion", "io.flutter.", "com.dieam.reactnativepushnotification", "androidx.profileinstaller")):
                continue
            if kind in ("activity", "activity-alias"):
                has_view = any("android.intent.action.VIEW" in [a.attrs.get("name", "") for a in itf.find_all("action")] for itf in comp.find_all("intent-filter"))
                if has_view:
                    continue   # deep-link activities are expected to be exported; handled in the deep-link check
            sev = "high" if kind == "provider" else "medium"
            res.add(Finding("device", "exported-%s" % kind, sev, "%s %s is exported without a permission" % (kind.capitalize(), name.rsplit(".", 1)[-1]), where,
                            "%s %s has exported=true (or an intent-filter on an old target) and no permission attribute." % (kind, name),
                            "Set android:exported=\"false\" unless another app must start it. If it must be exported, protect it with a permission and validate every input.",
                            sure="likely", risk="Any app on the phone can start it and feed it data%s." % (", or read the provider's content" if kind == "provider" else ""),
                            retest="/mobsec:device", path=where, fp_source="exported|%s" % name))
    # Deep links
    for act in root.find_all("activity") + root.find_all("activity-alias"):
        for itf in act.find_all("intent-filter"):
            schemes = [d.attrs.get("scheme", "") for d in itf.find_all("data") if d.attrs.get("scheme")]
            if any(s in ("http", "https") for s in schemes) and itf.attrs.get("autoVerify") != "true":
                res.add(Finding("network", "applink-unverified", "medium", "https deep link without App Links verification", where,
                                "Activity %s handles http(s) links with no autoVerify." % act.attrs.get("name", "").rsplit(".", 1)[-1],
                                "Add android:autoVerify=\"true\" and publish /.well-known/assetlinks.json on the domain.",
                                sure="likely", risk="Another app can claim the same links and receive codes or tokens sent to them.",
                                retest="/mobsec:network", path=where, fp_source="applink|%s" % act.attrs.get("name", "")))
                break
    if res.package:
        if res.package.endswith((".debug", ".dev", ".staging")):
            res.add(Finding("reverse", "debug-package-id", "medium", "Package id looks like a debug flavour", where, "Package %s." % res.package,
                            "Scan the release flavour's build.", sure="likely", risk="This may not be the file you will upload.", retest="/mobsec:reverse <build>", path=where, fp_source="pkgid"))


def _scan_entry_text(res, zf, name, data, build_name):
    rel = "%s!%s" % (build_name, name)
    if looks_binary(data[:4096]):
        for s, _ in extract_strings(data, min_len=16, limit=200000):
            for f in scan_text_for_keys(s, rel, in_build=True):
                res.add(f)
    else:
        text = data.decode("utf-8", "replace")
        for f in scan_text_for_keys(text, rel, in_build=True, context_text=name):
            res.add(f)
    for f in scan_file_name(name, in_build=True):
        f.where = rel
        f.path = rel
        res.add(f)


def scan_android_build(path, project_package=None):
    res = BuildResult(path)
    build_name = os.path.basename(path)
    try:
        raw = open(path, "rb").read()
    except OSError as e:
        res.not_tested.append(NotTested("reverse", "no-build", str(e)))
        return res
    try:
        zf = zipfile.ZipFile(io.BytesIO(raw))
    except zipfile.BadZipFile:
        res.not_tested.append(NotTested("reverse", "unsupported", "not a zip file"))
        return res
    names = zf.namelist()
    is_aab = any(n.startswith("base/manifest/") for n in names) or "BundleConfig.pb" in names
    res.kind = "aab" if is_aab else "apk"
    prefix = "base/" if is_aab else ""
    # Manifest
    try:
        mdata = zf.read(prefix + "manifest/AndroidManifest.xml" if is_aab else "AndroidManifest.xml")
        root = parse_proto_manifest(mdata) if is_aab else parse_axml(mdata)
        res.manifest = root
        _manifest_checks(res, root, build_name)
    except (KeyError, AxmlError, struct.error, IndexError, ValueError) as e:
        res.not_tested.append(NotTested("reverse", "unsupported", "manifest could not be read: %s" % e))
    if project_package and res.package and project_package != res.package:
        res.info["package_mismatch"] = True
    # Signing (APK only; an AAB is signed differently and Play re-signs it)
    if not is_aab:
        sig = signing_info(zf, raw)
        res.info["signing"] = sig
        if sig["debug_cert"] is True:
            res.add(Finding("reverse", "debug-certificate", "high", "APK is signed with the debug certificate", build_name,
                            "The signing certificate's name is 'Android Debug' (%s)." % sig["cert_source"],
                            "Sign release builds with your upload keystore. If this APK was made by bundletool without a keystore, scan the AAB instead; bundletool test-signs by default.",
                            risk="Play refuses the upload. Anyone with the public debug key can sign an update that installs over this one on test devices.",
                            retest="/mobsec:reverse <build>", path=build_name, fp_source="debugcert"))
        elif sig["debug_cert"] is None:
            res.not_tested.append(NotTested("reverse-signing", "tool-missing", "no readable certificate; install apksigner to confirm"))
    # DEX
    dex_names = [n for n in names if n.startswith(prefix + "dex/") and n.endswith(".dex")] if is_aab else [n for n in names if re.match(r"^classes\d*\.dex$", n)]
    all_types = []
    marker = None
    total = 0
    for n in dex_names[:12]:
        info = zf.getinfo(n)
        if info.file_size > MAX_ENTRY:
            continue
        data = zf.read(n)
        total += len(data)
        strings, types = dex_strings_and_types(data)
        all_types.extend(types)
        if marker is None:
            marker = r8_marker(strings)
        rel = "%s!%s" % (build_name, n)
        for s in strings:
            if len(s) >= 16:
                for f in scan_text_for_keys(s, rel, in_build=True):
                    res.add(f)
            if PREMIUM_WORDS.search(s) and len(res.strings_sample) < 20:
                res.strings_sample.append(s[:80])
    if dex_names:
        ratio, count = obfuscation_ratio(all_types, res.package)
        res.info["r8_marker"] = marker
        res.info["short_class_ratio"] = ratio
        res.info["app_class_count"] = count
        minified = marker is not None and "R8" in marker and "\"compilation-mode\":\"release\"" in marker.replace(" ", "")
        if ratio is not None and count >= 10 and ratio < 0.3 and not minified:
            res.add(Finding("reverse", "r8-off", "low", "Native code is not obfuscated", "%s!classes.dex" % build_name,
                            "%d app classes, %d%% with one- or two-letter names%s." % (count, int(ratio * 100), "; R8 marker: %s" % marker if marker else "; no R8 release marker"),
                            "Set isMinifyEnabled = true for the release build type. This renames Java and Kotlin code only; strings stay readable, so keep secrets on the server.",
                            risk="Class and method names make the app easier to read. Low on its own.", retest="/mobsec:reverse <build>", path="%s!classes.dex" % build_name, fp_source="r8off-build"))
        if marker and "compilation-mode\":\"debug" in marker.replace(" ", ""):
            res.add(Finding("reverse", "debug-compile", "medium", "DEX was compiled in debug mode", "%s!classes.dex" % build_name,
                            "D8/R8 marker says compilation-mode debug.", "Build with the release task (assembleRelease or bundleRelease).",
                            risk="This is probably not the build you will upload.", retest="/mobsec:reverse <build>", path="%s!classes.dex" % build_name, fp_source="debugcompile"))
    # Framework detection and bundles
    asset_prefix = prefix + "assets/"
    lib_prefix = prefix + "lib/"
    has_rn = any(n.startswith(asset_prefix + "index.android.bundle") for n in names) or any("libhermes" in n or "libreactnative" in n for n in names)
    has_flutter = any(n.endswith("libflutter.so") for n in names) or any(n.startswith(asset_prefix + "flutter_assets/") for n in names)
    has_cap = any(n.startswith(asset_prefix + "public/") for n in names) and any(n.endswith("capacitor.config.json") or "capacitor" in n.lower() for n in names)
    res.framework = "react-native" if has_rn else "flutter" if has_flutter else "capacitor" if has_cap else "android"
    if has_rn:
        bname = asset_prefix + "index.android.bundle"
        if bname in names:
            data = zf.read(bname)
            rel = "%s!%s" % (build_name, bname)
            if data.startswith(HERMES_MAGIC) or data[:4] == b"\xc6\x03\xc6\x03":
                res.info["bundle"] = "hermes"
                res.add(Finding("reverse", "hermes-bytecode", "info", "JavaScript is compiled to Hermes bytecode", rel,
                                "Code is not readable as text. Every string in it (keys, URLs, messages) still is.", "No action for the code. Keep secrets on the server.",
                                risk="None beyond readable strings.", retest="/mobsec:reverse <build>", path=rel, fp_source="hermes"))
            elif data.lstrip()[:30].startswith(PLAIN_JS_STARTS) or b"__d(function" in data[:5000]:
                res.info["bundle"] = "plain-js"
                res.add(Finding("reverse", "plain-js-bundle", "medium", "JavaScript bundle is plain text, not Hermes bytecode", rel,
                                "The bundle starts like readable JavaScript. Hermes is off or this is a debug bundle.",
                                "Turn Hermes on (default since React Native 0.70; `jsEngine: \"hermes\"` in app.json for Expo) and build the release variant.",
                                risk="Anyone can read your app logic, premium checks and endpoints directly.", retest="/mobsec:reverse <build>", path=rel, fp_source="plainjs"))
            if b"__DEV__=true" in data[:20000] or b"__DEV__ = true" in data[:20000]:
                res.add(Finding("reverse", "dev-bundle", "high", "React Native bundle was built in dev mode", rel, "__DEV__ is true inside the bundle.",
                                "Build with `--dev false` / the release variant.", risk="Debug menus and dev logging are active for users.", retest="/mobsec:reverse <build>", path=rel, fp_source="devbundle"))
            _scan_entry_text(res, zf, bname, data, build_name)
            for s, _ in extract_strings(data, min_len=8, limit=300000):
                if PREMIUM_WORDS.search(s) and len(res.strings_sample) < 20:
                    res.strings_sample.append(s[:80])
    if has_flutter:
        if any(n.endswith("flutter_assets/kernel_blob.bin") for n in names):
            res.add(Finding("reverse", "flutter-debug", "critical", "Flutter build is a debug (JIT) build", build_name, "flutter_assets/kernel_blob.bin is present; release builds compile Dart ahead of time.",
                            "Build with `flutter build apk --release` or `flutter build appbundle`.", risk="Dart source is readable and the debug service is on.", retest="/mobsec:reverse <build>", path=build_name, fp_source="flutterdebug"))
        for n in names:
            if n.startswith(lib_prefix) and n.endswith("libapp.so"):
                info = zf.getinfo(n)
                if info.file_size > MAX_ENTRY:
                    continue
                data = zf.read(n)
                rel = "%s!%s" % (build_name, n)
                pkg_strings = 0
                for s, _ in extract_strings(data, min_len=8, limit=400000):
                    if s.startswith("package:") and not s.startswith(("package:flutter/", "package:flutter_", "package:meta/", "package:collection/", "package:vector_math/", "package:characters/")):
                        pkg_strings += 1
                    if len(s) >= 16:
                        for f in scan_text_for_keys(s, rel, in_build=True):
                            res.add(f)
                    if PREMIUM_WORDS.search(s) and len(res.strings_sample) < 20:
                        res.strings_sample.append(s[:80])
                if pkg_strings > 5:
                    res.add(Finding("reverse", "flutter-not-obfuscated", "low", "Dart library and class names are readable", rel,
                                    "%d package: library names visible in libapp.so, so the build was made without --obfuscate." % pkg_strings,
                                    "Build with `flutter build appbundle --obfuscate --split-debug-info=build/symbols` and keep the symbols folder out of the app.",
                                    risk="Names make the app easier to read. Strings are readable either way.", retest="/mobsec:reverse <build>", path=rel, fp_source="flutterobf"))
                break
    # All other entries: text, maps, env, config, native libs strings
    total = 0
    for n in names:
        if n.endswith("/"):
            continue
        info = zf.getinfo(n)
        if info.file_size > MAX_ENTRY:
            continue
        low = n.lower()
        interesting = (low.startswith(asset_prefix.lower()) or low.startswith(prefix + "res/raw/") or low.endswith(".map") or low.endswith(TEXT_EXT)
                       or low.endswith("resources.arsc") or low.endswith(".pb") or "/.env" in low or low.endswith("/.env"))
        if not interesting:
            continue
        if n.endswith((".png", ".jpg", ".jpeg", ".webp", ".gif", ".ttf", ".otf", ".mp3", ".mp4", ".wav", ".ogg", ".woff", ".woff2", ".svg")):
            continue
        total += info.file_size
        if total > MAX_TOTAL:
            res.not_tested.append(NotTested("keys-build", "size-limit", "stopped after 2 GB of entries"))
            break
        if n == asset_prefix + "index.android.bundle":
            continue
        data = zf.read(n)
        rel = "%s!%s" % (build_name, n)
        if low.endswith(".map") and not n.startswith("BUNDLE-METADATA/"):
            res.add(Finding("reverse", "source-map", "medium", "Source map shipped inside the app", rel, "A .map file maps minified code back to your source.",
                            "Turn off source maps in the release bundler, or upload them privately to your crash tool. Capacitor: set build.sourcemap false in vite.config / webpack for production.",
                            risk="Anyone can read your original source code, comments and file names.", retest="/mobsec:reverse <build>", path=rel, fp_source="map|%s" % n))
            continue
        if low.endswith("google-services.json") or low.endswith("googleservice-info.plist"):
            res.add(Finding("keys", "firebase-config", "info", "Firebase config file shipped in the app", rel, "Public by design. The Firebase web API key identifies your project.",
                            "No action. Make sure Firestore, Realtime Database and Storage rules are not open (backend check).", risk="None by itself.", retest="/mobsec:backend", path=rel, fp_source="fbconfig"))
        _scan_entry_text(res, zf, n, data, build_name)
    if res.strings_sample:
        res.add(Finding("reverse", "premium-client-only", "medium", "Premium or admin flags found in app code", build_name,
                        "%d strings such as isPremium or isAdmin appear in the compiled app." % len(res.strings_sample),
                        "Make sure the server decides access: verify the receipt or subscription on the server and return entitlements with each request. The app's flag is a display hint only.",
                        sure="likely", risk="If the flag alone unlocks features, anyone can flip it in a modified build.", retest="/mobsec:reverse <build>", path=build_name, fp_source="premium"))
    _resilience_android(res, zf, raw, names, prefix + "lib/", build_name, is_aab)
    zf.close()
    return res
