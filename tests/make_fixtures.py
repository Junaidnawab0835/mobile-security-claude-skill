#!/usr/bin/env python3
"""Builds the test fixtures: an insecure and a clean project, each with a synthetic APK, AAB and IPA.

Nothing key-shaped is stored in the repo. Fake keys are generated here, at run time, with the right
prefix and length for each detector but a body that cannot be real. Output goes to tests/out/ (gitignored).

The APK and AAB are small hand-made archives: a real binary AndroidManifest.xml (AXML), a real
protobuf manifest, a minimal DEX with a string table, a JavaScript bundle, assets and a signature file.
The IPA has a binary Info.plist, a provisioning profile and a tiny Mach-O header. They exercise the
same readers that real builds go through.
"""
import hashlib
import json
import os
import plistlib
import random
import shutil
import struct
import subprocess
import sys
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "out")
ANDROID_NS = "http://schemas.android.com/apk/res/android"

ATTR = {  # name -> resource id (must match android.py ATTR_IDS)
    "name": 0x01010003, "permission": 0x01010006, "debuggable": 0x0101000f, "exported": 0x01010010,
    "scheme": 0x01010027, "minSdkVersion": 0x0101020c, "targetSdkVersion": 0x01010270, "allowBackup": 0x01010280,
    "versionCode": 0x0101021b, "versionName": 0x0101021c, "usesCleartextTraffic": 0x010104ec, "autoVerify": 0x010104ee,
}


def rnd(alphabet, n, seed):
    r = random.Random(seed)
    return "".join(r.choice(alphabet) for _ in range(n))


def fake_keys(seed=7):
    a = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789"
    return {
        "openai": "sk-proj-" + rnd(a, 24, seed) + "T3BlbkFJ" + rnd(a, 24, seed + 1),
        "stripe_secret": "sk_live_" + rnd(a, 28, seed + 2),
        "stripe_pub": "pk_live_" + rnd(a, 28, seed + 3),
        "supabase_secret": "sb_secret_" + rnd(a, 30, seed + 4),
        "aws": "AKIA" + rnd("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 16, seed + 5),
        "anthropic": "sk-ant-api03-" + rnd(a + "_-", 90, seed + 6),
        "google": "AIza" + rnd(a + "_-", 35, seed + 7),
        "db_url": "postgres://app:" + rnd(a, 16, seed + 8) + "@db.prod-cluster.internal:5432/app",
        "crypto_key": rnd(a, 32, seed + 9),
    }


# ----------------------------------------------------------------------------- AXML encoder
def _utf16_pool(strings):
    offsets = []
    body = b""
    for s in strings:
        offsets.append(len(body))
        body += struct.pack("<H", len(s)) + s.encode("utf-16-le") + b"\x00\x00"
    while len(body) % 4:
        body += b"\x00"
    header_size = 28
    strings_start = header_size + 4 * len(strings)
    size = strings_start + len(body)
    head = struct.pack("<HHIIIIII", 0x0001, header_size, size, len(strings), 0, 0, strings_start, 0)
    return head + b"".join(struct.pack("<I", o) for o in offsets) + body


class AxmlWriter:
    def __init__(self):
        self.attr_names = list(ATTR.keys())
        self.strings = list(self.attr_names)
        self.chunks = []

    def idx(self, s):
        if s not in self.strings:
            self.strings.append(s)
        return self.strings.index(s)

    def start(self, name, attrs=None, line=1):
        attrs = attrs or {}
        name_i = self.idx(name)
        ns_i = self.idx(ANDROID_NS)
        body = b""
        for k, v in attrs.items():
            k_i = self.idx(k)
            if isinstance(v, bool):
                dtype, data, raw = 0x12, (0xFFFFFFFF if v else 0), 0xFFFFFFFF
            elif isinstance(v, int):
                dtype, data, raw = 0x10, v, 0xFFFFFFFF
            else:
                vi = self.idx(v)
                dtype, data, raw = 0x03, vi, vi
            body += struct.pack("<IIIHBBI", ns_i if k in ATTR else 0xFFFFFFFF, k_i, raw, 8, 0, dtype, data)
        ext = struct.pack("<IIHHHHHH", 0xFFFFFFFF, name_i, 20, 20, len(attrs), 0, 0, 0)
        chunk = struct.pack("<HHIII", 0x0102, 16, 16 + len(ext) + len(body), line, 0xFFFFFFFF) + ext + body
        self.chunks.append(chunk)

    def end(self, name, line=1):
        self.chunks.append(struct.pack("<HHIIIII", 0x0103, 16, 24, line, 0xFFFFFFFF, 0xFFFFFFFF, self.idx(name)))

    def build(self):
        self.idx("android")
        self.idx(ANDROID_NS)
        pool = _utf16_pool(self.strings)
        resmap = struct.pack("<HHI", 0x0180, 8, 8 + 4 * len(self.attr_names)) + b"".join(struct.pack("<I", ATTR[n]) for n in self.attr_names)
        ns_start = struct.pack("<HHIIIII", 0x0100, 16, 24, 1, 0xFFFFFFFF, self.idx("android"), self.idx(ANDROID_NS))
        ns_end = struct.pack("<HHIIIII", 0x0101, 16, 24, 1, 0xFFFFFFFF, self.idx("android"), self.idx(ANDROID_NS))
        body = pool + resmap + ns_start + b"".join(self.chunks) + ns_end
        return struct.pack("<HHI", 0x0003, 8, 8 + len(body)) + body


def axml_manifest(pkg, insecure):
    w = AxmlWriter()
    w.start("manifest", {"package": pkg, "versionCode": 7, "versionName": "1.0.7"})
    w.start("uses-sdk", {"minSdkVersion": 24, "targetSdkVersion": 30 if insecure else 35})
    w.end("uses-sdk")
    w.start("uses-permission", {"name": "android.permission.INTERNET"})
    w.end("uses-permission")
    app_attrs = {"allowBackup": True, "debuggable": True, "usesCleartextTraffic": True} if insecure else {"allowBackup": False}
    w.start("application", app_attrs)
    w.start("activity", {"name": pkg + ".MainActivity", "exported": True})
    w.start("intent-filter")
    w.start("action", {"name": "android.intent.action.MAIN"})
    w.end("action")
    w.start("category", {"name": "android.intent.category.LAUNCHER"})
    w.end("category")
    w.end("intent-filter")
    w.end("activity")
    if insecure:
        w.start("activity", {"name": pkg + ".PaymentActivity", "exported": True})
        w.end("activity")
        w.start("provider", {"name": pkg + ".DataProvider", "exported": True})
        w.end("provider")
        w.start("activity", {"name": pkg + ".LinkActivity", "exported": True})
        w.start("intent-filter")
        w.start("action", {"name": "android.intent.action.VIEW"})
        w.end("action")
        w.start("data", {"scheme": "https"})
        w.end("data")
        w.end("intent-filter")
        w.end("activity")
    w.end("application")
    w.end("manifest")
    return w.build()


# ----------------------------------------------------------------------------- protobuf encoder (AAB manifest)
def _vi(n):
    out = b""
    while True:
        b = n & 0x7f
        n >>= 7
        if n:
            out += bytes([b | 0x80])
        else:
            return out + bytes([b])


def _ld(field, payload):
    return _vi((field << 3) | 2) + _vi(len(payload)) + payload


def _varint_field(field, value):
    return _vi((field << 3) | 0) + _vi(value)


def pb_attr(name, value):
    msg = _ld(1, ANDROID_NS.encode()) + _ld(2, name.encode())
    if isinstance(value, bool):
        msg += _ld(6, _ld(7, _varint_field(8, 1 if value else 0)))
    elif isinstance(value, int):
        msg += _ld(6, _ld(7, _varint_field(6, value)))
    else:
        msg += _ld(3, value.encode())
    return _ld(4, msg)


def pb_element(name, attrs=None, children=()):
    el = _ld(3, name.encode())
    for k, v in (attrs or {}).items():
        el += pb_attr(k, v)
    for c in children:
        el += _ld(5, _ld(1, c))
    return el


def proto_manifest(pkg, insecure):
    main = pb_element("activity", {"name": pkg + ".MainActivity", "exported": True}, [
        pb_element("intent-filter", {}, [pb_element("action", {"name": "android.intent.action.MAIN"}), pb_element("category", {"name": "android.intent.category.LAUNCHER"})])])
    children = [main]
    if insecure:
        children.append(pb_element("service", {"name": pkg + ".SyncService", "exported": True}))
    app = pb_element("application", {"debuggable": True, "allowBackup": True} if insecure else {"allowBackup": False}, children)
    sdk = pb_element("uses-sdk", {"minSdkVersion": 24, "targetSdkVersion": 30 if insecure else 35})
    manifest = pb_element("manifest", {"package": pkg, "versionCode": 7}, [sdk, app])
    return _ld(1, manifest)


# ----------------------------------------------------------------------------- minimal DEX
def make_dex(strings, types):
    """A DEX with only a header, string_ids, type_ids and string_data. Enough for the string reader."""
    header_size = 0x70
    string_ids_off = header_size
    type_ids_off = string_ids_off + 4 * len(strings)
    data_off = type_ids_off + 4 * len(types)
    data = b""
    offsets = []
    for s in strings:
        offsets.append(data_off + len(data))
        data += _vi(len(s)) + s.encode("utf-8") + b"\x00"
    string_ids = b"".join(struct.pack("<I", o) for o in offsets)
    type_ids = b"".join(struct.pack("<I", strings.index(t)) for t in types)
    total = data_off + len(data)
    header = bytearray(header_size)
    header[0:8] = b"dex\n035\x00"
    struct.pack_into("<I", header, 0x20, total)
    struct.pack_into("<I", header, 0x24, header_size)
    struct.pack_into("<I", header, 0x28, 0x12345678)
    struct.pack_into("<II", header, 0x38, len(strings), string_ids_off)
    struct.pack_into("<II", header, 0x40, len(types), type_ids_off)
    return bytes(header) + string_ids + type_ids + data


def dex_for(pkg, insecure, keys):
    p = "L" + pkg.replace(".", "/") + "/"
    if insecure:
        types = [p + "MainActivity;", p + "PaymentActivity;", p + "api/ApiClient;", p + "api/AuthManager;", p + "billing/PremiumChecker;",
                 p + "data/UserRepository;", p + "data/OrderRepository;", p + "ui/LoginScreen;", p + "ui/HomeScreen;", p + "ui/SettingsScreen;",
                 p + "util/Logger;", p + "util/Prefs;"]
        strings = ['~~D8{"compilation-mode":"debug","version":"8.3.37"}', "isPremium", "Bearer " + keys["openai"], keys["aws"], "https://api.openai.com/v1/chat/completions"]
    else:
        types = [p + "a;", p + "b;", p + "c;", p + "d;", p + "e;", p + "f;", p + "g;", p + "h;", p + "i;", p + "j;", p + "k;", p + "l;"]
        strings = ['~~R8{"compilation-mode":"release","version":"8.3.37"}', "https://api.example.com", keys["stripe_pub"]]
    all_strings = sorted(set(strings + types))
    return make_dex(all_strings, types)


# ----------------------------------------------------------------------------- bundles and archives
HERMES_MAGIC = b"\xc6\x03\xc6\x03\xc6\x03\x19\x1f"


def js_bundle(insecure, keys):
    if insecure:
        return ('var __DEV__=true;__d(function(g,r,i,a,m,e,d){const OPENAI_KEY="%s";const supa="%s";function login(u,p){console.log("login",u,p);fetch("http://api.example.dev/login")}'
                'const isPremium=()=>true;m.exports={login,isPremium}},0,[]);' % (keys["openai"], keys["supabase_secret"])).encode()
    return HERMES_MAGIC + b"\x00" * 120 + b"https://api.example.com\x00" + keys["stripe_pub"].encode() + b"\x00" + b"Welcome back\x00" * 4


# ----------------------------------------------------------------------------- native binaries and certificates
def _der(tag, body):
    n = len(body)
    if n < 0x80:
        ln = bytes([n])
    elif n < 0x100:
        ln = b"\x81" + bytes([n])
    else:
        ln = b"\x82" + struct.pack(">H", n)
    return bytes([tag]) + ln + body


def rsa_cert(bits, name):
    """A DER fragment with a name and an RSA SubjectPublicKeyInfo of the given size."""
    modulus = b"\xc3" + b"\x11" * (bits // 8 - 1)
    rsa_key = _der(0x30, _der(0x02, b"\x00" + modulus) + _der(0x02, b"\x01\x00\x01"))
    spki = _der(0x30, _der(0x30, bytes.fromhex("06092a864886f70d010101") + b"\x05\x00") + _der(0x03, b"\x00" + rsa_key))
    return _der(0x30, _der(0x13, name.encode()) + spki)


def add_v2_block(path, payload):
    """Insert an APK Signing Block with a v2 entry before the central directory."""
    raw = open(path, "rb").read()
    eocd = raw.rfind(b"PK\x05\x06")
    cd_off = struct.unpack_from("<I", raw, eocd + 16)[0]
    value = struct.pack("<I", 0x7109871a) + payload
    pairs = struct.pack("<Q", len(value)) + value
    size = len(pairs) + 8 + 16
    block = struct.pack("<Q", size) + pairs + struct.pack("<Q", size) + b"APK Sig Block 42"
    out = raw[:cd_off] + block + raw[cd_off:eocd] + raw[eocd:eocd + 16] + struct.pack("<I", cd_off + len(block)) + raw[eocd + 20:]
    open(path, "wb").write(out)


def make_elf(debug=False, textrel=False, c_code=True, stack_chk=True, symtab=False):
    names = [b"", b".shstrtab", b".dynstr", b".dynamic"] + ([b".debug_info"] if debug else []) + ([b".symtab"] if symtab else [])
    shstr = b"\x00".join(names) + b"\x00"
    name_off = {}
    pos = 0
    for n in names:
        name_off[n] = pos
        pos += len(n) + 1
    dynstr = b"\x00libc.so\x00" + (b"memcpy\x00strlen\x00" if c_code else b"") + (b"__stack_chk_fail\x00" if stack_chk else b"")
    dynamic = (struct.pack("<qQ", 0x16, 0) if textrel else b"") + struct.pack("<qQ", 0, 0)
    debug_blob = b"\x00" * 32 if debug else b""
    symtab_blob = b"\x00" * 48 if symtab else b""
    body = shstr + dynstr + dynamic + debug_blob + symtab_blob
    data_off = 64
    offs = {}
    cur = data_off
    for key, blob in ((b".shstrtab", shstr), (b".dynstr", dynstr), (b".dynamic", dynamic), (b".debug_info", debug_blob), (b".symtab", symtab_blob)):
        offs[key] = (cur, len(blob))
        cur += len(blob)
    shoff = data_off + len(body)
    shoff += (-shoff) % 8
    types = {b".shstrtab": 3, b".dynstr": 3, b".dynamic": 6, b".debug_info": 1, b".symtab": 2}
    sh = struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    for n in names[1:]:
        o, ln = offs[n]
        sh += struct.pack("<IIQQQQIIQQ", name_off[n], types[n], 0, 0, o, ln, 0, 0, 1, 0)
    ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    header = struct.pack("<16sHHIQQQIHHHHHH", ident, 3, 0xb7, 1, 0, 0, shoff, 0, 64, 0, 0, 64, len(names), 1)
    blob = header + body
    blob += b"\x00" * (shoff - len(blob))
    return blob + sh


def make_apk(path, pkg, insecure, keys):
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("AndroidManifest.xml", axml_manifest(pkg, insecure))
        z.writestr("classes.dex", dex_for(pkg, insecure, keys))
        z.writestr("assets/index.android.bundle", js_bundle(insecure, keys))
        if insecure:
            z.writestr("resources.arsc", b"\x02\x00\x0c\x00" + b"\x00" * 60 + ("google_api_key\x00" + keys["google"]).encode("utf-16-le"))
            z.writestr("assets/index.android.bundle.map", json.dumps({"version": 3, "sources": ["src/App.tsx"], "mappings": "AAAA"}))
            z.writestr("assets/.env", "STRIPE_SECRET_KEY=%s\nDATABASE_URL=%s\n" % (keys["stripe_secret"], keys["db_url"]))
            z.writestr("META-INF/CERT.RSA", b"\x30\x82\x02\x00" + b"\x00" * 40 + b"\x13\x0dAndroid Debug" + b"\x00" * 40 + rsa_cert(1024, "Android Debug"))
            z.writestr("lib/arm64-v8a/libnative.so", make_elf(debug=True, textrel=True, c_code=True, stack_chk=False))
        else:
            z.writestr("resources.arsc", b"\x02\x00\x0c\x00" + b"\x00" * 64)
            z.writestr("META-INF/CERT.RSA", b"\x30\x82\x02\x00" + b"\x00" * 40 + b"\x13\x10Example Upload Key" + b"\x00" * 40 + rsa_cert(3072, "Example Upload Key"))
            z.writestr("lib/arm64-v8a/libnative.so", make_elf(debug=False, textrel=False, c_code=True, stack_chk=True))
        z.writestr("res/values/strings.xml", b"<resources/>")
    if not insecure:
        add_v2_block(path, rsa_cert(3072, "Example Upload Key"))


def make_aab(path, pkg, insecure, keys):
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("BundleConfig.pb", b"\x0a\x00")
        z.writestr("base/manifest/AndroidManifest.xml", proto_manifest(pkg, insecure))
        z.writestr("base/dex/classes.dex", dex_for(pkg, insecure, keys))
        z.writestr("base/assets/index.android.bundle", js_bundle(insecure, keys))
        if insecure:
            z.writestr("base/assets/config.json", json.dumps({"anthropicKey": keys["anthropic"], "api": "http://staging.example.dev"}))
            z.writestr("base/lib/arm64-v8a/libnative.so", make_elf(debug=True, textrel=False, c_code=True, stack_chk=True))
        else:
            z.writestr("base/lib/arm64-v8a/libnative.so", make_elf(debug=False, textrel=False, c_code=True, stack_chk=True))


def code_signature_blob(version, entitlements=True, der=True):
    cd = struct.pack(">III", 0xfade0c02, 44, version) + b"\x00" * 32
    blobs = [(0, cd)]
    if entitlements:
        blobs.append((5, struct.pack(">II", 0xfade7171, 12) + b"<d/>"))
    if der:
        blobs.append((7, struct.pack(">II", 0xfade7172, 10) + b"\x30\x00"))
    head = 12 + 8 * len(blobs)
    index, body, off = b"", b"", head
    for slot, blob in blobs:
        index += struct.pack(">II", slot, off)
        body += blob
        off += len(blob)
    return struct.pack(">III", 0xfade0cc0, head + len(body), len(blobs)) + index + body


def make_macho(strings, encrypted=False, pie=True, imports=(), stabs=0, signature=None):
    enc = struct.pack("<IIIIII", 0x2C, 24, 0x4000, 0x8000, 1 if encrypted else 0, 0)
    header_len = 32 + len(enc) + 24 + (16 if signature else 0)
    payload = b"\x00" * 64 + b"\x00".join(s.encode() for s in strings) + b"\x00" * 64
    strtab = b"\x00"
    syms = b""
    for name in imports:
        syms += struct.pack("<IBBHQ", len(strtab), 0x01, 0, 0, 0)
        strtab += name.encode() + b"\x00"
    for i in range(stabs):
        syms += struct.pack("<IBBHQ", 0, 0x24, 1, 0, 0)
    symoff = header_len + len(payload)
    stroff = symoff + len(syms)
    symtab = struct.pack("<IIIIII", 0x2, 24, symoff, len(imports) + stabs, stroff, len(strtab))
    cmds = enc + symtab
    tail = payload + syms + strtab
    if signature:
        sig_off = header_len + len(tail)
        cmds += struct.pack("<IIII", 0x1d, 16, sig_off, len(signature))
        tail += signature
    header = struct.pack("<IIIIIIII", 0xfeedfacf, 0x0100000c, 0, 2, 3 if signature else 2, len(cmds), 0x200000 if pie else 0, 0)
    return header + cmds + tail


def make_ipa(path, bundle_id, insecure, keys):
    info = {"CFBundleIdentifier": bundle_id, "CFBundleExecutable": "Sample", "CFBundleShortVersionString": "1.0", "CFBundleVersion": "7",
            "NSCameraUsageDescription": "To take profile photos"}
    if insecure:
        info["NSAppTransportSecurity"] = {"NSAllowsArbitraryLoads": True}
        info["UIFileSharingEnabled"] = True
    ents = {"application-identifier": "TEAMID." + bundle_id, "get-task-allow": insecure, "aps-environment": "development" if insecure else "production"}
    prov = {"Name": "Sample Dev" if insecure else "Sample App Store", "Entitlements": ents}
    if insecure:
        prov["ProvisionedDevices"] = ["00008030-000000000000000E"]
    prov_xml = plistlib.dumps(prov, fmt=plistlib.FMT_XML)
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        app = "Payload/Sample.app/"
        z.writestr(app + "Info.plist", plistlib.dumps(info, fmt=plistlib.FMT_BINARY))
        z.writestr(app + "embedded.mobileprovision", b"\x30\x82\x10\x00" + b"\x00" * 32 + prov_xml + b"\x00" * 32)
        if insecure:
            z.writestr(app + "Sample", make_macho(["https://api.example.com", keys["openai"], "isPremium"], pie=False, imports=["_objc_msgSend"], stabs=60,
                                                  signature=code_signature_blob(0x20100, entitlements=True, der=False)))
        else:
            z.writestr(app + "Sample", make_macho(["https://api.example.com", "Welcome", "Home"], pie=True, imports=["_objc_msgSend", "_objc_release", "___stack_chk_guard"],
                                                  signature=code_signature_blob(0x20400)))
        z.writestr(app + "main.jsbundle", js_bundle(insecure, keys))
        if insecure:
            z.writestr(app + "GoogleService-Info.plist", plistlib.dumps({"API_KEY": keys["google"], "PROJECT_ID": "sample"}, fmt=plistlib.FMT_XML))
            z.writestr(app + "main.jsbundle.map", b'{"version":3,"sources":["App.tsx"]}')


# ----------------------------------------------------------------------------- source trees
def write(root, rel, text):
    path = os.path.join(root, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)


def git(root, *args):
    subprocess.run(["git", "-c", "user.email=fixture@example.com", "-c", "user.name=fixture"] + list(args), cwd=root, check=True, capture_output=True)


def make_source(root, insecure, keys, pkg):
    shutil.rmtree(root, ignore_errors=True)
    os.makedirs(root)
    deps = {"expo": "~52.0.0", "react-native": "0.76.0", "@supabase/supabase-js": "^2.0.0", "expo-av": "~15.0.0", "express": "^4.0.0", "openai": "^4.0.0"}
    if insecure:
        deps["react-native-google-mobile-ads"] = "^14.0.0"
    else:
        deps["freerasp-react-native"] = "^4.0.0"
    if not insecure:
        deps.update({"@sentry/react-native": "^6.0.0", "expo-secure-store": "~14.0.0", "expo-screen-capture": "~7.0.0", "express-rate-limit": "^7.0.0"})
    write(root, "package.json", json.dumps({"name": "sample", "dependencies": deps}, indent=2))
    extra = {"openaiKey": keys["openai"]} if insecure else {"eas": {"projectId": "00000000-0000-0000-0000-000000000000"}}
    write(root, "app.json", json.dumps({"expo": {"name": "sample", "android": {"package": pkg}, "ios": {"bundleIdentifier": pkg}, "extra": extra}}, indent=2))
    if insecure:
        write(root, "src/api.ts", 'import OpenAI from "openai";\nconst client = new OpenAI({ apiKey: "%s", dangerouslyAllowBrowser: true });\nexport const SUPABASE_KEY = "%s";\nexport async function signUp(email: string, password: string) {\n  return supabase.auth.signUp({ email, password });\n}\nexport async function login(email: string, password: string) {\n  console.log("login attempt", email, password);\n  const res = await fetch("http://api.example.dev/login");\n  const token = await res.text();\n  await AsyncStorage.setItem("token", token);\n  return token;\n}\n' % (keys["openai"], keys["supabase_secret"]))
        write(root, "src/screens/PlayerScreen.tsx", 'export function PlayerScreen() { const url = "https://cdn.example.com/video.m3u8"; return null; }\n')
        write(root, "src/screens/PaymentScreen.tsx", 'export function PaymentScreen() { console.log("card", cardNumber, cvv); return null; }\n')
        write(root, ".env", "STRIPE_SECRET_KEY=%s\nEXPO_PUBLIC_AWS_KEY=%s\nSUPABASE_URL=https://abcdefghijklmnopqrst.supabase.co\n" % (keys["stripe_secret"], keys["aws"]))
        write(root, "api/orders.js", 'const express = require("express");\nconst app = express();\napp.get("/api/orders/:id", async (req, res) => { res.json(await db.orders.find(req.params.id)); });\napp.post("/api/login", async (req, res) => { res.json({ ok: true }); });\napp.post("/api/upgrade", async (req, res) => { await db.users.update({ isPremium: true }); res.json({ ok: true }); });\n')
        write(root, "supabase/migrations/0001_init.sql", 'create table public.profiles (id uuid primary key, user_id uuid, email text);\ncreate table public.orders (id uuid primary key, user_id uuid);\nalter table public.orders enable row level security;\ncreate policy "orders_open" on public.orders for all using (true);\n')
        write(root, "firestore.rules", "rules_version = '2';\nservice cloud.firestore {\n  match /databases/{db}/documents {\n    match /{document=**} { allow read, write: if true; }\n  }\n}\n")
        write(root, "android/app/src/main/AndroidManifest.xml", '<manifest xmlns:android="%s" package="%s">\n  <uses-permission android:name="android.permission.READ_CONTACTS"/>\n  <application android:usesCleartextTraffic="true" android:allowBackup="true">\n    <activity android:name=".PaymentActivity" android:exported="true"/>\n  </application>\n</manifest>\n' % (ANDROID_NS, pkg))
        write(root, "android/app/build.gradle", "android {\n  defaultConfig { applicationId \"%s\"; minSdkVersion 21; targetSdkVersion 30 }\n  buildTypes { release { debuggable true; minifyEnabled false; signingConfig signingConfigs.debug } }\n}\n" % pkg)
    else:
        write(root, "src/api.ts", 'import * as SecureStore from "expo-secure-store";\nexport async function login(email: string, password: string) {\n  const res = await fetch("https://api.example.com/login", { method: "POST" });\n  const token = await res.text();\n  await SecureStore.setItemAsync("token", token);\n  if (__DEV__) console.log("login ok");\n  return token;\n}\nexport async function deleteAccount() { return fetch("https://api.example.com/me", { method: "DELETE" }); }\nexport const PRIVACY_POLICY_URL = "https://example.com/privacy";\nexport const STRIPE_PK = "%s";\n' % keys["stripe_pub"])
        write(root, "src/screens/PlayerScreen.tsx", 'import { usePreventScreenCapture } from "expo-screen-capture";\nexport function PlayerScreen() { usePreventScreenCapture(); return null; }\n')
        write(root, ".env.example", "SUPABASE_URL=\nEXPO_PUBLIC_SUPABASE_PUBLISHABLE_KEY=\n")
        write(root, ".gitignore", ".env\nnode_modules/\n")
        write(root, "api/orders.js", 'const express = require("express");\nconst rateLimit = require("express-rate-limit");\nconst { requireAuth } = require("./auth");\nconst app = express();\napp.use(requireAuth);\napp.use("/api/login", rateLimit({ windowMs: 60000, max: 10 }));\napp.get("/api/orders/:id", requireAuth, async (req, res) => { res.json(await db.orders.findOne({ id: req.params.id, user_id: req.user.id })); });\napp.post("/api/stripe/webhook", async (req, res) => { const event = stripe.webhooks.constructEvent(req.body, req.headers["stripe-signature"], process.env.STRIPE_WEBHOOK_SECRET); res.json({ received: true }); });\n')
        write(root, "supabase/migrations/0001_init.sql", 'create table public.profiles (id uuid primary key, user_id uuid references auth.users);\nalter table public.profiles enable row level security;\ncreate policy "own_profile" on public.profiles for all using (auth.uid() = user_id) with check (auth.uid() = user_id);\n')
        write(root, "android/app/src/main/AndroidManifest.xml", '<manifest xmlns:android="%s" package="%s">\n  <application android:allowBackup="false">\n    <activity android:name=".MainActivity" android:exported="true">\n      <intent-filter><action android:name="android.intent.action.MAIN"/><category android:name="android.intent.category.LAUNCHER"/></intent-filter>\n    </activity>\n  </application>\n</manifest>\n' % (ANDROID_NS, pkg))
        write(root, "android/app/build.gradle", "android {\n  defaultConfig { applicationId \"%s\"; minSdkVersion 26; targetSdkVersion 35 }\n  buildTypes { release { minifyEnabled true; shrinkResources true } }\n}\n" % pkg)
    write_tier1(root, insecure, keys)
    write_tier4(root, insecure)
    git(root, "init", "-q")
    git(root, "add", "-A")
    git(root, "commit", "-qm", "init")
    if insecure:
        write(root, "src/old.ts", 'export const KEY = "%s";\n' % keys["anthropic"])
        git(root, "add", "-A")
        git(root, "commit", "-qm", "add key")
        os.remove(os.path.join(root, "src/old.ts"))
        git(root, "add", "-A")
        git(root, "commit", "-qm", "remove key")
    config = {"owner_confirmed": True, "profiles": ["video", "ai", "payments"] if insecure else ["video"], "stores": ["android", "ios"], "framework": "expo",
              "backend": ["supabase", "custom-api"] + (["firebase"] if insecure else []), "has_login": True, "payments": "stripe", "repo_visibility": "shared", "device_connected": False}
    write(root, ".mobsec.json", json.dumps(config, indent=2))



def write_tier1(root, insecure, keys):
    """Files for the MASTG-based pattern rules: one bad example each in the insecure app, the safe form in the clean app."""
    if insecure:
        write(root, "lib/net/client.dart", "import 'dart:io';\nimport 'dart:math';\nHttpClient makeClient() {\n  final c = HttpClient();\n  c.badCertificateCallback = (X509Certificate cert, String host, int port) => true;\n  return c;\n}\nString makeOtp() { final r = Random(); return List.generate(6, (_) => r.nextInt(10)).join(); } // otp\n")
        write(root, "lib/crypto/vault.dart", "import 'package:encrypt/encrypt.dart';\nfinal key = Key.fromUtf8('%s');\nfinal iv = IV.fromLength(16);\nfinal enc = Encrypter(AES(key, mode: AESMode.ecb));\n" % keys["crypto_key"])
        write(root, "lib/screens/login_screen.dart", "Widget build(BuildContext c) {\n  return Column(children: [\n    TextField(decoration: InputDecoration(labelText: 'Email')),\n    TextField(decoration: InputDecoration(labelText: 'Password')),\n    TextField(decoration: InputDecoration(labelText: 'Card number')),\n  ]);\n}\nvoid copyCode(String token) { Clipboard.setData(ClipboardData(text: token)); }\n")
        write(root, "android/app/src/main/java/com/example/sample/Net.java",
              "package com.example.sample;\nimport javax.net.ssl.*;\nimport java.security.cert.X509Certificate;\n"
              "public class Net {\n  TrustManager tm = new X509TrustManager() {\n    public void checkClientTrusted(X509Certificate[] c, String a) {}\n"
              "    public void checkServerTrusted(X509Certificate[] chain, String authType) {}\n    public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }\n  };\n"
              "  HostnameVerifier hv = new HostnameVerifier() {\n    public boolean verify(String host, SSLSession s) { return true; }\n  };\n"
              "  void ssl() throws Exception { SSLContext ctx = SSLContext.getInstance(\"TLSv1\"); }\n"
              "  void web(android.webkit.WebView w, android.content.Intent intent) { w.loadUrl(intent.getStringExtra(\"url\")); w.getSettings().setSafeBrowsingEnabled(false); }\n"
              "  void crypt() throws Exception { javax.crypto.Cipher c = javax.crypto.Cipher.getInstance(\"DES/CBC/PKCS5Padding\"); javax.crypto.Cipher e = javax.crypto.Cipher.getInstance(\"AES\");\n"
              "    javax.crypto.spec.SecretKeySpec k = new javax.crypto.spec.SecretKeySpec(\"%s\".getBytes(), \"AES\"); }\n"
              "  void hash(String password) throws Exception { java.security.MessageDigest.getInstance(\"MD5\").digest(password.getBytes()); }\n"
              "  void pi(android.content.Context ctx) { android.app.PendingIntent.getActivity(ctx, 0, new android.content.Intent(\"com.example.OPEN\"), 0); }\n"
              "  void share(android.content.Context ctx, String token) { android.content.Intent i = new android.content.Intent(\"com.example.TOKEN\"); i.putExtra(\"auth_token\", token); ctx.sendBroadcast(i); }\n"
              "  void store() { java.io.File f = android.os.Environment.getExternalStorageDirectory(); }\n"
              "}\n" % keys["crypto_key"])
        write(root, "android/app/src/main/java/com/example/sample/Bio.java",
              "package com.example.sample;\nimport androidx.biometric.BiometricPrompt;\npublic class Bio {\n"
              "  void show(BiometricPrompt prompt, BiometricPrompt.PromptInfo info) { prompt.authenticate(info); }\n"
              "  void key(android.security.keystore.KeyGenParameterSpec.Builder b) { b.setUserAuthenticationRequired(true).setInvalidatedByBiometricEnrollment(false); }\n"
              "  void info(BiometricPrompt.PromptInfo.Builder b) { b.setDeviceCredentialAllowed(true); }\n"
              "  void strict() { android.os.StrictMode.setThreadPolicy(new android.os.StrictMode.ThreadPolicy.Builder().detectAll().penaltyLog().build()); }\n"
              "}\n")
        write(root, "android/app/src/main/java/com/example/sample/Web.java",
              "package com.example.sample;\npublic class Web extends android.webkit.WebViewClient {\n  @Override\n  public void onReceivedSslError(android.webkit.WebView v, android.webkit.SslErrorHandler handler, android.net.http.SslError e) {\n    handler.proceed();\n  }\n}\n")
        write(root, "android/app/src/main/res/xml/file_paths.xml", '<?xml version="1.0" encoding="utf-8"?>\n<paths>\n  <root-path name="root" path="." />\n</paths>\n')
        write(root, "ios/Sample/Info.plist", '<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0"><dict>\n<key>NSAppTransportSecurity</key><dict><key>NSExceptionDomains</key><dict><key>api.example.org</key><dict>\n'
              '<key>NSExceptionAllowsInsecureHTTPLoads</key>\n<true/>\n<key>NSExceptionMinimumTLSVersion</key>\n<string>TLSv1.0</string>\n</dict></dict></dict>\n<key>UIFileSharingEnabled</key>\n<true/>\n</dict></plist>\n')
        write(root, "ios/Sample/Session.swift", "import Foundation\nclass D: NSObject, URLSessionDelegate {\n  func urlSession(_ s: URLSession, didReceive c: URLAuthenticationChallenge, completionHandler h: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {\n    h(.useCredential, URLCredential(trust: c.protectionSpace.serverTrust!))\n  }\n}\n")
        write(root, "src/screens/SignInScreen.tsx", 'export function SignIn() {\n  return (<View>\n    <TextInput placeholder="Password" onChangeText={(t) => setPw(t)} />\n    <TextInput placeholder="Card number" />\n  </View>);\n}\nconst nonce = Math.random().toString(36); // session token\n')
    else:
        write(root, "lib/net/client.dart", "import 'dart:io';\nimport 'dart:math';\nHttpClient makeClient() => HttpClient();\nString makeOtp() { final r = Random.secure(); return List.generate(6, (_) => r.nextInt(10)).join(); } // otp\n")
        write(root, "lib/crypto/vault.dart", "import 'package:encrypt/encrypt.dart';\nfinal key = Key.fromSecureRandom(32);\nfinal iv = IV.fromSecureRandom(12);\nfinal enc = Encrypter(AES(key, mode: AESMode.gcm));\n")
        write(root, "lib/screens/login_screen.dart", "Widget build(BuildContext c) {\n  return Column(children: [\n    TextField(decoration: InputDecoration(labelText: 'Email')),\n    TextField(obscureText: true, decoration: InputDecoration(labelText: 'Password')),\n    TextField(enableSuggestions: false, autocorrect: false, keyboardType: TextInputType.number, decoration: InputDecoration(labelText: 'Card number')),\n  ]);\n}\n")
        write(root, "android/app/src/main/java/com/example/sample/Net.java",
              "package com.example.sample;\npublic class Net {\n  void crypt() throws Exception { javax.crypto.Cipher c = javax.crypto.Cipher.getInstance(\"AES/GCM/NoPadding\"); }\n"
              "  void pi(android.content.Context ctx) { android.app.PendingIntent.getActivity(ctx, 0, new android.content.Intent(ctx, MainActivity.class), android.app.PendingIntent.FLAG_IMMUTABLE); }\n"
              "  void share(android.content.Context ctx, String token) { android.content.Intent i = new android.content.Intent(\"com.example.TOKEN\"); i.setPackage(\"com.example.sample\"); i.putExtra(\"auth_token\", token); ctx.sendBroadcast(i); }\n"
              "  void store(android.content.Context ctx) { java.io.File f = ctx.getFilesDir(); }\n"
              "}\n")
        write(root, "android/app/src/main/res/xml/file_paths.xml", '<?xml version="1.0" encoding="utf-8"?>\n<paths>\n  <cache-path name="shared" path="shared/" />\n</paths>\n')
        write(root, "android/app/src/main/java/com/example/sample/Bio.java",
              "package com.example.sample;\nimport androidx.biometric.BiometricPrompt;\npublic class Bio {\n"
              "  void show(BiometricPrompt prompt, BiometricPrompt.PromptInfo info, javax.crypto.Cipher c) { prompt.authenticate(info, new BiometricPrompt.CryptoObject(c)); }\n"
              "  void key(android.security.keystore.KeyGenParameterSpec.Builder b) { b.setUserAuthenticationRequired(true).setInvalidatedByBiometricEnrollment(true); }\n"
              "  void strict() { if (BuildConfig.DEBUG) { android.os.StrictMode.setThreadPolicy(new android.os.StrictMode.ThreadPolicy.Builder().detectAll().penaltyLog().build()); } }\n"
              "}\n")
        write(root, "ios/Sample/Info.plist", '<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0"><dict>\n<key>CFBundleName</key><string>Sample</string>\n</dict></plist>\n')
        write(root, "ios/Sample/PrivacyInfo.xcprivacy", '<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0"><dict><key>NSPrivacyTracking</key><false/></dict></plist>\n')
        write(root, "src/screens/SignInScreen.tsx", 'export function SignIn() {\n  return (<View>\n    <TextInput placeholder="Password" secureTextEntry onChangeText={(t) => setPw(t)} />\n    <TextInput placeholder="Card number" keyboardType="number-pad" autoComplete="cc-number" />\n  </View>);\n}\n')

def write_tier4(root, insecure):
    """Second set of OWASP-based checks: one bad example each in the insecure app, the safe form in the clean app."""
    jdir = "android/app/src/main/java/com/example/sample/"
    if insecure:
        write(root, jdir + "Crypto2.java",
              "package com.example.sample;\nimport android.security.keystore.*;\npublic class Crypto2 {\n"
              "  void keys() throws Exception { java.security.KeyPairGenerator g = java.security.KeyPairGenerator.getInstance(\"RSA\"); g.initialize(1024); }\n"
              "  void spec() { new KeyGenParameterSpec.Builder(\"k\", KeyProperties.PURPOSE_SIGN | KeyProperties.PURPOSE_ENCRYPT).setUserAuthenticationValidityDurationSeconds(300).build(); }\n"
              "  void prov() throws Exception { javax.crypto.Cipher.getInstance(\"AES/GCM/NoPadding\", \"BC\"); }\n"
              "  void sock(String host) throws Exception { javax.net.ssl.SSLSocketFactory.getDefault().createSocket(host, 443); }\n"
              "  Object read(java.io.InputStream in) throws Exception { return new java.io.ObjectInputStream(in).readObject(); }\n"
              "  void prompt(androidx.biometric.BiometricPrompt.PromptInfo.Builder b) { b.setConfirmationRequired(false); }\n"
              "  void web(android.webkit.WebView w) { w.getSettings().setAllowContentAccess(true); }\n"
              "}\n")
        write(root, jdir + "NotesProvider.java",
              "package com.example.sample;\npublic class NotesProvider extends android.content.ContentProvider {\n"
              "  public android.database.Cursor query(android.net.Uri uri, String[] p, String sel, String[] args, String order) {\n"
              "    return db.rawQuery(\"SELECT * FROM notes WHERE id=\" + uri.getLastPathSegment(), null);\n  }\n}\n")
        write(root, "android/app/src/main/res/xml/network_security_config.xml",
              '<?xml version="1.0" encoding="utf-8"?>\n<network-security-config>\n  <domain-config>\n    <domain includeSubdomains="true">api.example.org</domain>\n'
              '    <pin-set expiration="2020-01-01">\n      <pin digest="SHA-256">7HIpactkIAq2Y49orFOOQKurWxmmSFZhBCoQYcRhJ3Y=</pin>\n    </pin-set>\n  </domain-config>\n</network-security-config>\n')
        write(root, "ios/Sample/Bridge.swift",
              "import UIKit\nimport WebKit\nclass Bridge: NSObject, WKScriptMessageHandler {\n"
              "  func setup(_ config: WKWebViewConfiguration, _ web: WKWebView) {\n    config.userContentController.add(self, name: \"native\")\n"
              "    web.evaluateJavaScript(\"document.getElementById('balance').innerText\") { r, e in }\n    let old = UIWebView()\n  }\n"
              "  func application(_ app: UIApplication, open url: URL, options: [UIApplication.OpenURLOptionsKey: Any] = [:]) -> Bool { handle(url); return true }\n"
              "  func save(_ data: Data) {\n    let url = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0].appendingPathComponent(\"session_token.txt\")\n"
              "    do { try data.write(to: url) } catch { print(\"save failed\", error.localizedDescription) }\n"
              "    var v = URLResourceValues(); v.isExcludedFromBackup = true\n  }\n"
              "  let attrs: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeRSA, kSecAttrKeySizeInBits as String: 1024]\n}\n")
    else:
        write(root, jdir + "Crypto2.java",
              "package com.example.sample;\nimport android.security.keystore.*;\npublic class Crypto2 {\n"
              "  void keys() throws Exception { java.security.KeyPairGenerator g = java.security.KeyPairGenerator.getInstance(\"RSA\"); g.initialize(3072); }\n"
              "  void spec() { new KeyGenParameterSpec.Builder(\"k\", KeyProperties.PURPOSE_SIGN | KeyProperties.PURPOSE_VERIFY).setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG).build(); }\n"
              "  void prov() throws Exception { javax.crypto.Cipher.getInstance(\"AES/GCM/NoPadding\"); }\n"
              "  void sock(String host) throws Exception { javax.net.ssl.SSLSocket s = (javax.net.ssl.SSLSocket) javax.net.ssl.SSLSocketFactory.getDefault().createSocket(host, 443);\n"
              "    if (!javax.net.ssl.HttpsURLConnection.getDefaultHostnameVerifier().verify(host, s.getSession())) throw new Exception(); }\n"
              "  void web(android.webkit.WebView w) { w.getSettings().setJavaScriptEnabled(true); w.getSettings().setAllowContentAccess(false); }\n"
              "}\n")
        write(root, jdir + "NotesProvider.java",
              "package com.example.sample;\npublic class NotesProvider extends android.content.ContentProvider {\n"
              "  public android.database.Cursor query(android.net.Uri uri, String[] p, String sel, String[] args, String order) {\n"
              "    return db.query(\"notes\", p, \"id=?\", new String[]{uri.getLastPathSegment()}, null, null, order);\n  }\n}\n")
        write(root, "android/app/src/main/res/xml/network_security_config.xml",
              '<?xml version="1.0" encoding="utf-8"?>\n<network-security-config>\n  <domain-config>\n    <domain includeSubdomains="true">api.example.org</domain>\n'
              '    <pin-set expiration="2099-01-01">\n      <pin digest="SHA-256">7HIpactkIAq2Y49orFOOQKurWxmmSFZhBCoQYcRhJ3Y=</pin>\n    </pin-set>\n  </domain-config>\n</network-security-config>\n')
        write(root, "ios/Sample/Bridge.swift",
              "import UIKit\nimport WebKit\nclass Bridge: NSObject {\n"
              "  func setup(_ web: WKWebView) { web.evaluateJavaScript(\"document.title\", in: nil, in: .defaultClient) { r in } }\n"
              "  func application(_ app: UIApplication, open url: URL, options: [UIApplication.OpenURLOptionsKey: Any] = [:]) -> Bool {\n"
              "    guard options[.sourceApplication] as? String == \"com.example.companion\" else { return false }\n    return true\n  }\n"
              "  func save(_ data: Data) {\n    let url = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0].appendingPathComponent(\"cache.bin\")\n"
              "    do { try data.write(to: url) } catch {\n#if DEBUG\n      print(\"save failed\", error.localizedDescription)\n#endif\n    }\n  }\n"
              "  let attrs: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeySizeInBits as String: 256]\n}\n")


def build_all(out=OUT, seed=7):
    keys = fake_keys(seed)
    os.makedirs(out, exist_ok=True)
    pkg = "com.example.sample"
    for name, insecure in (("insecure", True), ("clean", False)):
        make_source(os.path.join(out, name), insecure, keys, pkg)
        make_apk(os.path.join(out, "%s.apk" % name), pkg, insecure, keys)
        make_aab(os.path.join(out, "%s.aab" % name), pkg, insecure, keys)
        make_ipa(os.path.join(out, "%s.ipa" % name), pkg, insecure, keys)
    with open(os.path.join(out, "keys-fingerprints.json"), "w") as fh:
        json.dump({k: hashlib.sha256(v.encode()).hexdigest()[:4] for k, v in keys.items()}, fh, indent=2)
    return out


if __name__ == "__main__":
    print("fixtures built in", build_all(sys.argv[1] if len(sys.argv) > 1 else OUT))
