#!/usr/bin/env python3
"""mobsec device checks over adb. Standard library only.

Usage:
  adb_check.py --package com.example.app [--serial SERIAL] [--seconds 90] [--canary WORD ...] [--out FILE] [--skip-logs]

Writes a JSON file (default .mobsec/device.json) that scan.py merges with --merge-device.
Every command is bounded. If no device is connected or it is unauthorized, the script
reports "not tested" with what to do, and never hangs.

Rule 3: log excerpts are masked before they are written. No key, token or email value is printed.
"""
import argparse
import base64
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.parse
import zlib
import struct

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mobsec.model import fingerprint, safe_text  # noqa: E402
from mobsec.android import parse_axml  # noqa: E402

TOKEN_LIKE = re.compile(r"(?i)\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b|\bbearer\s+[A-Za-z0-9._\-+/=]{16,}|\b(?:sk|rk|pk)_(?:live|test)_[0-9a-zA-Z]{20,}\b|\bsk-[A-Za-z0-9_-]{30,}\b")
PASSWORD_LIKE = re.compile(r"(?i)\"?(?:password|passwd|pwd)\"?\s*[:=]\s*\"?[^\s\"&,}]{4,}")
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
CARD = re.compile(r"\b(?:\d[ -]?){13,19}\b")


class Device:
    def __init__(self, serial=None, timeout=20):
        self.serial = serial
        self.timeout = timeout

    def _base(self):
        cmd = ["adb"]
        if self.serial:
            cmd += ["-s", self.serial]
        return cmd

    def run(self, *args, timeout=None, binary=False):
        try:
            res = subprocess.run(self._base() + list(args), capture_output=True, timeout=timeout or self.timeout)
        except subprocess.TimeoutExpired:
            return None
        except OSError:
            return None
        if binary:
            return res.stdout
        return res.stdout.decode("utf-8", "replace")

    def shell(self, cmd, timeout=None):
        return self.run("shell", cmd, timeout=timeout)


def encodings(word):
    yield word
    yield base64.b64encode(word.encode()).decode().rstrip("=")
    yield urllib.parse.quote(word, safe="")
    yield json.dumps(word)[1:-1]
    yield word.lower()


def png_is_black(data):
    """Decode a PNG (8-bit RGB/RGBA, non-interlaced) and return True if nearly every pixel is black."""
    try:
        if data[:8] != b"\x89PNG\r\n\x1a\n":
            return None
        p = 8
        width = height = None
        color_type = bit_depth = None
        idat = b""
        while p < len(data):
            ln = struct.unpack(">I", data[p:p + 4])[0]
            typ = data[p + 4:p + 8]
            body = data[p + 8:p + 8 + ln]
            if typ == b"IHDR":
                width, height, bit_depth, color_type = struct.unpack(">IIBB", body[:10])
            elif typ == b"IDAT":
                idat += body
            elif typ == b"IEND":
                break
            p += 12 + ln
        if bit_depth != 8 or color_type not in (2, 6) or not width:
            return None
        bpp = 3 if color_type == 2 else 4
        raw = zlib.decompress(idat)
        stride = width * bpp
        prev = bytearray(stride)
        nonblack = 0
        total = 0
        pos = 0
        for _ in range(height):
            ft = raw[pos]
            pos += 1
            line = bytearray(raw[pos:pos + stride])
            pos += stride
            for i in range(stride):
                a = line[i - bpp] if i >= bpp else 0
                b = prev[i]
                c = prev[i - bpp] if i >= bpp else 0
                if ft == 1:
                    line[i] = (line[i] + a) & 0xff
                elif ft == 2:
                    line[i] = (line[i] + b) & 0xff
                elif ft == 3:
                    line[i] = (line[i] + ((a + b) >> 1)) & 0xff
                elif ft == 4:
                    pa, pb, pc = abs(b - c), abs(a - c), abs(a + b - 2 * c)
                    pr = a if pa <= pb and pa <= pc else b if pb <= pc else c
                    line[i] = (line[i] + pr) & 0xff
            for x in range(0, stride, bpp * 7):
                total += 1
                if line[x] > 16 or line[x + 1] > 16 or line[x + 2] > 16:
                    nonblack += 1
            prev = line
        return total > 0 and nonblack / float(total) < 0.02
    except Exception:
        return None


def main(argv=None):
    ap = argparse.ArgumentParser(description="mobsec device checks over adb")
    ap.add_argument("--package", required=True, help="Android package id of the app under test")
    ap.add_argument("--serial", help="adb serial when more than one device is connected")
    ap.add_argument("--seconds", type=int, default=90, help="how long to record logs while you use the app")
    ap.add_argument("--canary", action="append", default=[], help="canary words to search for; repeatable")
    ap.add_argument("--out", help="output JSON path (default .mobsec/device.json in the current folder)")
    ap.add_argument("--skip-logs", action="store_true", help="do not record live logs")
    ap.add_argument("--project", default=".", help="project folder, used for the output path")
    args = ap.parse_args(argv)

    out_path = args.out or os.path.join(args.project, ".mobsec", "device.json")
    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    result = {"device": None, "package": args.package, "rooted": False, "findings": [], "not_tested": [], "ran_checks": [], "notes": []}

    def finding(rule, severity, title, where, proof, fix, risk="", sure="confirmed", tags=None, check="device"):
        result["findings"].append({
            "id": "%s.%s:%s:%s" % (check, rule, where, fingerprint(rule + where)),
            "check": check, "rule": rule, "severity": severity, "title": title, "where": where,
            "proof": safe_text(proof, 400), "fix": fix, "risk": risk, "sure": sure,
            "retest": "/mobsec:device", "path": where, "fp_source": rule + where, "tags": tags or [],
        })

    def not_tested(check, reason, detail=""):
        result["not_tested"].append({"check": check, "reason": reason, "detail": detail})

    def write_and_exit(code):
        with open(out_path, "w", encoding="utf-8") as fh:
            json.dump(result, fh, indent=2)
        print(json.dumps({"out": out_path, "findings": len(result["findings"]), "not_tested": result["not_tested"], "rooted": result["rooted"], "notes": result["notes"]}, indent=2))
        return code

    if not shutil.which("adb"):
        not_tested("device-live", "tool-missing", "adb is not installed. Install Android platform-tools: https://developer.android.com/tools/releases/platform-tools")
        not_tested("logs-live", "tool-missing", "adb is not installed")
        return write_and_exit(2)

    dev = Device(args.serial)
    devices_out = dev.run("devices")
    if devices_out is None:
        not_tested("device-live", "tool-missing", "adb did not answer within 20 seconds; run `adb kill-server` and try again")
        return write_and_exit(2)
    devices = [(l.split()[0], l.split()[1]) for l in devices_out.splitlines()[1:] if len(l.split()) >= 2]
    if args.serial:
        devices = [d for d in devices if d[0] == args.serial]
    if not devices:
        not_tested("device-live", "no-device", "no phone or emulator in `adb devices`. Plug in a phone with USB debugging on, or start an emulator")
        not_tested("logs-live", "no-device")
        return write_and_exit(2)
    if len(devices) > 1 and not args.serial:
        not_tested("device-live", "no-device", "more than one device; pass --serial with one of: %s" % ", ".join(d[0] for d in devices))
        return write_and_exit(2)
    serial, state = devices[0]
    dev.serial = serial
    if state == "unauthorized":
        not_tested("device-live", "no-device", "the phone says 'unauthorized'. Unlock it and tap 'Allow USB debugging' on the prompt, then run again")
        return write_and_exit(2)
    if state != "device":
        not_tested("device-live", "no-device", "device state is '%s'" % state)
        return write_and_exit(2)
    model = (dev.shell("getprop ro.product.model") or "").strip()
    android = (dev.shell("getprop ro.build.version.release") or "").strip()
    sdk = (dev.shell("getprop ro.build.version.sdk") or "0").strip()
    build_type = (dev.shell("getprop ro.build.type") or "").strip()
    result["device"] = {"serial": serial, "model": model, "android": android, "sdk": sdk, "build_type": build_type}

    # Root
    uid = (dev.shell("id") or "")
    su = dev.shell("which su")
    rooted = "uid=0" in uid or bool((su or "").strip()) or build_type in ("userdebug", "eng")
    result["rooted"] = rooted
    if rooted:
        result["notes"].append("Device is rooted or a userdebug build. Private-file findings show what a rooted attacker sees and are capped at medium.")

    # Package present?
    path_out = dev.shell("pm path %s" % args.package) or ""
    apk_paths = [l.split(":", 1)[1].strip() for l in path_out.splitlines() if l.startswith("package:")]
    if not apk_paths:
        not_tested("device-live", "no-device", "package %s is not installed on %s. Install the release build first" % (args.package, serial))
        return write_and_exit(2)
    result["ran_checks"].append("device-live")

    # dumpsys flags
    dump = dev.shell("dumpsys package %s" % args.package, timeout=30) or ""
    flags_line = next((l for l in dump.splitlines() if "flags=[" in l or "pkgFlags=[" in l), "")
    debuggable = "DEBUGGABLE" in flags_line
    allow_backup = "ALLOW_BACKUP" in flags_line
    m = re.search(r"targetSdk=(\d+)", dump)
    target_sdk = int(m.group(1)) if m else 0
    where_app = "device:%s" % args.package
    if debuggable:
        finding("debuggable", "critical", "Installed app is debuggable", where_app, "dumpsys package shows the DEBUGGABLE flag.",
                "Install the release build, not a debug build. If this is the release build, remove debuggable from the release block and rebuild.",
                risk="Anyone with USB access can read every private file and attach a debugger.")
    # Manifest from the installed APK, for exported components
    base_apk = next((p for p in apk_paths if p.endswith("base.apk")), apk_paths[0])
    apk_bytes = dev.run("exec-out", "cat", base_apk, timeout=120, binary=True)
    if apk_bytes:
        try:
            import io
            import zipfile
            zf = zipfile.ZipFile(io.BytesIO(apk_bytes))
            root = parse_axml(zf.read("AndroidManifest.xml"))
            app = root.first("application")
            if app is not None and app.attrs.get("debuggable") == "true" and not debuggable:
                finding("debuggable", "critical", "Installed app is debuggable", where_app, "The installed manifest has android:debuggable=true.",
                        "Install the release build.", risk="Anyone with USB access can read every private file.")
            for kind in ("activity", "service", "receiver", "provider"):
                for comp in root.find_all(kind):
                    name = comp.attrs.get("name", "")
                    if comp.attrs.get("exported") != "true" or comp.attrs.get("permission"):
                        continue
                    if any(s in name for s in ("com.google.", "androidx.", "com.facebook.", "expo.modules.", "io.flutter.")):
                        continue
                    acts = [a.attrs.get("name", "") for itf in comp.find_all("intent-filter") for a in itf.find_all("action")]
                    if "android.intent.action.MAIN" in acts or "android.intent.action.VIEW" in acts:
                        continue
                    finding("exported-%s" % kind, "high" if kind == "provider" else "medium", "%s %s is exported without a permission" % (kind.capitalize(), name.rsplit(".", 1)[-1]),
                            where_app + ":" + name, "Confirmed on the device from the installed manifest.",
                            "Set android:exported=\"false\" or protect it with a permission.", risk="Any app on the phone can start it.", sure="confirmed")
        except Exception as e:  # keep going; the static scan covers this too
            result["notes"].append("installed manifest not parsed: %s" % e)
    # Backup
    if allow_backup and target_sdk and target_sdk <= 30:
        finding("backup-allowed", "high", "adb backup can pull the app's private data", where_app, "ALLOW_BACKUP flag with targetSdk %d." % target_sdk,
                "Set android:allowBackup=\"false\" or raise targetSdk and add dataExtractionRules.", risk="A USB attacker can copy tokens without root.")
    # Private files
    run_as = dev.shell("run-as %s ls -la /data/data/%s" % (args.package, args.package), timeout=20) or ""
    private_readable = "shared_prefs" in run_as or "files" in run_as or "databases" in run_as
    if not private_readable and rooted:
        rooted_ls = dev.shell("su 0 ls -la /data/data/%s 2>/dev/null || ls -la /data/data/%s" % (args.package, args.package), timeout=20) or ""
        private_readable = "shared_prefs" in rooted_ls or "databases" in rooted_ls
    if private_readable:
        sev = "medium" if rooted and not debuggable else "critical"
        how = "run-as works (debuggable app)" if not rooted or debuggable else "the device is rooted"
        finding("private-files-readable", sev, "App's private files can be read over adb", where_app, "ls of /data/data/%s succeeded because %s." % (args.package, how),
                "On a normal phone with a release build this is not possible. Make sure the release build is not debuggable." if not rooted else
                "Expected on a rooted device. Store tokens in Keystore-backed storage so they are useless when copied.",
                risk="Every file, database and preference is readable.", tags=["rooted"] if rooted else [])
        # look for canaries and token-like values in prefs and databases
        prefix = "run-as %s " % args.package if (not rooted or debuggable) else "su 0 "
        listing = dev.shell(prefix + "find /data/data/%s -type f -size -2M 2>/dev/null | head -200" % args.package, timeout=60) or ""
        for fpath in listing.splitlines()[:60]:
            fpath = fpath.strip()
            if not fpath or fpath.endswith((".so", ".dex", ".png", ".jpg", ".webp", ".ttf")):
                continue
            content = dev.shell(prefix + "cat '%s' 2>/dev/null | head -c 200000" % fpath, timeout=30) or ""
            hits = []
            for w in args.canary:
                for enc in encodings(w):
                    if enc and enc in content:
                        hits.append("canary %s" % fingerprint(w))
                        break
            if TOKEN_LIKE.search(content):
                hits.append("token-like value")
            if hits:
                finding("plain-token-storage", "medium" if rooted and not debuggable else "high", "Sensitive value in a private file", where_app + ":" + os.path.basename(fpath),
                        "%s found in %s." % (", ".join(sorted(set(hits))), fpath.split("/")[-2] + "/" + os.path.basename(fpath)),
                        "Store tokens with expo-secure-store, react-native-keychain, flutter_secure_storage or EncryptedSharedPreferences.",
                        risk="A copied token logs in as the user until it expires.", tags=["rooted"] if rooted and not debuggable else [])
    # Shared storage
    for base in ("/sdcard/Android/media/%s" % args.package, "/sdcard/Download", "/sdcard/Documents", "/sdcard"):
        listing = dev.shell("find %s -maxdepth 2 -type f -newermt '-2 days' -size -5M 2>/dev/null | grep -i -E '%s|\\.json$|\\.txt$|\\.log$|\\.db$' | head -40" % (base, args.package.split(".")[-1]), timeout=60) or ""
        for fpath in listing.splitlines()[:20]:
            content = dev.shell("cat '%s' 2>/dev/null | head -c 100000" % fpath.strip(), timeout=30) or ""
            hits = []
            for w in args.canary:
                if any(enc and enc in content for enc in encodings(w)):
                    hits.append("canary %s" % fingerprint(w))
            if TOKEN_LIKE.search(content):
                hits.append("token-like value")
            if EMAIL.search(content):
                hits.append("email address")
            if hits:
                finding("shared-storage-sensitive", "high", "Sensitive data in shared storage", "device:" + fpath.strip(),
                        "%s found in a file every app with storage access can read." % ", ".join(sorted(set(hits))),
                        "Write app data to the app's private folder or use secure storage. Shared storage is for files the user wants to share.",
                        risk="Any app with storage permission, and anyone with a cable, can read it.")
        if "/media/" not in base and listing:
            break
    # WebView debugging
    sockets = dev.shell("cat /proc/net/unix 2>/dev/null | grep webview_devtools_remote", timeout=20) or ""
    pid = (dev.shell("pidof %s" % args.package) or "").strip()
    if sockets and pid and pid in sockets:
        finding("webview-debug", "medium", "WebView remote debugging is on in the running app", where_app, "A webview_devtools_remote socket exists for the app's process.",
                "Wrap setWebContentsDebuggingEnabled(true) in a BuildConfig.DEBUG check.", risk="Anyone with USB access can inspect and script the app's web views.")
    # Screen capture: ask the user to open a sensitive screen; check whether screencap is black
    png = dev.run("exec-out", "screencap", "-p", timeout=30, binary=True)
    black = png_is_black(png) if png else None
    if black is True:
        result["notes"].append("Screenshot of the current screen is blocked (FLAG_SECURE). Good for that screen.")
    elif black is False and pid:
        finding("screen-capture-allowed", "low", "Current screen allows screenshots", where_app, "screencap returned a visible image while the app was in the foreground.",
                "If this screen shows payments, media, health or private messages, set FLAG_SECURE on it.", risk="Screen recorders can capture what is shown.", sure="likely")
    # Live logs
    if args.skip_logs:
        not_tested("logs-live", "not-requested", "--skip-logs")
    else:
        dev.run("logcat", "-c", timeout=20)
        print("Recording logs for %d seconds. Log in with the canary values and use the main screens now." % args.seconds, file=sys.stderr)
        try:
            proc = subprocess.Popen(dev._base() + ["logcat", "-v", "threadtime", "-b", "all"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            deadline = time.time() + args.seconds
            buf = []
            size = 0
            import select
            while time.time() < deadline and size < 50 * 1024 * 1024:
                r, _, _ = select.select([proc.stdout], [], [], 1.0)
                if r:
                    chunk = proc.stdout.read1(65536) if hasattr(proc.stdout, "read1") else proc.stdout.readline()
                    if not chunk:
                        break
                    buf.append(chunk)
                    size += len(chunk)
            proc.terminate()
            log_text = b"".join(buf).decode("utf-8", "replace")
        except OSError:
            log_text = ""
        result["ran_checks"].append("logs-live")
        app_lines = [l for l in log_text.splitlines() if pid and (" %s " % pid) in l] if pid else log_text.splitlines()
        result["notes"].append("recorded %d log lines, %d from the app's process" % (len(log_text.splitlines()), len(app_lines)))
        hits = {}
        for l in log_text.splitlines():
            for w in args.canary:
                for enc in encodings(w):
                    if enc and enc in l:
                        hits.setdefault("canary", []).append(l)
                        break
            if TOKEN_LIKE.search(l):
                hits.setdefault("token", []).append(l)
            if PASSWORD_LIKE.search(l):
                hits.setdefault("password", []).append(l)
            if CARD.search(l) and re.search(r"(?i)card|pan|cvv", l):
                hits.setdefault("card", []).append(l)
        sev = {"canary": "high", "token": "high", "password": "critical", "card": "critical"}
        for kind, lines in hits.items():
            own = [l for l in lines if pid and (" %s " % pid) in l]
            src = "the app's own process" if own else "another process (a library or the system; still readable over USB)"
            sample = own[0] if own else lines[0]
            finding(kind, sev[kind], "%s appeared in live logs" % {"canary": "Canary value", "token": "Token-like value", "password": "Password field", "card": "Card number"}[kind],
                    "logcat:%s" % args.package, "%d line(s) from %s. Example (masked): %s" % (len(lines), src, safe_text(sample, 200)),
                    "Remove the log call, and strip logs in release builds (babel-plugin-transform-remove-console, R8 -assumenosideeffects, kDebugMode).",
                    risk="Anyone with USB debugging access, and some pre-installed apps, can read the log.", check="logs")
        if not hits and not app_lines:
            not_tested("logs-live", "no-device", "no log lines from the app's process were seen; was the app open while recording?")
    return write_and_exit(0 if not any(f["severity"] in ("critical", "high") for f in result["findings"]) else 1)


if __name__ == "__main__":
    sys.exit(main())
