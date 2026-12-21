"""Detects framework, package ids, release builds, backend, dependencies, tools and devices."""
import glob
import json
import os
import re
import shutil
import subprocess

from .model import load_rules


def _read(path, limit=2 * 1024 * 1024):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read(limit)
    except OSError:
        return ""


def _json(path):
    try:
        return json.loads(_read(path) or "{}")
    except ValueError:
        return {}


def detect_framework(root):
    """Return (framework, evidence)."""
    pj = os.path.join(root, "package.json")
    pkg = _json(pj) if os.path.isfile(pj) else {}
    deps = {}
    for k in ("dependencies", "devDependencies"):
        deps.update(pkg.get(k) or {})
    if os.path.isfile(os.path.join(root, "app.json")) and "expo" in (_json(os.path.join(root, "app.json")) or {}):
        return "expo", "app.json has an expo key"
    if glob.glob(os.path.join(root, "app.config.*")) and "expo" in deps:
        return "expo", "app.config.* and expo dependency"
    if "expo" in deps:
        return "expo", "expo in package.json"
    if "react-native" in deps:
        return "react-native", "react-native in package.json"
    if os.path.isfile(os.path.join(root, "pubspec.yaml")):
        return "flutter", "pubspec.yaml"
    if glob.glob(os.path.join(root, "capacitor.config.*")):
        return "capacitor", "capacitor.config.*"
    if os.path.isfile(os.path.join(root, "settings.gradle")) or os.path.isfile(os.path.join(root, "settings.gradle.kts")):
        return "android", "settings.gradle"
    if glob.glob(os.path.join(root, "*.xcodeproj")) or glob.glob(os.path.join(root, "*.xcworkspace")):
        return "ios", "Xcode project"
    if os.path.isdir(os.path.join(root, "android")) and os.path.isdir(os.path.join(root, "ios")):
        return "react-native", "android/ and ios/ folders"
    return "unknown", "no framework marker found"



def find_named(root, pattern, limit=20, max_depth=6):
    """Find files whose basename matches a glob pattern, skipping build and dependency folders.
    Bounded by depth and count so a huge build/ tree never slows detection down."""
    import fnmatch
    from .config import DEFAULT_SKIP_DIRS
    skip = set(DEFAULT_SKIP_DIRS)
    out = []
    root = os.path.abspath(root)
    for cur, dirs, files in os.walk(root):
        depth = cur[len(root):].count(os.sep)
        dirs[:] = [d for d in dirs if d not in skip and not d.startswith(".") and depth < max_depth]
        for f in files:
            if fnmatch.fnmatch(f, pattern):
                out.append(os.path.join(cur, f))
                if len(out) >= limit:
                    return out
    return out

def dependencies(root):
    """Return a set of dependency names across package.json, pubspec, Gradle and Podfile."""
    names = set()
    pkg = _json(os.path.join(root, "package.json"))
    for k in ("dependencies", "devDependencies"):
        names.update((pkg.get(k) or {}).keys())
    pub = _read(os.path.join(root, "pubspec.yaml"))
    in_deps = False
    for line in pub.splitlines():
        if re.match(r"^(dependencies|dev_dependencies):", line):
            in_deps = True
            continue
        if in_deps and re.match(r"^\S", line):
            in_deps = False
        if in_deps:
            m = re.match(r"^\s{2}([A-Za-z0-9_]+)\s*:", line)
            if m:
                names.add(m.group(1))
    for gradle in find_named(root, "build.gradle*", 20):
        if "node_modules" in gradle or "/build/" in gradle:
            continue
        for m in re.finditer(r"(?:implementation|api|compileOnly)\s*\(?\s*['\"]([A-Za-z0-9_.\-]+:[A-Za-z0-9_.\-]+)", _read(gradle)):
            names.add(m.group(1))
    for pod in find_named(root, "Podfile", 5):
        for m in re.finditer(r"pod\s+['\"]([A-Za-z0-9_\-/]+)['\"]", _read(pod)):
            names.add(m.group(1))
    return names


def package_ids(root, framework):
    """Return dict with android and ios ids when found."""
    out = {}
    app_json = _json(os.path.join(root, "app.json")).get("expo") or {}
    if app_json:
        a = (app_json.get("android") or {}).get("package")
        i = (app_json.get("ios") or {}).get("bundleIdentifier")
        if a:
            out["android"] = a
        if i:
            out["ios"] = i
    for cfg in glob.glob(os.path.join(root, "app.config.*")):
        m = re.search(r"package\s*:\s*['\"]([A-Za-z0-9_.]+)['\"]", _read(cfg))
        if m and "android" not in out:
            out["android"] = m.group(1)
        m = re.search(r"bundleIdentifier\s*:\s*['\"]([A-Za-z0-9_.\-]+)['\"]", _read(cfg))
        if m and "ios" not in out:
            out["ios"] = m.group(1)
    for cfg in glob.glob(os.path.join(root, "capacitor.config.*")):
        m = re.search(r"appId\s*[:=]\s*['\"]([A-Za-z0-9_.]+)['\"]", _read(cfg))
        if m and "android" not in out:
            out["android"] = m.group(1)
            out.setdefault("ios", m.group(1))
    for gradle in (os.path.join(root, "android", "app", "build.gradle"), os.path.join(root, "android", "app", "build.gradle.kts"),
                   os.path.join(root, "app", "build.gradle"), os.path.join(root, "app", "build.gradle.kts")):
        if os.path.isfile(gradle):
            m = re.search(r"applicationId\s*[=(]?\s*['\"]([A-Za-z0-9_.]+)['\"]", _read(gradle))
            if m and "android" not in out:
                out["android"] = m.group(1)
    for pbx in find_named(root, "project.pbxproj", 3):
        m = re.search(r"PRODUCT_BUNDLE_IDENTIFIER\s*=\s*([A-Za-z0-9_.\-$()]+);", _read(pbx))
        if m and "ios" not in out and "$(" not in m.group(1):
            out["ios"] = m.group(1)
    return out


BUILD_GLOBS = [
    "android/app/build/outputs/apk/release/*.apk",
    "android/app/build/outputs/bundle/release/*.aab",
    "app/build/outputs/apk/release/*.apk",
    "app/build/outputs/bundle/release/*.aab",
    "build/app/outputs/flutter-apk/*release*.apk",
    "build/app/outputs/bundle/release/*.aab",
    "build/app/outputs/apk/release/*.apk",
    "*.apk", "*.aab", "*.ipa",
    "build/*.ipa", "ios/build/*.ipa",
]


def release_builds(root):
    found = []
    for g in BUILD_GLOBS:
        for p in glob.glob(os.path.join(root, g)):
            if "debug" in os.path.basename(p).lower():
                continue
            found.append(os.path.relpath(p, root))
    seen = []
    for f in found:
        if f not in seen:
            seen.append(f)
    return seen


def detect_backend(root, deps):
    found = []
    dep_l = {d.lower() for d in deps}
    if any("supabase" in d for d in dep_l) or os.path.isdir(os.path.join(root, "supabase")):
        found.append("supabase")
    if any("firebase" in d or "firestore" in d for d in dep_l) or os.path.isfile(os.path.join(root, "firebase.json")) \
            or find_named(root, "google-services.json", 1):
        found.append("firebase")
    api_markers = ["express", "fastify", "hono", "koa", "next", "@trpc/server", "nestjs", "@nestjs/core"]
    if any(m in dep_l for m in api_markers) or os.path.isdir(os.path.join(root, "api")) \
            or os.path.isdir(os.path.join(root, "server")) or os.path.isdir(os.path.join(root, "backend")):
        found.append("custom-api")
    return found or ["none"]


def guess_profiles(root, deps, sample_text=""):
    rules = load_rules("profiles.json")["profiles"]
    dep_l = {d.lower() for d in deps}
    hits = {}
    for name, prof in rules.items():
        if name == "generic":
            continue
        dep_hits = 0
        for d in prof["detect"]["dependencies"]:
            dl = d.lower()
            # exact package, a scope prefix (@ai-sdk/openai) or a Gradle group (com.stripe:stripe-android)
            if any(x == dl or x.startswith(dl + "/") or x.startswith(dl + ":") for x in dep_l):
                dep_hits += 1
        code_hits = 0
        for word in prof["detect"]["code"]:
            try:
                if re.search(r"(?<![A-Za-z0-9_])(?:%s)(?![A-Za-z0-9_])" % word, sample_text, re.I):
                    code_hits += 1
            except re.error:
                continue
        # One dependency is enough; code words alone need at least three distinct hits.
        if dep_hits or code_hits >= 3:
            hits[name] = dep_hits * 2 + code_hits
    return sorted(hits, key=lambda k: -hits[k])


def detect_payments(deps, text=""):
    dep_l = " ".join(deps).lower() + " " + text.lower()
    if "stripe" in dep_l:
        return "stripe"
    if "revenuecat" in dep_l or "purchases" in dep_l:
        return "revenuecat"
    if "billingclient" in dep_l or "react-native-iap" in dep_l or "in_app_purchase" in dep_l:
        return "play-billing"
    if "storekit" in dep_l:
        return "storekit"
    return "none"


_LOGIN_DEPS = ("firebase_auth", "@react-native-firebase/auth", "firebase-auth", "firebaseauth", "google_sign_in", "@react-native-google-signin/google-signin",
               "sign_in_with_apple", "expo-apple-authentication", "expo-auth-session", "react-native-app-auth", "auth0", "react-native-auth0",
               "auth0_flutter", "amplify_auth_cognito", "@aws-amplify/auth", "appwrite", "next-auth", "flutter_appauth", "pocketbase", "parse_server_sdk")
_LOGIN_DEP_PREFIX = ("@clerk/", "clerk_")
_LOGIN_CODE = re.compile(r"signInWith(?:Password|Email|OAuth|OtpCode|Otp|Credential|Popup|Redirect|IdToken)|createUserWithEmailAndPassword|signInWithEmailAndPassword|auth\.signUp\b|auth\.signIn\b|\bsignUp\s*\(|\bLoginScreen\b|\bSignInScreen\b|\bSignUpScreen\b|/login['\"/]|/signin['\"/]|/auth/token")


def detect_login(deps, text=""):
    """Account login, not a device unlock: local_auth and LocalAuthentication do not count."""
    dl = {d.lower() for d in deps}
    if any(d in dl for d in _LOGIN_DEPS) or any(d.startswith(_LOGIN_DEP_PREFIX) for d in dl):
        return True
    return bool(_LOGIN_CODE.search(text or ""))


def repo_visibility(root):
    """Guess from the git remote. Public hosting cannot be confirmed locally, so 'shared' when a remote exists."""
    try:
        out = subprocess.run(["git", "-C", root, "remote", "-v"], capture_output=True, text=True, timeout=10)
        if out.returncode == 0 and out.stdout.strip():
            return "shared"
    except (OSError, subprocess.SubprocessError):
        pass
    return "private" if os.path.isdir(os.path.join(root, ".git")) else "private"


def tools():
    """Which optional tools exist on this machine."""
    found = {}
    for name in ("git", "adb", "java", "gitleaks", "apksigner", "bundletool", "codesign", "jadx", "python3"):
        found[name] = shutil.which(name) is not None
    if not found["bundletool"]:
        for cand in glob.glob(os.path.expanduser("~/bundletool*.jar")) + glob.glob("/usr/local/lib/bundletool*.jar"):
            found["bundletool"] = True
            found["bundletool_jar"] = cand
            break
    return found


def adb_devices():
    """List of (serial, state) from adb devices, or [] when adb is missing."""
    if not shutil.which("adb"):
        return []
    try:
        out = subprocess.run(["adb", "devices"], capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.SubprocessError):
        return []
    devs = []
    for line in out.stdout.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 2:
            devs.append((parts[0], parts[1]))
    return devs


def sample_source_text(root, limit=400000):
    """A quick text sample from app source files, for profile guessing. Skips build and dependency folders."""
    from .config import DEFAULT_SKIP_DIRS
    skip = set(DEFAULT_SKIP_DIRS)
    chunks = []
    total = 0
    root = os.path.abspath(root)
    for cur, dirs, files in os.walk(root):
        depth = cur[len(root):].count(os.sep)
        dirs[:] = sorted(d for d in dirs if d not in skip and not d.startswith(".") and depth < 8)
        for f in sorted(files):
            if not f.endswith((".js", ".jsx", ".ts", ".tsx", ".dart", ".kt", ".java", ".swift")):
                continue
            t = _read(os.path.join(cur, f), 64 * 1024)
            chunks.append(t)
            total += len(t)
            if total >= limit:
                return "\n".join(chunks)
    return "\n".join(chunks)

def detect_all(root):
    root = os.path.abspath(root)
    fw, evidence = detect_framework(root)
    deps = dependencies(root)
    sample = sample_source_text(root)
    result = {
        "project": root,
        "framework": fw,
        "framework_evidence": evidence,
        "package_ids": package_ids(root, fw),
        "release_builds": release_builds(root),
        "backend": detect_backend(root, deps),
        "profiles_guess": guess_profiles(root, deps, sample),
        "payments_guess": detect_payments(deps, sample),
        "has_login_guess": detect_login(deps, sample),
        "repo_visibility_guess": repo_visibility(root),
        "stores_guess": [s for s, present in (("android", os.path.isdir(os.path.join(root, "android")) or fw == "android"),
                                              ("ios", os.path.isdir(os.path.join(root, "ios")) or fw == "ios")) if present]
                        or (["android", "ios"] if fw in ("expo", "flutter", "capacitor", "react-native") else []),
        "dependency_count": len(deps),
        "tools": tools(),
        "devices": adb_devices(),
    }
    return result
