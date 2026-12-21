"""Key detection in text and in strings pulled from binaries."""
import base64
import json
import os
import re

from .model import Finding, load_rules, fingerprint

RULES = load_rules("keys.json")
DETECTORS = []
for _d in RULES["detectors"]:
    try:
        DETECTORS.append((_d, re.compile(_d["pattern"])))
    except re.error:
        pass

PUBLIC_PREFIXES = RULES["public_variable_prefixes"]
SECRET_FILE_NAMES = RULES["secret_file_names"]
PUBLIC_CONFIG_FILES = RULES["public_config_files"]

_PLACEHOLDER = re.compile(r"(?i)(xxxx|your[_-]?|example|placeholder|changeme|replace[_-]?me|<[^>]+>|\{\{[^}]+\}\}|\$\{[^}]+\}|dummy|sample|test_key_here|1234567890abcdef)")
_PUBLIC_VAR_LINE = re.compile(r"(?:^|\b)((?:%s)[A-Z0-9_]*)\s*[=:]" % "|".join(re.escape(p) for p in PUBLIC_PREFIXES))
_EXTRA_BLOCK = re.compile(r"\"?extra\"?\s*:\s*\{")


def _jwt_role(token):
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        data = json.loads(base64.urlsafe_b64decode(payload.encode("ascii")).decode("utf-8", "replace"))
        return data.get("role"), data.get("iss", "")
    except Exception:
        return None, ""


def _is_placeholder(value):
    return bool(_PLACEHOLDER.search(value)) or len(set(value)) < 6


def classify(det, match, rel_path, line_text, context_text=""):
    """Decide severity and public flag for one match. Returns (severity, public, sure, note) or None to skip."""
    value = match.group(0)
    if _is_placeholder(value):
        return None
    base = os.path.basename(rel_path)
    in_build = det.get("_in_build", False)
    sev = det["severity_build"] if in_build else det["severity_source"]
    public = det["public"]
    note = ""
    sure = "confirmed"
    if det["id"] == "supabase-jwt":
        role, iss = _jwt_role(value)
        if iss and "supabase" not in iss:
            return ("medium", "check", "likely", "A JWT that is not a Supabase key. Check whether it is a user token committed by mistake.")
        if role == "anon":
            return ("info", True, "confirmed", "Supabase anon key. Public by design when RLS is on.")
        if role == "service_role":
            return ("critical", False, "confirmed", "Supabase service_role key. Server only.")
        if role is None:
            return None
        return ("medium", "check", "likely", "Supabase JWT with role '%s'." % role)
    if det["id"] == "google-api-key":
        if base in PUBLIC_CONFIG_FILES:
            return ("info", True, "confirmed", "Firebase web API key in its config file. Public by design; restrict it in Google Cloud Console.")
        ctx = (line_text + " " + context_text).lower()
        if "generativelanguage" in ctx or "gemini" in ctx or "genai" in ctx or "generative" in ctx:
            return ("critical", False, "confirmed", "Google key used for Gemini. Anyone with the app can run up your bill.")
        if "maps" in ctx or "places" in ctx:
            return ("medium", "check", "likely", "Google Maps or Places key. Restrict it to your app's package and signature in Google Cloud Console.")
        return ("medium", "check", "likely", "Google API key outside a Firebase config file. Restrict it, or move it to the server if it is for a billed API.")
    if det["id"] == "revenuecat-secret":
        ctx = (line_text + " " + context_text).lower()
        if "revenuecat" not in ctx and "purchases" not in ctx:
            return None
    if det["id"] == "generic-api-key-assignment":
        sure = "likely"
        public = "check"
        low = line_text.lower()
        if any(p.lower() in low for p in PUBLIC_PREFIXES) or "publishable" in low or "public" in low or "anon" in low:
            return ("low", "check", "likely", "A key assigned in code under a name that suggests it is public. Confirm and accept it, or move it.")
    return (sev, public, sure, note)


def scan_text_for_keys(text, rel_path, in_build=False, context_text="", max_findings_per_file=50):
    """Return a list of Finding for keys in text. Never stores the key value."""
    findings = []
    lines = text.split("\n")
    seen = set()
    specific_spans = []
    retest = "/mobsec:keys" if not in_build else "/mobsec:keys <build file>"
    # Generic detectors run last so a specific match can suppress them on the same span.
    ordered = sorted(DETECTORS, key=lambda d: d[0]["id"].startswith("generic"))
    for det, pat in ordered:
        det = dict(det)
        det["_in_build"] = in_build
        generic = det["id"].startswith("generic")
        for m in pat.finditer(text):
            value = m.group(0)
            if generic and any(s <= m.start() <= e or m.start() <= s <= m.end() for s, e in specific_spans):
                continue
            if not generic:
                specific_spans.append((m.start(), m.end()))
            fp = fingerprint(value)
            key = (det["id"], fp)
            if key in seen:
                continue
            line_no = text.count("\n", 0, m.start()) + 1
            line_text = lines[line_no - 1] if line_no - 1 < len(lines) else ""
            res = classify(det, m, rel_path, line_text, context_text)
            if res is None:
                continue
            sev, public, sure, note = res
            seen.add(key)
            where = "%s:%d" % (rel_path, line_no) if not in_build else rel_path
            title = det["name"]
            if public is True:
                title += " (public by design)"
            proof = "%s, %d characters, fingerprint %s. The key itself is not shown." % (det["name"], len(value), fp)
            if note:
                proof += " " + note
            risk = det.get("risk") or ("Anyone with the app can use your account and run up your bill." if public is False else
                                       "Expected in the app. Listed so you know it is there." if public is True else
                                       "Could be private. Confirm what it unlocks.")
            # Private key in a public-by-design variable: raise and explain.
            pub_var = _PUBLIC_VAR_LINE.search(line_text)
            tags = []
            if public is False and pub_var:
                tags.append("public-variable")
                sev = "critical"
                proof += " It sits in %s, which is copied into the app in plain text." % pub_var.group(1)
            f = Finding("keys", det["id"], sev, title, where, proof, det["fix"], sure=sure, risk=risk, retest=retest,
                        path=rel_path, line=line_no if not in_build else 0, fp_source=value, tags=tags,
                        meta={"public": public, "length": len(value), "in_build": in_build})
            findings.append(f)
            if len(findings) >= max_findings_per_file:
                return findings
    return findings


def scan_file_name(rel_path, in_build=False):
    """Findings for files that should never be shipped or committed."""
    base = os.path.basename(rel_path)
    out = []
    for name in SECRET_FILE_NAMES:
        if base == name or (name.startswith(".env") and base.startswith(".env") and not base.endswith(".example")) \
                or (name in base and name not in (".env",)):
            if base.endswith((".example", ".sample", ".template")):
                return out
            sev = "critical" if in_build else "high"
            where = rel_path
            title = "Secret file %s in the %s" % ("bundled into the app" if in_build else "committed to the project", "build" if in_build else "repo")
            fix = ("Remove it from the build and rotate every value inside it. Add it to .gitignore." if in_build
                   else "Add it to .gitignore, remove it from git with `git rm --cached`, and rotate every value inside it.")
            out.append(Finding("keys", "secret-file", sev, title, where,
                               "File name matches a known secret file: %s" % base, fix,
                               risk="Everything in this file is readable by anyone with the app or the repo.",
                               retest="/mobsec:keys", path=rel_path, fp_source=rel_path))
            break
    if base.endswith((".jks", ".keystore", ".p12", ".pfx")) and "debug" not in base.lower():
        out.append(Finding("keys", "signing-key-file", "critical" if in_build else "high",
                           "Signing key file %s" % ("inside the app" if in_build else "in the repo"), rel_path,
                           "Keystore or certificate bundle: %s" % base,
                           "Keep signing keys out of the repo and the app. If this file was ever pushed, treat the key as compromised and enrol a new upload key with the store.",
                           risk="Someone with this file and its password can sign updates as you.",
                           retest="/mobsec:keys", path=rel_path, fp_source=rel_path))
    return out


def scan_expo_extra(text, rel_path):
    """Keys inside Expo's extra block are shipped in the app. Flag any key-like assignment there."""
    out = []
    m = _EXTRA_BLOCK.search(text)
    if not m:
        return out
    depth = 0
    start = m.end() - 1
    end = start
    for i in range(start, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                end = i
                break
    block = text[start:end + 1]
    for am in re.finditer(r"(?i)['\"]?([A-Za-z0-9_]*(?:key|secret|token|password)[A-Za-z0-9_]*)['\"]?\s*:\s*(?:process\.env\.([A-Z0-9_]+)|['\"]([^'\"]{12,})['\"])", block):
        name = am.group(1)
        env = am.group(2)
        literal = am.group(3)
        if env and any(env.startswith(p) for p in PUBLIC_PREFIXES):
            continue
        if literal and _is_placeholder(literal):
            continue
        line_no = text.count("\n", 0, start + am.start()) + 1
        src = "process.env.%s" % env if env else "a literal value"
        out.append(Finding("keys", "expo-extra", "high", "Secret-looking value in Expo extra block", "%s:%d" % (rel_path, line_no),
                           "Field '%s' set from %s inside extra. Everything in extra ships inside the app." % (name, src),
                           "Remove it from extra. Call the service from your server, or if it is truly public, rename it so that is clear.",
                           sure="likely", risk="The value is readable by anyone who unpacks the app.",
                           retest="/mobsec:keys", path=rel_path, line=line_no, fp_source=name))
    return out
