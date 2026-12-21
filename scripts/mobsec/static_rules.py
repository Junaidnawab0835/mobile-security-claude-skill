"""Declarative pattern rules from rules/static.json, plus input-field checks that need a small parser.

A rule matches a regex in files of given extensions or names, and can require or forbid nearby text,
skip matches inside a debug guard, or look inside the arguments of a call. Rules that would put a
secret into the report (hardcoded crypto keys) set show_match false, so only the location is reported.
"""
import datetime
import os
import re

from .model import Finding, load_rules

_RULES = None
_DEBUG_GUARD = re.compile(r"__DEV__|kDebugMode|kReleaseMode\s*==\s*false|!kReleaseMode|BuildConfig\.DEBUG|#if\s+DEBUG|#ifdef\s+DEBUG|if\s*\(\s*DEBUG\s*\)|isDebuggable|process\.env\.NODE_ENV\s*[!=]==?\s*['\"]development")
_TEST_PATH = re.compile(r"(?i)(?:^|/)(?:test|tests|__tests__|androidTest|testDebug|spec|specs|e2e|integration_test|fixtures?|mocks?|__mocks__)/|(?:_test\.dart|\.test\.[jt]sx?|\.spec\.[jt]sx?|Test\.kt|Test\.java|Tests\.swift|Tests\.m)$")
_SERVER_HINTS = ("/api/", "/server/", "/backend/", "/functions/", "supabase/functions", "/pages/api/", "/app/api/", "netlify/", "/worker")
_FLAG_MAP = {"i": re.I, "s": re.S, "m": re.M}


def _compile(p, flags=""):
    f = 0
    for ch in flags or "":
        f |= _FLAG_MAP.get(ch, 0)
    return re.compile(p, f)


def rules():
    global _RULES
    if _RULES is None:
        raw = load_rules("static.json")["rules"]
        out = []
        for r in raw:
            c = dict(r)
            c["_re"] = _compile(r["pattern"], r.get("flags", ""))
            for key in ("near", "unless_near"):
                if r.get(key):
                    c["_" + key] = (_compile(r[key]["pattern"], r[key].get("flags", "i")), int(r[key].get("window", 200)))
            for key in ("unless_file", "requires_file", "call_args_unless", "call_args_requires"):
                if r.get(key):
                    c["_" + key] = _compile(r[key], r.get(key + "_flags", ""))
            c["_ext"] = set(r.get("ext") or [])
            c["_names"] = set(r.get("names") or [])
            out.append(c)
        _RULES = out
    return _RULES


def is_test_path(rel_path):
    return bool(_TEST_PATH.search("/" + rel_path))


def is_server_path(rel_path):
    p = "/" + rel_path.lower()
    return any(h in p for h in _SERVER_HINTS)


def _call_args(text, open_paren_idx, limit=1500):
    """Return the text between a call's parentheses, tracking nesting and string literals."""
    depth = 0
    i = open_paren_idx
    end = min(len(text), open_paren_idx + limit)
    quote = None
    while i < end:
        ch = text[i]
        if quote:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = None
        elif ch in "\"'`":
            quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[open_paren_idx + 1:i]
        i += 1
    return text[open_paren_idx + 1:end]


def _applies(rule, rel_path, ext, base, checks):
    if rule["check"] not in checks:
        return False
    if rule["_names"] and base not in rule["_names"]:
        return False
    if rule["_ext"] and ext not in rule["_ext"] and base not in rule["_names"]:
        return False
    if rule.get("path_has") and not any(s in rel_path for s in rule["path_has"]):
        return False
    if rule.get("skip_tests", True) and is_test_path(rel_path):
        return False
    if rule.get("skip_server", True) and is_server_path(rel_path):
        return False
    return True


def scan_text(text, rel_path, ext, checks):
    """Run every static rule that applies to this file. Returns a list of Findings."""
    base = os.path.basename(rel_path)
    out = []
    for r in rules():
        if not _applies(r, rel_path, ext, base, checks):
            continue
        if r.get("_requires_file") and not r["_requires_file"].search(text):
            continue
        if r.get("_unless_file") and r["_unless_file"].search(text):
            continue
        hits = 0
        for m in r["_re"].finditer(text):
            s, e = m.start(), m.end()
            if r.get("_near"):
                pat, w = r["_near"]
                if not pat.search(text[max(0, s - w): e + w]):
                    continue
            if r.get("_unless_near"):
                pat, w = r["_unless_near"]
                if pat.search(text[max(0, s - w): e + w]):
                    continue
            if r.get("_call_args_unless") or r.get("_call_args_requires"):
                paren = text.find("(", e - 1) if text[e - 1:e] == "(" else text.find("(", e)
                args = _call_args(text, paren) if paren != -1 else ""
                if r.get("_call_args_unless") and r["_call_args_unless"].search(args):
                    continue
                if r.get("_call_args_requires") and not r["_call_args_requires"].search(args):
                    continue
            if r.get("date_group"):
                try:
                    if datetime.date.fromisoformat(m.group(r["date_group"])) >= datetime.date.today():
                        continue
                except ValueError:
                    continue
            if r.get("num_group"):
                try:
                    if int(m.group(r["num_group"])) > r.get("num_max", 0):
                        continue
                except (TypeError, ValueError):
                    continue
            severity = r["severity"]
            guarded = bool(_DEBUG_GUARD.search(text[max(0, s - 400): s]))
            if guarded and r.get("guard_to"):
                if r["guard_to"] == "skip":
                    continue
                severity = r["guard_to"]
            line = text.count("\n", 0, s) + 1
            snippet = " ".join(m.group(0).split())[:110]
            proof = r["proof"].replace("{line}", str(line))
            if r.get("show_match", True):
                proof += " Code: %s" % snippet
            if guarded and r.get("guard_to"):
                proof += " (inside a debug guard)"
            out.append(Finding(r["check"], r["rule"], severity, r["title"], "%s:%d" % (rel_path, line), proof, r["fix"],
                               sure=r.get("sure", "likely"), risk=r.get("risk", ""), retest=r.get("retest", "/mobsec:%s" % r["check"]),
                               path=rel_path, line=line, fp_source="%s|%s|%s" % (r["rule"], rel_path, snippet)))
            hits += 1
            if hits >= r.get("max_per_file", 3):
                break
    return out


# ---------------------------------------------------------------- input fields

_SENSITIVE_FIELD = re.compile(r"(?i)password|passwd|passcode|\bpin\b|pin[_-]?code|\bcvv\b|\bcvc\b|card[_\s-]?number|cardNumber|\biban\b|account[_\s-]?number|accountNumber|\bssn\b|social[_\s-]?security|\botp\b|one[_\s-]?time|verification[_\s-]?code|recovery[_\s-]?phrase|seed[_\s-]?phrase|mnemonic|private[_\s-]?key|secret")
_PASSWORD_FIELD = re.compile(r"(?i)password|passwd|passcode|\bpin\b|pin[_-]?code")
_RN_MASKED = re.compile(r"secureTextEntry(?!\s*=\s*\{\s*false\s*\})")
_RN_NO_CACHE = re.compile(r"autoCorrect\s*=\s*\{\s*false\s*\}|autoComplete\s*=\s*['\"{]+\s*(?:off|one-time-code|cc-number|cc-csc|password|new-password|current-password)|spellCheck\s*=\s*\{\s*false|keyboardType\s*=\s*['\"{]+\s*(?:number-pad|numeric|decimal-pad|phone-pad)|textContentType\s*=\s*['\"{]+\s*(?:oneTimeCode|password|newPassword|creditCardNumber)|importantForAutofill|secureTextEntry")
_DART_MASKED = re.compile(r"obscureText\s*:\s*(?!false\b)")
_DART_NO_CACHE = re.compile(r"enableSuggestions\s*:\s*false|autocorrect\s*:\s*false|obscureText\s*:\s*(?!false\b)|keyboardType\s*:\s*TextInputType\.(?:number|phone|visiblePassword)|autofillHints\s*:")
_XML_MASKED = re.compile(r'inputType\s*=\s*"[^"]*(?:textPassword|numberPassword|textWebPassword|textVisiblePassword)|android:password\s*=\s*"true"')
_XML_NO_CACHE = re.compile(r'inputType\s*=\s*"[^"]*(?:textNoSuggestions|textPassword|numberPassword|textWebPassword|textVisiblePassword|number|phone)')
_COMPOSE_MASKED = re.compile(r"PasswordVisualTransformation|KeyboardType\.Password|KeyboardType\.NumberPassword")
_COMPOSE_NO_CACHE = re.compile(r"autoCorrect\s*=\s*false|autoCorrectEnabled\s*=\s*false|KeyboardType\.(?:Password|NumberPassword|Number|Phone)|PasswordVisualTransformation")


def _jsx_elements(text, tags):
    """Yield (start, element_text) for JSX elements with the given tag names, tracking braces."""
    for m in re.finditer(r"<(%s)\b" % "|".join(tags), text):
        i = m.end()
        depth = 0
        quote = None
        end = min(len(text), i + 3000)
        while i < end:
            ch = text[i]
            if quote:
                if ch == quote:
                    quote = None
            elif ch in "\"'`":
                quote = ch
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
            elif ch == ">" and depth == 0:
                break
            i += 1
        yield m.start(), text[m.start():i + 1]


def _calls(text, names):
    for m in re.finditer(r"\b(%s)\s*\(" % "|".join(names), text):
        paren = text.find("(", m.start())
        yield m.start(), _call_args(text, paren, 3000)


def _xml_elements(text, tags):
    for m in re.finditer(r"<(%s)\b[^>]*>" % "|".join(tags), text, re.S):
        yield m.start(), m.group(0)


def _input_finding(kind, rel, text, start, element):
    line = text.count("\n", 0, start) + 1
    label = _SENSITIVE_FIELD.search(element)
    what = label.group(0) if label else "sensitive"
    if kind == "unmasked":
        return Finding("device", "password-unmasked", "medium", "Password field shows what is typed", "%s:%d" % (rel, line),
                       "An input labelled '%s' on line %d has no masking (secureTextEntry, obscureText, textPassword, PasswordVisualTransformation or SecureField)." % (what, line),
                       "Mask the field: secureTextEntry on React Native, obscureText: true on Flutter, inputType=\"textPassword\" or PasswordVisualTransformation on Android, SecureField or isSecureTextEntry on iOS. Offer a show-password toggle if you like, off by default.",
                       sure="likely", risk="The value is visible to anyone looking at the screen, in screenshots and screen recordings, and to accessibility services.",
                       retest="/mobsec:device", path=rel, line=line, fp_source="unmasked|%s|%d" % (rel, line))
    return Finding("device", "keyboard-cache", "low", "Keyboard may learn a sensitive field", "%s:%d" % (rel, line),
                   "An input labelled '%s' on line %d keeps keyboard suggestions and autocorrect on." % (what, line),
                   "Turn suggestions off for this field: autoCorrect={false} and an autoComplete or textContentType value on React Native, enableSuggestions: false and autocorrect: false on Flutter, inputType=\"textNoSuggestions\" on Android, autocorrectionType = .no on iOS.",
                   sure="likely", risk="The keyboard can store the value in its dictionary and suggest it later, including to other apps.",
                   retest="/mobsec:device", path=rel, line=line, fp_source="kbcache|%s|%d" % (rel, line))


def scan_inputs(text, rel_path, ext):
    """Password fields without masking (MASTG-TEST-0316, 0346) and sensitive fields with keyboard caching (0258, 0313)."""
    if is_test_path(rel_path) or is_server_path(rel_path):
        return []
    out = []
    candidates = []
    if ext in (".js", ".jsx", ".ts", ".tsx"):
        for start, el in _jsx_elements(text, ["TextInput", "Input", "TextField"]):
            candidates.append((start, el, _RN_MASKED, _RN_NO_CACHE))
    elif ext == ".dart":
        for start, el in _calls(text, ["TextField", "TextFormField", "CupertinoTextField"]):
            candidates.append((start, el, _DART_MASKED, _DART_NO_CACHE))
    elif ext == ".xml":
        for start, el in _xml_elements(text, ["EditText", r"com\.google\.android\.material\.textfield\.TextInputEditText", r"androidx\.appcompat\.widget\.AppCompatEditText"]):
            candidates.append((start, el, _XML_MASKED, _XML_NO_CACHE))
    elif ext == ".kt":
        for start, el in _calls(text, ["TextField", "OutlinedTextField", "BasicTextField"]):
            candidates.append((start, el, _COMPOSE_MASKED, _COMPOSE_NO_CACHE))
    elif ext == ".swift":
        for m in re.finditer(r"\bTextField\s*\(\s*\"([^\"]*)\"", text):
            if _PASSWORD_FIELD.search(m.group(1)):
                out.append(_input_finding("unmasked", rel_path, text, m.start(), m.group(0)))
        return out[:5]
    for start, el, masked_re, nocache_re in candidates:
        if _PASSWORD_FIELD.search(el) and not masked_re.search(el):
            out.append(_input_finding("unmasked", rel_path, text, start, el))
        elif _SENSITIVE_FIELD.search(el) and not nocache_re.search(el):
            out.append(_input_finding("cache", rel_path, text, start, el))
        if len(out) >= 5:
            break
    return out
