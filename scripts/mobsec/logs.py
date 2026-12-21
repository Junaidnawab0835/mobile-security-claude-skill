"""Risky log calls in source code."""
import re

from .model import Finding, load_rules

RULES = load_rules("logs.json")

_CALLS = {}
for _lang, _pats in RULES["log_calls"].items():
    _CALLS[_lang] = [re.compile(p) for p in _pats]
_TERMS = [(t, re.compile(t["pattern"])) for t in RULES["sensitive_terms"]]
_GUARDS = [re.compile(g) for g in RULES["debug_guards"]]
_NET = [(n, re.compile(n["pattern"])) for n in RULES["network_loggers"]]
_PII = [(n, re.compile(n["pattern"])) for n in RULES["analytics_pii"]]

LANG_BY_EXT = {
    ".js": "javascript", ".jsx": "javascript", ".ts": "javascript", ".tsx": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".vue": "javascript", ".svelte": "javascript",
    ".kt": "kotlin_java", ".kts": "kotlin_java", ".java": "kotlin_java",
    ".dart": "dart",
    ".swift": "swift", ".m": "swift",
}

STRIP_HINT = {
    "javascript": "Then strip console calls from release builds with babel-plugin-transform-remove-console.",
    "kotlin_java": "Then strip Log calls from release with an R8 rule: -assumenosideeffects class android.util.Log { public static *** d(...); public static *** v(...); public static *** i(...); }",
    "dart": "Then wrap debug prints in `if (kDebugMode)` so release builds do not print.",
    "swift": "Then wrap prints in `#if DEBUG` so release builds do not print.",
}


def _statement(lines, idx, max_lines=4):
    """The log call may span lines. Join until parentheses balance or a few lines pass."""
    text = lines[idx]
    depth = text.count("(") - text.count(")")
    j = idx + 1
    while depth > 0 and j < len(lines) and j - idx < max_lines:
        text += " " + lines[j]
        depth += lines[j].count("(") - lines[j].count(")")
        j += 1
    return text


def _guarded(lines, idx, lookback=6):
    window = "\n".join(lines[max(0, idx - lookback): idx + 1])
    return any(g.search(window) for g in _GUARDS)


def scan_text_for_logs(text, rel_path, ext):
    lang = LANG_BY_EXT.get(ext)
    out = []
    if not lang:
        return out
    lines = text.split("\n")
    calls = _CALLS[lang]
    for i, line in enumerate(lines):
        s = line.strip()
        if not s or s.startswith(("//", "#", "*", "/*")):
            continue
        if not any(c.search(line) for c in calls):
            continue
        stmt = _statement(lines, i)
        best = None
        for term, pat in _TERMS:
            if pat.search(stmt):
                if best is None or _rank(term["severity"]) < _rank(best["severity"]):
                    best = term
        if best is None:
            continue
        guarded = _guarded(lines, i)
        sev = best["severity"]
        if guarded:
            sev = _lower(sev)
        proof = "Log call with a %s on line %d%s" % (best["label"], i + 1, " (inside a debug guard)" if guarded else "")
        fix = "Remove the %s from this log call, or remove the call. %s" % (best["label"], STRIP_HINT[lang])
        out.append(Finding("logs", best["id"], sev, "Log call that prints a %s" % best["label"], "%s:%d" % (rel_path, i + 1),
                           proof + ": " + stmt.strip(), fix,
                           sure="likely" if best["id"] in ("user-object", "request-dump") else "confirmed",
                           risk="Anyone with USB debugging access to the phone, and some pre-installed apps, can read the log.",
                           retest="/mobsec:logs", path=rel_path, line=i + 1, fp_source="%s|%s" % (rel_path, stmt.strip()[:120]),
                           meta={"guarded": guarded}))
    for n, pat in _NET:
        m = pat.search(text)
        if m:
            line_no = text.count("\n", 0, m.start()) + 1
            guarded = _guarded(lines, line_no - 1)
            sev = _lower(n["severity"]) if guarded else n["severity"]
            out.append(Finding("logs", n["id"], sev, "%s prints whole requests" % n["label"], "%s:%d" % (rel_path, line_no),
                               "%s configured%s." % (n["label"], " behind a debug guard" if guarded else " without a debug guard"),
                               "Only add the logger when __DEV__, BuildConfig.DEBUG or kDebugMode is true, and set the level to headers off, body off for release.",
                               sure="likely" if guarded else "confirmed",
                               risk="Tokens, passwords and personal data in requests end up in the phone's logs.",
                               retest="/mobsec:logs", path=rel_path, line=line_no, fp_source="%s|%s" % (rel_path, n["id"])))
    for n, pat in _PII:
        m = pat.search(text)
        if m:
            line_no = text.count("\n", 0, m.start()) + 1
            out.append(Finding("logs", n["id"], n["severity"], n["label"], "%s:%d" % (rel_path, line_no),
                               "Call on line %d sends personal fields to a third party." % line_no,
                               "Send an anonymous user id instead of email, phone or name. Hash if you must correlate.",
                               sure="likely", risk="Personal data leaves your control and may breach your privacy policy.",
                               retest="/mobsec:logs", path=rel_path, line=line_no, fp_source="%s|%s" % (rel_path, n["id"])))
    return out


def _rank(sev):
    return ["critical", "high", "medium", "low", "info"].index(sev)


def _lower(sev):
    order = ["critical", "high", "medium", "low", "info"]
    i = order.index(sev)
    return order[min(i + 1, len(order) - 1)]
