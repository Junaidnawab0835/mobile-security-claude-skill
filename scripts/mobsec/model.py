"""Findings, severities, fingerprints and masking.

Rule 3 of the plan: a key value never appears in any output. Every string that
leaves this library goes through safe_text(), which replaces key matches,
emails, JWTs and card-like numbers with a type and a fingerprint.
"""
import hashlib
import json
import os
import re

SEVERITIES = ["critical", "high", "medium", "low", "info"]
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}

RULES_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "..", "rules")
RULES_DIR = os.path.normpath(RULES_DIR)


def load_rules(name):
    path = os.path.join(RULES_DIR, name)
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def fingerprint(value):
    """First four hex characters of a SHA-256 hash. Identifies without revealing."""
    if isinstance(value, str):
        value = value.encode("utf-8", "replace")
    return hashlib.sha256(value).hexdigest()[:4]


def worse(a, b):
    """Return the more severe of two severities."""
    if a is None:
        return b
    if b is None:
        return a
    return a if SEV_RANK[a] <= SEV_RANK[b] else b


class Masker:
    """Replaces secrets and personal data in text with safe placeholders."""

    _EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
    _JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")
    _CARD = re.compile(r"\b(?:\d[ -]?){13,19}\b")
    _BEARER = re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-+/=]{16,}")
    _LONG_TOKEN = re.compile(r"\b[A-Za-z0-9_\-]{40,}\b")

    def __init__(self, detectors):
        self._patterns = []
        for det in detectors:
            try:
                self._patterns.append((det["id"], re.compile(det["pattern"])))
            except re.error:
                continue

    def mask(self, text):
        if not text:
            return text
        out = text
        for det_id, pat in self._patterns:
            out = pat.sub(lambda m, d=det_id: "<%s key fp:%s>" % (d, fingerprint(m.group(0))), out)
        out = self._JWT.sub(lambda m: "<jwt fp:%s>" % fingerprint(m.group(0)), out)
        out = self._BEARER.sub(lambda m: "Bearer <token fp:%s>" % fingerprint(m.group(0)), out)
        out = self._EMAIL.sub(lambda m: "<email fp:%s>" % fingerprint(m.group(0).lower()), out)
        out = self._CARD.sub(lambda m: "<number fp:%s>" % fingerprint(m.group(0)), out)
        out = self._LONG_TOKEN.sub(lambda m: "<string len:%d fp:%s>" % (len(m.group(0)), fingerprint(m.group(0))), out)
        return out


_MASKER = None


def masker():
    global _MASKER
    if _MASKER is None:
        _MASKER = Masker(load_rules("keys.json")["detectors"])
    return _MASKER


def safe_text(text, limit=200):
    """Mask secrets and personal data, and cap the length."""
    if text is None:
        return ""
    text = str(text).replace("\r", " ").replace("\n", " ").strip()
    text = masker().mask(text)
    if len(text) > limit:
        text = text[: limit - 1] + "…"
    return text


class Finding:
    """One problem. All text fields are masked when the finding is finalized."""

    def __init__(self, check, rule, severity, title, where, proof, fix,
                 sure="confirmed", risk="", retest="", path="", line=0,
                 fp_source=None, profile=None, tags=None, meta=None):
        self.check = check
        self.rule = rule
        self.severity = severity
        self.title = title
        self.where = where
        self.proof = proof
        self.fix = fix
        self.sure = sure
        self.risk = risk
        self.retest = retest
        self.path = path
        self.line = line
        self.fp = fingerprint(fp_source if fp_source is not None else "%s|%s|%s" % (rule, path, title))
        self.profile = profile
        self.tags = tags or []
        self.meta = meta or {}
        self.accepted = None  # filled by the report when matched against .mobsec.json
        self.raised_by = None

    @property
    def id(self):
        return "%s.%s:%s:%s" % (self.check, self.rule, self.path or "-", self.fp)

    def to_dict(self):
        return {
            "id": self.id,
            "check": self.check,
            "rule": self.rule,
            "severity": self.severity,
            "title": safe_text(self.title, 160),
            "where": safe_text(self.where, 240),
            "proof": safe_text(self.proof, 400),
            "sure": self.sure,
            "risk": safe_text(self.risk, 400),
            "fix": safe_text(self.fix, 600),
            "retest": self.retest,
            "path": safe_text(self.path, 240),
            "line": self.line,
            "fingerprint": self.fp,
            "profile": self.profile,
            "raised_by": self.raised_by,
            "tags": self.tags,
            "accepted": self.accepted,
            "meta": {k: safe_text(v, 200) if isinstance(v, str) else v for k, v in self.meta.items()},
        }


class NotTested:
    REASONS = {
        "no-build": "no build file given",
        "no-device": "no phone or emulator connected",
        "tool-missing": "a tool is missing",
        "unsupported": "framework or file type not supported in version 1",
        "rules-in-dashboard": "rules live only in a dashboard, not in the repo",
        "size-limit": "the scan hit a size limit",
        "not-requested": "not part of this command",
        "encrypted": "the binary is encrypted; use your own build",
        "no-source": "no project folder given",
        "no-git": "not a git repository",
    }

    def __init__(self, check, reason, detail=""):
        self.check = check
        self.reason = reason
        self.detail = detail

    def to_dict(self):
        return {"check": self.check, "reason": self.reason,
                "text": self.REASONS.get(self.reason, self.reason), "detail": safe_text(self.detail, 300)}
