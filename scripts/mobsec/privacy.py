"""Store privacy checks: App Tracking Transparency, Apple privacy manifest, the data-collection table
for the store forms, and known-vulnerable dependencies through an offline osv-scanner run.

Nothing here makes a network call. osv-scanner is run with --offline, so it only uses a database
the user downloaded earlier; without one the check is reported as not tested.
"""
import json
import os
import re
import shutil
import subprocess

from .model import Finding, NotTested, load_rules

_ATT_CALL = re.compile(r"requestTrackingAuthorization|ATTrackingManager|app_tracking_transparency|expo-tracking-transparency|react-native-tracking-transparency|AppTrackingTransparency")
_PM_TRACKING_FALSE = re.compile(r"<key>NSPrivacyTracking</key>\s*<false\s*/>")
_PM_DOMAINS = re.compile(r"<key>NSPrivacyTrackingDomains</key>\s*<array>\s*<string>")
LOCKFILES = ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "pubspec.lock", "Podfile.lock", "gradle.lockfile", "Gemfile.lock")


class PrivacyState(object):
    def __init__(self):
        self.privacy_manifests = {}  # rel -> text
        self.expo_privacy_manifest = False
        self.att_seen = False
        self.lockfiles = []

    def observe(self, rel, text, base):
        if base == "PrivacyInfo.xcprivacy":
            self.privacy_manifests[rel] = text
        if base in ("app.json", "app.config.js", "app.config.ts") and "privacyManifests" in text:
            self.expo_privacy_manifest = True
        if _ATT_CALL.search(text):
            self.att_seen = True
        low = base.lower()
        if base in LOCKFILES or low in ("bom.json", "sbom.json", "bom.xml") or low.endswith((".cdx.json", ".spdx.json", ".spdx", ".cdx.xml")):
            self.lockfiles.append(rel)


def _sdk_table():
    return load_rules("sdk_data.json")["sdks"]


def sdks_in(deps):
    deps_l = {d.lower() for d in deps}
    found = []
    for s in _sdk_table():
        if any(m.lower() in deps_l for m in s["match"]):
            found.append(s)
    return found


def data_declarations(deps):
    """Rows for the store privacy forms, one per SDK found."""
    return [{"sdk": s["name"], "data": s["data"], "purpose": s["purpose"], "shared": s["shared"], "tracking": s["tracking"]} for s in sdks_in(deps)]


def finish(state, deps, stores, framework):
    out = []
    ios = "ios" in (stores or []) and framework != "android"
    trackers = [s for s in sdks_in(deps) if s["tracking"]]
    retest = "/mobsec:release"
    if ios and trackers and not state.att_seen:
        names = ", ".join(s["name"] for s in trackers)
        out.append(Finding("production", "att-missing", "high", "Tracking SDK without an App Tracking Transparency prompt", "project",
                           "%s is in the app, and no ATTrackingManager.requestTrackingAuthorization call or ATT package was found." % names,
                           "Ask for permission with ATTrackingManager (app_tracking_transparency on Flutter, expo-tracking-transparency on Expo) before the SDK reads the advertising id, and add NSUserTrackingUsageDescription to Info.plist. Or configure the SDK not to track.",
                           sure="likely", risk="App Review rejects apps that track without asking, and the SDK may read identifiers the user never agreed to share.",
                           retest=retest, path="project", fp_source="att-missing"))
    if ios and not state.privacy_manifests and not state.expo_privacy_manifest:
        out.append(Finding("production", "privacy-manifest-missing", "medium", "No Apple privacy manifest in the app", "project",
                           "No PrivacyInfo.xcprivacy file was found in the iOS project, and no privacyManifests entry in the Expo config.",
                           "Add ios/Runner/PrivacyInfo.xcprivacy (Flutter) or ios/<App>/PrivacyInfo.xcprivacy, or the ios.privacyManifests block in app.json, and declare the required-reason APIs you use (UserDefaults, file timestamps, disk space) and any tracking domains.",
                           sure="likely", risk="App Store Connect warns or rejects uploads that use required-reason APIs without a declared reason; almost every app uses UserDefaults.",
                           retest=retest, path="project", fp_source="privacy-manifest-missing"))
    if ios and trackers and state.privacy_manifests:
        for rel, text in state.privacy_manifests.items():
            if _PM_TRACKING_FALSE.search(text) or not _PM_DOMAINS.search(text):
                out.append(Finding("production", "privacy-manifest-tracking", "medium", "Privacy manifest does not declare tracking", rel,
                                   "%s is in the app, but the manifest says NSPrivacyTracking is false or lists no NSPrivacyTrackingDomains." % ", ".join(s["name"] for s in trackers),
                                   "Set NSPrivacyTracking to true and list the SDK's tracking domains, or configure the SDK so it does not track.",
                                   sure="likely", risk="Requests to undeclared tracking domains are blocked by iOS until the user allows tracking, and the label on the store is wrong.",
                                   retest=retest, path=rel, fp_source="pm-tracking|%s" % rel))
                break
    return out


def dependency_vulns(root, lockfiles, timeout=120):
    """Run osv-scanner offline on the project's lockfiles. Returns (findings, not_tested)."""
    if not lockfiles:
        return [], [NotTested("deps", "no-source", "no lockfile or SBOM found (package-lock.json, yarn.lock, pubspec.lock, Podfile.lock, bom.json, *.spdx.json)")]
    exe = shutil.which("osv-scanner")
    if not exe:
        return [], [NotTested("deps", "tool-missing", "install osv-scanner, then download its database once yourself with `osv-scanner scan source --offline-vulnerabilities --download-offline-databases .`; mobsec then runs it offline")]
    cmd = [exe, "scan", "source", "--offline-vulnerabilities", "--format", "json"]
    for lf in lockfiles[:10]:
        cmd += ["-L", os.path.join(root, lf)]
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, cwd=root)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return [], [NotTested("deps", "tool-missing", "osv-scanner did not finish: %s" % exc)]
    try:
        data = json.loads(res.stdout or "{}")
    except ValueError:
        detail = (res.stderr or "").strip().splitlines()[-1:] or ["no output"]
        return [], [NotTested("deps", "tool-missing", "osv-scanner ran without a local database or failed: %s" % detail[0][:160])]
    return parse_osv(data, root), []


_SEV = {"CRITICAL": "critical", "HIGH": "high", "MODERATE": "medium", "MEDIUM": "medium", "LOW": "low"}


def parse_osv(data, root=""):
    findings = []
    for result in data.get("results", []) or []:
        src = (result.get("source") or {}).get("path", "lockfile")
        rel = os.path.relpath(src, root) if root and os.path.isabs(src) else src
        for pkg in result.get("packages", []) or []:
            p = pkg.get("package", {}) or {}
            name, version, eco = p.get("name", "?"), p.get("version", "?"), p.get("ecosystem", "")
            vulns = pkg.get("vulnerabilities", []) or []
            if not vulns:
                continue
            worst = "low"
            ids = []
            fixed = set()
            for v in vulns:
                ids.append(v.get("id", "?"))
                sev = ((v.get("database_specific") or {}).get("severity") or "").upper()
                s = _SEV.get(sev, "medium")
                if ["critical", "high", "medium", "low"].index(s) < ["critical", "high", "medium", "low"].index(worst):
                    worst = s
                for aff in v.get("affected", []) or []:
                    for rng in aff.get("ranges", []) or []:
                        for ev in rng.get("events", []) or []:
                            if ev.get("fixed"):
                                fixed.add(ev["fixed"])
            fix_hint = ("Upgrade to %s or later." % sorted(fixed)[-1]) if fixed else "Upgrade to a version without these advisories, or replace the package."
            findings.append(Finding("production", "deps-vulnerable", worst, "%s %s has known vulnerabilities" % (name, version), rel,
                                    "%d advisory(ies) for %s %s (%s): %s." % (len(ids), eco, name, version, ", ".join(ids[:6])),
                                    fix_hint, sure="confirmed", risk="Published exploits for these advisories may work against your app.",
                                    retest="/mobsec:release", path=rel, fp_source="osv|%s|%s|%s" % (eco, name, version)))
    return findings
