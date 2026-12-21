#!/usr/bin/env python3
"""Tests for the mobsec scanner. Run: python3 tests/test_scan.py

Builds the fixtures, scans the insecure and clean projects and builds, and checks:
- every planted problem in tests/planted.json is found;
- the clean fixture has no critical or high finding;
- no key value appears anywhere in any report (rule 3);
- exit codes match the result.
"""
import json
import os
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SCAN = os.path.join(ROOT, "scripts", "scan.py")
OUT = os.path.join(HERE, "out")
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import make_fixtures  # noqa: E402


def run_scan(project, builds=(), command="audit", checks=None):
    cmd = [sys.executable, "-I", SCAN, "--project", project, "--command", command, "--json"]
    for b in builds:
        cmd += ["--build", b]
    if checks:
        cmd += ["--checks", checks]
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
    try:
        report = json.loads(res.stdout)
    except ValueError:
        raise AssertionError("scan did not print JSON. stdout=%r stderr=%r" % (res.stdout[-2000:], res.stderr[-2000:]))
    return res.returncode, report, res.stdout


class FixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        make_fixtures.build_all(OUT)
        cls.keys = make_fixtures.fake_keys(7)
        with open(os.path.join(HERE, "planted.json")) as fh:
            cls.planted = json.load(fh)

    def assert_planted(self, report, group, label):
        found = [(f["check"] + "." + f["rule"], f["path"] or "", f["where"]) for f in report["findings"]]
        missing = []
        for rule, frag in self.planted[group]:
            if not any(rule == r and (frag in p or frag in w) for r, p, w in found):
                missing.append("%s @ %s" % (rule, frag))
        self.assertFalse(missing, "%s: planted problems not found:\n  %s\nfound:\n  %s" % (label, "\n  ".join(missing), "\n  ".join(sorted("%s @ %s" % (r, p) for r, p, _ in found))))

    def assert_no_key_values(self, text):
        for name, value in self.keys.items():
            self.assertNotIn(value, text, "key value for %s leaked into the report" % name)
            self.assertNotIn(value[:12], text, "key prefix for %s leaked into the report" % name)

    def test_insecure_source(self):
        code, report, raw = run_scan(os.path.join(OUT, "insecure"))
        self.assertEqual(report["result"], "FAIL")
        self.assertEqual(code, 1)
        self.assert_planted(report, "source", "insecure source")
        self.assert_no_key_values(raw)
        self.assertTrue(report["do_this_first"])

    def test_insecure_apk(self):
        code, report, raw = run_scan(os.path.join(OUT, "insecure"), [os.path.join(OUT, "insecure.apk")], checks="reverse,keys,network,device,resilience")
        self.assert_planted(report, "apk", "insecure APK")
        self.assert_no_key_values(raw)
        self.assertEqual(report["context"].get("package"), "com.example.sample")

    def test_insecure_aab(self):
        code, report, raw = run_scan(os.path.join(OUT, "insecure"), [os.path.join(OUT, "insecure.aab")], checks="reverse,keys,network,device,resilience")
        self.assert_planted(report, "aab", "insecure AAB")
        self.assert_no_key_values(raw)

    def test_insecure_ipa(self):
        code, report, raw = run_scan(os.path.join(OUT, "insecure"), [os.path.join(OUT, "insecure.ipa")], checks="reverse,keys,network,device,resilience")
        self.assert_planted(report, "ipa", "insecure IPA")
        self.assert_no_key_values(raw)
        self.assertEqual(report["context"].get("bundle_id"), "com.example.sample")

    def test_clean_release_passes(self):
        code, report, raw = run_scan(os.path.join(OUT, "clean"), [os.path.join(OUT, "clean.apk"), os.path.join(OUT, "clean.ipa")], command="release")
        bad = [f["id"] + ": " + f["title"] for f in report["findings"] if f["severity"] in ("critical", "high")]
        self.assertFalse(bad, "clean fixture has critical/high findings:\n  " + "\n  ".join(bad))
        self.assertEqual(report["result"], "PASS", json.dumps(report["missing_required"] + report["not_tested"], indent=2))
        self.assertEqual(code, 0)
        self.assert_no_key_values(raw)

    def test_pdf_report(self):
        code, report, raw = run_scan(os.path.join(OUT, "insecure"), [os.path.join(OUT, "insecure.apk")], command="release")
        pdf_path = report["files"]["pdf"]
        self.assertTrue(pdf_path and os.path.exists(pdf_path), "PDF report was not written: %s" % report.get("warnings"))
        data = open(pdf_path, "rb").read()
        self.assertTrue(data.startswith(b"%PDF-1.4"))
        self.assertTrue(data.rstrip().endswith(b"%%EOF"))
        text = data.decode("latin-1")
        import re
        count = int(re.search(r"/Count (\d+)", text).group(1))
        self.assertEqual(count, text.count("/Type /Page "))
        self.assertGreater(count, 1)
        self.assert_no_key_values(text)
        self.assertIn("mobsec security report", text)
        self.assertTrue(os.path.exists(os.path.join(OUT, "insecure", ".mobsec", "latest.pdf")))

    def test_clean_has_no_tier1_findings(self):
        code, report, raw = run_scan(os.path.join(OUT, "clean"))
        new_rules = {r for r, _ in self.planted["source"] if r.split(".")[0] in ("crypto",) or r.split(".", 1)[1] in (
            "tls-trust-all", "tls-old", "ats-weak-tls", "ats-insecure-exception", "pendingintent-mutable", "implicit-intent-sensitive",
            "fileprovider-broad", "safebrowsing-off", "webview-untrusted-url", "external-storage", "password-unmasked", "keyboard-cache",
            "clipboard-sensitive", "privacy-manifest-missing", "att-missing", "short-key", "key-multi-purpose", "explicit-provider",
            "sslsocket-no-hostname", "unsafe-deserialization", "biometric-no-confirmation", "biometric-validity", "webview-content-access",
            "provider-sql-injection", "pin-expired", "min-sdk-old", "uiwebview", "webview-bridge", "webview-js-world", "url-scheme-source",
            "implementation-details", "backup-exclusion-hint", "ios-documents-shared")}
        bad = ["%s @ %s" % (f["check"] + "." + f["rule"], f["where"]) for f in report["findings"] if f["check"] + "." + f["rule"] in new_rules]
        self.assertFalse(bad, "clean fixture triggered pattern rules:\n  " + "\n  ".join(bad))

    def test_findings_carry_owasp_ids(self):
        code, report, raw = run_scan(os.path.join(OUT, "insecure"))
        f = next(f for f in report["findings"] if f["rule"] == "tls-trust-all")
        self.assertIn("MASTG-TEST-0282", f["standards"]["mastg"])
        self.assertIn("MASWE-0027", f["standards"]["maswe"])
        cov = report["coverage"]
        self.assertGreater(cov["covered"], 80)
        self.assertLess(cov["covered"], cov["applicable"])
        self.assertEqual(cov["platforms"], ["android", "ios"])
        self.assertTrue(report["data_declarations"])
        md = open(os.path.join(OUT, "insecure", ".mobsec", "latest.md")).read()
        self.assertNotIn("MASTG-TEST-", md)
        self.assertIn("OWASP checks:", md)
        self.assertNotIn("of 294", md)
        self.assertNotIn("294 tests", md)
        pdf = open(os.path.join(OUT, "insecure", ".mobsec", "latest.pdf"), "rb").read().decode("latin-1")
        self.assertIn("MASTG-TEST-0282", pdf)

    def test_clean_build_has_no_resilience_findings(self):
        code, report, raw = run_scan(os.path.join(OUT, "clean"), [os.path.join(OUT, "clean.apk"), os.path.join(OUT, "clean.aab"), os.path.join(OUT, "clean.ipa")], command="release")
        bad = ["%s @ %s" % (f["id"], f["where"]) for f in report["findings"] if f["check"] == "resilience"]
        self.assertFalse(bad, "clean app triggered resilience findings:\n  " + "\n  ".join(bad))
        self.assertEqual(report["context"]["resilience"]["rasp_sdk"].lower(), "freerasp")

    def test_binary_readers(self):
        from mobsec.binaries import elf_info, macho_info, public_key_info
        e = elf_info(make_fixtures.make_elf(debug=True, textrel=True, c_code=True, stack_chk=False))
        self.assertTrue(e["debug_info"] and e["textrel"] and e["c_code"] and not e["stack_chk"])
        e = elf_info(make_fixtures.make_elf())
        self.assertFalse(e["debug_info"] or e["textrel"] or e["symtab"])
        self.assertTrue(e["stack_chk"])
        m = macho_info(make_fixtures.make_macho(["x"], pie=False, imports=["_objc_msgSend"], stabs=3))
        self.assertEqual((m["pie"], m["objc"], m["arc"], m["stack_chk"], m["stabs"]), (False, True, False, False, 3))
        self.assertEqual(public_key_info(make_fixtures.rsa_cert(1024, "x"))["bits"], 1024)
        self.assertEqual(public_key_info(make_fixtures.rsa_cert(3072, "x"))["bits"], 3072)

    def test_setup_screens(self):
        from mobsec.ask import build_ask, answers_to_setup, MAX_HEADER
        from mobsec.detect import detect_all
        det = detect_all(os.path.join(OUT, "clean"))
        screens = build_ask(det, {})
        keys = {q["key"] for scr in screens for q in scr}
        self.assertEqual(keys, {"owner_confirmed", "stores", "framework", "backend", "profiles", "payments", "has_login", "release_build", "repo_visibility", "device_connected"})
        for scr in screens:
            self.assertLessEqual(len(scr), 4)
            for q in scr:
                self.assertLessEqual(len(q["header"]), MAX_HEADER, q["header"])
                self.assertTrue(2 <= len(q["options"]) <= 4, q["question"])
                labels = [o["label"] for o in q["options"]]
                self.assertEqual(len(labels), len(set(labels)), q["question"])
        self.assertEqual(screens[0][0]["key"], "owner_confirmed")
        fw = screens[0][2]["options"][0]["label"]
        self.assertTrue(fw.endswith("(Recommended)") and fw.startswith("Expo"), fw)
        chosen = {screens[0][0]["question"]: "Yes, I may test it", screens[0][1]["question"]: ["Google Play (Recommended)"],
                  screens[1][0]["question"]: ["Payments or shopping"], screens[1][1]["question"]: ["AI features", "None of these"],
                  screens[1][2]["question"]: "Store billing", screens[2][0]["question"]: "app/release/app.aab"}
        out = answers_to_setup(screens, chosen)
        self.assertEqual(out["owner_confirmed"], True)
        self.assertEqual(out["stores"], ["android"])
        self.assertEqual(out["profiles"], ["ai", "payments"])
        self.assertEqual(out["payments"], "play-billing")
        self.assertEqual(out["release_build"], "app/release/app.aab")

    def test_setup_answers_command(self):
        proj = os.path.join(OUT, "asktest")
        import shutil
        shutil.rmtree(proj, ignore_errors=True)
        os.makedirs(proj)
        q = "Is this your app, or has its owner asked you in writing to test it?"
        res = subprocess.run([sys.executable, "-I", SCAN, "--project", proj, "--setup-answers", json.dumps({q: "No"})], capture_output=True, text=True)
        self.assertEqual(res.returncode, 3)
        self.assertFalse(os.path.exists(os.path.join(proj, ".mobsec.json")))
        res = subprocess.run([sys.executable, "-I", SCAN, "--project", proj, "--setup-answers", json.dumps({q: "Yes, I may test it", "Who can see the git repository?": "Public"})], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)
        saved = json.load(open(os.path.join(proj, ".mobsec.json")))
        self.assertEqual((saved["owner_confirmed"], saved["repo_visibility"]), (True, "public"))

    def test_coverage_follows_app_platforms(self):
        from mobsec.report import coverage, needs_tester, app_platforms, STANDARDS
        ran = {"keys", "logs", "network", "crypto", "device", "resilience", "production", "reverse"}
        both = coverage(ran, app_platforms(["android", "ios"], "flutter"))
        android = coverage(ran, app_platforms(["android"], "flutter"))
        native_ios = coverage(ran, app_platforms(["android", "ios"], "ios"))
        self.assertLess(android["applicable"], both["applicable"])
        self.assertEqual(android["platforms"], ["android"])
        self.assertEqual(native_ios["platforms"], ["ios"])
        self.assertLessEqual(both["applicable"], 190)
        tests = [t["test"] for t in needs_tester([], {"android"})]
        self.assertNotIn("MASTG-TEST-0348", tests)   # iOS-only traffic test
        self.assertIn("MASTG-TEST-0218", tests)

    def test_parse_osv(self):
        from mobsec.privacy import parse_osv
        data = {"results": [{"source": {"path": "pubspec.lock"}, "packages": [{"package": {"name": "http", "version": "0.12.0", "ecosystem": "Pub"},
                 "vulnerabilities": [{"id": "GHSA-xxxx", "database_specific": {"severity": "HIGH"}, "affected": [{"ranges": [{"events": [{"introduced": "0"}, {"fixed": "0.13.3"}]}]}]}]}]}]}
        fs = parse_osv(data)
        self.assertEqual(len(fs), 1)
        self.assertEqual(fs[0].severity, "high")
        self.assertIn("0.13.3", fs[0].fix)

    def test_release_without_build_is_incomplete(self):
        code, report, raw = run_scan(os.path.join(OUT, "clean"), command="release")
        self.assertEqual(report["result"], "INCOMPLETE")
        self.assertEqual(code, 2)

    def test_owner_not_confirmed_blocks(self):
        proj = os.path.join(OUT, "noowner")
        os.makedirs(proj, exist_ok=True)
        with open(os.path.join(proj, ".mobsec.json"), "w") as fh:
            json.dump({"owner_confirmed": False}, fh)
        res = subprocess.run([sys.executable, "-I", SCAN, "--project", proj], capture_output=True, text=True)
        self.assertEqual(res.returncode, 3)
        self.assertIn("owner-not-confirmed", res.stdout)

    def test_accept_moves_finding(self):
        proj = os.path.join(OUT, "insecure")
        code, report, raw = run_scan(proj, checks="production")
        target = next(f for f in report["findings"] if f["rule"] == "crash-reporting-missing")
        subprocess.run([sys.executable, "-I", SCAN, "--project", proj, "--accept", target["id"], "--reason", "test", "--until", "2099-01-01"], check=True, capture_output=True)
        code, report, raw = run_scan(proj, checks="production")
        self.assertTrue(any(f["id"] == target["id"] for f in report["accepted"]))

    def test_masker_hides_values(self):
        from mobsec.model import safe_text
        for name, value in self.keys.items():
            if name == "crypto_key":
                continue  # a bare random string; protected by the rule never printing its match, tested in the reports
            out = safe_text("prefix %s suffix user@example.com" % value)
            self.assertNotIn(value, out)
            self.assertNotIn("user@example.com", out)

    def test_axml_roundtrip(self):
        from mobsec.android import parse_axml
        root = parse_axml(make_fixtures.axml_manifest("com.example.sample", True))
        app = root.first("application")
        self.assertEqual(app.attrs.get("debuggable"), "true")
        self.assertEqual(root.first("manifest").attrs.get("package"), "com.example.sample")
        self.assertEqual(root.first("uses-sdk").attrs.get("targetSdkVersion"), "30")
        self.assertEqual(len(root.find_all("activity")), 3)

    def test_proto_manifest_roundtrip(self):
        from mobsec.android import parse_proto_manifest
        root = parse_proto_manifest(make_fixtures.proto_manifest("com.example.sample", True))
        self.assertEqual(root.first("application").attrs.get("debuggable"), "true")
        self.assertEqual(root.first("manifest").attrs.get("package"), "com.example.sample")
        self.assertEqual(root.first("uses-sdk").attrs.get("targetSdkVersion"), "30")


if __name__ == "__main__":
    unittest.main(verbosity=2)
