#!/usr/bin/env python3
"""mobsec scanner. Standard library only. Python 3.9+.

Usage (see --help):
  scan.py --project . [--build FILE ...] [--command audit|release|single] [--checks keys,logs,...] [--json]
  scan.py --project . --detect
  scan.py --project . --setup owner_confirmed=true profiles=ai,video stores=android,ios ...
  scan.py --project . --accept ID --reason TEXT [--until YYYY-MM-DD]
  scan.py --project . --show-local ID
  scan.py --project . --merge-device FILE

Exit codes: 0 pass, 1 fail (critical or high), 2 incomplete, 3 error.
Rule 3: no key value is ever printed. Findings carry a detector name, a location, a length and a fingerprint.
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from mobsec import __version__  # noqa: E402
from mobsec.config import ProjectConfig, QUESTIONS  # noqa: E402
from mobsec.detect import detect_all  # noqa: E402
from mobsec.model import NotTested, Finding, safe_text  # noqa: E402

ALL_CHECKS = ["keys", "reverse", "logs", "device", "network", "crypto", "resilience", "backend", "production"]


def parse_value(q, raw):
    t = q["type"]
    if t == "bool":
        return str(raw).strip().lower() in ("1", "true", "yes", "y")
    if t == "list":
        vals = [v.strip() for v in str(raw).replace(";", ",").split(",") if v.strip()]
        if "choices" in q:
            bad = [v for v in vals if v not in q["choices"]]
            if bad:
                raise ValueError("%s: unknown value(s) %s. Choices: %s" % (q["key"], ", ".join(bad), ", ".join(q["choices"])))
        return vals
    if t == "choice":
        v = str(raw).strip()
        if "choices" in q and v not in q["choices"]:
            raise ValueError("%s: unknown value %s. Choices: %s" % (q["key"], v, ", ".join(q["choices"])))
        return v
    return str(raw).strip()


def cmd_detect(args, config):
    det = detect_all(args.project)
    det["config_exists"] = config.exists
    det["setup_complete"] = config.setup_complete()
    det["answers"] = {q["key"]: config.get(q["key"]) for q in QUESTIONS}
    det["questions"] = []
    for q in QUESTIONS:
        current = config.get(q["key"])
        guess = {
            "owner_confirmed": None,
            "profiles": det["profiles_guess"] or ["generic"],
            "stores": det["stores_guess"],
            "framework": det["framework"],
            "backend": det["backend"],
            "release_build": det["release_builds"][0] if det["release_builds"] else "",
            "has_login": det["has_login_guess"],
            "payments": det["payments_guess"],
            "repo_visibility": det["repo_visibility_guess"],
            "device_connected": any(s == "device" for _, s in det["devices"]),
        }.get(q["key"])
        det["questions"].append({"key": q["key"], "question": q["question"], "why": q["why"], "type": q["type"],
                                 "choices": q.get("choices"), "required": q["required"], "current": current, "suggested": guess})
    from mobsec.ask import build_ask
    det["ask"] = build_ask(det, det["answers"])
    print(json.dumps(det, indent=2, default=str))
    return 0


def cmd_setup(args, config):
    by_key = {q["key"]: q for q in QUESTIONS}
    for item in args.setup:
        if "=" not in item:
            print("setup values look like key=value, got: %s" % item, file=sys.stderr)
            return 3
        k, v = item.split("=", 1)
        if k not in by_key:
            print("unknown setting %s. Known: %s" % (k, ", ".join(by_key)), file=sys.stderr)
            return 3
        try:
            config.set(k, parse_value(by_key[k], v))
        except ValueError as e:
            print(str(e), file=sys.stderr)
            return 3
    config.save()
    print(json.dumps({"saved": config.path, "setup_complete": config.setup_complete(),
                      "missing": [q["key"] for q in config.missing_answers()]}, indent=2))
    return 0


def cmd_setup_answers(args, config):
    """Save answers picked on the option screens. The JSON maps each question's text to the chosen label or labels."""
    from mobsec.ask import build_ask, answers_to_setup
    try:
        chosen = json.loads(args.setup_answers)
    except ValueError as e:
        print("--setup-answers needs JSON: %s" % e, file=sys.stderr)
        return 3
    det = detect_all(args.project)
    screens = build_ask(det, {q["key"]: config.get(q["key"]) for q in QUESTIONS})
    values = answers_to_setup(screens, chosen)
    if values.get("owner_confirmed") is False:
        print(json.dumps({"saved": None, "stopped": "owner-not-confirmed",
                          "message": "mobsec only tests apps you own or have written permission to test. Nothing was saved."}, indent=2))
        return 3
    by_key = {q["key"]: q for q in QUESTIONS}
    for k, v in values.items():
        if v is None:
            continue
        raw = ",".join(str(x) for x in v) if isinstance(v, list) else ("true" if v is True else "false" if v is False else str(v))
        try:
            config.set(k, parse_value(by_key[k], raw))
        except ValueError as e:
            print("%s: %s" % (k, e), file=sys.stderr)
            return 3
    config.save()
    print(json.dumps({"saved": config.path, "answers": values, "setup_complete": config.setup_complete(),
                      "missing": [q["key"] for q in config.missing_answers()]}, indent=2, default=str))
    return 0


def cmd_accept(args, config):
    if not args.reason:
        print("--reason is required", file=sys.stderr)
        return 3
    config.accept(args.accept, args.reason, args.until)
    config.save()
    print(json.dumps({"accepted": args.accept, "saved": config.path}))
    return 0


def cmd_show_local(args, config):
    """For the user's own screen. Prints the location only, never the value."""
    latest = os.path.join(config.project_dir, ".mobsec", "latest.json")
    if not os.path.isfile(latest):
        print("no report yet; run a scan first", file=sys.stderr)
        return 3
    with open(latest, "r", encoding="utf-8") as fh:
        rep = json.load(fh)
    for f in rep["findings"]:
        if f["id"] == args.show_local:
            print("Finding:  %s" % f["id"])
            print("File:     %s" % f["path"])
            if f.get("line"):
                print("Line:     %s" % f["line"])
            print("What:     %s" % f["title"])
            print("Open the file at that line in your editor to see the value. mobsec does not print it.")
            return 0
    print("finding id not in the latest report", file=sys.stderr)
    return 3


def main(argv=None):
    ap = argparse.ArgumentParser(description="mobsec scanner (keys never printed; see --help)")
    ap.add_argument("--project", default=".", help="project folder (default: current folder)")
    ap.add_argument("--build", action="append", default=[], help="APK, AAB or IPA to scan; repeatable")
    ap.add_argument("--command", default="audit", choices=["audit", "release", "single"], help="which required-check set applies")
    ap.add_argument("--checks", default="", help="comma list of checks: %s (default: all that apply)" % ",".join(ALL_CHECKS))
    ap.add_argument("--profile", action="append", default=[], help="override app-type profiles")
    ap.add_argument("--no-history", action="store_true", help="skip git history")
    ap.add_argument("--json", action="store_true", help="print the JSON report instead of the text report")
    ap.add_argument("--quiet", action="store_true", help="print only the result line")
    ap.add_argument("--merge-device", help="JSON findings file written by adb_check.py to include in this report")
    ap.add_argument("--detect", action="store_true", help="print detection and first-run questions as JSON")
    ap.add_argument("--setup-answers", metavar="JSON", help="save answers chosen on the option screens: {question text: label or [labels]}")
    ap.add_argument("--setup", nargs="+", help="save first-run answers: key=value ...")
    ap.add_argument("--accept", help="accept a finding id")
    ap.add_argument("--reason", help="reason for --accept")
    ap.add_argument("--until", help="expiry date for --accept (YYYY-MM-DD)")
    ap.add_argument("--show-local", help="print where a finding is, for your own screen")
    ap.add_argument("--skip-owner-check", action="store_true", help=argparse.SUPPRESS)
    ap.add_argument("--version", action="version", version="mobsec %s" % __version__)
    args = ap.parse_args(argv)

    if not os.path.isdir(args.project):
        print("project folder not found: %s" % args.project, file=sys.stderr)
        return 3
    config = ProjectConfig(args.project)
    if args.detect:
        return cmd_detect(args, config)
    if args.setup_answers:
        return cmd_setup_answers(args, config)
    if args.setup:
        return cmd_setup(args, config)
    if args.accept:
        return cmd_accept(args, config)
    if args.show_local:
        return cmd_show_local(args, config)
    return run_scan(args, config)


def run_scan(args, config):
    from mobsec.scanner import SourceScan
    from mobsec.report import build_report, write_report, render_markdown, exit_code
    from mobsec.githistory import scan_history
    from mobsec.android import scan_android_build
    from mobsec.ios import scan_ipa

    root = os.path.abspath(args.project)
    if not config.owner_confirmed and not args.skip_owner_check:
        print(json.dumps({"error": "owner-not-confirmed",
                          "message": "Run setup first and answer the ownership question. mobsec only scans apps you own or are authorised to test.",
                          "missing": [q["key"] for q in config.missing_answers()]}, indent=2))
        return 3
    det = detect_all(root)
    framework = config.get("framework") or det["framework"]
    backends = config.get("backend") or det["backend"]
    stores = config.get("stores") or det["stores_guess"]
    profiles = args.profile or config.profiles or []
    checks = [c.strip() for c in args.checks.split(",") if c.strip()] or list(ALL_CHECKS)
    bad = [c for c in checks if c not in ALL_CHECKS]
    if bad:
        print("unknown check(s): %s" % ", ".join(bad), file=sys.stderr)
        return 3
    builds = list(args.build)
    if not builds and config.get("release_build"):
        cand = os.path.join(root, config.get("release_build"))
        if os.path.isfile(cand):
            builds.append(cand)
    findings = []
    not_tested = []
    ran = set()
    context = {"framework": framework, "backends": backends, "stores": stores, "profiles": profiles,
               "owner_confirmed": config.owner_confirmed, "project": root, "package": det["package_ids"].get("android"),
               "bundle_id": det["package_ids"].get("ios"), "build": ", ".join(os.path.basename(b) for b in builds) if builds else None,
               "tools": det["tools"]}

    # Source checks
    source_checks = [c for c in checks if c in ("keys", "logs", "network", "crypto", "resilience", "backend", "production", "device")]
    if source_checks:
        ss = SourceScan(root, config, framework, backends, profiles, stores).run(source_checks)
        findings.extend(ss.findings)
        not_tested.extend(ss.not_tested)
        ran.update(source_checks)
        context["source_stats"] = ss.stats
        if ss.resilience_summary:
            context["resilience"] = ss.resilience_summary
        if ss.data_declarations:
            context["data_declarations"] = ss.data_declarations
        not_scanned = ss.not_scanned
    else:
        not_scanned = []
    if "backend" in checks and backends == ["none"]:
        not_tested.append(NotTested("backend", "not-requested", "no backend declared in setup"))

    # Git history
    if "keys" in checks and not args.no_history:
        hist, hist_nt, hist_info = scan_history(root, config.get("repo_visibility") or det["repo_visibility_guess"])
        findings.extend(hist)
        not_tested.extend(hist_nt)
        context["history"] = hist_info
        ran.add("keys-history")

    # Builds
    build_checks = [c for c in checks if c in ("reverse", "keys", "network", "device", "resilience")]
    if build_checks:
        if not builds:
            not_tested.append(NotTested("reverse", "no-build", "pass --build or set release_build in setup; default output folders were empty" if not det["release_builds"] else "found %s; pass it with --build" % det["release_builds"][0]))
            not_tested.append(NotTested("keys-build", "no-build"))
        for b in builds:
            if not os.path.isfile(b):
                not_tested.append(NotTested("reverse", "no-build", "%s not found" % b))
                continue
            low = b.lower()
            if low.endswith(".ipa"):
                r = scan_ipa(b, det["package_ids"].get("ios"))
                context["bundle_id"] = r.bundle_id or context.get("bundle_id")
                context["ios_encrypted"] = r.encrypted
            elif low.endswith((".apk", ".aab")):
                r = scan_android_build(b, det["package_ids"].get("android"))
                context["package"] = r.package or context.get("package")
                context["build_kind"] = r.kind
                context["build_framework"] = r.framework
                if r.info.get("package_mismatch"):
                    findings.append(Finding("reverse", "package-mismatch", "medium", "Build package id does not match the project", os.path.basename(b),
                                            "The build says %s, the project says %s." % (r.package, det["package_ids"].get("android")),
                                            "Make sure you are scanning your own app's release build. If this is a flavour, accept this finding with a reason.",
                                            sure="confirmed", risk="You may be scanning the wrong file.", retest="/mobsec:reverse <build>", path=os.path.basename(b), fp_source="pkgmismatch"))
            else:
                not_tested.append(NotTested("reverse", "unsupported", "%s is not an APK, AAB or IPA" % os.path.basename(b)))
                continue
            wanted = set(build_checks)
            findings.extend(f for f in r.findings if f.check in wanted)
            not_tested.extend(r.not_tested)
            if "reverse" in wanted:
                ran.add("reverse")
            if "keys" in wanted:
                ran.add("keys-build")
            info = dict(r.info)
            if not info.get("signing"):
                info.pop("signing", None)
            context.setdefault("build_info", {})[os.path.basename(b)] = info

    # Device results from adb_check.py
    if args.merge_device:
        try:
            with open(args.merge_device, "r", encoding="utf-8") as fh:
                dev = json.load(fh)
            for fd in dev.get("findings", []):
                f = Finding(fd["check"], fd["rule"], fd["severity"], fd["title"], fd["where"], fd["proof"], fd["fix"],
                            sure=fd.get("sure", "confirmed"), risk=fd.get("risk", ""), retest=fd.get("retest", "/mobsec:device"),
                            path=fd.get("path", ""), line=fd.get("line", 0), fp_source=fd.get("fp_source") or fd["id"], tags=fd.get("tags", []), meta=fd.get("meta", {}))
                findings.append(f)
            for nt in dev.get("not_tested", []):
                not_tested.append(NotTested(nt["check"], nt["reason"], nt.get("detail", "")))
            context["rooted_device"] = dev.get("rooted", False)
            context["device"] = dev.get("device")
            ran.update(dev.get("ran_checks", ["device-live", "logs-live"]))
        except (OSError, ValueError, KeyError) as e:
            not_tested.append(NotTested("device-live", "tool-missing", "device results unreadable: %s" % e))
    elif "device" in checks:
        not_tested.append(NotTested("device-live", "no-device", "run adb_check.py with a phone or emulator, then pass --merge-device"))
        not_tested.append(NotTested("logs-live", "no-device"))

    out_dir = config.out_dir()
    report = build_report(findings, not_tested, not_scanned, args.command, ran, context, config, out_dir)
    md_path, json_path, md, pdf_path = write_report(report, out_dir)
    report["files"] = {"markdown": md_path, "json": json_path, "pdf": pdf_path}
    if args.json:
        print(json.dumps(report, indent=2))
    elif args.quiet:
        print(md.splitlines()[0])
        print("Report: %s" % md_path)
        if pdf_path:
            print("PDF: %s" % pdf_path)
    else:
        print(md)
        print("Saved: %s" % md_path)
        if pdf_path:
            print("PDF: %s" % pdf_path)
    return exit_code(report["result"])


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(3)
