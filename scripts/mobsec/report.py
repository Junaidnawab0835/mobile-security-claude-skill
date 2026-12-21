"""Assembles findings into a result, applies profiles and accepted entries, writes the report files."""
import datetime
import json
import os

from .model import SEVERITIES, SEV_RANK, load_rules, safe_text, worse

REQUIRED = {
    "release": ["reverse", "keys", "keys-build", "logs", "network", "crypto", "resilience", "production"],
    "audit": ["keys", "logs", "network", "crypto"],
}
CHECK_LABELS = {
    "reverse": "Reverse engineering", "keys": "Exposed keys (source)", "keys-build": "Exposed keys (built app)", "keys-history": "Exposed keys (git history)",
    "logs": "Logs (code)", "logs-live": "Logs (live, on the phone)", "device": "Device exposure", "device-live": "Device exposure (on the phone)",
    "network": "Network and entry points", "crypto": "Cryptography", "deps": "Dependency vulnerabilities", "resilience": "Resilience and local authentication", "backend": "Backend", "production": "Production readiness", "source": "Source scan",
    "reverse-signing": "Signing certificate", "reverse-ios-debug": "iOS debug flag", "reverse-ios-code": "iOS compiled code",
    "backend-supabase": "Backend (Supabase rules)", "backend-firebase": "Backend (Firebase rules)", "backend-api": "Backend (API code)",
}
PROFILES = load_rules("profiles.json")
STANDARDS = load_rules("standards.json")


def standards_for(check, rule):
    """MASTG tests, MASWE weaknesses and OWASP API Top 10 item for a check.rule."""
    entry = STANDARDS["rules"].get("%s.%s" % (check, rule)) or STANDARDS["rules"].get("%s.*" % check)
    return entry or {"mastg": [], "maswe": []}


def standards_line(std):
    parts = list(std.get("mastg", [])) + list(std.get("maswe", []))
    if std.get("api"):
        parts.append(std["api"])
    return ", ".join(parts)


def app_platforms(stores, framework):
    """Platforms the app ships on, from the setup answers."""
    plats = {p for p in (stores or []) if p in ("android", "ios")}
    if framework in ("android", "ios"):
        plats = {framework}
    return plats or {"android", "ios"}


def _applies(test_id, plats):
    entry = STANDARDS["catalog"].get(test_id)
    return bool(entry) and entry[1] not in ("deprecated", "placeholder") and (entry[0] in plats or entry[0] not in ("android", "ios"))


def coverage(ran_checks, plats):
    """OWASP tests that apply to this app, how many the checks that ran cover, and how many need a device."""
    applicable = {t for t in STANDARDS["catalog"] if _applies(t, plats)}
    covered = set()
    for key, entry in STANDARDS["rules"].items():
        if key.split(".", 1)[0] in ran_checks:
            covered.update(t for t in entry.get("mastg", []) if t in applicable)
    needs_device = sum(1 for t in applicable if STANDARDS["catalog"][t][1] == "dynamic")
    return {"covered": len(covered), "applicable": len(applicable), "needs_device": needs_device, "platforms": sorted(plats)}


def platform_words(plats):
    names = {"android": "Android", "ios": "iOS"}
    return " and ".join(names[p] for p in sorted(plats))


def needs_tester(profiles, plats):
    out = []
    for item in STANDARDS["needs_tester"]:
        p = item["profiles"]
        if not _applies(item["test"], plats):
            continue
        if p == "all" or set(p) & set(profiles or []):
            t = STANDARDS["tests"].get(item["test"], {})
            out.append({"test": item["test"], "title": t.get("title", ""), "what": item["what"]})
    return out


def apply_profiles(findings, profiles):
    for name in profiles:
        prof = PROFILES["profiles"].get(name)
        if not prof:
            continue
        for f in findings:
            key = "%s.%s" % (f.check, f.rule)
            raise_to = prof["raise"].get(key)
            if raise_to and SEV_RANK[raise_to] < SEV_RANK[f.severity]:
                f.severity = raise_to
                f.raised_by = name
    return findings


def apply_accepted(findings, config):
    for f in findings:
        entry = config.accepted_entry(f.id)
        if entry:
            f.accepted = {"reason": safe_text(entry.get("reason", ""), 200), "until": entry.get("until")}
    return findings


def dedupe(findings):
    seen = {}
    for f in findings:
        if f.id in seen:
            old = seen[f.id]
            old.severity = worse(old.severity, f.severity)
            continue
        seen[f.id] = f
    return list(seen.values())


def result_for(findings, not_tested, command, ran_checks):
    open_bad = [f for f in findings if f.severity in ("critical", "high") and not (f.accepted and f.severity != "critical")]
    required = REQUIRED.get(command, [])
    missing = [nt for nt in not_tested if nt.check in required or nt.check.split("-")[0] in required and nt.check in ("keys-build", "reverse")]
    if command == "release":
        for req in required:
            if req not in ran_checks and not any(nt.check == req for nt in not_tested):
                missing.append(type("NT", (), {"check": req, "reason": "not-run", "to_dict": lambda self, r=req: {"check": r, "reason": "not-run", "text": "did not run", "detail": ""}})())
    if open_bad:
        return "FAIL", missing
    if command in REQUIRED and missing:
        return "INCOMPLETE", missing
    return "PASS", missing


def diff_against_previous(findings, out_dir):
    latest = os.path.join(out_dir, "latest.json")
    prev_ids = set()
    if os.path.isfile(latest):
        try:
            with open(latest, "r", encoding="utf-8") as fh:
                prev = json.load(fh)
            prev_ids = {f["id"] for f in prev.get("findings", [])}
        except (OSError, ValueError):
            pass
    cur_ids = {f.id for f in findings}
    return {
        "new": len(cur_ids - prev_ids) if prev_ids else len(cur_ids),
        "fixed": len(prev_ids - cur_ids) if prev_ids else 0,
        "still_open": len(cur_ids & prev_ids),
        "accepted": sum(1 for f in findings if f.accepted),
        "first_run": not prev_ids,
    }


def do_this_first(findings):
    items = []
    for f in findings:
        if f.accepted:
            continue
        if f.check == "keys" and f.severity == "critical":
            prov = f.title.split(" ")[0]
            items.append("Replace the %s in the provider's dashboard now. Check its usage and billing for the last 30 days and set a spending limit. mobsec never uses a found key, so it cannot tell you whether it was abused." % f.title.replace(" (public by design)", "").lower())
        elif f.rule == "purchase-client-trusted":
            items.append("Stop trusting the app for paid status: %s. Verify receipts on the server first." % f.title)
        elif f.check == "backend" and f.severity == "critical":
            items.append("Lock the database: %s. Until then, every user's data is exposed." % f.title)
        elif f.rule == "debuggable":
            items.append("Rebuild without the debug flag before you upload anything.")
    seen = []
    for i in items:
        if i not in seen:
            seen.append(i)
    return seen[:5]


def profile_advice(profiles):
    out = {}
    for name in profiles:
        prof = PROFILES["profiles"].get(name)
        if prof and prof["advice"]:
            out[name] = {"label": prof["label"], "advice": prof["advice"]}
    return out


def build_report(findings, not_tested, not_scanned, command, ran_checks, context, config, out_dir):
    findings = dedupe(findings)
    findings = apply_profiles(findings, context.get("profiles") or [])
    findings = apply_accepted(findings, config)
    findings.sort(key=lambda f: (SEV_RANK[f.severity], f.check, f.path or "", f.line))
    result, missing = result_for(findings, not_tested, command, ran_checks)
    plats = app_platforms(context.get("stores"), context.get("framework"))
    counts = {s: sum(1 for f in findings if f.severity == s and not f.accepted) for s in SEVERITIES}
    diff = diff_against_previous(findings, out_dir)
    report = {
        "version": 1,
        "generated": datetime.datetime.now().strftime("%Y-%m-%d %H:%M"),
        "command": command,
        "result": result,
        "counts": counts,
        "diff": diff,
        "context": {k: (safe_text(v, 200) if isinstance(v, str) else v) for k, v in context.items()},
        "do_this_first": do_this_first(findings),
        "findings": [_with_standards(f, plats) for f in findings],
        "accepted": [_with_standards(f, plats) for f in findings if f.accepted],
        "not_tested": [nt.to_dict() for nt in not_tested],
        "missing_required": [m.to_dict() for m in missing],
        "not_scanned": [{"path": safe_text(p, 200), "reason": r} for p, r in not_scanned[:50]],
        "profile_advice": profile_advice(context.get("profiles") or []),
        "ran_checks": sorted(ran_checks),
        "coverage": coverage(ran_checks, plats),
        "needs_tester": needs_tester(context.get("profiles") or [], plats),
        "data_declarations": context.get("data_declarations") or [],
    }
    report["context"].pop("data_declarations", None)
    return report


def _with_standards(f, plats):
    """Attach OWASP ids, keeping only tests for the platforms this app ships on."""
    d = f.to_dict()
    std = dict(standards_for(f.check, f.rule))
    std["mastg"] = [t for t in std.get("mastg", []) if _applies(t, plats)]
    d["standards"] = std
    return d


def render_markdown(report):
    c = report["counts"]
    d = report["diff"]
    ctx = report["context"]
    lines = []
    lines.append("RESULT: %s (%d critical, %d high, %d medium, %d low, %d info)" % (report["result"], c["critical"], c["high"], c["medium"], c["low"], c["info"]))
    if not d.get("first_run"):
        lines.append("Since last run: new %d, fixed %d, still open %d, accepted %d" % (d["new"], d["fixed"], d["still_open"], d["accepted"]))
    lines.append("Command: %s   Framework: %s   App: %s   Profiles: %s   Owner confirmed: %s" % (
        report["command"], ctx.get("framework", "?"), ctx.get("package") or ctx.get("bundle_id") or "-",
        ", ".join(ctx.get("profiles") or []) or "generic", "yes" if ctx.get("owner_confirmed") else "NO"))
    if ctx.get("build"):
        lines.append("Build: %s" % ctx["build"])
    cov = report.get("coverage")
    if cov:
        lines.append("OWASP checks: %d of the %d tests that apply to this %s app ran from code and the build. %d more need a running app or a tester." % (
            cov["covered"], cov["applicable"], platform_words(cov["platforms"]), cov["needs_device"]))
    if ctx.get("rooted_device"):
        lines.append("Device: ROOTED. Findings marked (rooted) show what a rooted attacker sees, not a normal phone.")
    lines.append("")
    if report["do_this_first"]:
        lines.append("DO THIS FIRST")
        for item in report["do_this_first"]:
            lines.append("- " + item)
        lines.append("")
    accepted_ids = {f["id"] for f in report["accepted"]}
    for f in report["findings"]:
        if f["id"] in accepted_ids:
            continue
        head = "%-9s %s" % (f["severity"].upper(), f["id"])
        if f.get("raised_by"):
            head += "   (raised by %s profile)" % f["raised_by"]
        lines.append(head)
        lines.append("Title:    %s" % f["title"])
        lines.append("Where:    %s" % f["where"])
        lines.append("Proof:    %s" % f["proof"])
        lines.append("Sure?:    %s" % ("Confirmed" if f["sure"] == "confirmed" else "Likely (read from code, not seen happening)"))
        if f["risk"]:
            lines.append("Risk:     %s" % f["risk"])
        lines.append("Fix:      %s" % f["fix"])
        if f["retest"]:
            lines.append("Retest:   %s" % f["retest"])
        lines.append("")
    if report["accepted"]:
        lines.append("ACCEPTED")
        for f in report["accepted"]:
            lines.append("- %s  %s  (%s%s)" % (f["id"], f["title"], f["accepted"]["reason"], ", until %s" % f["accepted"]["until"] if f["accepted"].get("until") else ""))
        lines.append("")
    if report["not_tested"] or report["missing_required"]:
        lines.append("NOT TESTED")
        seen = set()
        for nt in report["missing_required"] + report["not_tested"]:
            key = (nt["check"], nt["reason"])
            if key in seen:
                continue
            seen.add(key)
            label = CHECK_LABELS.get(nt["check"], nt["check"])
            lines.append("- %s: %s%s" % (label, nt["text"], (". " + nt["detail"]) if nt.get("detail") else ""))
        lines.append("")
    if report.get("needs_tester"):
        lines.append("NEEDS A DEVICE OR A TESTER (a static scan cannot run these)")
        for t in report["needs_tester"]:
            lines.append("- %s" % t["what"])
        lines.append("")
    if report.get("data_declarations"):
        lines.append("STORE PRIVACY FORMS (starting point for Play Data safety and App Store privacy labels; check each SDK's own page)")
        for d in report["data_declarations"]:
            lines.append("- %s: %s. Purpose: %s.%s%s" % (d["sdk"], ", ".join(d["data"]), d["purpose"], " Shared with the provider." if d["shared"] else "", " Used for tracking." if d["tracking"] else ""))
        lines.append("")
    if report["profile_advice"]:
        lines.append("PROFILE CHECKLIST (not verified by the scanner; confirm each by hand)")
        for name, block in report["profile_advice"].items():
            lines.append("%s:" % block["label"])
            for a in block["advice"]:
                lines.append("  - " + a)
        lines.append("")
    if report["not_scanned"]:
        lines.append("NOT SCANNED: %s" % ", ".join("%s (%s)" % (x["path"], x["reason"]) for x in report["not_scanned"][:10]))
        lines.append("")
    return "\n".join(lines)


def write_report(report, out_dir):
    stamp = datetime.datetime.now().strftime("%Y-%m-%d-%H%M%S")
    md_path = os.path.join(out_dir, "report-%s.md" % stamp)
    json_path = os.path.join(out_dir, "report-%s.json" % stamp)
    md = render_markdown(report)
    with open(md_path, "w", encoding="utf-8") as fh:
        fh.write(md + "\n")
    with open(json_path, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)
    with open(os.path.join(out_dir, "latest.json"), "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)
    with open(os.path.join(out_dir, "latest.md"), "w", encoding="utf-8") as fh:
        fh.write(md + "\n")
    pdf_path = os.path.join(out_dir, "report-%s.pdf" % stamp)
    try:
        from . import pdf as pdf_mod
        from . import __version__
        pdf_mod.render_pdf(report, pdf_path, __version__, CHECK_LABELS)
        with open(pdf_path, "rb") as src, open(os.path.join(out_dir, "latest.pdf"), "wb") as dst:
            dst.write(src.read())
    except Exception as exc:  # the PDF is a convenience; never lose the scan over it
        pdf_path = None
        report.setdefault("warnings", []).append("PDF not written: %s" % exc)
    return md_path, json_path, md, pdf_path


def exit_code(result):
    return {"PASS": 0, "FAIL": 1, "INCOMPLETE": 2}.get(result, 3)
