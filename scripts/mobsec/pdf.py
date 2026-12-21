"""A small PDF writer with no dependencies, used for the mobsec report.

It draws text with the standard Helvetica and Courier fonts, so nothing is embedded
and the file stays small. Streams are left uncompressed on purpose: a reader can grep
the PDF and confirm that no key value is inside (rule 3).
"""
import datetime

PAGE_W, PAGE_H = 595.0, 842.0  # A4 in points
MARGIN = 46.0
CONTENT_W = PAGE_W - 2 * MARGIN
FOOTER_H = 30.0

# Glyph widths (1/1000 em) for ASCII 32..126, from the standard AFM files.
_HELV = [278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556, 556, 556, 556, 556, 556, 556,
         278, 278, 584, 584, 584, 556, 1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778, 667, 778, 722, 667,
         611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556, 333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833,
         556, 556, 556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584]
_HELV_B = [278, 333, 474, 556, 556, 889, 722, 238, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556, 556, 556, 556, 556, 556, 556,
           333, 333, 584, 584, 584, 611, 975, 722, 722, 722, 722, 667, 611, 778, 722, 278, 556, 722, 611, 833, 722, 778, 667, 778, 722, 667,
           611, 722, 667, 944, 667, 667, 611, 333, 278, 333, 584, 556, 333, 556, 611, 556, 611, 556, 333, 611, 611, 278, 278, 556, 278, 889,
           611, 611, 611, 611, 389, 556, 333, 611, 556, 778, 556, 556, 500, 389, 280, 389, 584]

FONTS = {"F1": ("Helvetica", _HELV), "F2": ("Helvetica-Bold", _HELV_B), "F3": ("Courier", None)}

SEV_COLOR = {
    "critical": (0.72, 0.11, 0.11),
    "high": (0.85, 0.33, 0.10),
    "medium": (0.80, 0.60, 0.05),
    "low": (0.25, 0.45, 0.70),
    "info": (0.45, 0.45, 0.50),
}
RESULT_COLOR = {"PASS": (0.13, 0.55, 0.30), "FAIL": (0.72, 0.11, 0.11), "INCOMPLETE": (0.80, 0.55, 0.05)}
INK = (0.12, 0.12, 0.14)
MUTED = (0.42, 0.42, 0.46)
RULE = (0.82, 0.82, 0.85)
PANEL = (0.96, 0.96, 0.97)


def _clean(s):
    """Map text to WinAnsi: keep ASCII, map what cp1252 can encode, replace the rest."""
    out = []
    for ch in str(s):
        o = ord(ch)
        if 32 <= o < 127 or ch in "\n\t":
            out.append(ch)
        else:
            try:
                out.append(chr(ch.encode("cp1252")[0]))
            except (UnicodeEncodeError, IndexError):
                out.append("?")
    return "".join(out)


def _esc(s):
    return s.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)").replace("\r", "").replace("\n", " ")


def text_width(s, font, size):
    table = FONTS[font][1]
    if table is None:
        return len(s) * 600 * size / 1000.0
    w = 0
    for ch in s:
        o = ord(ch)
        w += table[o - 32] if 32 <= o < 127 else 556
    return w * size / 1000.0


def wrap(s, font, size, width):
    """Greedy word wrap. Very long tokens (paths, ids) are broken by character."""
    lines = []
    for para in _clean(s).split("\n"):
        words = para.split(" ")
        cur = ""
        for w in words:
            cand = (cur + " " + w) if cur else w
            if text_width(cand, font, size) <= width:
                cur = cand
                continue
            if cur:
                lines.append(cur)
            cur = w
            while text_width(cur, font, size) > width:
                # break a long token
                n = len(cur)
                while n > 1 and text_width(cur[:n], font, size) > width:
                    n -= 1
                lines.append(cur[:n])
                cur = cur[n:]
        lines.append(cur)
    return lines or [""]


class Page(object):
    def __init__(self):
        self.ops = []

    def text(self, x, y, s, font="F1", size=9.5, color=INK):
        self.ops.append("BT /%s %.1f Tf %.3f %.3f %.3f rg 1 0 0 1 %.2f %.2f Tm (%s) Tj ET" % (font, size, color[0], color[1], color[2], x, y, _esc(_clean(s))))

    def rect(self, x, y, w, h, color):
        self.ops.append("%.3f %.3f %.3f rg %.2f %.2f %.2f %.2f re f" % (color[0], color[1], color[2], x, y, w, h))

    def line(self, x1, y1, x2, y2, color=RULE, width=0.6):
        self.ops.append("%.3f %.3f %.3f RG %.2f w %.2f %.2f m %.2f %.2f l S" % (color[0], color[1], color[2], width, x1, y1, x2, y2))

    def stream(self):
        return "\n".join(self.ops)


class Doc(object):
    """Flows text down A4 pages and tracks the cursor."""

    def __init__(self):
        self.pages = [Page()]
        self.y = PAGE_H - MARGIN

    @property
    def page(self):
        return self.pages[-1]

    def new_page(self):
        self.pages.append(Page())
        self.y = PAGE_H - MARGIN

    def need(self, h):
        if self.y - h < MARGIN + FOOTER_H:
            self.new_page()

    def gap(self, h):
        self.y -= h

    def paragraph(self, s, font="F1", size=9.5, color=INK, x=MARGIN, width=CONTENT_W, leading=None):
        leading = leading or size * 1.32
        for ln in wrap(s, font, size, width):
            self.need(leading)
            self.y -= leading
            self.page.text(x, self.y, ln, font, size, color)

    def labeled(self, label, value, label_w=52.0, size=9.0):
        """A row with a muted label on the left and wrapped text on the right."""
        leading = size * 1.32
        lines = wrap(value, "F1", size, CONTENT_W - label_w)
        self.need(leading)
        first = True
        for ln in lines:
            self.need(leading)
            self.y -= leading
            if first:
                self.page.text(MARGIN, self.y, label, "F2", size - 0.5, MUTED)
                first = False
            self.page.text(MARGIN + label_w, self.y, ln, "F1", size, INK)

    def heading(self, s, size=12.5):
        self.need(size * 2.6)
        self.y -= size * 1.9
        self.page.text(MARGIN, self.y, s, "F2", size, INK)
        self.y -= 5
        self.page.line(MARGIN, self.y, PAGE_W - MARGIN, self.y, RULE, 0.8)
        self.y -= 4

    def bullets(self, items, size=9.5):
        for it in items:
            lines = wrap(it, "F1", size, CONTENT_W - 14)
            leading = size * 1.32
            for i, ln in enumerate(lines):
                self.need(leading)
                self.y -= leading
                if i == 0:
                    self.page.rect(MARGIN + 3, self.y + size * 0.3, 2.6, 2.6, INK)  # a drawn dot, no font glyph needed
                self.page.text(MARGIN + 14, self.y, ln, "F1", size, INK)

    def render(self, footer_left, footer_right_fmt):
        total = len(self.pages)
        for i, p in enumerate(self.pages, 1):
            p.line(MARGIN, MARGIN + 14, PAGE_W - MARGIN, MARGIN + 14, RULE, 0.5)
            p.text(MARGIN, MARGIN, footer_left, "F1", 7.5, MUTED)
            right = footer_right_fmt % (i, total)
            p.text(PAGE_W - MARGIN - text_width(right, "F1", 7.5), MARGIN, right, "F1", 7.5, MUTED)
        return _assemble(self.pages)


def _assemble(pages):
    objs = []  # list of bytes-as-str (latin-1)

    def add(s):
        objs.append(s)
        return len(objs)

    font_ids = {}
    for key, (name, _) in FONTS.items():
        font_ids[key] = add("<< /Type /Font /Subtype /Type1 /BaseFont /%s /Encoding /WinAnsiEncoding >>" % name)
    font_res = " ".join("/%s %d 0 R" % (k, v) for k, v in font_ids.items())
    pages_id = len(objs) + 1 + 2 * len(pages)  # placed after all page and content objects
    page_ids = []
    for p in pages:
        content = p.stream()
        cid = add("<< /Length %d >>\nstream\n%s\nendstream" % (len(content.encode("latin-1", "replace")), content))
        pid = add("<< /Type /Page /Parent %d 0 R /MediaBox [0 0 %d %d] /Resources << /Font << %s >> >> /Contents %d 0 R >>" % (pages_id, PAGE_W, PAGE_H, font_res, cid))
        page_ids.append(pid)
    real_pages_id = add("<< /Type /Pages /Kids [%s] /Count %d >>" % (" ".join("%d 0 R" % i for i in page_ids), len(page_ids)))
    assert real_pages_id == pages_id
    catalog_id = add("<< /Type /Catalog /Pages %d 0 R >>" % pages_id)
    info_id = add("<< /Producer (mobsec) /Title (mobsec security report) /CreationDate (D:%s) >>" % datetime.datetime.now().strftime("%Y%m%d%H%M%S"))

    out = ["%PDF-1.4\n%\xe2\xe3\xcf\xd3\n"]
    offsets = []
    pos = len(out[0].encode("latin-1"))
    for i, body in enumerate(objs, 1):
        offsets.append(pos)
        s = "%d 0 obj\n%s\nendobj\n" % (i, body)
        out.append(s)
        pos += len(s.encode("latin-1", "replace"))
    xref = pos
    out.append("xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1))
    for o in offsets:
        out.append("%010d 00000 n \n" % o)
    out.append("trailer\n<< /Size %d /Root %d 0 R /Info %d 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objs) + 1, catalog_id, info_id, xref))
    return "".join(out).encode("latin-1", "replace")


def render_pdf(report, path, version, check_labels):
    """Write the report as a PDF. Uses the same masked text as the JSON and Markdown reports."""
    c = report["counts"]
    ctx = report["context"]
    d = report["diff"]
    doc = Doc()
    p = doc.page

    # Title block
    doc.y -= 16
    p.text(MARGIN, doc.y, "mobsec security report", "F2", 20, INK)
    doc.y -= 15
    app = ctx.get("package") or ctx.get("bundle_id") or "-"
    p.text(MARGIN, doc.y, "%s   |   %s   |   generated %s" % (app, report["command"], report["generated"]), "F1", 9.5, MUTED)

    # Result badge
    res = report["result"]
    col = RESULT_COLOR.get(res, MUTED)
    bw = text_width(res, "F2", 16) + 28
    p.rect(PAGE_W - MARGIN - bw, doc.y - 8, bw, 32, col)
    p.text(PAGE_W - MARGIN - bw + 14, doc.y + 2, res, "F2", 16, (1, 1, 1))
    doc.y -= 26

    # Count tiles
    tile_w = (CONTENT_W - 4 * 8) / 5.0
    x = MARGIN
    for sev in ("critical", "high", "medium", "low", "info"):
        p.rect(x, doc.y - 40, tile_w, 40, PANEL)
        p.rect(x, doc.y - 40, 3, 40, SEV_COLOR[sev])
        p.text(x + 10, doc.y - 17, str(c.get(sev, 0)), "F2", 16, SEV_COLOR[sev] if c.get(sev) else MUTED)
        p.text(x + 10, doc.y - 32, sev.upper(), "F1", 7.5, MUTED)
        x += tile_w + 8
    doc.y -= 52

    # Context lines
    meta = [
        ("Framework", ctx.get("framework") or "?"),
        ("Profiles", ", ".join(ctx.get("profiles") or []) or "generic"),
        ("Owner confirmed", "yes" if ctx.get("owner_confirmed") else "NO"),
    ]
    if ctx.get("build"):
        meta.append(("Build", ctx["build"]))
    if not d.get("first_run"):
        meta.append(("Since last run", "new %d, fixed %d, still open %d, accepted %d" % (d["new"], d["fixed"], d["still_open"], d["accepted"])))
    cov = report.get("coverage")
    if cov:
        plat = " and ".join({"android": "Android", "ios": "iOS"}[p] for p in cov["platforms"])
        meta.append(("OWASP checks", "%d of the %d tests that apply to this %s app ran. %d more need a running app or a tester." % (cov["covered"], cov["applicable"], plat, cov["needs_device"])))
    if ctx.get("rooted_device"):
        meta.append(("Device", "ROOTED. Findings marked (rooted) show what a rooted attacker sees, not a normal phone."))
    for k, v in meta:
        doc.labeled(k, v, label_w=88, size=9)
    doc.gap(4)
    verdict = {
        "PASS": "Every required check ran and found nothing critical or high. This is not a guarantee; it means these checks found nothing.",
        "FAIL": "At least one critical or high finding is open. Fix the items under Do this first, then re-run.",
        "INCOMPLETE": "A required check could not run. The result cannot be PASS until it does. See Not tested.",
    }.get(res, "")
    doc.paragraph(verdict, "F1", 9, MUTED)

    if report["do_this_first"]:
        doc.heading("Do this first")
        doc.bullets(report["do_this_first"], 9.5)

    accepted_ids = {f["id"] for f in report["accepted"]}
    open_findings = [f for f in report["findings"] if f["id"] not in accepted_ids]
    doc.heading("Findings (%d)" % len(open_findings))
    if not open_findings:
        doc.paragraph("No open findings.", "F1", 9.5, MUTED)
    for f in open_findings:
        doc.need(96)
        doc.y -= 14
        sev = f["severity"]
        pill = sev.upper()
        pw = text_width(pill, "F2", 7.5) + 12
        doc.page.rect(MARGIN, doc.y - 3, pw, 13, SEV_COLOR.get(sev, MUTED))
        doc.page.text(MARGIN + 6, doc.y, pill, "F2", 7.5, (1, 1, 1))
        title_x = MARGIN + pw + 8
        title_lines = wrap(f["title"], "F2", 10.5, CONTENT_W - pw - 8)
        doc.page.text(title_x, doc.y, title_lines[0], "F2", 10.5, INK)
        for extra in title_lines[1:]:
            doc.y -= 13
            doc.page.text(title_x, doc.y, extra, "F2", 10.5, INK)
        doc.y -= 12
        idline = f["id"] + ("   raised by %s profile" % f["raised_by"] if f.get("raised_by") else "")
        doc.page.text(MARGIN, doc.y, _clean(idline)[:110], "F3", 7.5, MUTED)
        doc.y -= 3
        doc.labeled("Where", f["where"])
        doc.labeled("Proof", f["proof"])
        doc.labeled("Sure?", "Confirmed" if f["sure"] == "confirmed" else "Likely (read from code, not seen happening)")
        if f.get("risk"):
            doc.labeled("Risk", f["risk"])
        doc.labeled("Fix", f["fix"])
        if f.get("retest"):
            doc.labeled("Retest", f["retest"])
        std = f.get("standards") or {}
        parts = list(std.get("mastg", [])) + list(std.get("maswe", [])) + ([std["api"]] if std.get("api") else [])
        if parts:
            doc.labeled("OWASP", ", ".join(parts))
        doc.y -= 6
        doc.page.line(MARGIN, doc.y, PAGE_W - MARGIN, doc.y, RULE, 0.5)

    if report["accepted"]:
        doc.heading("Accepted risks")
        items = []
        for f in report["accepted"]:
            a = f["accepted"]
            items.append("%s  %s. Reason: %s%s" % (f["id"], f["title"], a.get("reason", "-"), (". Until %s" % a["until"]) if a.get("until") else ""))
        doc.bullets(items, 9)

    nts = report["missing_required"] + report["not_tested"]
    if nts:
        doc.heading("Not tested")
        seen = set()
        items = []
        for nt in nts:
            key = (nt["check"], nt["reason"])
            if key in seen:
                continue
            seen.add(key)
            items.append("%s: %s%s" % (check_labels.get(nt["check"], nt["check"]), nt["text"], (". " + nt["detail"]) if nt.get("detail") else ""))
        doc.bullets(items, 9)

    if report.get("needs_tester"):
        doc.heading("Needs a device or a tester")
        doc.paragraph("OWASP MASTG tests that a static scan cannot run. Ask a tester for these, or run them yourself with a proxy and a rooted test device.", "F1", 8.5, MUTED)
        doc.bullets(["%s %s: %s" % (t["test"], t["title"], t["what"]) for t in report["needs_tester"]], 8.5)

    if report.get("data_declarations"):
        doc.heading("Store privacy forms")
        doc.paragraph("A starting point for Google Play Data safety and App Store privacy labels, from the SDKs found in the app. Check each SDK's own disclosure page before you submit.", "F1", 8.5, MUTED)
        rows = []
        for d in report["data_declarations"]:
            flags = []
            if d["shared"]:
                flags.append("shared with the provider")
            if d["tracking"]:
                flags.append("tracking")
            rows.append("%s: %s. Purpose: %s.%s" % (d["sdk"], ", ".join(d["data"]), d["purpose"], (" " + ", ".join(flags).capitalize() + ".") if flags else ""))
        doc.bullets(rows, 8.5)

    if report["profile_advice"]:
        doc.heading("Profile checklist")
        doc.paragraph("Not verified by the scanner. Confirm each by hand before release.", "F1", 8.5, MUTED)
        for name, block in report["profile_advice"].items():
            doc.gap(6)
            doc.paragraph(block["label"], "F2", 9.5, INK)
            doc.bullets(block["advice"], 9)

    if report["not_scanned"]:
        doc.heading("Not scanned")
        doc.bullets(["%s (%s)" % (x["path"], x["reason"]) for x in report["not_scanned"][:15]], 8.5)

    doc.heading("How to read this report")
    doc.bullets([
        "Each finding id is stable across runs: check.rule:path:fingerprint. Use it with /mobsec:fix or to accept a risk.",
        "Confirmed means mobsec saw the problem directly. Likely means it read it from code or configuration.",
        "Key values are never included. A key finding shows the detector, the location, the length and a 4-character fingerprint only.",
        "Re-run the Retest command after a fix. The next report lists what is new, fixed and still open.",
        "OWASP ids point to the matching test in the OWASP Mobile Application Security Testing Guide (MASTG) and weakness list (MASWE) at mas.owasp.org.",
    ], 8.5)

    data = doc.render("mobsec %s   |   key values are never included in this report" % version, "page %d of %d")
    with open(path, "wb") as fh:
        fh.write(data)
    return path
