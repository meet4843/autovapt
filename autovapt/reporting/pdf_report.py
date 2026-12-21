"""Professional PDF report generation (ReportLab).

Layout:
  1. Cover + authorization/scope notice
  2. Executive summary (severity + status breakdown, engines, discovery)
  3. OWASP Top 10 (2021) coverage matrix
  4. Discovery details (endpoints / forms / parameters / cookies / technologies)
  5. Detailed findings - every required field, including redacted request/response
     evidence and a step-by-step manual-verification playbook with payloads
  6. Methodology & automation limitations

Every finding is anchored to the exact URL / page / feature / endpoint / method /
parameter so the report doubles as a manual-pentest roadmap.
"""
from __future__ import annotations

import os
from datetime import datetime

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.lib.enums import TA_LEFT, TA_CENTER
from reportlab.platypus import (SimpleDocTemplate, Paragraph, Spacer, Table,
                                TableStyle, PageBreak, HRFlowable, KeepTogether)

from .. import __version__, __owasp_edition__
from ..models import Severity, Status, OWASP_2021
from .coverage import TESTED, PARTIAL, NOT_TESTED, coverage_summary

_SEV_COLOR = {
    "Critical": colors.HexColor("#7b1113"),
    "High": colors.HexColor("#c0392b"),
    "Medium": colors.HexColor("#e67e22"),
    "Low": colors.HexColor("#2980b9"),
    "Informational": colors.HexColor("#7f8c8d"),
}
_STATUS_COLOR = {
    "Confirmed": colors.HexColor("#c0392b"),
    "Suspected": colors.HexColor("#e67e22"),
    "Manual Testing Required": colors.HexColor("#8e44ad"),
    "Not Detected": colors.HexColor("#27ae60"),
}
_COV_COLOR = {
    TESTED: colors.HexColor("#27ae60"),
    PARTIAL: colors.HexColor("#e67e22"),
    NOT_TESTED: colors.HexColor("#c0392b"),
}
_NAVY = colors.HexColor("#1a2b4a")
_LIGHT = colors.HexColor("#eef2f7")


def _styles():
    ss = getSampleStyleSheet()
    ss.add(ParagraphStyle("CoverTitle", parent=ss["Title"], fontSize=28, textColor=_NAVY,
                          spaceAfter=6, leading=32))
    ss.add(ParagraphStyle("CoverSub", parent=ss["Normal"], fontSize=13, textColor=colors.HexColor("#555"),
                          alignment=TA_CENTER, spaceAfter=4))
    ss.add(ParagraphStyle("H1", parent=ss["Heading1"], textColor=_NAVY, fontSize=17, spaceBefore=10, spaceAfter=8))
    ss.add(ParagraphStyle("H2", parent=ss["Heading2"], textColor=_NAVY, fontSize=13, spaceBefore=8, spaceAfter=4))
    ss.add(ParagraphStyle("FindTitle", parent=ss["Heading2"], textColor=colors.white, fontSize=12,
                          backColor=_NAVY, leftIndent=4, spaceBefore=6, spaceAfter=0, leading=16))
    ss.add(ParagraphStyle("Body", parent=ss["Normal"], fontSize=9.5, leading=13, spaceAfter=4))
    ss.add(ParagraphStyle("Small", parent=ss["Normal"], fontSize=8, leading=10, textColor=colors.HexColor("#444")))
    ss.add(ParagraphStyle("Mono", parent=ss["Normal"], fontName="Courier", fontSize=7.5, leading=9.5,
                          backColor=_LIGHT, borderPadding=4, textColor=colors.HexColor("#222")))
    ss.add(ParagraphStyle("Cell", parent=ss["Normal"], fontSize=8.5, leading=11))
    ss.add(ParagraphStyle("CellB", parent=ss["Normal"], fontSize=8.5, leading=11, fontName="Helvetica-Bold"))
    ss.add(ParagraphStyle("Label", parent=ss["Normal"], fontSize=8.5, leading=11,
                          fontName="Helvetica-Bold", textColor=_NAVY))
    ss.add(ParagraphStyle("Step", parent=ss["Normal"], fontSize=9, leading=12, leftIndent=10, spaceAfter=2))
    return ss


def _esc(text):
    if text is None:
        return ""
    return (str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))


class PdfReport:
    def __init__(self, result, config):
        self.result = result
        self.config = config
        self.ss = _styles()

    def build(self, path):
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        doc = SimpleDocTemplate(path, pagesize=A4,
                                leftMargin=18 * mm, rightMargin=18 * mm,
                                topMargin=16 * mm, bottomMargin=16 * mm,
                                title=f"AutoVAPT Report - {self.result.target}",
                                author="AutoVAPT")
        story = []
        self._cover(story)
        self._exec_summary(story)
        self._coverage(story)
        self._discovery(story)
        self._findings(story)
        self._methodology(story)
        doc.build(story, onFirstPage=self._footer, onLaterPages=self._footer)
        return path

    # ---------------------------------------------------------------- sections
    def _cover(self, story):
        s = self.ss
        story.append(Spacer(1, 40 * mm))
        story.append(Paragraph("Web Application VAPT Report", s["CoverTitle"]))
        story.append(HRFlowable(width="60%", thickness=2, color=_NAVY, spaceBefore=6, spaceAfter=14,
                                hAlign="LEFT"))
        story.append(Paragraph(f"<b>Target:</b> {_esc(self.result.target)}", s["CoverSub"]))
        story.append(Paragraph(f"Automated assessment aligned to {__owasp_edition__}", s["CoverSub"]))
        story.append(Spacer(1, 10 * mm))
        meta = [
            ["Scan ID", self.result.scan_id],
            ["Generated", datetime.now().strftime("%Y-%m-%d %H:%M")],
            ["Scan started", self.result.started_at],
            ["Scan finished", self.result.finished_at or "-"],
            ["Authorized scope", getattr(self.config, "_scope_desc", self.result.target)],
            ["Engines used", ", ".join(self.result.engines_used) or "native"],
            ["Authenticated scan", "Yes" if self.result.authenticated else "No"],
            ["Tester", self.config.tester or "-"],
            ["Organization", self.config.organization or "-"],
            ["Tool version", f"AutoVAPT v{__version__}"],
        ]
        t = Table([[Paragraph(k, s["Label"]), Paragraph(_esc(v), s["Cell"])] for k, v in meta],
                  colWidths=[45 * mm, 120 * mm])
        t.setStyle(TableStyle([
            ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#bbb")),
            ("INNERGRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#ddd")),
            ("BACKGROUND", (0, 0), (0, -1), _LIGHT),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))
        story.append(t)
        story.append(Spacer(1, 10 * mm))
        notice = ("<b>Authorization &amp; handling notice.</b> This report is produced by an automated "
                  "assistant for <b>authorized security testing and educational lab environments only</b>. "
                  "It identifies <i>suspected</i> issues and locations to accelerate manual validation; it is "
                  "not a substitute for a manual penetration test. Automated findings may contain false "
                  "positives and the coverage matrix lists categories that were NOT automatically tested - "
                  "those must be assessed manually and must not be assumed secure. Treat this document as "
                  "confidential; evidence has been redacted but may still contain sensitive detail.")
        box = Table([[Paragraph(notice, s["Small"])]], colWidths=[165 * mm])
        box.setStyle(TableStyle([
            ("BOX", (0, 0), (-1, -1), 1, colors.HexColor("#c0392b")),
            ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#fdf3f2")),
            ("TOPPADDING", (0, 0), (-1, -1), 8), ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
            ("LEFTPADDING", (0, 0), (-1, -1), 8), ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ]))
        story.append(box)
        story.append(PageBreak())

    def _exec_summary(self, story):
        s = self.ss
        story.append(Paragraph("1. Executive Summary", s["H1"]))
        findings = self.result.findings
        sev_counts = {sev.value: 0 for sev in Severity}
        status_counts = {st.value: 0 for st in Status}
        for f in findings:
            sev_counts[f.severity.value] += 1
            status_counts[f.status.value] += 1

        story.append(Paragraph(
            f"The automated assessment of <b>{_esc(self.result.target)}</b> produced "
            f"<b>{len(findings)}</b> finding(s) across the discovered attack surface "
            f"({self.result.profile.summary()['endpoints'] if self.result.profile else 0} endpoints, "
            f"{self.result.profile.summary()['forms'] if self.result.profile else 0} forms). "
            "Findings are ranked by severity and CVSS. Review the OWASP coverage matrix (section 3) "
            "for what was and was not automatically tested.", s["Body"]))
        story.append(Spacer(1, 4))

        # Severity table
        sev_rows = [[Paragraph("Severity", s["CellB"]), Paragraph("Count", s["CellB"])]]
        for sev in Severity:
            sev_rows.append([self._badge(sev.value, _SEV_COLOR[sev.value]),
                             Paragraph(str(sev_counts[sev.value]), s["Cell"])])
        tsev = Table(sev_rows, colWidths=[60 * mm, 25 * mm])
        tsev.setStyle(self._grid())

        status_rows = [[Paragraph("Status", s["CellB"]), Paragraph("Count", s["CellB"])]]
        for st in Status:
            color = _STATUS_COLOR.get(st.value, colors.grey)
            status_rows.append([self._badge(st.value, color),
                                Paragraph(str(status_counts[st.value]), s["Cell"])])
        tstat = Table(status_rows, colWidths=[60 * mm, 25 * mm])
        tstat.setStyle(self._grid())

        side = Table([[tsev, tstat]], colWidths=[90 * mm, 90 * mm])
        side.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP")]))
        story.append(side)
        story.append(Spacer(1, 6))

        cov = coverage_summary(self.result.coverage) if self.result.coverage else {}
        if cov:
            story.append(Paragraph(
                f"<b>OWASP Top 10 coverage:</b> {cov.get(TESTED,0)} tested, "
                f"{cov.get(PARTIAL,0)} partially tested, {cov.get(NOT_TESTED,0)} not tested "
                "(see section 3).", s["Body"]))
        story.append(PageBreak())

    def _coverage(self, story):
        s = self.ss
        story.append(Paragraph("2. OWASP Top 10 (2021) Coverage Matrix", s["H1"]))
        story.append(Paragraph(
            "This matrix states, per OWASP category, whether automation tested it. "
            "<b>A 'Not Tested' / 'Partially Tested' category is not a clean bill of health</b> - "
            "it marks work that still requires manual testing.", s["Body"]))
        header = [Paragraph(h, s["CellB"]) for h in
                  ["OWASP 2021 Category", "Status", "Fnd", "Automated coverage", "Manual testing still required"]]
        rows = [header]
        style = [("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#ccc")),
                 ("BACKGROUND", (0, 0), (-1, 0), _NAVY),
                 ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                 ("VALIGN", (0, 0), (-1, -1), "TOP"),
                 ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3)]
        for i, key in enumerate(OWASP_2021, start=1):
            c = self.result.coverage.get(key, {})
            status = c.get("status", NOT_TESTED)
            rows.append([
                Paragraph(_esc(OWASP_2021[key]), s["Cell"]),
                self._badge(status, _COV_COLOR.get(status, colors.grey), fontsize=7),
                Paragraph(str(c.get("findings", 0)), s["Cell"]),
                Paragraph(_esc(c.get("automated_methods", "")), s["Small"]),
                Paragraph(_esc(c.get("manual_gap", "")), s["Small"]),
            ])
        t = Table(rows, colWidths=[38 * mm, 20 * mm, 9 * mm, 49 * mm, 49 * mm], repeatRows=1)
        t.setStyle(TableStyle(style))
        story.append(t)
        story.append(PageBreak())

    def _discovery(self, story):
        s = self.ss
        p = self.result.profile
        story.append(Paragraph("3. Discovery (Attack Surface)", s["H1"]))
        if not p:
            story.append(Paragraph("No discovery data.", s["Body"]))
            story.append(PageBreak())
            return
        summ = p.summary()
        story.append(Paragraph(
            f"Discovered <b>{summ['endpoints']}</b> endpoints, <b>{summ['forms']}</b> forms, "
            f"<b>{summ['cookies']}</b> cookies and <b>{summ['technologies']}</b> technologies.", s["Body"]))

        if p.technologies:
            story.append(Paragraph("Technologies", s["H2"]))
            rows = [[Paragraph("Technology", s["CellB"]), Paragraph("Version", s["CellB"]),
                     Paragraph("Source", s["CellB"])]]
            for t_ in p.technologies:
                rows.append([Paragraph(_esc(t_.get("name")), s["Cell"]),
                             Paragraph(_esc(t_.get("version") or "-"), s["Cell"]),
                             Paragraph(_esc(t_.get("source")), s["Small"])])
            tt = Table(rows, colWidths=[55 * mm, 35 * mm, 75 * mm])
            tt.setStyle(self._grid())
            story.append(tt)
            story.append(Spacer(1, 4))

        if p.cookies:
            story.append(Paragraph("Cookies", s["H2"]))
            rows = [[Paragraph(h, s["CellB"]) for h in ["Name", "Secure", "HttpOnly", "SameSite"]]]
            for c in p.cookies:
                rows.append([Paragraph(_esc(c.name), s["Cell"]),
                             Paragraph("yes" if c.secure else "NO", s["Cell"]),
                             Paragraph("yes" if c.httponly else "NO", s["Cell"]),
                             Paragraph(_esc(c.samesite or "none"), s["Cell"])])
            tc = Table(rows, colWidths=[70 * mm, 25 * mm, 25 * mm, 45 * mm])
            tc.setStyle(self._grid())
            story.append(tc)
            story.append(Spacer(1, 4))

        if p.forms:
            story.append(Paragraph("Forms &amp; parameters", s["H2"]))
            rows = [[Paragraph(h, s["CellB"]) for h in ["Page", "Method", "Action", "Parameters", "CSRF token"]]]
            for fm in p.forms[:40]:
                rows.append([Paragraph(_esc(fm.url), s["Small"]),
                             Paragraph(_esc(fm.method), s["Small"]),
                             Paragraph(_esc(fm.action), s["Small"]),
                             Paragraph(_esc(", ".join(fm.param_names)), s["Small"]),
                             Paragraph("yes" if fm.has_csrf_token else "NO", s["Small"])])
            tf = Table(rows, colWidths=[38 * mm, 15 * mm, 44 * mm, 44 * mm, 18 * mm], repeatRows=1)
            tf.setStyle(self._grid())
            story.append(tf)
        story.append(PageBreak())

    def _findings(self, story):
        s = self.ss
        story.append(Paragraph("4. Detailed Findings", s["H1"]))
        findings = self.result.findings_sorted()
        if not findings:
            story.append(Paragraph("No findings were produced by the automated engines. Per the coverage "
                                   "matrix, this is NOT a guarantee the application is secure - untested "
                                   "and partially-tested categories require manual assessment.", s["Body"]))
            story.append(PageBreak())
            return
        for idx, f in enumerate(findings, start=1):
            self._one_finding(story, idx, f)

    def _one_finding(self, story, idx, f):
        s = self.ss
        head = f"{idx}. [{f.finding_id}] {_esc(f.name)}"
        block = [Paragraph(head, s["FindTitle"])]

        # Metadata grid
        meta = [
            ["Severity", f.severity.value, "CVSS v3.1", f"{f.cvss_score}  ({f.cvss_vector or 'n/a'})"],
            ["Confidence", f.confidence.value, "Status", f.status.value],
            ["OWASP (2021)", f.owasp_label, "CWE", f.cwe or "-"],
            ["Source engine", f.source_engine, "", ""],
        ]
        meta_rows = []
        for a, b, c, d in meta:
            meta_rows.append([Paragraph(a, s["Label"]), Paragraph(_esc(b), s["Cell"]),
                              Paragraph(c, s["Label"]) if c else Paragraph("", s["Cell"]),
                              Paragraph(_esc(d), s["Cell"])])
        tmeta = Table(meta_rows, colWidths=[28 * mm, 55 * mm, 24 * mm, 58 * mm])
        tmeta.setStyle(TableStyle([
            ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#ddd")),
            ("BACKGROUND", (0, 0), (0, -1), _LIGHT), ("BACKGROUND", (2, 0), (2, -1), _LIGHT),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ]))
        block.append(tmeta)

        # Exact location
        loc = (f"<b>Affected URL:</b> {_esc(f.url)}<br/>"
               f"<b>Page:</b> {_esc(f.page)} &nbsp; <b>Feature:</b> {_esc(f.feature)}<br/>"
               f"<b>Endpoint:</b> {_esc(f.endpoint)} &nbsp; <b>Method:</b> {_esc(f.http_method)} "
               f"&nbsp; <b>Parameter / location:</b> <font face='Courier'>{_esc(f.parameter) or '-'}</font>")
        block.append(Spacer(1, 3))
        block.append(Paragraph(loc, s["Body"]))

        block.append(Paragraph("Why this is suspected", s["H2"]))
        block.append(Paragraph(_esc(f.description), s["Body"]))

        block.append(Paragraph("Potential impact", s["H2"]))
        block.append(Paragraph(_esc(f.impact), s["Body"]))
        story.append(KeepTogether(block))

        # Evidence
        if f.evidence:
            story.append(Paragraph("Evidence (redacted)", s["H2"]))
            for ev in f.evidence:
                lines = []
                if ev.note:
                    lines.append(f"<b>Note:</b> {_esc(ev.note)}")
                reqline = f"{ev.method} {ev.url}".strip()
                if reqline:
                    lines.append(f"&gt;&gt; REQUEST: {_esc(reqline)}")
                if ev.request_body:
                    lines.append("&gt;&gt; REQUEST DATA: " + _esc(ev.request_body)[:600])
                if ev.response_status is not None:
                    lines.append(f"&lt;&lt; RESPONSE STATUS: {ev.response_status}")
                hdrs = ev.response_headers or {}
                if hdrs:
                    hdr_txt = "; ".join(f"{k}: {v}" for k, v in list(hdrs.items())[:8])
                    lines.append("&lt;&lt; RESPONSE HEADERS: " + _esc(hdr_txt)[:500])
                if ev.response_excerpt:
                    lines.append("&lt;&lt; RESPONSE BODY (excerpt): " + _esc(ev.response_excerpt)[:800])
                story.append(Paragraph("<br/>".join(lines), s["Mono"]))
                story.append(Spacer(1, 3))

        # Manual verification playbook
        if f.manual:
            m = f.manual
            story.append(Paragraph("Manual verification (authorized lab)", s["H2"]))
            story.append(Paragraph(f"<b>Required tools:</b> {_esc(', '.join(m.tools)) or '-'}", s["Body"]))
            if m.steps:
                story.append(Paragraph("<b>Step-by-step:</b>", s["Body"]))
                for i, step in enumerate(m.steps, 1):
                    story.append(Paragraph(f"{i}. {_esc(step)}", s["Step"]))
            if m.payloads:
                pls = "<br/>".join(_esc(p) for p in m.payloads if p)
                if pls:
                    story.append(Paragraph("<b>Payloads to try:</b>", s["Body"]))
                    story.append(Paragraph(pls, s["Mono"]))
            if m.expected_behaviour:
                story.append(Paragraph(f"<b>Expected vulnerable behaviour:</b> {_esc(m.expected_behaviour)}", s["Body"]))
            if m.evidence_to_capture:
                story.append(Paragraph(f"<b>Evidence needed to confirm:</b> {_esc(m.evidence_to_capture)}", s["Body"]))

        story.append(Paragraph("Remediation", s["H2"]))
        story.append(Paragraph(_esc(f.remediation), s["Body"]))
        if f.references:
            refs = "<br/>".join(_esc(r) for r in f.references)
            story.append(Paragraph("<b>References:</b><br/>" + refs, s["Small"]))
        story.append(HRFlowable(width="100%", thickness=0.6, color=colors.HexColor("#ccc"),
                                spaceBefore=6, spaceAfter=8))

    def _methodology(self, story):
        s = self.ss
        story.append(PageBreak())
        story.append(Paragraph("5. Methodology &amp; Automation Limitations", s["H1"]))
        body = [
            ("Approach", "AutoVAPT performs bounded content discovery (crawl, robots/sitemap, forms, "
                         "parameters, cookies, technology fingerprinting), then runs native non-destructive "
                         "checks plus optional OWASP ZAP and Nuclei engines. All native traffic is "
                         "scope-enforced, rate-limited and request-budgeted."),
            ("What automation does well", "Reflected XSS, error/boolean SQL injection, missing security "
                                          "headers, cookie flags, directory listing, sensitive-file exposure, "
                                          "CORS, clickjacking, version disclosure, and (via Nuclei) known-CVE "
                                          "template matches."),
            ("What REQUIRES human judgement", "Business logic and insecure design (A04), access-control / "
                                              "IDOR ownership (A01), logging &amp; monitoring (A09), stored/DOM "
                                              "XSS, blind/second-order injection, SSRF confirmation (needs "
                                              "out-of-band), and brute-force/MFA testing. These are flagged as "
                                              "'Manual Testing Required' with playbooks, never silently passed."),
            ("False positives / negatives", "Automated indicators can be wrong in both directions. Every "
                                             "finding includes manual verification steps - confirm before "
                                             "reporting externally. Absence of a finding is not proof of safety."),
            ("Non-destructive posture", "Intrusive checks (time-based/blind probes, login brute-force, ZAP "
                                        "active scan) are OFF by default and require explicit approval flags "
                                        "(--allow-intrusive / --allow-zap-active)."),
            ("CVSS scoring", "Scores are computed from a documented CVSS v3.1 base vector (shown with each "
                             "finding) using the official formula; adjust the environmental/temporal metrics "
                             "for your context. Nuclei/ZAP findings carry their template-provided scores."),
        ]
        for h, txt in body:
            story.append(Paragraph(h, s["H2"]))
            story.append(Paragraph(txt, s["Body"]))

    # ---------------------------------------------------------------- helpers
    def _badge(self, text, color, fontsize=8.5):
        st = ParagraphStyle("badge", fontName="Helvetica-Bold", fontSize=fontsize,
                            textColor=colors.white, alignment=TA_CENTER, leading=fontsize + 3)
        tb = Table([[Paragraph(_esc(text), st)]], colWidths=None)
        tb.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), color),
            ("TOPPADDING", (0, 0), (-1, -1), 2), ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
            ("LEFTPADDING", (0, 0), (-1, -1), 5), ("RIGHTPADDING", (0, 0), (-1, -1), 5),
        ]))
        return tb

    def _grid(self):
        return TableStyle([
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#ccc")),
            ("BACKGROUND", (0, 0), (-1, 0), _LIGHT),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ])

    def _footer(self, canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(colors.HexColor("#888"))
        canvas.drawString(18 * mm, 10 * mm,
                          f"AutoVAPT v{__version__} - CONFIDENTIAL - authorized testing only")
        canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {doc.page}")
        canvas.restoreState()


def generate_pdf(result, config, path):
    return PdfReport(result, config).build(path)
