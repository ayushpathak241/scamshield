"""PDF report with reportlab (English only: reportlab cannot shape Devanagari; Hindi/Marathi are in the e-mail body)."""
from io import BytesIO
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, Preformatted, SimpleDocTemplate, Spacer, Table, TableStyle

from analysis.complaint import build_complaint, defang

VERDICT_COLOURS = {"Safe": colors.HexColor("#15803d"), "Suspicious": colors.HexColor("#b45309"), "Scam": colors.HexColor("#b91c1c")}


def safe(text) -> str:
    """Helvetica only has Latin-1 glyphs: replace anything else, then escape for reportlab's mini-markup."""
    return escape(str(text if text is not None else "").encode("latin-1", "replace").decode("latin-1"))


def build_pdf(checks: dict) -> bytes:
    risk, meta = checks["risk"], checks["meta"]
    styles = getSampleStyleSheet()
    body = ParagraphStyle("body", parent=styles["BodyText"], fontSize=9.5, leading=13)
    small = ParagraphStyle("small", parent=body, fontSize=8, textColor=colors.HexColor("#4b5563"))
    h2 = ParagraphStyle("h2", parent=styles["Heading2"], fontSize=13, spaceBefore=10, spaceAfter=4)
    buf = BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=16 * mm,
                            bottomMargin=16 * mm, title="ScamShield report", author="ScamShield")
    story = [Paragraph("ScamShield - Email Analysis Report", styles["Title"])]

    banner = Table([[f"{risk['verdict'].upper()}   {risk['score']}/100"]], colWidths=[174 * mm], rowHeights=[18 * mm])
    banner.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), VERDICT_COLOURS[risk["verdict"]]),
                                ("TEXTCOLOR", (0, 0), (-1, -1), colors.white), ("FONTSIZE", (0, 0), (-1, -1), 22),
                                ("FONTNAME", (0, 0), (-1, -1), "Helvetica-Bold"), ("TOPPADDING", (0, 0), (-1, -1), 10),
                                ("BOTTOMPADDING", (0, 0), (-1, -1), 10), ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                                ("VALIGN", (0, 0), (-1, -1), "MIDDLE")]))
    story += [banner, Spacer(1, 6), Paragraph(safe(risk["summary"]["en"]["headline"]), body),
              Paragraph(f"Subject: {safe(meta['subject'])}<br/>From: {safe(defang(meta['from']))}<br/>"
                        f"Date: {safe(meta['date'])}<br/>Confidence of this check: {risk['confidence']}%", small)]

    story.append(Paragraph("Why this verdict", h2))
    rows = [["Points", "Finding"]] + [[f"+{r['points']}", Paragraph(safe(r["text"]["en"]), body)] for r in risk["reasons"][:15]]
    if len(rows) == 1:
        rows.append(["-", "No strong warning signs were found."])
    story.append(_table(rows, [18 * mm, 156 * mm]))
    for g in risk["good_signs"]:
        story.append(Paragraph(f"Good sign: {safe(g['text']['en'])}", body))

    auth = checks.get("auth") or {}
    if auth.get("spf"):
        story.append(Paragraph("Sender authentication", h2))
        story.append(_table([["Check", "Result"], ["SPF", safe(auth["spf"].get("result"))], ["DKIM", safe(auth["dkim"].get("result"))],
                             ["DMARC", safe(auth["dmarc"].get("result"))],
                             ["Sending IP", safe(auth.get("sending_ip") or "n/a")],
                             ["Reverse DNS confirmed", safe((auth.get("ptr") or {}).get("forward_confirmed"))]], [50 * mm, 124 * mm]))

    links = checks.get("links", [])
    if links:
        story.append(Paragraph("Links found (defanged; do not type them into a browser)", h2))
        rows = [["Link", "Notes"]]
        for lk in links[:12]:
            notes = ", ".join(f["code"] for f in lk.get("flags", []) + ((lk.get("trace") or {}).get("flags") or []))
            rows.append([Paragraph(safe(defang(lk["url"])[:110]), small), Paragraph(safe(notes or "-"), small)])
        story.append(_table(rows, [105 * mm, 69 * mm]))

    atts = checks["mime"]["attachments"]
    if atts:
        story.append(Paragraph("Attachments (never opened; only hashed)", h2))
        rows = [["File", "SHA-256"]] + [[Paragraph(safe(a["filename"]), small), Paragraph(a["sha256"], small)] for a in atts]
        story.append(_table(rows, [60 * mm, 114 * mm]))

    if risk["limitations"]:
        story.append(Paragraph("Limits of this check", h2))
        for lim in risk["limitations"]:
            story.append(Paragraph(f"- {safe(lim['text']['en'])}", body))

    complaint = build_complaint(checks)
    story += [Paragraph("What to do", h2)] + [Paragraph(f"- {safe(a)}", body) for a in risk["summary"]["en"]["advice"]]
    if risk["verdict"] != "Safe":
        story.append(Paragraph("Complaint summary for cybercrime.gov.in / 1930 (nothing was submitted for you)", h2))
        story.append(Preformatted(safe(complaint["text"]).replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">"),
                                  ParagraphStyle("pre", fontName="Courier", fontSize=7.5, leading=9.5)))
    story += [Spacer(1, 8), Paragraph("Automated analysis; it can be wrong. ScamShield - CNT project, Vishwakarma Institute of "
                                      "Technology, Pune.", small)]
    doc.build(story)
    return buf.getvalue()


def _table(rows, widths):
    t = Table(rows, colWidths=widths, repeatRows=1)
    t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e5e7eb")), ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                           ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"), ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#d1d5db")),
                           ("VALIGN", (0, 0), (-1, -1), "TOP")]))
    return t
