"""Build the reply e-mail: HTML (English + Hindi + Marathi, inline styles for mail clients) and a plain-text
alternative. Every piece of text that came from the scanned mail is HTML-escaped by Jinja (autoescape),
and URLs appear only in defanged form (hxxp://...), so the report can never become a phishing vector itself.
"""
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from analysis import i18n
from analysis.complaint import build_complaint

ENV = Environment(loader=FileSystemLoader(Path(__file__).parent / "templates"),
                  autoescape=select_autoescape(["html"]), trim_blocks=True, lstrip_blocks=True)
COLOURS = {"Safe": "#15803d", "Suspicious": "#b45309", "Scam": "#b91c1c"}
MAX_REASONS = 6


def render(checks: dict, forward_without_attachment: bool = False) -> tuple[str, str]:
    """-> (html, plain_text)"""
    risk = checks["risk"]
    complaint = build_complaint(checks)
    reasons = risk["reasons"][:MAX_REASONS]
    ctx = {
        "langs": i18n.LANGS, "reply": i18n.REPLY_TEXT, "colour": COLOURS[risk["verdict"]], "score": risk["score"],
        "verdict_label": {lang: risk["summary"][lang]["verdict"] for lang in i18n.LANGS}, "summary": risk["summary"],
        "confidence": risk["confidence"], "subject": checks["meta"]["subject"], "reasons": reasons,
        "good_signs": risk["good_signs"], "limitations": risk["limitations"],
        "forward_tip": forward_without_attachment or any(lim["code"] == "headers_limited" for lim in risk["limitations"]),
        "forward_howto": i18n.FORWARD_HOWTO, "complaint": complaint["text"] if risk["verdict"] != "Safe" else "",
        "complaint_steps": complaint["steps"],
    }
    html = ENV.get_template("report_email.html").render(**ctx)
    lines = [f"ScamShield result: {risk['verdict']} ({risk['score']}/100)", "", risk["summary"]["en"]["headline"], "",
             "Why:"] + [f"  {i}. {r['text']['en']} (+{r['points']})" for i, r in enumerate(reasons, 1)]
    if not reasons:
        lines.append("  no strong warning signs")
    lines += ["", "What to do:"] + [f"  - {a}" for a in risk["summary"]["en"]["advice"]]
    if ctx["forward_tip"]:
        lines += ["", i18n.FORWARD_HOWTO["en"]]
    lines += ["", "Hindi / Marathi versions and the full PDF report are in the HTML part and the attachment.",
              "", i18n.REPLY_TEXT["footer"]["en"]]
    if ctx["complaint"]:
        lines += ["", "COMPLAINT SUMMARY", complaint["text"]]
    return html, "\n".join(lines)
