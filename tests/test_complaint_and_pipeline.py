from email.message import EmailMessage
from pathlib import Path

from analysis.complaint import build_complaint, defang
from analysis.mime import parse_bytes
from analysis.pipeline import analyze_email, extract_forwarded

FIX = Path(__file__).parent / "fixtures"


def run(name):
    return analyze_email((FIX / name).read_bytes(), offline=True)


def test_phishing_fixture_is_scam_and_clean_fixture_is_safe_offline():
    phish, clean = run("sample_phish_bank.eml"), run("sample_clean.eml")
    assert phish["risk"]["verdict"] == "Scam" and phish["risk"]["score"] >= 90
    assert clean["risk"]["verdict"] == "Safe" and clean["risk"]["score"] == 0
    assert [lim["code"] for lim in phish["risk"]["limitations"]] == ["offline_mode"]
    assert phish["risk"]["unscored_flags"] == []   # every emitted flag is known to the engine


def test_summary_in_three_languages():
    s = run("sample_phish_bank.eml")["risk"]["summary"]
    assert s["en"]["verdict"] == "Scam" and s["hi"]["verdict"] == "धोखाधड़ी" and s["mr"]["verdict"] == "फसवणूक"
    assert all(s[lang]["advice"] for lang in s)


def test_defang():
    assert defang("http://evil.example/login") == "hxxp://evil[.]example/login"
    assert defang("a@b.example") == "a[at]b[.]example"


def test_complaint_summary_content_and_safety():
    c = build_complaint(run("sample_phish_bank.eml"))
    t = c["text"]
    assert c["auto_submitted"] is False and c["portal"] == "https://cybercrime.gov.in" and c["helpline"] == "1930"
    assert "hxxp://sbi-kyc-update[.]example/login" in t and "http://sbi-kyc-update" not in t   # links defanged
    assert "KYC_form.pdf.exe" in t and any(a["sha256"] in t for a in c["fields"]["attachments"])
    assert "Scam (risk score" in t and "Amount lost" in t and "Reply-To: claims[at]gmail-helpdesk[.]example" in t
    assert len(c["steps"]) == 4
    assert build_complaint(run("sample_phish_bank.eml"), lang="hi")["steps"][0].startswith("https://cybercrime.gov.in")


def test_extract_forwarded_attachment_and_plain_mail():
    inner = (FIX / "sample_phish_bank.eml").read_bytes()
    outer = EmailMessage()
    outer["From"], outer["To"], outer["Subject"] = "me@gmail.example", "check@scamshield.example", "Fwd: scam?"
    outer.set_content("is this a scam?")
    outer.add_attachment(parse_bytes(inner), filename="original.eml")
    got, was_forward = extract_forwarded(outer.as_bytes())
    assert was_forward and b"KYC expiring" in got and b"sbi-kyc-update.example" in got
    plain, was_forward = extract_forwarded(inner)
    assert not was_forward and plain == inner


def test_forwarded_email_pipeline_keeps_original_headers():
    inner = (FIX / "sample_phish_bank.eml").read_bytes()
    outer = EmailMessage()
    outer["From"], outer["Subject"] = "me@gmail.example", "Fwd"
    outer.set_content("check")
    outer.add_attachment(parse_bytes(inner), filename="original.eml")
    raw, _ = extract_forwarded(outer.as_bytes())
    result = analyze_email(raw, offline=True)
    assert len(result["headers"]["hops"]) == 3 and not result["headers"]["headers_limited"]
    assert result["risk"]["verdict"] == "Scam"
