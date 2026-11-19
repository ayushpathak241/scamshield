from email.message import EmailMessage
from pathlib import Path

from analysis.mime import (
    attachments,
    bodies,
    find_embedded_rfc822,
    mime_tree,
    parse_bytes,
)

FIX = Path(__file__).parent / "fixtures"


def load(name):
    return parse_bytes((FIX / name).read_bytes())


def test_mime_tree_structure():
    tree = mime_tree(load("sample_phish_bank.eml"))
    assert tree["content_type"] == "multipart/mixed"
    kinds = [c["content_type"] for c in tree["children"]]
    assert kinds == ["multipart/alternative", "application/pdf"]
    alt = tree["children"][0]["children"]
    assert [c["content_type"] for c in alt] == ["text/plain", "text/html"]
    assert alt[1]["encoding"] == "quoted-printable"


def test_attachment_flags():
    (att,) = attachments(load("sample_phish_bank.eml"))
    codes = {f["code"] for f in att["flags"]}
    assert {"dangerous_type", "double_extension", "type_mismatch"} <= codes
    assert att["real_type"] == "application/x-msdownload"
    assert len(att["sha256"]) == 64
    assert att["first_bytes_hex"].startswith("4d5a")  # 'MZ'


def test_bodies():
    b = bodies(load("sample_phish_bank.eml"))
    assert "KYC expires today" in b["text"]
    assert 'href="http://sbi-kyc-update.example/login"' in b["html"]  # QP decoded


def test_clean_mail_has_no_attachments():
    assert attachments(load("sample_clean.eml")) == []


def test_password_protected_zip_flagged():
    zip_hdr = b"PK\x03\x04\x14\x00\x01\x00" + bytes(20)  # flag bit 0 set
    m = EmailMessage()
    m["From"] = "a@b.example"
    m.set_content("see zip")
    m.add_attachment(zip_hdr, maintype="application", subtype="zip", filename="docs.zip")
    (att,) = attachments(parse_bytes(m.as_bytes()))
    assert "password_protected_archive" in {f["code"] for f in att["flags"]}


def test_forward_as_attachment_extraction():
    inner = (FIX / "sample_phish_bank.eml").read_bytes()
    outer = EmailMessage()
    outer["From"] = "user@gmail.example"
    outer["Subject"] = "Fwd: check this"
    outer.set_content("please check")
    outer.add_attachment(parse_bytes(inner), filename="scam.eml")  # message/rfc822, as Gmail sends
    found = find_embedded_rfc822(parse_bytes(outer.as_bytes()))
    assert found is not None
    assert "KYC expiring" in found["Subject"]
