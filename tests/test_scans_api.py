from pathlib import Path

import pytest

from app.config import settings
from app.services import intake
from db.models import IOC, Scan
from worker import handlers, queue
from worker.main import tick

FIX = Path(__file__).parent / "fixtures"
PHISH = (FIX / "sample_phish_bank.eml").read_bytes()


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    monkeypatch.setattr(settings, "scan_offline", True)                       # no live network in tests
    monkeypatch.setattr(handlers.threat_feeds, "refresh_if_stale", lambda s: [])


def run_worker(db, until_scan_done=True):
    for _ in range(10):  # periodic housekeeping jobs come first, then the scan job
        if tick(db, "test-worker") is None:
            break


def submit_text(client, content, input_type="auto", headers=None):
    return client.post("/api/scans", json={"content": content, "input_type": input_type}, headers=headers or {})


def test_link_check_end_to_end_through_the_queue(client, db):
    r = submit_text(client, "http://sbi-kyc-update.example/login")
    assert r.status_code == 202 and r.json()["status"] == "queued" and r.json()["input_type"] == "link"
    scan_id = r.json()["id"]
    assert client.get(f"/api/scans/{scan_id}").json()["status"] == "queued"          # worker has not run yet
    run_worker(db)
    out = client.get(f"/api/scans/{scan_id}").json()
    assert out["status"] == "done" and out["verdict"] in ("Suspicious", "Scam") and out["score"] >= 30
    codes = {x["code"] for x in out["risk"]["reasons"]}
    assert "brand_in_domain" in codes
    assert "no_from_domain" not in codes                                              # headerless input: no sender penalty
    assert out["checks"]["links"][0]["host"] == "sbi-kyc-update.example"
    assert "risk" not in out["checks"]                                                # returned once, at the top level
    assert [lim["code"] for lim in out["risk"]["limitations"]] == ["offline_mode", "headers_limited"]


def test_pasted_headers_and_message_text(client, db):
    pasted = client.post("/api/scans", json={"content": PHISH.decode(), "input_type": "auto"})
    assert pasted.json()["input_type"] == "headers"                                    # auto-detected from the header lines
    text = submit_text(client, "Dear customer your KYC has expired. Verify now at www.sbi-kyc-update.example")
    assert text.json()["input_type"] == "text"
    run_worker(db)
    assert client.get(f"/api/scans/{pasted.json()['id']}").json()["verdict"] == "Scam"
    assert client.get(f"/api/scans/{text.json()['id']}").json()["status"] == "done"


def test_eml_upload_and_complaint(client, db):
    r = client.post("/api/scans/upload", files={"file": ("scam.eml", PHISH, "message/rfc822")})
    assert r.status_code == 202
    run_worker(db)
    scan_id = r.json()["id"]
    out = client.get(f"/api/scans/{scan_id}").json()
    assert out["verdict"] == "Scam" and out["score"] == 100 and out["subject"].startswith("URGENT: KYC")
    c = client.get(f"/api/scans/{scan_id}/complaint?lang=hi").json()
    assert c["auto_submitted"] is False and "hxxp://" in c["text"] and c["steps"][0].startswith("https://cybercrime.gov.in")
    assert client.get(f"/api/scans/{scan_id}/complaint?lang=fr").status_code == 422


def test_complaint_before_scan_finishes_is_409(client):
    scan_id = submit_text(client, "http://x.example/a").json()["id"]
    assert client.get(f"/api/scans/{scan_id}/complaint").status_code == 409


@pytest.mark.parametrize("content,input_type,status", [
    ("", "auto", 422), ("   \n ", "text", 422), ("not a link", "link", 422), ("x", "nonsense", 422)])
def test_bad_input_is_rejected(client, content, input_type, status):
    assert submit_text(client, content, input_type).status_code == status


def test_upload_validation(client, monkeypatch):
    assert client.post("/api/scans/upload", files={"file": ("virus.exe", b"MZ", "application/x-msdownload")}).status_code == 422
    assert client.post("/api/scans/upload", files={"file": ("empty.eml", b"", "message/rfc822")}).status_code == 422
    monkeypatch.setattr(intake, "MAX_EML_BYTES", 100)
    assert client.post("/api/scans/upload", files={"file": ("big.eml", b"x" * 500, "message/rfc822")}).status_code == 413


def test_anonymous_scan_rate_limit(client):
    codes = [submit_text(client, "http://x.example/a").status_code for _ in range(7)]
    assert codes == [202] * 5 + [429, 429]


def test_unknown_scan_is_404(client):
    assert client.get("/api/scans/does-not-exist").status_code == 404


def test_owned_scans_are_private_but_anonymous_ones_are_shared_by_id(client, db, make_user, login):
    alice, bob = make_user("alice@example.com"), make_user("bob@example.com")
    make_user("admin@example.com", role="admin")
    a_h, b_h, admin_h = login("alice@example.com"), login("bob@example.com"), login("admin@example.com")
    mine = submit_text(client, "http://x.example/a", headers=a_h).json()["id"]
    anon = submit_text(client, "http://y.example/b").json()["id"]
    assert client.get(f"/api/scans/{mine}", headers=a_h).status_code == 200
    assert client.get(f"/api/scans/{mine}", headers=admin_h).status_code == 200
    assert client.get(f"/api/scans/{mine}", headers=b_h).status_code == 404            # 404, not 403: existence not revealed
    assert client.get(f"/api/scans/{mine}").status_code == 404
    assert client.get(f"/api/scans/{anon}").status_code == 200
    assert db.get(Scan, 1).user_id == alice.id and bob.id != alice.id


def test_listing_requires_login_and_is_scoped(client, make_user, login):
    make_user("alice@example.com")
    make_user("bob@example.com")
    make_user("admin@example.com", role="admin")
    a_h, b_h, admin_h = login("alice@example.com"), login("bob@example.com"), login("admin@example.com")
    for _ in range(3):
        submit_text(client, "http://x.example/a", headers=a_h)
    submit_text(client, "http://x.example/b", headers=b_h)
    assert client.get("/api/scans").status_code == 401
    assert client.get("/api/scans", headers=a_h).json()["total"] == 3
    assert client.get("/api/scans", headers=b_h).json()["total"] == 1
    assert client.get("/api/scans", headers=admin_h).json()["total"] == 4
    page = client.get("/api/scans?per_page=2&page=2", headers=a_h).json()
    assert len(page["items"]) == 1 and page["page"] == 2
    assert client.get("/api/scans?per_page=500", headers=a_h).status_code == 422       # page size is capped


def test_iocs_and_admin_stats(client, db, make_user, login):
    make_user("admin@example.com", role="admin")
    for _ in range(2):
        client.post("/api/scans/upload", files={"file": ("a.eml", PHISH, "message/rfc822")})
    submit_text(client, "http://github.com/")
    run_worker(db)
    iocs = {(i.kind, i.value): i.seen_count for i in db.query(IOC)}
    assert iocs[("domain", "sbi-kyc-update.example")] == 2                              # counted per scan
    assert any(k == "hash" for k, _ in iocs) and ("ip", "8.8.8.8") in iocs
    stats = client.get("/api/admin/stats", headers=login("admin@example.com")).json()
    assert stats["scans_total"] == 3 and stats["by_verdict"].get("Scam") == 2 and stats["by_source"] == {"upload": 2, "paste": 1}
    assert stats["top_lookalike_domains"][0] == {"domain": "sbi-kyc-update.example", "seen": 2} or stats["top_lookalike_domains"][0]["seen"] == 2
    assert len(stats["recent_scams"]) == 2 and stats["jobs"]["done"] >= 3
    assert stats["per_day"] and stats["per_day"][-1]["count"] == 3


def test_job_row_is_created_with_scan_reference(client, db):
    scan_id = submit_text(client, "http://x.example/a").json()["id"]
    job = queue.claim_next(db, "w")
    assert job.kind == "scan_email" and job.payload["headerless"] is True
    assert db.get(Scan, job.payload["scan_id"]).public_id == scan_id
