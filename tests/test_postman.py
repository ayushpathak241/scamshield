"""Replays the Postman collection against the real app (in-process), so the collection can never drift from the API.
Postman scripts are JavaScript; we read the two constructs they use: status assertions and collection-variable saves."""
import json
import re
import time
from pathlib import Path

import pytest

from app.config import settings
from app.security import hash_password
from db.models import User
from worker import handlers
from worker.main import tick

POSTMAN = Path(__file__).resolve().parent.parent / "postman"
FIXTURES = Path(__file__).resolve().parent.parent / "tests" / "fixtures"


def walk(items):
    for entry in items:
        if "item" in entry:
            yield from walk(entry["item"])
        else:
            yield entry


def script(entry, kind):
    return "\n".join(line for e in entry.get("event", []) if e["listen"] == kind for line in e["script"]["exec"])


def subst(text, variables):
    return re.sub(r"\{\{(\$?\w+)\}\}", lambda m: str(variables.get(m.group(1), int(time.time() * 1000) if m.group(1) == "$timestamp" else "")), text)


def dig(data, path):
    for part in path.split("."):
        data = data[part]
    return data


@pytest.fixture
def collection():
    return json.loads((POSTMAN / "ScamShield.postman_collection.json").read_text())


def test_collection_is_up_to_date_with_its_generator(tmp_path):
    import subprocess
    import sys
    before = (POSTMAN / "ScamShield.postman_collection.json").read_text()
    subprocess.run([sys.executable, str(POSTMAN / "build_collection.py")], check=True, capture_output=True)
    assert (POSTMAN / "ScamShield.postman_collection.json").read_text() == before, "run `python postman/build_collection.py` and commit"


def test_collection_structure_is_valid_postman_v21(collection):
    assert collection["info"]["schema"].endswith("v2.1.0/collection.json")
    requests = list(walk(collection["item"]))
    assert len(requests) >= 25
    for r in requests:
        assert r["request"]["method"] in ("GET", "POST", "DELETE", "PUT") and r["request"]["url"]["raw"].startswith("{{base_url}}/")
        assert re.search(r"pm\.response\.to\.have\.status\(\d+\)", script(r, "test")), r["name"]      # every request asserts something
    env = json.loads((POSTMAN / "local.postman_environment.json").read_text())
    assert {v["key"] for v in env["values"]} >= {"base_url", "admin_email", "admin_password"}


def test_replaying_the_whole_collection_passes(client, db, collection, monkeypatch):
    monkeypatch.setattr(settings, "scan_offline", True)
    monkeypatch.setattr(handlers.threat_feeds, "refresh_if_stale", lambda s: [])
    db.add(User(email="pm.admin@example.com", password_hash=hash_password("admin-password-1"), role="admin"))
    db.commit()
    env = json.loads((POSTMAN / "local.postman_environment.json").read_text())
    variables = {v["key"]: v["value"] for v in env["values"]} | {v["key"]: v["value"] for v in collection["variable"]}
    variables.update(admin_email="pm.admin@example.com", admin_password="admin-password-1")
    ran, skipped = [], []
    for entry in walk(collection["item"]):
        if "(live network)" in entry["name"]:
            skipped.append(entry["name"])
            continue
        if "user_email" in script(entry, "prerequest"):
            variables["user_email"] = f"pm-{int(time.time() * 1000)}@example.com"           # what the Postman pre-request script does
        req = entry["request"]
        path = subst(req["url"]["raw"], variables).replace(variables["base_url"], "")
        headers = {h["key"]: subst(h["value"], variables) for h in req["header"]}
        kwargs = {}
        body = req.get("body")
        if body and body["mode"] == "raw":
            kwargs["content"] = subst(body["raw"], variables)
        elif body and body["mode"] == "formdata":
            f = body["formdata"][0]
            kwargs["files"] = {f["key"]: (Path(f["src"]).name, (FIXTURES / Path(f["src"]).name).read_bytes(), "message/rfc822")}
        response = client.request(req["method"], path, headers=headers, **kwargs)
        client.cookies.clear()                                                              # Postman has no cookie jar for this flow
        tests = script(entry, "test")
        expected = int(re.search(r"status\((\d+)\)", tests).group(1))
        assert response.status_code == expected, f"{entry['name']}: got {response.status_code} {response.text[:150]}"
        for var, source in re.findall(r'collectionVariables\.set\("(\w+)",\s*pm\.response\.json\(\)\.([\w.]+)\)', tests):
            variables[var] = dig(response.json(), source)                                    # e.g. token, scan_id
        if entry["name"].startswith("Upload"):
            for _ in range(20):                                                              # the worker runs between requests
                if tick(db, "postman") is None:
                    break
        ran.append(entry["name"])
    assert len(ran) >= 22 and skipped == ["DNS query (live network)"]
    assert variables["token"] and variables["admin_token"] and variables["scan_id"] and variables["upload_id"]
