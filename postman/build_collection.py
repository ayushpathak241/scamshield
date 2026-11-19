"""Generates postman/ScamShield.postman_collection.json (Postman Collection v2.1) so requests and tests stay consistent.
Run:  python postman/build_collection.py      Import both JSON files in Postman; pick the "ScamShield local" environment.
tests/test_postman.py replays this collection against the real app, so it cannot drift out of date."""
import json
from pathlib import Path

HERE = Path(__file__).parent
BEARER = [{"key": "Authorization", "value": "Bearer {{token}}"}]
ADMIN = [{"key": "Authorization", "value": "Bearer {{admin_token}}"}]


def tests(status: int, *extra: str, name: str = "status code"):
    lines = [f'pm.test("{name} is {status}", function () {{ pm.response.to.have.status({status}); }});', *extra]
    return [{"listen": "test", "script": {"type": "text/javascript", "exec": lines}}]


def item(name, method, path, headers=None, body=None, status=200, extra=(), pre=None, form=None, query=None):
    request = {"method": method, "header": [{"key": "Content-Type", "value": "application/json"}] if body else [],
               "url": {"raw": "{{base_url}}" + path, "host": ["{{base_url}}"], "path": [p for p in path.lstrip("/").split("?")[0].split("/")]}}
    request["header"] += headers or []
    if body is not None:
        request["body"] = {"mode": "raw", "raw": json.dumps(body, indent=2), "options": {"raw": {"language": "json"}}}
    if form:
        request["body"] = {"mode": "formdata", "formdata": form}
    events = tests(status, *extra)
    if pre:
        events.insert(0, {"listen": "prerequest", "script": {"type": "text/javascript", "exec": [pre]}})
    return {"name": name, "event": events, "request": request}


def folder(name, description, *items):
    return {"name": name, "description": description, "item": list(items)}


SAVE_TOKEN = 'pm.collectionVariables.set("token", pm.response.json().access_token);'
collection = {
    "info": {"name": "ScamShield API", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json",
             "description": "Run the folders top to bottom (Collection Runner). Needs the web server; the 'Scans' folder also needs the worker "
                            "(`make worker`) to move scans from queued to done. Requests marked (live network) need internet."},
    "variable": [{"key": "token", "value": ""}, {"key": "admin_token", "value": ""}, {"key": "scan_id", "value": ""},
                 {"key": "upload_id", "value": ""}, {"key": "user_email", "value": ""}, {"key": "user_password", "value": "correct horse battery"}],
    "item": [
        folder("1. Health", "The service and its database are up.",
               item("Health check", "GET", "/health", extra=['pm.test("database is ok", function () { pm.expect(pm.response.json().db).to.eql("ok"); });'])),
        folder("2. Authentication", "bcrypt passwords, JWT bearer tokens, uniform error messages.",
               item("Register user", "POST", "/api/auth/register", body={"email": "{{user_email}}", "password": "{{user_password}}"}, status=201,
                    pre='pm.collectionVariables.set("user_email", "pm-" + Date.now() + "@example.com");',
                    extra=['pm.test("role is user (self-promotion is impossible)", function () { pm.expect(pm.response.json().role).to.eql("user"); });']),
               item("Register: duplicate e-mail (409)", "POST", "/api/auth/register", body={"email": "{{user_email}}", "password": "{{user_password}}"}, status=409),
               item("Register: weak password (422)", "POST", "/api/auth/register", body={"email": "weak-{{$timestamp}}@example.com", "password": "short"}, status=422),
               item("Login: wrong password (401)", "POST", "/api/auth/login", body={"email": "{{user_email}}", "password": "definitely wrong"}, status=401),
               item("Login", "POST", "/api/auth/login", body={"email": "{{user_email}}", "password": "{{user_password}}"}, extra=[SAVE_TOKEN]),
               item("Who am I (token required)", "GET", "/api/auth/me", headers=BEARER),
               item("Session (anonymous visitors get 200, not 401)", "GET", "/api/auth/session")),
        folder("3. Scans", "Submit, poll, read the result and the complaint summary. Needs the worker.",
               item("Submit a link", "POST", "/api/scans", headers=BEARER, status=202,
                    body={"content": "http://sbi-kyc-update.example/login", "input_type": "link"},
                    extra=['pm.collectionVariables.set("scan_id", pm.response.json().id);']),
               item("Submit pasted message text", "POST", "/api/scans", headers=BEARER, status=202,
                    body={"content": "Dear customer your KYC has expired. Verify now at www.sbi-kyc-update.example", "input_type": "auto"}),
               item("Submit: empty input (422)", "POST", "/api/scans", headers=BEARER, body={"content": "   ", "input_type": "text"}, status=422),
               item("Upload an .eml file", "POST", "/api/scans/upload", headers=BEARER, status=202,
                    form=[{"key": "file", "type": "file", "src": "../tests/fixtures/sample_phish_bank.eml"}],
                    extra=['pm.collectionVariables.set("upload_id", pm.response.json().id);']),
               item("Poll a scan (queued, running or done)", "GET", "/api/scans/{{scan_id}}", headers=BEARER,
                    extra=['pm.test("known status", function () { pm.expect(["queued","running","done"]).to.include(pm.response.json().status); });']),
               item("Read the finished scan: verdict and reasons in 3 languages", "GET", "/api/scans/{{upload_id}}", headers=BEARER,
                    extra=['pm.test("verdict is present", function () { pm.expect(pm.response.json().verdict).to.be.oneOf(["Safe","Suspicious","Scam"]); });']),
               item("Complaint helper (Hindi)", "GET", "/api/scans/{{upload_id}}/complaint?lang=hi", headers=BEARER,
                    extra=['pm.test("never auto-submitted", function () { pm.expect(pm.response.json().auto_submitted).to.eql(false); });']),
               item("List my scans", "GET", "/api/scans", headers=BEARER),
               item("Unknown scan id (404)", "GET", "/api/scans/does-not-exist", status=404)),
        folder("4. Security checks", "Things that must be refused.",
               item("Protected route without a token (401)", "GET", "/api/scans", status=401),
               item("Admin statistics as a normal user (403)", "GET", "/api/admin/stats", headers=BEARER, status=403),
               item("Forged token (401)", "GET", "/api/auth/me", headers=[{"key": "Authorization", "value": "Bearer not.a.real.token"}], status=401)),
        folder("5. Tools", "DNS inspector and protocol lab helpers.",
               item("Public config", "GET", "/api/public-config"),
               item("DNS query: bad server (422)", "POST", "/api/dns/query", body={"name": "example.com", "qtype": "A", "server": "10.0.0.1"}, status=422),
               item("Port check: loopback is blocked (422)", "POST", "/api/lab/port", body={"host": "127.0.0.1", "port": 80}, status=422),
               item("DNS query (live network)", "POST", "/api/dns/query", body={"name": "gmail.com", "qtype": "MX", "server": "8.8.8.8"},
                    extra=['pm.test("matches dnspython", function () { pm.expect(pm.response.json().crosscheck.match).to.eql(true); });'])),
        folder("6. Admin", "Set admin_email and admin_password in the environment (create the admin with `make admin EMAIL=...`).",
               item("Admin login", "POST", "/api/auth/login", body={"email": "{{admin_email}}", "password": "{{admin_password}}"},
                    extra=['pm.collectionVariables.set("admin_token", pm.response.json().access_token);']),
               item("Dashboard statistics", "GET", "/api/admin/stats", headers=ADMIN),
               item("FTP drop-folder overview", "GET", "/api/admin/ftp", headers=ADMIN)),
    ],
}
environment = {"name": "ScamShield local", "_postman_variable_scope": "environment",
               "values": [{"key": "base_url", "value": "http://localhost:8443", "enabled": True},
                          {"key": "admin_email", "value": "", "enabled": True}, {"key": "admin_password", "value": "", "type": "secret", "enabled": True}]}
(HERE / "ScamShield.postman_collection.json").write_text(json.dumps(collection, indent=2) + "\n")
(HERE / "local.postman_environment.json").write_text(json.dumps(environment, indent=2) + "\n")
print("wrote", sum(len(f["item"]) for f in collection["item"]), "requests")
