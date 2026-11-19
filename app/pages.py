"""HTML pages (server-rendered shells; all behaviour lives in /static/js, loaded as modules so the CSP can forbid inline scripts)."""
from pathlib import Path

from fastapi import APIRouter, Request
from fastapi.templating import Jinja2Templates

templates = Jinja2Templates(directory=Path(__file__).parent / "templates")
router = APIRouter(include_in_schema=False)

PAGES = {"/": ("home.html", "home"), "/inbox": ("inbox.html", "inbox"), "/dns": ("dns.html", "dns"),
         "/lab": ("lab.html", "lab"), "/admin": ("admin.html", "admin"), "/login": ("login.html", "login")}


def _page(template: str, key: str):
    def handler(request: Request):
        return templates.TemplateResponse(request, template, {"active": key})
    return handler


for path, (template, key) in PAGES.items():
    router.add_api_route(path, _page(template, key), methods=["GET"])


@router.get("/report/{scan_id}")
def report(request: Request, scan_id: str):
    return templates.TemplateResponse(request, "report.html", {"active": "report", "scan_id": scan_id})
