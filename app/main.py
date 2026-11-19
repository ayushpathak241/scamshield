"""FastAPI entry point. Layer: application (HTTP/1.1 or HTTP/2 over TLS).

Phase 0 skeleton: health endpoint + home page. Routers are added per phase.
"""
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from app import pages
from app.routers import admin, auth, inbox, scans, tools
from db.session import engine

BASE = Path(__file__).parent
app = FastAPI(title="ScamShield")
app.include_router(auth.router)
app.include_router(scans.router)
app.include_router(admin.router)
app.include_router(inbox.router)
app.include_router(tools.router)
app.include_router(pages.router)


CSP = ("default-src 'self'; script-src 'self' https://cdnjs.cloudflare.com; "
       "style-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com; img-src 'self' data: https://tile.openstreetmap.org; "
       "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'")


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    # Pages send an origin-only Referer because OpenStreetMap's tile servers require one (nothing sensitive is in an
    # origin). JSON API responses keep the strictest policy.
    response.headers.setdefault("Referrer-Policy", "no-referrer" if request.url.path.startswith("/api") or request.url.path == "/health"
                                else "strict-origin-when-cross-origin")
    response.headers.setdefault("Cache-Control", "no-store" if request.url.path.startswith("/api") else "no-cache")
    if "text/html" in response.headers.get("content-type", ""):
        # No inline scripts anywhere: even if some HTML were injected, the browser would refuse to run it
        response.headers.setdefault("Content-Security-Policy", CSP)
    return response


app.mount("/static", StaticFiles(directory=BASE / "static"), name="static")
templates = Jinja2Templates(directory=BASE / "templates")


@app.get("/health")
def health():
    """Reports app + database status (used by Docker healthchecks and tests)."""
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        db = "ok"
    except SQLAlchemyError:
        db = "down"
    return {"status": "ok", "db": db}
