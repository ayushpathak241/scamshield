"""FastAPI entry point. Layer: application (HTTP/1.1 or HTTP/2 over TLS).

Phase 0 skeleton: health endpoint + home page. Routers are added per phase.
"""
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from app.routers import admin, auth, scans
from db.session import engine

BASE = Path(__file__).parent
app = FastAPI(title="ScamShield")
app.include_router(auth.router)
app.include_router(scans.router)
app.include_router(admin.router)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("Cache-Control", "no-store" if request.url.path.startswith("/api") else "no-cache")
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


@app.get("/")
def home(request: Request):
    return templates.TemplateResponse(request, "home.html")
