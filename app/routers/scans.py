"""Scan endpoints: submit (paste / upload), poll, list, complaint summary."""
from fastapi import APIRouter, Depends, File, HTTPException, Query, Request, UploadFile
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from analysis.complaint import build_complaint
from app.security import audit, client_ip, current_user_optional, limiter, rate_limit, require_user
from app.services import intake
from app.services.scans import create_scan, load_results
from db.models import Scan, User
from db.session import get_db

router = APIRouter(prefix="/api/scans", tags=["scans"])


class TextScanIn(BaseModel):
    content: str = Field(max_length=intake.MAX_TEXT_CHARS)
    input_type: str = "auto"  # auto | link | text | headers


def _submit_limits(request: Request, user: User | None) -> None:
    """Anonymous visitors may scan, but less: 5/min and 30/hour per IP. Logged-in users: 20/min."""
    ip = client_ip(request)
    checks = ([("scan-min", 20, 60)] if user else [("scan-min-anon", 5, 60), ("scan-hour-anon", 30, 3600)])
    for name, limit, window in checks:
        wait = limiter.check(f"{name}:{ip}", limit, window)
        if wait:
            raise HTTPException(429, "Too many scans. Please wait a moment.", headers={"Retry-After": str(int(wait) + 1)})


def _accepted(scan: Scan) -> dict:
    return {"id": scan.public_id, "status": scan.status, "input_type": scan.input_type}


@router.post("", status_code=202)
def submit_text(body: TextScanIn, request: Request, db: Session = Depends(get_db),
                user: User | None = Depends(current_user_optional)):
    _submit_limits(request, user)
    try:
        raw, resolved, headerless = intake.build_raw_message(body.input_type, body.content)
    except intake.IntakeError as exc:
        raise HTTPException(422, str(exc)) from exc
    scan = create_scan(db, raw, "paste", resolved, user, headerless)
    audit(db, user.id if user else None, "scan_created", f"{scan.public_id} paste/{resolved}")
    return _accepted(scan)


@router.post("/upload", status_code=202)
def submit_upload(request: Request, file: UploadFile = File(...), db: Session = Depends(get_db),
                  user: User | None = Depends(current_user_optional)):
    _submit_limits(request, user)
    if not (file.filename or "").lower().endswith((".eml", ".txt")):
        raise HTTPException(422, "Upload an .eml file (a saved e-mail).")
    raw = file.file.read(intake.MAX_EML_BYTES + 1)  # read one byte past the limit to detect oversize
    try:
        raw, resolved, headerless = intake.build_raw_message("eml", raw)
    except intake.IntakeError as exc:
        raise HTTPException(413 if "larger" in str(exc) else 422, str(exc)) from exc
    scan = create_scan(db, raw, "upload", resolved, user, headerless)
    audit(db, user.id if user else None, "scan_created", f"{scan.public_id} upload")
    return _accepted(scan)


def _visible_scan(db: Session, public_id: str, user: User | None) -> Scan:
    scan = db.scalar(select(Scan).where(Scan.public_id == public_id))
    # Anonymous scans: whoever holds the unguessable id may read it. Owned scans: owner or admin only.
    # 404 (not 403) so the existence of other people's scans is not revealed.
    if scan is None or (scan.user_id is not None and (user is None or (user.id != scan.user_id and user.role != "admin"))):
        raise HTTPException(404, "Scan not found.")
    return scan


@router.get("/{public_id}", dependencies=[Depends(rate_limit("scan-read", 240, 60))])
def get_scan(public_id: str, include_checks: bool = True, db: Session = Depends(get_db),
             user: User | None = Depends(current_user_optional)):
    scan = _visible_scan(db, public_id, user)
    out = {"id": scan.public_id, "status": scan.status, "source": scan.source, "input_type": scan.input_type,
           "created_at": scan.created_at.isoformat(), "verdict": scan.verdict, "score": scan.score,
           "subject": scan.subject, "sender": scan.sender, "error": scan.error}
    if scan.status == "done":
        results = load_results(db, scan)
        out["risk"] = results.get("risk")
        if include_checks:
            out["checks"] = {k: v for k, v in results.items() if k != "risk"}
    return out


@router.get("/{public_id}/complaint")
def get_complaint(public_id: str, lang: str = Query("en", pattern="^(en|hi|mr)$"), db: Session = Depends(get_db),
                  user: User | None = Depends(current_user_optional)):
    scan = _visible_scan(db, public_id, user)
    if scan.status != "done":
        raise HTTPException(409, "The scan is not finished yet.")
    return build_complaint(load_results(db, scan), lang=lang)


@router.get("")
def list_scans(page: int = Query(1, ge=1), per_page: int = Query(20, ge=1, le=100), mine_only: bool = False,
               db: Session = Depends(get_db), user: User = Depends(require_user)):
    query = select(Scan)
    if user.role != "admin" or mine_only:
        query = query.where(Scan.user_id == user.id)
    total = db.scalar(select(func.count()).select_from(query.subquery()))
    rows = db.scalars(query.order_by(Scan.id.desc()).offset((page - 1) * per_page).limit(per_page)).all()
    return {"total": total, "page": page, "per_page": per_page,
            "items": [{"id": s.public_id, "status": s.status, "source": s.source, "verdict": s.verdict, "score": s.score,
                       "subject": s.subject, "sender": s.sender, "created_at": s.created_at.isoformat()} for s in rows]}
