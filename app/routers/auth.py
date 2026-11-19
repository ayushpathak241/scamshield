"""Register / login / logout / me."""
from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.security import (
    COOKIE_NAME,
    EMAIL_RE,
    audit,
    create_token,
    current_user_optional,
    hash_password,
    password_problem,
    rate_limit,
    require_user,
    verify_password,
)
from db.models import User
from db.session import get_db

router = APIRouter(prefix="/api/auth", tags=["auth"])


class Credentials(BaseModel):
    email: str = Field(max_length=255)
    password: str = Field(max_length=200)


def public(user: User) -> dict:
    return {"id": user.id, "email": user.email, "role": user.role}


@router.post("/register", status_code=201, dependencies=[Depends(rate_limit("register", 5, 60))])
def register(body: Credentials, db: Session = Depends(get_db)):
    email = body.email.strip().lower()
    if not EMAIL_RE.match(email):
        raise HTTPException(422, "Enter a valid e-mail address.")
    if problem := password_problem(body.password):
        raise HTTPException(422, problem)
    if db.scalar(select(User).where(User.email == email)):
        raise HTTPException(409, "This e-mail is already registered.")
    user = User(email=email, password_hash=hash_password(body.password), role="user")  # admins are made via the CLI only
    db.add(user)
    db.commit()
    audit(db, user.id, "register")
    return public(user)


@router.post("/login", dependencies=[Depends(rate_limit("login", 10, 60))])
def login(body: Credentials, response: Response, db: Session = Depends(get_db)):
    email = body.email.strip().lower()
    user = db.scalar(select(User).where(User.email == email))
    if not verify_password(body.password, user.password_hash if user else None) or not user.is_active:
        audit(db, user.id if user else None, "login_failed")
        raise HTTPException(401, "Wrong e-mail or password.")  # same message either way
    token = create_token(user)
    response.set_cookie(COOKIE_NAME, token, httponly=True, samesite="lax", secure=settings.cookie_secure,
                        max_age=settings.token_hours * 3600, path="/")
    audit(db, user.id, "login")
    return {"access_token": token, "token_type": "bearer", "user": public(user)}


@router.post("/logout")
def logout(response: Response):
    response.delete_cookie(COOKIE_NAME, path="/")
    return {"ok": True}


@router.get("/session")
def session(user: User | None = Depends(current_user_optional)):
    """Like /me but always 200: the web pages call it on every load, and an anonymous visitor is not an error."""
    return {"user": public(user) if user else None}


@router.get("/me")
def me(user: User = Depends(require_user)):
    return public(user)
