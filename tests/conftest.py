"""Shared fixtures: an isolated in-memory database and an API client wired to it."""
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.main import app
from app.security import hash_password, limiter
from db.models import Base, User
from db.session import get_db


@pytest.fixture
def session_factory():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    yield sessionmaker(bind=engine, expire_on_commit=False)
    engine.dispose()


@pytest.fixture
def db(session_factory):
    with session_factory() as session:
        yield session


@pytest.fixture
def client(session_factory):
    def override():
        session = session_factory()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = override
    limiter.reset()
    yield TestClient(app)
    app.dependency_overrides.clear()
    limiter.reset()


@pytest.fixture
def make_user(db):
    def make(email="user@example.com", password="correct horse", role="user", active=True):
        user = User(email=email, password_hash=hash_password(password), role=role, is_active=active)
        db.add(user)
        db.commit()
        return user
    return make


@pytest.fixture
def login(client):
    def do(email="user@example.com", password="correct horse"):
        r = client.post("/api/auth/login", json={"email": email, "password": password})
        assert r.status_code == 200, r.text
        client.cookies.clear()  # use the Bearer header only, so "anonymous" requests really are anonymous
        return {"Authorization": f"Bearer {r.json()['access_token']}"}
    return do
