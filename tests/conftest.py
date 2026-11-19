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


@pytest.fixture(scope="session")
def lab_cert(tmp_path_factory):
    """A throw-away self-signed certificate for host 'lab.test' (for local STARTTLS tests): (cert_path, key_path)."""
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    d = tmp_path_factory.mktemp("labcert")
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "lab.test")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=2))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("lab.test")]), critical=False)
            .sign(key, hashes.SHA256()))
    (d / "cert.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (d / "key.pem").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                                  serialization.NoEncryption()))
    return d / "cert.pem", d / "key.pem"


def pytest_collection_modifyitems(items):
    """Tests whose name starts with test_live use the real internet: mark them so `-m "not live"` can skip them."""
    for item in items:
        if item.name.startswith("test_live"):
            item.add_marker(pytest.mark.live)
