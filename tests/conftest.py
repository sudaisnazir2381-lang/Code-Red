import os
import secrets

import pytest

os.environ.setdefault("SESSION_SECRET", secrets.token_urlsafe(48))
os.environ.setdefault("ADMIN_PANEL_PATH", "test-admin-panel")
os.environ.setdefault("TRUSTED_ORIGINS", "http://localhost")

from app import create_app
from app.config import Config
from app.extensions import db as _db
from app.models import Challenge, Difficulty


class TestConfig(Config):
    TESTING = True
    # SQLite in-memory keeps the unit-test suite fast and dependency-free.
    # CI / staging should additionally run the same suite against a real
    # Postgres instance (see README) since a few constraints -- notably
    # case-insensitive unique indexes -- behave slightly differently.
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
    RATELIMIT_ENABLED = True
    SESSION_COOKIE_SECURE = False
    WTF_CSRF_ENABLED = False


@pytest.fixture()
def app():
    app = create_app(TestConfig)
    with app.app_context():
        _db.create_all()
        _db.session.add(
            Challenge(
                id="easy-00-test-challenge",
                order_index=0,
                difficulty=Difficulty.Easy,
                title="Test Challenge",
                filename="test.js",
                language="JavaScript",
                vulnerability_type="XSS",
                hint="hint",
                fix="fix it",
                explanation="explanation",
                lines_json=["line0", "line1", "line2"],
                flaw_line_index=1,
                points=100,
            )
        )
        _db.session.commit()
        yield app
        _db.session.remove()
        _db.drop_all()


@pytest.fixture()
def client(app):
    return app.test_client()


def register(client, username="alice", email="alice@example.com", password="Str0ng!Passw0rd"):
    return client.post(
        "/api/v1/auth/register",
        json={"username": username, "email": email, "password": password},
    )


def login(client, username="alice", password="Str0ng!Passw0rd"):
    return client.post("/api/v1/auth/login", json={"username": username, "password": password})


def csrf_headers(client):
    """Read the double-submit CSRF cookie the app just set and turn it into
    the header a legitimate same-origin client would send."""
    token = client.get_cookie("cr_csrf")
    value = token.value if token else None
    return {"X-CSRF-Token": value} if value else {}
