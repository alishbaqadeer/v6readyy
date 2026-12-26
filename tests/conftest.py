"""Shared pytest fixtures: a fresh app + database for every test."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import create_app  # noqa: E402
from app.extensions import db  # noqa: E402


class Api:
    """A test client that behaves like the React app: it fetches a CSRF token
    and sends it on every change request."""

    def __init__(self, client):
        self.c = client
        self.token = None

    def _hdr(self):
        if self.token is None:
            self.token = self.c.get("/api/auth/csrf").get_json()["csrf_token"]
        return {"X-CSRFToken": self.token}

    def get(self, url, **kw):
        return self.c.get(url, **kw)

    def post(self, url, json=None, **kw):
        return self.c.post(url, json=json, headers=self._hdr(), **kw)

    def patch(self, url, json=None, **kw):
        return self.c.patch(url, json=json, headers=self._hdr(), **kw)

    def put(self, url, json=None, **kw):
        return self.c.put(url, json=json, headers=self._hdr(), **kw)

    def delete(self, url, **kw):
        return self.c.delete(url, headers=self._hdr(), **kw)

    def register(self, username, password="correct-horse-1"):
        return self.post("/api/auth/register", {"username": username, "password": password})

    def login(self, username, password="correct-horse-1"):
        return self.post("/api/auth/login", {"username": username, "password": password})


@pytest.fixture
def app(tmp_path):
    app = create_app("testing", SQLALCHEMY_DATABASE_URI=f"sqlite:///{tmp_path / 'test.sqlite'}")
    with app.app_context():
        db.create_all()
    # No app context stays open: each request gets its own, as in production.
    # Tests that read the database directly use `with app.app_context():`.
    yield app


@pytest.fixture
def api(app):
    return Api(app.test_client())


@pytest.fixture
def make_api(app):
    """Make extra, independent browsers (one per user)."""
    return lambda: Api(app.test_client())
