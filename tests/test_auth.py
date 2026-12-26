"""Registration, login, password storage, CSRF and rate limiting."""
from app.models import User


def test_register_logs_in_and_hashes_password(app, api):
    r = api.register("alice")
    assert r.status_code == 201
    assert api.get("/api/auth/me").get_json()["user"]["username"] == "alice"
    with app.app_context():
        u = User.query.filter_by(username="alice").one()
    assert "correct-horse-1" not in u.password_hash
    assert u.password_hash.startswith(("scrypt:", "pbkdf2:"))


def test_register_validation(api):
    assert api.register("ab").status_code == 400                      # too short
    assert api.register("bad name!").status_code == 400               # bad characters
    assert api.register("<script>", ).status_code == 400
    assert api.register("bob", password="short").status_code == 400
    assert api.register("bob").status_code == 201
    assert api.register("BOB").status_code == 409                     # case-insensitive duplicate


def test_login_logout(api, make_api):
    api.register("carol")
    api.post("/api/auth/logout")
    assert api.get("/api/auth/me").get_json()["user"] is None
    assert api.login("carol", "wrong-password").status_code == 401
    assert api.login("nobody").status_code == 401                     # same message as wrong password
    assert api.login("carol").status_code == 200
    assert api.get("/api/auth/me").get_json()["user"]["username"] == "carol"


def test_csrf_required_for_changes(app):
    c = app.test_client()
    r = c.post("/api/auth/register", json={"username": "dave", "password": "correct-horse-1"})
    assert r.status_code == 400
    assert "token" in r.get_json()["error"].lower()


def test_login_rate_limit(api):
    api.register("erin")
    api.post("/api/auth/logout")
    codes = [api.login("erin", "bad-guess-xx").status_code for _ in range(11)]
    assert codes[:10] == [401] * 10
    assert codes[10] == 429
    # Even the right password is refused while locked out.
    assert api.login("erin").status_code == 429


def test_register_rate_limit(app, api):
    n = app.config["REGISTER_LIMIT"][0]
    assert api.register("x").status_code == 400          # invalid attempts do not count
    codes = [api.register(f"user{i}").status_code for i in range(n + 1)]
    assert codes[:n] == [201] * n and codes[n] == 429


def test_security_headers(api):
    r = api.get("/api/auth/me")
    csp = r.headers["Content-Security-Policy"]
    assert "default-src 'self'" in csp and "frame-ancestors 'none'" in csp
    assert "unsafe-inline" not in csp and "unsafe-eval" not in csp
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    assert r.headers["Referrer-Policy"] == "same-origin"
    assert r.headers["Cache-Control"] == "no-store"


def test_missing_secret_key_refuses_to_start(monkeypatch):
    import pytest
    from app import create_app
    monkeypatch.delenv("SECRET_KEY", raising=False)
    from app.config import ProductionConfig
    monkeypatch.setattr(ProductionConfig, "SECRET_KEY", "")
    with pytest.raises(RuntimeError):
        create_app("production")


def test_https_like_production(tmp_path):
    """Over HTTPS Flask-WTF also checks the Referer, as on the live site.
    A browser with Referrer-Policy same-origin sends it; another site cannot fake it."""
    from app import create_app
    from app.extensions import db
    app = create_app("production", SECRET_KEY="x", SQLALCHEMY_DATABASE_URI=f"sqlite:///{tmp_path / 'p.sqlite'}")
    with app.app_context():
        db.create_all()
    c = app.test_client()
    site = "https://v6ready.example.com"
    tok = c.get("/api/auth/csrf", base_url=site).get_json()["csrf_token"]
    body = {"username": "httpsuser", "password": "correct-horse-1"}
    r = c.post("/api/auth/register", base_url=site, json=body, headers={"X-CSRFToken": tok, "Referer": site + "/"})
    assert r.status_code == 201, r.get_json()
    assert "Secure" in r.headers.get("Set-Cookie", "")
    r = c.post("/api/auth/logout", base_url=site, headers={"X-CSRFToken": tok, "Referer": "https://evil.example/"})
    assert r.status_code == 400 and "referrer" in r.get_json()["error"].lower()
