"""Register, log in, log out."""
import re

from flask import current_app, jsonify, request
from flask_login import current_user, login_required, login_user, logout_user
from flask_wtf.csrf import generate_csrf

from werkzeug.security import check_password_hash, generate_password_hash

from ..extensions import db
from ..models import User
from ..security import client_ip, over_limit, record_attempt
from . import bp, error

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
# A real hash to compare against when the user does not exist, so a wrong
# username takes as long as a wrong password (no "does this user exist" leak).
_DUMMY_HASH = generate_password_hash("dummy-password-for-timing")


def _credentials():
    data = request.get_json(silent=True) or {}
    username = str(data.get("username", "")).strip()
    password = str(data.get("password", ""))
    return username, password


@bp.get("/auth/csrf")
def csrf_token():
    """The React app calls this first and sends the token back in X-CSRFToken."""
    return jsonify(csrf_token=generate_csrf())


@bp.get("/auth/me")
def me():
    if not current_user.is_authenticated:
        return jsonify(user=None)
    return jsonify(user={"id": current_user.id, "username": current_user.username})


@bp.post("/auth/register")
def register():
    ip = client_ip()
    if over_limit("register", ip, current_app.config["REGISTER_LIMIT"]):
        return error("Too many sign-ups from your address. Try again later.", 429)
    username, password = _credentials()
    if not USERNAME_RE.match(username):
        return error("Username: 3 to 32 letters, digits, dot, dash or underscore.")
    if not 10 <= len(password) <= 128:
        return error("Password: 10 to 128 characters.")
    if User.query.filter(db.func.lower(User.username) == username.lower()).first():
        return error("That username is taken.", 409)
    user = User(username=username)
    user.set_password(password)
    db.session.add(user)
    db.session.commit()
    record_attempt("register", ip)      # only accounts actually created count
    login_user(user)
    return jsonify(user={"id": user.id, "username": user.username}), 201


@bp.post("/auth/login")
def login():
    username, password = _credentials()
    ip, ukey = client_ip(), username.lower()[:32]
    limit = current_app.config["LOGIN_LIMIT"]
    if over_limit("login-ip", ip, limit) or over_limit("login-user", ukey, limit):
        return error("Too many failed logins. Wait 15 minutes and try again.", 429)
    user = User.query.filter(db.func.lower(User.username) == ukey).first()
    ok = user.check_password(password[:128]) if user else check_password_hash(_DUMMY_HASH, password[:128])
    if not ok:
        record_attempt("login-ip", ip)
        record_attempt("login-user", ukey)
        return error("Wrong username or password.", 401)
    login_user(user)
    return jsonify(user={"id": user.id, "username": user.username})


@bp.post("/auth/logout")
@login_required
def logout():
    logout_user()
    return jsonify(ok=True)
