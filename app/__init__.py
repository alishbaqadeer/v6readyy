"""V6READY web app. create_app() builds and configures the Flask app."""
import os
from pathlib import Path

import click
from flask import Flask, jsonify, request, send_from_directory
from flask_wtf.csrf import CSRFError
from sqlalchemy import event
from sqlalchemy.engine import Engine
from werkzeug.exceptions import HTTPException

from .config import CONFIGS
from .extensions import csrf, db, login_manager
from .security import add_security_headers

ROOT = Path(__file__).resolve().parent.parent
DIST = ROOT / "frontend" / "dist"   # the built React app (committed to git)


@event.listens_for(Engine, "connect")
def _sqlite_pragmas(dbapi_conn, _):
    # SQLite ignores foreign keys unless asked; we need them for cascade deletes.
    if type(dbapi_conn).__module__.startswith("sqlite3"):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()


def create_app(env=None, **overrides):
    env = env or os.environ.get("APP_ENV", "production")
    app = Flask(__name__, instance_path=str(ROOT / "instance"), static_folder=None)
    app.config.from_object(CONFIGS[env])
    app.config.update(overrides)

    if not app.config["SECRET_KEY"]:
        raise RuntimeError("SECRET_KEY is not set. Put it in the environment (see README).")
    if not app.config["SQLALCHEMY_DATABASE_URI"]:
        Path(app.instance_path).mkdir(exist_ok=True)
        app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///" + str(Path(app.instance_path) / "v6ready.sqlite")

    db.init_app(app)
    csrf.init_app(app)
    login_manager.init_app(app)
    login_manager.session_protection = "strong"

    from .models import User

    @login_manager.user_loader
    def load_user(uid):
        return db.session.get(User, int(uid)) if str(uid).isdigit() else None

    @login_manager.unauthorized_handler
    def unauthorized():
        return jsonify(error="Please log in."), 401

    from .api import bp as api_bp
    app.register_blueprint(api_bp)
    app.after_request(add_security_headers)
    _register_errors(app)
    _register_frontend(app)
    _register_cli(app)
    return app


def _register_errors(app):
    @app.errorhandler(CSRFError)
    def csrf_error(e):
        return jsonify(error=f"Security check failed: {e.description} Reload the page and try again."), 400

    @app.errorhandler(HTTPException)
    def http_error(e):
        if request.path.startswith("/api/"):
            msg = {404: "Not found.", 405: "Method not allowed.",
                   413: "Upload too large."}.get(e.code, e.description)
            return jsonify(error=msg), e.code
        return e


def _register_frontend(app):
    """Serve the built React app. Any non-API path returns index.html so the
    React router can handle it."""
    @app.get("/", defaults={"path": ""})
    @app.get("/<path:path>")
    def spa(path):
        if path.startswith("api/"):
            return jsonify(error="Not found."), 404
        if path and (DIST / path).is_file():
            return send_from_directory(DIST, path)
        if (DIST / "index.html").is_file():
            return send_from_directory(DIST, "index.html")
        return ("<!doctype html><title>V6READY</title><p>API is running. "
                "The web interface has not been built yet.</p>"), 200


def _register_cli(app):
    @app.cli.command("init-db")
    def init_db():
        """Create the database tables (safe to run again)."""
        db.create_all()
        click.echo(f"Database ready: {app.config['SQLALCHEMY_DATABASE_URI']}")
