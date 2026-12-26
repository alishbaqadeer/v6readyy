"""JSON API. Every route lives under /api/."""
from flask import Blueprint, jsonify

bp = Blueprint("api", __name__, url_prefix="/api")


def error(message, status=400, **extra):
    """All API errors look the same: {"error": "..."}."""
    return jsonify(error=message, **extra), status


from . import auth, projects, scans, tools  # noqa: E402,F401  (registers the routes)
