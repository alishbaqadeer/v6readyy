"""Settings. Secrets come from environment variables, never from the code."""
import os


class Config:
    # A long random string used to sign session cookies and CSRF tokens.
    SECRET_KEY = os.environ.get("SECRET_KEY", "")
    # SQLite file. Default: instance/v6ready.sqlite (set in create_app).
    SQLALCHEMY_DATABASE_URI = os.environ.get("DATABASE_URL", "")
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # Largest request body Flask will accept at all (the .pcap upload needs 5 MB).
    MAX_CONTENT_LENGTH = 6 * 1024 * 1024
    # Text imports (configs, CSV, JSON) are limited further, per request.
    MAX_TEXT_UPLOAD = 1 * 1024 * 1024

    # Cookies: not readable by JavaScript, not sent on cross-site requests.
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    REMEMBER_COOKIE_HTTPONLY = True
    REMEMBER_COOKIE_SAMESITE = "Lax"

    # CSRF: the React app sends the token in this header.
    WTF_CSRF_HEADERS = ["X-CSRFToken"]
    WTF_CSRF_TIME_LIMIT = None  # token lives as long as the session

    # Which header holds the visitor's real IP behind the host's proxy
    # (PythonAnywhere: X-Real-IP). Empty = use the connection address.
    CLIENT_IP_HEADER = os.environ.get("CLIENT_IP_HEADER", "")

    # Rate limits: (max attempts, window in seconds)
    LOGIN_LIMIT = (10, 15 * 60)
    REGISTER_LIMIT = (10, 60 * 60)   # new accounts per address per hour

    HTTPS = False


class DevelopmentConfig(Config):
    SECRET_KEY = Config.SECRET_KEY or "dev-only-not-secret"


class TestingConfig(Config):
    TESTING = True
    SECRET_KEY = "test-secret"
    WTF_CSRF_SSL_STRICT = False


class ProductionConfig(Config):
    SESSION_COOKIE_SECURE = True
    REMEMBER_COOKIE_SECURE = True
    HTTPS = True


CONFIGS = {"development": DevelopmentConfig, "testing": TestingConfig, "production": ProductionConfig}
