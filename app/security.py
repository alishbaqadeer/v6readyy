"""Security helpers: response headers, client IP, rate limiting."""
import time

from flask import current_app, request

from .extensions import db
from .models import RateEvent

# Every outside service the page may talk to is listed here, and nothing else.
# cloudflare-dns.com / dns.google: DNS-over-HTTPS for the domain checker.
# api4/api6/api64.ipify.org: the visitor IPv6 connectivity test.
CSP = {
    "default-src": ["'self'"],
    "script-src": ["'self'"],
    "style-src": ["'self'"],
    "img-src": ["'self'", "data:"],
    "font-src": ["'self'"],
    "connect-src": ["'self'", "https://cloudflare-dns.com", "https://dns.google",
                    "https://api4.ipify.org", "https://api6.ipify.org", "https://api64.ipify.org"],
    "object-src": ["'none'"],
    "base-uri": ["'none'"],
    "form-action": ["'self'"],
    "frame-ancestors": ["'none'"],
}


def csp_header():
    return "; ".join(f"{k} {' '.join(v)}" for k, v in CSP.items())


def add_security_headers(resp):
    resp.headers.setdefault("Content-Security-Policy", csp_header())
    resp.headers["X-Content-Type-Options"] = "nosniff"
    # same-origin: the browser sends the Referer only to this site (Flask-WTF's
    # CSRF check needs it on HTTPS) and never to outside services.
    resp.headers["Referrer-Policy"] = "same-origin"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if current_app.config.get("HTTPS"):
        resp.headers["Strict-Transport-Security"] = "max-age=31536000"
    if request.path.startswith("/api/"):
        resp.headers["Cache-Control"] = "no-store"
    return resp


def client_ip():
    hdr = current_app.config.get("CLIENT_IP_HEADER")
    if hdr and request.headers.get(hdr):
        return request.headers[hdr].split(",")[0].strip()[:64]
    return (request.remote_addr or "unknown")[:64]


def over_limit(bucket, key, limit):
    """True if `key` already used up its attempts in this bucket.

    limit = (max_attempts, window_seconds). Expired rows are deleted as we go.
    """
    max_n, window = limit
    RateEvent.query.filter(RateEvent.bucket == bucket, RateEvent.at < time.time() - window).delete()
    db.session.commit()
    return RateEvent.query.filter_by(bucket=bucket, key=key[:120]).count() >= max_n


def record_attempt(bucket, key):
    db.session.add(RateEvent(bucket=bucket, key=key[:120], at=time.time()))
    db.session.commit()
