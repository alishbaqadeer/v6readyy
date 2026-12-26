"""Database tables. Each class is one table; each attribute is one column."""
from datetime import datetime, timezone

from flask_login import UserMixin
from werkzeug.security import check_password_hash, generate_password_hash

from .extensions import db


def now():
    return datetime.now(timezone.utc)


class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(32), unique=True, nullable=False, index=True)
    # Only a salted hash is stored (scrypt via Werkzeug), never the password.
    password_hash = db.Column(db.String(255), nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), default=now, nullable=False)
    projects = db.relationship("Project", back_populates="owner", cascade="all, delete-orphan")

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)


class Project(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id", ondelete="CASCADE"), nullable=False, index=True)
    name = db.Column(db.String(80), nullable=False)
    description = db.Column(db.String(500), default="", nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), default=now, nullable=False)
    site_prefix = db.Column(db.String(64), default="", nullable=False)     # e.g. 2001:db8:1000::/48
    plan_stride = db.Column(db.Integer, default=16, nullable=False)        # growth room per subnet
    approved_routers = db.Column(db.JSON, default=list, nullable=False)    # MACs / link-local IPs allowed to send RAs
    checklist = db.Column(db.JSON, default=dict, nullable=False)           # {"0": {"done": true, "note": ""}}
    owner = db.relationship("User", back_populates="projects")
    scans = db.relationship("Scan", back_populates="project", cascade="all, delete-orphan",
                            order_by="Scan.created_at.desc()")

    assignments = db.relationship("Assignment", cascade="all, delete-orphan", passive_deletes=True)
    tokens = db.relationship("AgentToken", cascade="all, delete-orphan", passive_deletes=True)
    traffic = db.relationship("TrafficStat", cascade="all, delete-orphan", passive_deletes=True)

    def to_dict(self):
        latest = self.scans[0] if self.scans else None
        return {"id": self.id, "name": self.name, "description": self.description,
                "created_at": self.created_at.isoformat(), "scan_count": len(self.scans),
                "site_prefix": self.site_prefix, "plan_stride": self.plan_stride,
                "approved_routers": self.approved_routers or [],
                "latest_score": (latest.results or {}).get("score") if latest else None,
                "latest_scan_id": latest.id if latest else None}


class Scan(db.Model):
    """One saved snapshot of a network: what was imported, and the results."""
    id = db.Column(db.Integer, primary_key=True)
    project_id = db.Column(db.Integer, db.ForeignKey("project.id", ondelete="CASCADE"), nullable=False, index=True)
    source = db.Column(db.String(20), nullable=False)    # manual, cisco, csv, json, agent, demo
    label = db.Column(db.String(120), default="", nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), default=now, nullable=False)
    # The extracted inventory (devices, interfaces, subnets) as JSON.
    inventory = db.Column(db.JSON, nullable=False, default=dict)
    # Computed results (score, reasons) as JSON.
    results = db.Column(db.JSON, nullable=False, default=dict)
    # The imported text AFTER passwords/keys/communities were removed.
    raw_text = db.Column(db.Text, default="", nullable=False)
    redactions = db.Column(db.Integer, default=0, nullable=False)
    project = db.relationship("Project", back_populates="scans")

    def to_dict(self, full=False):
        d = {"id": self.id, "project_id": self.project_id, "source": self.source, "label": self.label,
             "created_at": self.created_at.isoformat(), "score": (self.results or {}).get("score"),
             "counts": (self.results or {}).get("counts"), "redactions": self.redactions}
        if full:
            d["inventory"], d["results"], d["raw_text"] = self.inventory, self.results, self.raw_text
        return d


class RateEvent(db.Model):
    """One counted attempt (e.g. a login). Stored in the database so the limit
    holds across all web worker processes."""
    id = db.Column(db.Integer, primary_key=True)
    bucket = db.Column(db.String(40), nullable=False)
    key = db.Column(db.String(120), nullable=False)
    at = db.Column(db.Float, nullable=False)
    __table_args__ = (db.Index("ix_rate_bucket_key_at", "bucket", "key", "at"),)


class Assignment(db.Model):
    """A stable IPv4 subnet -> IPv6 subnet ID mapping (see app/planner.py)."""
    id = db.Column(db.Integer, primary_key=True)
    project_id = db.Column(db.Integer, db.ForeignKey("project.id", ondelete="CASCADE"), nullable=False, index=True)
    ipv4 = db.Column(db.String(20), nullable=False)
    name = db.Column(db.String(80), default="", nullable=False)
    subnet_index = db.Column(db.Integer, nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), default=now, nullable=False)
    __table_args__ = (db.UniqueConstraint("project_id", "ipv4"), db.UniqueConstraint("project_id", "subnet_index"))


class AgentToken(db.Model):
    """Upload token for agent/discover.py. Only a SHA-256 hash is stored."""
    id = db.Column(db.Integer, primary_key=True)
    project_id = db.Column(db.Integer, db.ForeignKey("project.id", ondelete="CASCADE"), nullable=False, index=True)
    label = db.Column(db.String(60), default="", nullable=False)
    token_hash = db.Column(db.String(64), unique=True, nullable=False)
    hint = db.Column(db.String(12), nullable=False)         # first characters, to recognise it
    created_at = db.Column(db.DateTime(timezone=True), default=now, nullable=False)
    last_used = db.Column(db.DateTime(timezone=True))
    revoked = db.Column(db.Boolean, default=False, nullable=False)

    def to_dict(self):
        return {"id": self.id, "label": self.label, "hint": self.hint, "revoked": self.revoked,
                "created_at": self.created_at.isoformat(),
                "last_used": self.last_used.isoformat() if self.last_used else None}


class TrafficStat(db.Model):
    """Statistics from one packet capture. The capture itself is never kept."""
    id = db.Column(db.Integer, primary_key=True)
    project_id = db.Column(db.Integer, db.ForeignKey("project.id", ondelete="CASCADE"), nullable=False, index=True)
    filename = db.Column(db.String(120), default="", nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), default=now, nullable=False)
    stats = db.Column(db.JSON, nullable=False)

    def to_dict(self):
        return {"id": self.id, "filename": self.filename, "created_at": self.created_at.isoformat(), "stats": self.stats}
