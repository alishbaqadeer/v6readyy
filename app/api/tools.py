"""Planner, checklist, agent tokens and upload, packet captures."""
import hashlib
import secrets
from datetime import datetime, timezone
from pathlib import Path

from flask import Response, current_app, jsonify, request, send_file
from flask_login import login_required

from .. import planner
from ..checklist import STEPS, merged
from ..extensions import csrf, db
from ..inventory import InventoryError
from ..models import AgentToken, Project, TrafficStat
from ..parsers import parse_any
from ..pcap import MAX_BYTES, PcapError, analyse
from ..security import client_ip, over_limit, record_attempt
from . import bp, error
from .projects import own_project
from .scans import save_scan

AGENT = Path(__file__).resolve().parent.parent.parent / "agent" / "discover.py"


# ------------------------------------------------------------------ planner
@bp.get("/projects/<int:project_id>/plan")
@login_required
def get_plan(project_id):
    p = own_project(project_id)
    latest = p.scans[0] if p.scans else None
    present = {c for c, _ in planner.ipv4_subnets(latest.inventory)} if latest else None
    rows = planner.plan_rows(p, present)
    unplanned = [{"ipv4": c, "name": n} for c, n in (planner.ipv4_subnets(latest.inventory) if latest else [])
                 if c not in {r["ipv4"] for r in rows}]
    return jsonify(site_prefix=p.site_prefix, stride=p.plan_stride, strides=planner.STRIDES,
                   assignments=rows, unplanned=unplanned)


@bp.post("/projects/<int:project_id>/plan")
@login_required
def make_plan(project_id):
    p = own_project(project_id)
    data = request.get_json(silent=True) or {}
    if "site_prefix" in data:
        try:
            p.site_prefix = str(planner.site_network(str(data["site_prefix"])))
        except planner.PlanError as e:
            return error(str(e))
    if "stride" in data:
        if data["stride"] not in planner.STRIDES:
            return error("Growth room must be one of " + ", ".join(map(str, planner.STRIDES)))
        p.plan_stride = data["stride"]
    extra = data.get("extra_subnets") or []
    if not isinstance(extra, list) or len(extra) > 500:
        return error("extra_subnets must be a list of at most 500 IPv4 subnets.")
    latest = p.scans[0] if p.scans else None
    subnets = planner.ipv4_subnets(latest.inventory) if latest else []
    for line in extra:
        parts = str(line).rsplit(",", 1)
        cidr, name = (parts[1].strip(), parts[0].strip()) if len(parts) == 2 else (parts[0].strip(), "")
        if cidr:
            subnets.append((cidr, name))
    db.session.commit()
    try:
        rows = planner.run_plan(p, subnets, latest.inventory if latest else None)
    except planner.PlanError as e:
        db.session.rollback()
        return error(str(e))
    return jsonify(site_prefix=p.site_prefix, stride=p.plan_stride, assignments=rows, unplanned=[])


@bp.delete("/projects/<int:project_id>/plan/<int:assignment_id>")
@login_required
def release_assignment(project_id, assignment_id):
    p = own_project(project_id)
    a = next((a for a in p.assignments if a.id == assignment_id), None)
    if a is None:
        return error("Not found.", 404)
    db.session.delete(a)
    db.session.commit()
    return jsonify(ok=True)


@bp.get("/projects/<int:project_id>/plan.csv")
@login_required
def plan_csv(project_id):
    p = own_project(project_id)
    return Response(planner.to_csv(planner.plan_rows(p)), mimetype="text/csv",
                    headers={"Content-Disposition": f'attachment; filename="v6ready-plan-{p.id}.csv"'})


# ------------------------------------------------------------------ checklist
@bp.get("/projects/<int:project_id>/checklist")
@login_required
def get_checklist(project_id):
    return jsonify(steps=merged(own_project(project_id).checklist))


@bp.put("/projects/<int:project_id>/checklist")
@login_required
def put_checklist(project_id):
    p = own_project(project_id)
    data = request.get_json(silent=True) or {}
    steps = data.get("steps")
    if not isinstance(steps, list):
        return error("Expected a 'steps' list.")
    saved = {}
    for s in steps[:len(STEPS)]:
        if isinstance(s, dict) and isinstance(s.get("index"), int) and 0 <= s["index"] < len(STEPS):
            saved[str(s["index"])] = {"done": s.get("done") is True, "note": str(s.get("note", ""))[:300]}
    p.checklist = saved
    db.session.commit()
    return jsonify(steps=merged(saved))


# ------------------------------------------------------------------ agent tokens
def _hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


@bp.get("/projects/<int:project_id>/tokens")
@login_required
def list_tokens(project_id):
    return jsonify(tokens=[t.to_dict() for t in own_project(project_id).tokens])


@bp.post("/projects/<int:project_id>/tokens")
@login_required
def create_token(project_id):
    p = own_project(project_id)
    if sum(not t.revoked for t in p.tokens) >= 10:
        return error("At most 10 active tokens per project. Revoke one first.")
    label = str((request.get_json(silent=True) or {}).get("label", ""))[:60]
    token = "v6r_" + secrets.token_urlsafe(32)
    t = AgentToken(project_id=p.id, label=label, token_hash=_hash(token), hint=token[:10])
    db.session.add(t)
    db.session.commit()
    # The full token is shown once and never stored.
    return jsonify(token=token, info=t.to_dict()), 201


@bp.delete("/projects/<int:project_id>/tokens/<int:token_id>")
@login_required
def revoke_token(project_id, token_id):
    p = own_project(project_id)
    t = next((t for t in p.tokens if t.id == token_id), None)
    if t is None:
        return error("Not found.", 404)
    t.revoked = True
    db.session.commit()
    return jsonify(token=t.to_dict())


@bp.post("/agent/upload")
@csrf.exempt          # authenticated by the bearer token, not a browser cookie
def agent_upload():
    ip = client_ip()
    if over_limit("agent-ip", ip, (60, 3600)):
        return error("Too many uploads from this address. Try again in an hour.", 429)
    record_attempt("agent-ip", ip)
    auth = request.headers.get("Authorization", "")
    token = auth[7:].strip() if auth.startswith("Bearer ") else ""
    t = AgentToken.query.filter_by(token_hash=_hash(token)).first() if token.startswith("v6r_") else None
    if t is None or t.revoked:
        return error("Invalid or revoked token.", 401)
    if over_limit("agent-token", str(t.id), (20, 3600)):
        return error("This token has uploaded 20 times in the last hour. Try again later.", 429)
    record_attempt("agent-token", str(t.id))
    raw = request.get_data(cache=False)
    if len(raw) > current_app.config["MAX_TEXT_UPLOAD"]:
        return error("Upload larger than 1 MB.", 413)
    try:
        inv, clean, n, _ = parse_any(raw.decode("utf-8", "replace"), "json")
        scan = save_scan(db.session.get(Project, t.project_id), "agent", f"Agent upload ({t.label or t.hint})", inv, clean, n)
    except InventoryError as e:
        return error(str(e), 422)
    t.last_used = datetime.now(timezone.utc)
    db.session.commit()
    return jsonify(scan_id=scan.id, score=scan.results.get("score"), redactions=n), 201


@bp.get("/sample.pcap")
def sample_pcap():
    return send_file(AGENT.parent.parent / "samples" / "demo" / "sample.pcap",
                     mimetype="application/vnd.tcpdump.pcap", as_attachment=True, download_name="v6ready-sample.pcap")


@bp.get("/agent/discover.py")
def download_agent():
    return send_file(AGENT, mimetype="text/x-python", as_attachment=True, download_name="discover.py")


# ------------------------------------------------------------------ packet captures
@bp.post("/projects/<int:project_id>/pcap")
@login_required
def upload_pcap(project_id):
    p = own_project(project_id)
    f = request.files.get("file")
    if f is None:
        return error("Choose a .pcap or .pcapng file.")
    name = Path(f.filename or "capture.pcap").name[:120]
    if not name.lower().endswith((".pcap", ".pcapng", ".cap")):
        return error("Only .pcap, .pcapng or .cap files.")
    try:
        data = f.stream.read(MAX_BYTES + 1)
    finally:
        f.close()           # Werkzeug deletes its temporary copy when closed
    if len(data) > MAX_BYTES:
        return error("Capture is larger than 5 MB.", 413)
    try:
        stats = analyse(data, p.approved_routers or [])
    except PcapError as e:
        return error(str(e), 422)
    finally:
        del data            # only the statistics are kept
    row = TrafficStat(project_id=p.id, filename=name, stats=stats)
    db.session.add(row)
    db.session.commit()
    return jsonify(result=row.to_dict()), 201


@bp.get("/projects/<int:project_id>/pcap")
@login_required
def list_pcap(project_id):
    p = own_project(project_id)
    rows = TrafficStat.query.filter_by(project_id=p.id).order_by(TrafficStat.created_at.desc()).limit(20)
    return jsonify(results=[r.to_dict() for r in rows])


@bp.delete("/projects/<int:project_id>/pcap/<int:stat_id>")
@login_required
def delete_pcap(project_id, stat_id):
    p = own_project(project_id)
    r = TrafficStat.query.filter_by(id=stat_id, project_id=p.id).first()
    if r is None:
        return error("Not found.", 404)
    db.session.delete(r)
    db.session.commit()
    return jsonify(ok=True)

