"""Import, scan results, fixes, comparison and the demo network."""
from pathlib import Path

from flask import Response, current_app, jsonify, request
from flask_login import current_user, login_required

from .. import planner
from ..extensions import db
from ..fixes import build_fixes
from ..inventory import InventoryError, clean_inventory, merge
from ..models import Project, Scan
from ..parsers import FORMATS, parse_any
from ..sanitize import sanitize_obj
from ..scoring import rules_table, score_inventory
from . import bp, error
from .projects import own_project, own_scan

DEMO = Path(__file__).resolve().parent.parent.parent / "samples" / "demo"
MAX_SCANS = 100


def save_scan(project, source, label, inv, raw="", redactions=0):
    inv = clean_inventory(inv)
    scan = Scan(project_id=project.id, source=source, label=label[:120], inventory=inv,
                results=score_inventory(inv), raw_text=raw, redactions=redactions)
    db.session.add(scan)
    db.session.flush()
    # Keep history bounded: drop the oldest scans beyond MAX_SCANS.
    old = Scan.query.filter_by(project_id=project.id).order_by(Scan.created_at.desc(), Scan.id.desc()).offset(MAX_SCANS)
    for s in old:
        db.session.delete(s)
    db.session.commit()
    return scan


def _text_from_request():
    limit = current_app.config["MAX_TEXT_UPLOAD"]
    if "file" in request.files:
        f = request.files["file"]
        data = f.stream.read(limit + 1)
        f.close()
        form = request.form
        if len(data) > limit:
            return None, form, error("File is larger than 1 MB.", 413)
        return data.decode("utf-8", "replace"), form, None
    form = request.get_json(silent=True) or {}
    text = form.get("text", "")
    if not isinstance(text, str):
        return None, form, error("'text' must be a string.")
    if len(text.encode()) > limit:
        return None, form, error("Text is larger than 1 MB.", 413)
    return text, form, None


@bp.post("/projects/<int:project_id>/import")
@login_required
def import_data(project_id):
    p = own_project(project_id)
    text, form, err = _text_from_request()
    if err:
        return err
    fmt = str(form.get("format", "auto"))
    label = str(form.get("label", "") or "")
    try:
        if fmt == "manual":
            inv, n = sanitize_obj(form.get("inventory"))
            for d in (inv or {}).get("devices", []) if isinstance(inv, dict) else []:
                if isinstance(d, dict):
                    d["source"] = "manual"
            scan = save_scan(p, "manual", label or "Manual entry", inv, "", n)
        else:
            if fmt not in FORMATS:
                return error("Unknown format.")
            if not text.strip():
                return error("Nothing to import: paste text or choose a file.")
            inv, clean, n, used = parse_any(text, fmt, str(form.get("device_name", "") or "")[:64])
            names = ", ".join(d["name"] for d in inv["devices"][:3])
            scan = save_scan(p, used, label or f"{used} import: {names}", inv, clean, n)
    except InventoryError as e:
        return error(str(e), 422)
    return jsonify(scan=scan.to_dict()), 201


@bp.get("/scoring/rules")
def scoring_rules():
    from ..scoring import FORMULA
    return jsonify(rules=rules_table(), formula=FORMULA)


@bp.get("/projects/<int:project_id>/scans/<int:scan_id>/fixes")
@login_required
def scan_fixes(project_id, scan_id):
    s = own_scan(project_id, scan_id)
    return jsonify(build_fixes(s.inventory, s.results, planner.lookup(s.project)))


@bp.get("/projects/<int:project_id>/scans/<int:scan_id>/fixes.txt")
@login_required
def scan_fixes_txt(project_id, scan_id):
    s = own_scan(project_id, scan_id)
    text = build_fixes(s.inventory, s.results, planner.lookup(s.project))["text"]
    return Response(text, mimetype="text/plain", headers={
        "Content-Disposition": f'attachment; filename="v6ready-fixes-scan{s.id}.txt"'})


def _index(scan):
    out = {}
    for d in scan.results.get("devices", []):
        for f in d["interfaces"]:
            out[(d["name"], f["name"])] = f
    return out


@bp.get("/projects/<int:project_id>/compare")
@login_required
def compare(project_id):
    a = own_scan(project_id, request.args.get("a", type=int) or 0)
    b = own_scan(project_id, request.args.get("b", type=int) or 0)
    ia, ib = _index(a), _index(b)
    changed = []
    for k in sorted(set(ia) | set(ib)):
        x, y = ia.get(k), ib.get(k)
        if x and y and (x["score"], x["status"]) == (y["score"], y["status"]):
            continue
        ca = {r["code"] for r in x["reasons"]} if x else set()
        cb = {r["code"] for r in y["reasons"]} if y else set()
        changed.append({"device": k[0], "interface": k[1],
                        "change": "added" if not x else "removed" if not y else "changed",
                        "before": {"score": x["score"], "status": x["status"]} if x else None,
                        "after": {"score": y["score"], "status": y["status"]} if y else None,
                        "fixed": sorted(ca - cb), "new": sorted(cb - ca)})
    return jsonify(a=a.to_dict(), b=b.to_dict(), changes=changed,
                   score_delta=(b.results.get("score") or 0) - (a.results.get("score") or 0)
                   if a.results.get("score") is not None and b.results.get("score") is not None else None)


def _demo_inventory(router_file):
    """Parse the demo files. Returns (inventory, sanitized router config, redactions)."""
    invs, total, router_text = [], 0, ""
    for fname, fmt in ((router_file, "cisco"), ("branch-brief.txt", "brief"),
                       ("switches.csv", "csv"), ("agent.json", "json")):
        inv, clean, n, _ = parse_any((DEMO / fname).read_text(), fmt)
        invs.append(inv)
        total += n
        router_text = router_text or clean
    return merge(*invs), router_text, total


@bp.post("/demo")
@login_required
def load_demo():
    """Create a 'Demo network' project with two scans (before/after) and a plan."""
    if Project.query.filter_by(user_id=current_user.id).count() >= 50:
        return error("Limit of 50 projects reached.")
    p = Project(user_id=current_user.id, name="Demo network",
                description="Sample HQ + branch network bundled with V6READY.",
                site_prefix="2001:db8:1000::/48", plan_stride=16,
                approved_routers=["00:1b:54:aa:00:01", "fe80::1"])
    db.session.add(p)
    db.session.commit()
    inv, clean, n = _demo_inventory("hq-router.cfg")
    first = save_scan(p, "demo", "Demo: before changes", inv, clean, n)
    planner.run_plan(p, planner.ipv4_subnets(first.inventory), first.inventory)
    inv, clean, n = _demo_inventory("hq-router-after.cfg")
    save_scan(p, "demo", "Demo: after first fixes", inv, clean, n)
    return jsonify(project=p.to_dict()), 201
