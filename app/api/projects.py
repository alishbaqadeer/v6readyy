"""Projects and their saved scans. A user only ever sees their own."""
from flask import abort, jsonify, request
from flask_login import current_user, login_required

from ..extensions import db
from ..models import Project, Scan
from ..pcap import normalise_approved
from . import bp, error


def own_project(project_id):
    """Load a project only if it belongs to the logged-in user.

    Someone else's project gives 404 (not 403), so nobody can even
    find out which project numbers exist.
    """
    p = db.session.get(Project, project_id)
    if p is None or p.user_id != current_user.id:
        abort(404)
    return p


def own_scan(project_id, scan_id):
    p = own_project(project_id)
    s = db.session.get(Scan, scan_id)
    if s is None or s.project_id != p.id:
        abort(404)
    return s


def _project_fields(data, partial=False):
    out = {}
    if "name" in data or not partial:
        name = str(data.get("name", "")).strip()
        if not 1 <= len(name) <= 80:
            return None, "Project name: 1 to 80 characters."
        out["name"] = name
    if "description" in data:
        desc = str(data.get("description") or "").strip()
        if len(desc) > 500:
            return None, "Description: at most 500 characters."
        out["description"] = desc
    if "approved_routers" in data:
        items = data.get("approved_routers") or []
        if isinstance(items, str):
            items = items.replace(",", " ").split()
        if not isinstance(items, list) or len(items) > 50:
            return None, "Approved routers: a list of at most 50 MAC or IPv6 addresses."
        norm = sorted(normalise_approved(items))
        if len(norm) != len({str(i).strip().lower() for i in items if str(i).strip()}):
            return None, "Approved routers: each entry must be a MAC (aa:bb:cc:dd:ee:ff) or an IP address."
        out["approved_routers"] = norm
    return out, None


@bp.get("/projects")
@login_required
def list_projects():
    ps = Project.query.filter_by(user_id=current_user.id).order_by(Project.created_at.desc()).all()
    return jsonify(projects=[p.to_dict() for p in ps])


@bp.post("/projects")
@login_required
def create_project():
    if Project.query.filter_by(user_id=current_user.id).count() >= 50:
        return error("Limit of 50 projects reached.")
    fields, err = _project_fields(request.get_json(silent=True) or {})
    if err:
        return error(err)
    p = Project(user_id=current_user.id, **fields)
    db.session.add(p)
    db.session.commit()
    return jsonify(project=p.to_dict()), 201


@bp.get("/projects/<int:project_id>")
@login_required
def get_project(project_id):
    return jsonify(project=own_project(project_id).to_dict())


@bp.patch("/projects/<int:project_id>")
@login_required
def update_project(project_id):
    p = own_project(project_id)
    fields, err = _project_fields(request.get_json(silent=True) or {}, partial=True)
    if err:
        return error(err)
    for k, v in fields.items():
        setattr(p, k, v)
    db.session.commit()
    return jsonify(project=p.to_dict())


@bp.delete("/projects/<int:project_id>")
@login_required
def delete_project(project_id):
    db.session.delete(own_project(project_id))
    db.session.commit()
    return jsonify(ok=True)


@bp.get("/projects/<int:project_id>/scans")
@login_required
def list_scans(project_id):
    return jsonify(scans=[s.to_dict() for s in own_project(project_id).scans])


@bp.get("/projects/<int:project_id>/scans/<int:scan_id>")
@login_required
def get_scan(project_id, scan_id):
    return jsonify(scan=own_scan(project_id, scan_id).to_dict(full=True))


@bp.delete("/projects/<int:project_id>/scans/<int:scan_id>")
@login_required
def delete_scan(project_id, scan_id):
    db.session.delete(own_scan(project_id, scan_id))
    db.session.commit()
    return jsonify(ok=True)
