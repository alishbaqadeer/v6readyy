"""Access control: a user can only see and change their own projects."""
from app.extensions import db
from app.models import Scan


def _project(api, name="HQ"):
    return api.post("/api/projects", {"name": name}).get_json()["project"]["id"]


def test_login_required(api):
    for method, url in [("get", "/api/projects"), ("post", "/api/projects"),
                        ("get", "/api/projects/1"), ("delete", "/api/projects/1"),
                        ("get", "/api/projects/1/scans")]:
        assert getattr(api, method)(url).status_code == 401, url


def test_crud_own_project(api):
    api.register("alice")
    pid = _project(api)
    assert api.get(f"/api/projects/{pid}").get_json()["project"]["name"] == "HQ"
    assert api.patch(f"/api/projects/{pid}", {"name": "Head office"}).status_code == 200
    assert [p["name"] for p in api.get("/api/projects").get_json()["projects"]] == ["Head office"]
    assert api.post("/api/projects", {"name": ""}).status_code == 400
    assert api.post("/api/projects", {"name": "x" * 81}).status_code == 400
    assert api.delete(f"/api/projects/{pid}").status_code == 200
    assert api.get(f"/api/projects/{pid}").status_code == 404


def _add_scan(app, pid):
    with app.app_context():
        s = Scan(project_id=pid, source="manual", inventory={"devices": []})
        db.session.add(s)
        db.session.commit()
        return s.id


def test_other_users_project_is_invisible(app, make_api):
    alice, mallory = make_api(), make_api()
    alice.register("alice")
    mallory.register("mallory")
    pid = _project(alice, "Alice net")
    sid = _add_scan(app, pid)

    assert mallory.get("/api/projects").get_json()["projects"] == []
    assert mallory.get(f"/api/projects/{pid}").status_code == 404
    assert mallory.patch(f"/api/projects/{pid}", {"name": "pwned"}).status_code == 404
    assert mallory.delete(f"/api/projects/{pid}").status_code == 404
    assert mallory.get(f"/api/projects/{pid}/scans").status_code == 404
    assert mallory.get(f"/api/projects/{pid}/scans/{sid}").status_code == 404
    assert mallory.delete(f"/api/projects/{pid}/scans/{sid}").status_code == 404
    # Mallory's own project cannot be used to reach Alice's scan either.
    mpid = _project(mallory, "Mine")
    assert mallory.get(f"/api/projects/{mpid}/scans/{sid}").status_code == 404
    # Alice still has everything.
    assert alice.get(f"/api/projects/{pid}").get_json()["project"]["name"] == "Alice net"
    assert len(alice.get(f"/api/projects/{pid}/scans").get_json()["scans"]) == 1


def test_deleting_project_deletes_scans(app, api):
    api.register("alice")
    pid = _project(api)
    _add_scan(app, pid)
    api.delete(f"/api/projects/{pid}")
    with app.app_context():
        assert Scan.query.count() == 0


def test_unknown_api_path_is_json_404(api):
    r = api.get("/api/does-not-exist")
    assert r.status_code == 404 and r.get_json()["error"]
