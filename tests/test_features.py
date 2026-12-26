"""Import API, planner, checklist, comparison, agent tokens/upload, pcap."""
import io
import json
from pathlib import Path

import pytest

from app.models import Scan, TrafficStat
from app.pcap import PcapError, analyse

ROOT = Path(__file__).resolve().parent.parent
DEMO = ROOT / "samples" / "demo"


@pytest.fixture
def user(api):
    api.register("alice")
    pid = api.post("/api/projects", {"name": "HQ"}).get_json()["project"]["id"]
    return api, pid


def test_import_paste_and_file(app, user):
    api, pid = user
    r = api.post(f"/api/projects/{pid}/import", {"text": (DEMO / "hq-router.cfg").read_text(), "format": "auto"})
    assert r.status_code == 201, r.get_json()
    s = r.get_json()["scan"]
    assert s["source"] == "cisco" and s["redactions"] >= 5 and s["score"] is not None
    full = api.get(f"/api/projects/{pid}/scans/{s['id']}").get_json()["scan"]
    for secret in ("FAKEFAKE", "DemoCommunity", "0822455D0A16", "demoFAKEhash"):
        assert secret not in full["raw_text"] and secret not in json.dumps(full)
    data = {"format": "auto", "file": (io.BytesIO((DEMO / "switches.csv").read_bytes()), "switches.csv")}
    r = api.c.post(f"/api/projects/{pid}/import", data=data, headers=api._hdr(), content_type="multipart/form-data")
    assert r.status_code == 201 and r.get_json()["scan"]["source"] == "csv"


def test_import_errors(user):
    api, pid = user
    assert api.post(f"/api/projects/{pid}/import", {"text": "   "}).status_code == 400
    assert api.post(f"/api/projects/{pid}/import", {"text": "nonsense"}).status_code == 422
    assert api.post(f"/api/projects/{pid}/import", {"text": "x" * (1024 * 1024 + 1)}).status_code == 413
    assert api.post(f"/api/projects/{pid}/import", {"text": "a", "format": "evil"}).status_code == 400


def test_upload_size_limit(app, user):
    api, pid = user
    big = io.BytesIO(b"a" * (7 * 1024 * 1024))
    r = api.c.post(f"/api/projects/{pid}/import", data={"file": (big, "big.cfg")}, headers=api._hdr(),
                   content_type="multipart/form-data")
    assert r.status_code == 413


def test_manual_entry(user):
    api, pid = user
    inv = {"devices": [{"name": "R1", "kind": "router", "ipv6_routing": True, "interfaces": [
        {"name": "Gi0/0", "ipv4": "192.168.1.1/24", "ipv6": "2001:470:1::1/64"}]}]}
    r = api.post(f"/api/projects/{pid}/import", {"format": "manual", "inventory": inv})
    assert r.status_code == 201 and r.get_json()["scan"]["score"] == 100
    assert api.post(f"/api/projects/{pid}/import", {"format": "manual", "inventory": {"x": 1}}).status_code == 422


def test_demo_compare_and_fixes(user):
    api, _ = user
    p = api.post("/api/demo").get_json()["project"]
    scans = api.get(f"/api/projects/{p['id']}/scans").get_json()["scans"]
    after, before = scans
    assert after["score"] > before["score"]
    cmp = api.get(f"/api/projects/{p['id']}/compare?a={before['id']}&b={after['id']}").get_json()
    assert cmp["score_delta"] == after["score"] - before["score"]
    assert any("V6_PREFIX_LEN" in c["fixed"] for c in cmp["changes"])
    r = api.get(f"/api/projects/{p['id']}/scans/{before['id']}/fixes.txt")
    assert r.status_code == 200 and "attachment" in r.headers["Content-Disposition"]
    assert b"ipv6 unicast-routing" in r.data


def test_planner_stable_and_growth(user):
    api, pid = user
    cfg = ("interface Gi0/0\n ip address 10.0.1.1 255.255.255.0\n"
           "interface Gi0/1\n ip address 10.0.2.1 255.255.255.0\n")
    api.post(f"/api/projects/{pid}/import", {"text": cfg})
    assert api.post(f"/api/projects/{pid}/plan", {"site_prefix": "10.0.0.0/8"}).status_code == 400
    r = api.post(f"/api/projects/{pid}/plan", {"site_prefix": "2001:db8:abcd::/48", "stride": 16}).get_json()
    first = {a["ipv4"]: a["ipv6"] for a in r["assignments"]}
    assert first == {"10.0.1.0/24": "2001:db8:abcd:10::/64", "10.0.2.0/24": "2001:db8:abcd:20::/64"}
    # New scan with an extra subnet, one missing: old IDs stay, new one goes after.
    cfg2 = ("interface Gi0/1\n ip address 10.0.2.1 255.255.255.0\n"
            "interface Gi0/2\n ip address 10.0.3.1 255.255.255.0\n")
    api.post(f"/api/projects/{pid}/import", {"text": cfg2})
    r = api.post(f"/api/projects/{pid}/plan", {}).get_json()
    m = {a["ipv4"]: a for a in r["assignments"]}
    assert m["10.0.2.0/24"]["ipv6"] == first["10.0.2.0/24"]
    assert m["10.0.1.0/24"]["ipv6"] == first["10.0.1.0/24"] and not m["10.0.1.0/24"]["in_latest_scan"]
    assert m["10.0.3.0/24"]["ipv6"] == "2001:db8:abcd:30::/64"
    # Renumbering keeps subnet IDs.
    r = api.post(f"/api/projects/{pid}/plan", {"site_prefix": "2001:470:9::/48"}).get_json()
    assert {a["ipv4"]: a["ipv6"] for a in r["assignments"]}["10.0.2.0/24"] == "2001:470:9:20::/64"
    csv = api.get(f"/api/projects/{pid}/plan.csv")
    assert csv.status_code == 200 and csv.data.startswith(b"name,ipv4_subnet")
    # Too small a prefix for the existing IDs is refused, not silently renumbered.
    assert api.post(f"/api/projects/{pid}/plan", {"site_prefix": "2001:470:9::/60"}).status_code == 400


def test_planner_adopts_existing_v6(user):
    api, pid = user
    cfg = ("interface Gi0/0\n ip address 10.0.1.1 255.255.255.0\n ipv6 address 2001:db8:abcd:77::1/64\n"
           "interface Gi0/1\n ip address 10.0.2.1 255.255.255.0\n")
    api.post(f"/api/projects/{pid}/import", {"text": cfg})
    r = api.post(f"/api/projects/{pid}/plan", {"site_prefix": "2001:db8:abcd::/48", "stride": 1}).get_json()
    m = {a["ipv4"]: a["ipv6"] for a in r["assignments"]}
    assert m["10.0.1.0/24"] == "2001:db8:abcd:77::/64" and m["10.0.2.0/24"] == "2001:db8:abcd:1::/64"


def test_csv_formula_injection_neutralised():
    from app.planner import to_csv
    out = to_csv([{"name": "=HYPERLINK(1)", "ipv4": "10.0.0.0/24", "subnet_id": "0010", "ipv6": "",
                   "router": "", "growth": 15, "in_latest_scan": True}])
    assert "\n'=HYPERLINK" in out


def test_checklist(user):
    api, pid = user
    steps = api.get(f"/api/projects/{pid}/checklist").get_json()["steps"]
    assert len(steps) == 11 and steps[0]["title"] == "Inventory"
    steps[0].update(done=True, note="x" * 500)
    steps[1].update(done="yes")
    saved = api.put(f"/api/projects/{pid}/checklist", {"steps": steps}).get_json()["steps"]
    assert saved[0]["done"] is True and len(saved[0]["note"]) == 300 and saved[1]["done"] is False


def test_agent_token_flow(app, user):
    api, pid = user
    r = api.post(f"/api/projects/{pid}/tokens", {"label": "laptop"}).get_json()
    token, tid = r["token"], r["info"]["id"]
    assert token not in json.dumps(api.get(f"/api/projects/{pid}/tokens").get_json())   # shown only once
    body = (DEMO / "agent.json").read_bytes()
    anon = app.test_client()       # no cookie, no CSRF: the token is the only credential
    assert anon.post("/api/agent/upload", data=body).status_code == 401
    assert anon.post("/api/agent/upload", data=body, headers={"Authorization": "Bearer v6r_wrong"}).status_code == 401
    r = anon.post("/api/agent/upload", data=body, headers={"Authorization": f"Bearer {token}"},
                  content_type="application/json")
    assert r.status_code == 201, r.get_json()
    assert api.get(f"/api/projects/{pid}/scans").get_json()["scans"][0]["source"] == "agent"
    api.delete(f"/api/projects/{pid}/tokens/{tid}")
    assert anon.post("/api/agent/upload", data=body, headers={"Authorization": f"Bearer {token}"}).status_code == 401
    with app.app_context():
        from app.models import AgentToken
        assert AgentToken.query.one().token_hash != token          # only a hash is stored


def test_agent_upload_rate_limit(app, user):
    api, pid = user
    token = api.post(f"/api/projects/{pid}/tokens", {}).get_json()["token"]
    anon = app.test_client()
    h = {"Authorization": f"Bearer {token}"}
    codes = [anon.post("/api/agent/upload", data=b"{}", headers=h).status_code for _ in range(21)]
    assert codes[:20] == [422] * 20 and codes[20] == 429


def test_agent_script_collects_and_never_includes_secrets(monkeypatch):
    import importlib.util
    spec = importlib.util.spec_from_file_location("discover", ROOT / "agent" / "discover.py")
    agent = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(agent)
    with pytest.raises(SystemExit):
        agent.check_server("http://example.com")
    assert agent.check_server("https://x.pythonanywhere.com/").endswith("/api/agent/upload")
    with pytest.raises(SystemExit):
        agent.check_no_secrets({"configs": [{"password": "x"}]})
    monkeypatch.setattr(agent, "collect", lambda: ([{"name": "eth0", "mac": "", "up": True,
                                                     "ipv4": ["192.168.1.5/24"], "ipv6": []}],
                                                   {"ipv4": "192.168.1.1", "ipv6": ""}, []))
    args = agent.argparse.Namespace(sweep=False, ssh=None)
    p = agent.build_payload(args)
    from app.parsers import parse_any
    inv, _, _, _ = parse_any(json.dumps(p))
    assert inv["devices"][0]["interfaces"][0]["ipv4"] == ["192.168.1.5/24"]
    # Cancelling at the prompt sends nothing.
    monkeypatch.setattr("builtins.input", lambda *_: "no")
    monkeypatch.setattr(agent, "upload", lambda *a: pytest.fail("must not upload"))
    assert agent.main(["--server", "https://x.example"]) == 1


def test_agent_linux_collector_runs():
    import importlib.util
    import shutil
    if not shutil.which("ip"):
        pytest.skip("no ip command")
    spec = importlib.util.spec_from_file_location("discover", ROOT / "agent" / "discover.py")
    agent = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(agent)
    ifaces, gw, neigh = agent.collect_linux()
    assert isinstance(ifaces, list) and set(gw) == {"ipv4", "ipv6"}


# ------------------------------------------------------------------ pcap
def test_pcap_sample_statistics():
    s = analyse((DEMO / "sample.pcap").read_bytes(), ["00:1b:54:aa:00:01"])
    assert s["packets"] == 43
    assert s["counts"]["ipv4"]["packets"] == 30 and s["counts"]["ipv6"]["packets"] == 12
    assert s["counts"]["other"]["packets"] == 1                       # ARP
    assert s["share"]["ipv6_packets_pct"] == round(100 * 12 / 42, 1)
    ras = {r["mac"]: r for r in s["router_advertisements"]}
    assert ras["00:1b:54:aa:00:01"]["approved"] is True
    assert ras["de:ad:be:ef:00:66"]["approved"] is False and ras["de:ad:be:ef:00:66"]["prefixes"] == ["fd66::/64"]
    assert s["unapproved_ra_sources"] == 1
    # Approved by link-local address works too; empty list flags everything.
    assert analyse((DEMO / "sample.pcap").read_bytes(), ["fe80::1"])["unapproved_ra_sources"] == 1
    assert analyse((DEMO / "sample.pcap").read_bytes(), [])["unapproved_ra_sources"] == 2


def test_pcapng_and_bad_files():
    import struct
    raw = (DEMO / "sample.pcap").read_bytes()
    # Convert the first packets to pcapng to test that reader.
    shb = struct.pack("<IIIHHq", 0x0A0D0D0A, 28, 0x1A2B3C4D, 1, 0, -1) + struct.pack("<I", 28)
    idb = struct.pack("<IIHHI", 1, 20, 1, 0, 65535) + struct.pack("<I", 20)
    blocks, off = [], 24
    while off < len(raw):
        _, _, incl, orig = struct.unpack("<IIII", raw[off:off + 16])
        pkt = raw[off + 16:off + 16 + incl]
        pad = pkt + b"\0" * (-len(pkt) % 4)
        blen = 32 + len(pad)
        blocks.append(struct.pack("<IIIIIII", 6, blen, 0, 0, 0, incl, orig) + pad + struct.pack("<I", blen))
        off += 16 + incl
    s = analyse(shb + idb + b"".join(blocks), [])
    assert s["format"] == "pcapng" and s["packets"] == 43
    for bad in (b"", b"not a capture at all", raw[:24]):
        with pytest.raises(PcapError):
            analyse(bad)
    t = analyse(raw[:24 + 2 * (16 + 454) + 100], [])      # cut in the middle of the third packet
    assert t["truncated"] and t["packets"] == 2


def test_pcap_upload_keeps_only_stats(app, user, tmp_path, monkeypatch):
    import tempfile
    spool = tmp_path / "spool"
    spool.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(spool))
    api, pid = user
    api.patch(f"/api/projects/{pid}", {"approved_routers": ["00:1B:54:AA:00:01"]})
    raw = (DEMO / "sample.pcap").read_bytes()
    big = raw + raw[24:] * 50          # ~1 MB, so Werkzeug spools it to a temporary file
    assert len(big) > 600_000
    data = {"file": (io.BytesIO(big), "sample.pcap")}
    r = api.c.post(f"/api/projects/{pid}/pcap", data=data, headers=api._hdr(), content_type="multipart/form-data")
    assert r.status_code == 201, r.get_json()
    st = r.get_json()["result"]["stats"]
    assert st["packets"] == 43 * 51 and st["unapproved_ra_sources"] == 1
    # No temporary copy left behind. On network filesystems (PythonAnywhere's /tmp is NFS) a file that
    # is deleted while still open shows up as ".nfsXXXX" until the last handle closes: it is already deleted.
    assert [p for p in spool.iterdir() if not p.name.startswith(".nfs")] == []
    with app.app_context():
        row = TrafficStat.query.one()
        assert set(row.to_dict()) == {"id", "filename", "created_at", "stats"}
        assert "payload" not in json.dumps(row.stats)
    big = {"file": (io.BytesIO(b"\xd4\xc3\xb2\xa1" + b"\0" * (5 * 1024 * 1024 + 10)), "big.pcap")}
    assert api.c.post(f"/api/projects/{pid}/pcap", data=big, headers=api._hdr(),
                      content_type="multipart/form-data").status_code == 413
    wrong = {"file": (io.BytesIO(b"x"), "notes.txt")}
    assert api.c.post(f"/api/projects/{pid}/pcap", data=wrong, headers=api._hdr(),
                      content_type="multipart/form-data").status_code == 400
    assert api.patch(f"/api/projects/{pid}", {"approved_routers": ["not-a-mac"]}).status_code == 400


# ------------------------------------------------------------------ access control on every project route
PROJECT_ROUTES = [
    ("get", "/scans"), ("post", "/import"), ("get", "/plan"), ("post", "/plan"), ("get", "/plan.csv"),
    ("get", "/checklist"), ("put", "/checklist"), ("get", "/tokens"), ("post", "/tokens"),
    ("get", "/pcap"), ("post", "/pcap"), ("get", "/compare?a=1&b=1"), ("get", "/scans/1/fixes"),
    ("get", "/scans/1/fixes.txt"), ("delete", "/tokens/1"), ("delete", "/plan/1"), ("delete", "/pcap/1"),
]


def test_every_project_route_is_private(app, make_api):
    alice, eve = make_api(), make_api()
    alice.register("alice")
    eve.register("eve")
    pid = alice.post("/api/demo").get_json()["project"]["id"]
    alice.post(f"/api/projects/{pid}/tokens", {})
    for method, path in PROJECT_ROUTES:
        fn = getattr(eve, method)
        r = fn(f"/api/projects/{pid}{path}")
        assert r.status_code == 404, (method, path, r.status_code)
    anon = make_api()
    for method, path in PROJECT_ROUTES:
        fn = getattr(anon, method)
        assert fn(f"/api/projects/{pid}{path}").status_code == 401, (method, path)
    with app.app_context():
        assert Scan.query.count() == 2                           # nothing was changed
    assert len(alice.get(f"/api/projects/{pid}/tokens").get_json()["tokens"]) == 1
