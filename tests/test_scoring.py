"""Readiness score: formula, reasons, fixes and planner."""
from app.fixes import build_fixes
from app.inventory import clean_inventory
from app.parsers import parse_cisco
from app.scoring import INTERFACE_RULES, rules_table, score_interface, score_inventory


def iface(**kw):
    base = {"name": "Gi0/0", "ipv4": [], "ipv6": [], "status": "up", "errors": []}
    base.update(kw)
    return base


def test_interface_rules():
    assert score_interface(iface(ipv4=["10.0.0.1/24"], ipv6=["2001:470:1::1/64"]))[0] == 100
    s, r, st = score_interface(iface(ipv4=["10.0.0.1/24"]))
    assert (s, [x["code"] for x in r], st) == (50, ["NO_IPV6"], "v4only")
    s, r, _ = score_interface(iface(ipv4=["10.0.0.1/24"], ipv6=["2001:db8::1/80"]))
    assert s == 100 - 15 - 5 and {x["code"] for x in r} == {"V6_PREFIX_LEN", "V6_DOC_PREFIX"}
    assert score_interface(iface(ipv4=["10.0.0.1/24"], ipv6=["fe80::1/64"]))[0] == 60     # link-local only
    assert score_interface(iface(ipv4=["10.0.0.1/24"], ipv6=["2001:470::1/127"]))[0] == 100  # p2p ok
    assert score_interface(iface(ipv4=["10.0.0.1/24"], ipv6=["ff02::1/64"]))[1][0]["code"] == "V6_NOT_LAN"
    assert score_interface(iface(ipv6=["2001:470::zz/64"]))[1][0]["code"] == "V6_INVALID"
    assert score_interface(iface(name="Loopback0", ipv4=["10.255.0.1/32"]))[0] == 100   # same rule as original
    assert score_interface(iface(status="admin-down", ipv4=["10.0.0.1/24"]))[0] is None
    assert score_interface(iface())[0] is None


def test_every_lost_point_has_a_reason():
    cfg = open("samples/router.cfg").read()
    res = score_inventory(clean_inventory(parse_cisco(cfg)))
    for d in res["devices"]:
        for f in d["interfaces"]:
            if f["score"] is not None:
                assert 100 - f["score"] == sum(r["points"] for r in f["reasons"])
        mean = round(sum(f["score"] for f in d["interfaces"] if f["score"] is not None) / d["weight"])
        assert mean - d["score"] == sum(r["points"] for r in d["reasons"])
    assert round(sum(c["points"] for c in res["contributions"])) == 100 - res["score"]


def test_device_and_project_formula():
    inv = clean_inventory({"devices": [
        {"name": "R1", "kind": "router", "ipv6_routing": False, "interfaces": [
            {"name": "a", "ipv4": ["10.0.0.1/24"], "ipv6": ["2001:470::1/64"]},     # 100
            {"name": "b", "ipv4": ["10.0.1.1/24"]}]},                               # 50
        {"name": "H1", "kind": "host", "gateway4": "10.0.0.1", "interfaces": [
            {"name": "e0", "ipv4": ["10.0.0.9/24"], "ipv6": ["2001:470::9/64"]}]},
    ]})
    res = score_inventory(inv)
    r1, h1 = res["devices"]
    assert r1["score"] == 75 - 30           # mean 75, minus missing unicast-routing
    assert h1["score"] == 100 - 20          # no IPv6 default gateway
    assert res["score"] == round((45 * 2 + 80 * 1) / 3)
    assert r1["status"] == "partial" and h1["status"] == "dual"


def test_overlap_project_deduction():
    inv = clean_inventory({"devices": [{"name": "R", "kind": "router", "interfaces": [
        {"name": "a", "ipv4": ["10.0.0.1/22"], "ipv6": ["2001:470::1/64"]},
        {"name": "b", "ipv4": ["10.0.1.1/24"], "ipv6": ["2001:470:0:1::1/64"]}]}]})
    res = score_inventory(inv)
    assert [r["code"] for r in res["project_reasons"]] == ["SUBNET_OVERLAP"]
    assert res["score"] == 90


def test_observed_neighbours_not_scored():
    inv = clean_inventory({"devices": [
        {"name": "n", "kind": "neighbor", "observed": True, "interfaces": [{"name": "o", "ipv4": ["10.0.0.5/24"]}]},
        {"name": "R", "kind": "router", "interfaces": [{"name": "a", "ipv4": ["10.0.0.1/24"], "ipv6": ["2001:470::1/64"]}]}]})
    assert score_inventory(inv)["score"] == 100


def test_rules_table_documented():
    codes = {r["code"] for r in rules_table()}
    assert set(INTERFACE_RULES) <= codes and "NO_UNICAST_ROUTING" in codes
    doc = open("docs/SCORING.md").read()
    for r in rules_table():
        assert r["code"] in doc, r["code"]


def test_fixes_are_ios_and_use_plan():
    import ipaddress
    inv = clean_inventory(parse_cisco(open("samples/router.cfg").read()))
    res = score_inventory(inv)
    plan = {"10.20.0.0/22": ipaddress.IPv6Network("2001:db8:1000:20::/64")}
    fx = build_fixes(inv, res, plan)
    text = fx["text"]
    assert "Nothing here is applied automatically" in text
    assert "interface GigabitEthernet0/1\n ipv6 address 2001:db8:1000:20::1/64" in text
    assert "no ipv6 address 2001:db8:1000:30::1/80" in text
    assert "sequence 1 permit icmp any any nd-ns" in text
    host = clean_inventory({"devices": [{"name": "PC", "kind": "host", "interfaces": [
        {"name": "eth0", "ipv4": ["10.20.0.10/22"]}]}]})
    t2 = build_fixes(host, score_inventory(host), plan)["text"]
    assert "interface eth0" not in t2 and "2001:db8:1000:20::a/64" in t2
