"""Importers and the secret remover."""
import json
from pathlib import Path

import pytest

from app.inventory import InventoryError, clean_inventory
from app.parsers import detect, parse_any, parse_brief, parse_cisco, parse_csv
from app.sanitize import sanitize_obj, sanitize_text

ROOT = Path(__file__).resolve().parent.parent
DEMO = ROOT / "samples" / "demo"


def test_detect_formats():
    assert detect((DEMO / "hq-router.cfg").read_text()) == "cisco"
    assert detect((DEMO / "branch-brief.txt").read_text()) == "brief"
    assert detect((DEMO / "switches.csv").read_text()) == "csv"
    assert detect((DEMO / "agent.json").read_text()) == "json"
    assert detect((ROOT / "samples" / "router.cfg").read_text()) == "cisco"   # the original sample
    with pytest.raises(InventoryError):
        detect("hello world")


def test_cisco_running_config():
    dev = parse_cisco((ROOT / "samples" / "router.cfg").read_text())["devices"][0]
    names = [f["name"] for f in dev["interfaces"]]
    assert names == ["GigabitEthernet0/0", "GigabitEthernet0/1", "GigabitEthernet0/2"]
    g0 = dev["interfaces"][0]
    assert g0["ipv4"] == ["192.168.10.1/24"] and g0["ipv6"] == ["2001:db8:1000:10::1/64"]
    assert dev["interfaces"][1]["ipv6"] == []
    assert dev["ipv6_routing"] is True
    assert dev["icmpv6_blocked_acls"] == ["EDGE-IN"]
    # The original V6READY config checker ran and its findings are kept.
    assert any("IPv4-only" in f[2] for f in dev["config_findings"])


def test_cisco_details():
    cfg = """hostname EDGE
interface Gi0/0
 ip address 10.0.0.1 255.0.255.0
 ipv6 address 2001:db8::/64 eui-64
 shutdown
interface Gi0/1
 ip address dhcp
 ipv6 address autoconfig
 ipv6 enable
interface Gi0/2
 ip address 10.1.1.1 255.255.255.0
 ip address 10.1.2.1 255.255.255.0 secondary
ipv6 access-list OK-LIST
 permit icmp any any nd-ns
 deny icmp any any
"""
    d = parse_cisco(cfg)["devices"][0]
    assert d["name"] == "EDGE" and d["ipv6_routing"] is False
    g0, g1, g2 = d["interfaces"]
    assert g0["errors"] and "mask" in g0["errors"][0] and g0["status"] == "admin-down"
    assert g1.get("dhcp4") and g1.get("autoconfig6") and g1.get("ipv6_enabled")
    assert g2["ipv4"] == ["10.1.1.1/24", "10.1.2.1/24"]
    assert d["icmpv6_blocked_acls"] == []          # permit came first


def test_show_ip_interface_brief():
    inv = parse_brief((DEMO / "branch-brief.txt").read_text())
    d = inv["devices"][0]
    assert d["name"] == "BR-R2"
    g0, g1, g2 = d["interfaces"]
    assert g0["ipv4"] == ["10.99.0.2"] and g0["ipv6"] == ["fe80::2"]
    assert g1["ipv6"] == ["fe80::1", "2001:db8:1000:50::1"]
    assert g2["status"] == "admin-down"


def test_csv():
    inv = parse_csv((DEMO / "switches.csv").read_text())
    names = [d["name"] for d in inv["devices"]]
    assert names == ["CORE-SW1", "FILE-SRV", "WEB-SRV"]
    clean = clean_inventory(inv)
    assert clean["devices"][0]["kind"] == "switch"
    assert clean["devices"][0]["interfaces"][0]["ipv6"] == ["2001:db8:1000:10::2/64"]
    with pytest.raises(InventoryError):
        parse_csv("foo,bar\n1,2")


def test_agent_json():
    inv, _, _, fmt = parse_any((DEMO / "agent.json").read_text())
    assert fmt == "json"
    clean = clean_inventory(inv)
    host = clean["devices"][0]
    assert host["kind"] == "host" and host["gateway4"] == "192.168.10.1" and not host["gateway6"]
    # Neighbours get the host's prefix, so shared subnets can be inferred.
    nb = [d for d in clean["devices"] if d["observed"]]
    assert any("192.168.10.80/24" in d["interfaces"][0]["ipv4"] for d in nb)
    with pytest.raises(InventoryError):
        parse_any('{"agent": "v6ready-discover", "schema": 99}')


def test_prefix_inferred_from_other_device():
    a = parse_cisco("interface Gi0/0\n ip address 10.99.0.1 255.255.255.252\n")
    b = parse_brief((DEMO / "branch-brief.txt").read_text())
    inv = clean_inventory({"devices": a["devices"] + b["devices"]})
    g0 = inv["devices"][1]["interfaces"][0]
    assert g0["ipv4"] == ["10.99.0.2/30"] and g0["prefix_inferred"]
    link = next(s for s in inv["subnets"] if s["cidr"] == "10.99.0.0/30")
    assert len(link["members"]) == 2


def test_inventory_validation_limits():
    with pytest.raises(InventoryError):
        clean_inventory({"devices": []})
    with pytest.raises(InventoryError):
        clean_inventory({"devices": [{"name": "x"}] * 501})
    inv = clean_inventory({"devices": [{"name": "<script>alert(1)</script>", "kind": "evil",
                                        "interfaces": [{"name": "e0", "ipv4": ["10.0.0.1/24", "javascript:x"]}]}]})
    d = inv["devices"][0]
    assert "<" not in d["name"] and d["kind"] == "other"
    assert d["interfaces"][0]["ipv4"] == ["10.0.0.1/24"]


def test_binary_rejected():
    with pytest.raises(InventoryError, match="binary"):
        parse_any("\x00\x01\x02")


SECRET_CFG = """hostname R1
enable secret 5 $1$abcd$SECRETHASH
enable password plaintextpw
username admin privilege 15 secret 9 $9$SECRETHASH2
username bob password 7 0822455D0A16
snmp-server community PUBLICSTRING RO 10
snmp-server user monitor grp v3 auth sha AUTHPASS priv aes 128 PRIVPASS
snmp-server host 10.0.0.9 version 2c TRAPSTRING
tacacs-server key TACKEY
radius-server host 10.0.0.5 key RADKEY
key chain OSPF
 key 1
  key-string KEYCHAINSECRET
interface Gi0/0
 ip address 10.0.0.1 255.255.255.0
 ip ospf authentication-key OSPFKEY
 ip ospf message-digest-key 1 md5 OSPFMD5
 standby 1 authentication md5 key-string HSRPKEY
crypto isakmp key ISAKMPKEY address 0.0.0.0
crypto pki certificate chain TP-self-signed
 certificate self-signed 01
  3082022B 30820194 A0030201 02020101
  CERTDATA 0D06092A 864886F7 0D010105
  quit
ntp authentication-key 1 md5 NTPKEY 7
router bgp 65000
 neighbor 10.0.0.2 password BGPPASS
line vty 0 4
 password 7 VTYPASS
-----BEGIN RSA PRIVATE KEY-----
PRIVATEKEYDATA
-----END RSA PRIVATE KEY-----
"""
SECRETS = ["SECRETHASH", "plaintextpw", "0822455D0A16", "PUBLICSTRING", "AUTHPASS", "PRIVPASS", "TRAPSTRING",
           "TACKEY", "RADKEY", "KEYCHAINSECRET", "OSPFKEY", "OSPFMD5", "HSRPKEY", "ISAKMPKEY", "CERTDATA",
           "NTPKEY", "BGPPASS", "VTYPASS", "PRIVATEKEYDATA"]


def test_sanitizer_removes_every_secret():
    clean, n = sanitize_text(SECRET_CFG)
    left = [s for s in SECRETS if s in clean]
    assert left == [], left
    assert n >= 18
    # Useful configuration survives.
    assert "ip address 10.0.0.1 255.255.255.0" in clean and "hostname R1" in clean
    assert "snmp-server host 10.0.0.9" in clean


def test_sanitizer_json_drops_secret_keys():
    obj, n = sanitize_obj({"devices": [], "password": "x", "nested": {"Community": "pub", "ok": 1},
                           "configs": [{"text": "hostname a\nenable secret 5 HASHX\n"}]})
    s = json.dumps(obj)
    assert "password" not in s and "pub" not in s and "HASHX" not in s and n == 3


def test_agent_and_server_use_identical_rules():
    import importlib.util
    spec = importlib.util.spec_from_file_location("discover", ROOT / "agent" / "discover.py")
    agent = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(agent)
    from app import sanitize
    assert [r.pattern for r in agent._KEEP_CMD] == [r.pattern for r in sanitize._KEEP_CMD]
    assert agent.sanitize_text(SECRET_CFG) == sanitize.sanitize_text(SECRET_CFG)
