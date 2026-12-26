"""The normalised inventory every importer produces, and its validation.

    {"devices": [
        {"name": "R1", "kind": "router|switch|host|firewall|server|neighbor|other",
         "source": "cisco|brief|csv|agent|manual",
         "ipv6_routing": true|false|null,        # null = unknown
         "icmpv6_blocked_acls": ["EDGE-IN"],
         "gateway4": "...", "gateway6": "...",   # hosts from the agent
         "observed": false,                      # true = only seen in a neighbour table
         "config_findings": [["wn", 12, "..."]], # original V6READY config check
         "interfaces": [
            {"name": "Gi0/0", "ipv4": ["192.168.10.1/24"], "ipv6": ["2001:db8::1/64"],
             "status": "up|down|admin-down|null", "description": "", "ipv6_enabled": false,
             "mac": "aa:bb:cc:dd:ee:ff", "acl_in": "EDGE-IN"}]}],
     "subnets": [...]   # derived, see derive_subnets()
    }
"""
import ipaddress
import re

from .netrules import check_plan, parse_addr

KINDS = {"router", "switch", "host", "firewall", "server", "neighbor", "other"}
SOURCES = {"cisco", "brief", "csv", "agent", "manual", "json", "demo"}
STATUSES = {"up", "down", "admin-down"}
MAX_DEVICES, MAX_IFACES, MAX_ADDRS = 500, 200, 16
NAME_RE = re.compile(r"[^\w./:@()+\- ]")
ADDR_RE = re.compile(r"^[0-9A-Fa-f:./]{2,49}$")
MAC_RE = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")


class InventoryError(ValueError):
    pass


def clean_name(v, default="", n=64):
    s = NAME_RE.sub("", str(v or "")).strip()[:n]
    return s or default


def clean_mac(v):
    s = str(v or "").lower().replace("-", ":").strip()
    if re.fullmatch(r"[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}", s):  # Cisco aaaa.bbbb.cccc
        h = s.replace(".", "")
        s = ":".join(h[i:i + 2] for i in range(0, 12, 2))
    return s if MAC_RE.match(s) else ""


def _addrs(values):
    if isinstance(values, str):
        values = re.split(r"[\s;,|]+", values)
    out = []
    for a in values or []:
        a = str(a).strip()
        if a and ADDR_RE.match(a) and a not in out:
            out.append(a)
    return out[:MAX_ADDRS]


def _bool(v):
    return v if isinstance(v, bool) else None


def clean_inventory(inv):
    """Validate and normalise. Unknown keys are dropped, strings are limited."""
    if not isinstance(inv, dict) or not isinstance(inv.get("devices"), list):
        raise InventoryError("Expected an object with a 'devices' list.")
    if len(inv["devices"]) > MAX_DEVICES:
        raise InventoryError(f"At most {MAX_DEVICES} devices per scan.")
    devices, seen = [], {}
    for i, d in enumerate(inv["devices"]):
        if not isinstance(d, dict):
            raise InventoryError(f"Device {i + 1} is not an object.")
        name = clean_name(d.get("name"), f"device-{i + 1}")
        ifaces_in = d.get("interfaces") or []
        if not isinstance(ifaces_in, list) or len(ifaces_in) > MAX_IFACES:
            raise InventoryError(f"{name}: interfaces must be a list of at most {MAX_IFACES}.")
        ifaces, inames = [], set()
        for j, f in enumerate(ifaces_in):
            if not isinstance(f, dict):
                continue
            iname = clean_name(f.get("name"), f"if{j}", 48)
            if iname in inames:
                continue
            inames.add(iname)
            st = f.get("status")
            ifaces.append({
                "name": iname,
                "ipv4": [a for a in _addrs(f.get("ipv4")) if ":" not in a],
                "ipv6": [a for a in _addrs(f.get("ipv6")) if ":" in a],
                "status": st if st in STATUSES else None,
                "description": clean_name(f.get("description"), "", 120),
                "ipv6_enabled": bool(f.get("ipv6_enabled")),
                "dhcp4": bool(f.get("dhcp4")),
                "autoconfig6": bool(f.get("autoconfig6")),
                "ra_suppressed": bool(f.get("ra_suppressed")),
                "mac": clean_mac(f.get("mac")),
                "acl_in": clean_name(f.get("acl_in"), "", 64),
                "errors": [clean_name(e, "", 160) for e in (f.get("errors") or [])][:10],
                "prefix_inferred": bool(f.get("prefix_inferred")),
            })
        kind = d.get("kind") if d.get("kind") in KINDS else "other"
        dev = {
            "name": name, "kind": kind,
            "source": d.get("source") if d.get("source") in SOURCES else "manual",
            "ipv6_routing": _bool(d.get("ipv6_routing")),
            "icmpv6_blocked_acls": [clean_name(a, "", 64) for a in (d.get("icmpv6_blocked_acls") or [])][:20],
            "gateway4": "".join(_addrs([d.get("gateway4") or ""])[:1]),
            "gateway6": "".join(_addrs([d.get("gateway6") or ""])[:1]),
            "observed": bool(d.get("observed")),
            "config_findings": [[str(x[0])[:2], int(x[1]) if str(x[1]).isdigit() else 0, clean_name(x[2], "", 200)]
                                for x in (d.get("config_findings") or [])
                                if isinstance(x, (list, tuple)) and len(x) == 3][:100],
            "interfaces": ifaces,
        }
        if name in seen:                      # same device twice: merge interfaces
            prev = seen[name]
            have = {f["name"] for f in prev["interfaces"]}
            prev["interfaces"] += [f for f in ifaces if f["name"] not in have]
            continue
        seen[name] = dev
        devices.append(dev)
    if not devices:
        raise InventoryError("No devices found in the input.")
    _infer_prefixes(devices)
    devices = _drop_known_neighbours(devices)
    out = {"devices": devices}
    out["subnets"] = derive_subnets(out)
    return out


def _known_networks(devices):
    nets = set()
    for d in devices:
        for f in d["interfaces"]:
            for a in f["ipv4"] + f["ipv6"]:
                if "/" in a:
                    try:
                        n = ipaddress.ip_interface(a).network
                        if n.prefixlen < n.max_prefixlen:
                            nets.add(n)
                    except ValueError:
                        pass
    return nets


def _infer_prefixes(devices):
    """'show ip interface brief' has no masks. If another device puts the
    address inside a known subnet, use that prefix and mark it as inferred."""
    nets = _known_networks(devices)
    for d in devices:
        for f in d["interfaces"]:
            for fam in ("ipv4", "ipv6"):
                new = []
                for a in f[fam]:
                    if "/" not in a:
                        try:
                            ip = ipaddress.ip_address(a)
                            best = max((n for n in nets if n.version == ip.version and ip in n),
                                       key=lambda n: n.prefixlen, default=None)
                            if best is not None and not ip.is_link_local:
                                a = f"{a}/{best.prefixlen}"
                                f["prefix_inferred"] = True
                        except ValueError:
                            pass
                    new.append(a)
                f[fam] = new


def _drop_known_neighbours(devices):
    """An agent neighbour whose addresses all belong to an imported device is
    that device: drop the duplicate."""
    known = set()
    for d in devices:
        if not d["observed"]:
            for f in d["interfaces"]:
                known |= {a.split("/")[0].lower() for a in f["ipv4"] + f["ipv6"]}
                if f["mac"]:
                    known.add(f["mac"])
    out = []
    for d in devices:
        if d["observed"]:
            mine = {a.split("/")[0].lower() for f in d["interfaces"] for a in f["ipv4"] + f["ipv6"]}
            macs = {f["mac"] for f in d["interfaces"] if f["mac"]}
            if (mine and mine <= known) or (macs and macs <= known):
                continue
        out.append(d)
    return out


def merge(*invs):
    devices = []
    for inv in invs:
        devices += inv.get("devices", [])
    return {"devices": devices}


def derive_subnets(inv):
    """Every network that has at least one interface address in it.
    Host routes (/32, /128) and link-local addresses are left out."""
    nets = {}
    for d in inv["devices"]:
        for f in d["interfaces"]:
            for a in f["ipv4"] + f["ipv6"]:
                try:
                    ip, net, _ = parse_addr(a)
                except ValueError:
                    continue
                if net is None or net.prefixlen == net.max_prefixlen or ip.is_link_local:
                    continue
                key = str(net)
                s = nets.setdefault(key, {"cidr": key, "family": net.version, "members": []})
                m = {"device": d["name"], "interface": f["name"]}
                if m not in s["members"]:
                    s["members"].append(m)
    out = sorted(nets.values(), key=lambda s: (s["family"], ipaddress.ip_network(s["cidr"])))
    # Reuse the original plan checker to flag overlapping (not identical) networks.
    rows = check_plan([s["cidr"] for s in out])
    for s, r in zip(out, rows):
        s["overlaps"] = [out[int(n.split()[-1]) - 1]["cidr"] for n in r["notes"] if n.startswith("Overlaps row")]
    return out
