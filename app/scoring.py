"""Readiness score, 0-100. The full formula is in docs/SCORING.md.

Interface: starts at 100, every problem below takes off a fixed number of points.
Device:    average of its interface scores, minus device-level problems.
Project:   average of device scores weighted by their number of scored
           interfaces, minus project-level problems.
Scores never go below 0. Every lost point comes with a reason.
"""
import ipaddress

from .netrules import addr_type, parse_addr

# code: (points lost, explanation)
INTERFACE_RULES = {
    "NO_IPV6": (50, "Has IPv4 but no global IPv6 address (IPv4-only)."),
    "LINK_LOCAL_ONLY": (40, "IPv6 is enabled but only a link-local address exists; add a global /64."),
    "V6_INVALID": (25, "An IPv6 address is not valid."),
    "V6_PREFIX_LEN": (15, "IPv6 prefix is not /64 (SLAAC and most hosts need /64; /127 is fine on point-to-point links)."),
    "V6_NOT_LAN": (10, "IPv6 address type cannot be used on an interface (multicast, loopback or unspecified)."),
    "V6_DOC_PREFIX": (5, "Uses the documentation prefix 2001:db8::/32, which is not routable on the internet."),
    "V4_INVALID": (10, "An IPv4 address or mask is not valid."),
}
DEVICE_RULES = {
    "NO_UNICAST_ROUTING": (30, "Router has IPv6 addresses but 'ipv6 unicast-routing' is missing, so it will not route IPv6."),
    "ICMPV6_BLOCKED": (15, "An IPv6 ACL denies all ICMPv6 with no earlier permit; this breaks Neighbor Discovery and Path MTU Discovery."),
    "NO_V6_GATEWAY": (20, "Host has an IPv4 default gateway but no IPv6 default route (no router advertisements received)."),
}
PROJECT_RULES = {
    "SUBNET_OVERLAP": (10, "Two different subnets overlap (counted once per pair, at most 30 points)."),
}
FORMULA = ("interface = max(0, 100 - sum of interface deductions); "
           "device = max(0, mean(interface scores) - device deductions); "
           "project = max(0, sum(device score x scored interfaces) / sum(scored interfaces) - project deductions). "
           "Shut-down interfaces, interfaces without addresses and devices only seen in a neighbour table are not scored.")


def _reason(code, rules, **ctx):
    pts, msg = rules[code]
    return {"code": code, "points": pts, "message": msg, **ctx}


def _is_loopback(name):
    return name.lower().startswith(("loop", "lo"))


def score_interface(f):
    """Return (score or None, reasons, status). status: dual, v4only, v6only, none."""
    if f.get("status") == "admin-down":
        return None, [], "down"
    reasons, v4ok, v6global, v6ll = [], False, False, False
    for a in f["ipv4"]:
        try:
            parse_addr(a)
            v4ok = True
        except ValueError:
            reasons.append(_reason("V4_INVALID", INTERFACE_RULES, detail=a))
    for e in f.get("errors", []):
        reasons.append(_reason("V6_INVALID" if "IPv6" in e else "V4_INVALID", INTERFACE_RULES, detail=e))
    for a in f["ipv6"]:
        try:
            ip, net, _ = parse_addr(a)
            if ip.version != 6:
                raise ValueError
        except ValueError:
            reasons.append(_reason("V6_INVALID", INTERFACE_RULES, detail=a))
            continue
        t = addr_type(ip)
        if t == "link-local":
            v6ll = True
            continue
        if t in ("multicast", "loopback", "unspecified"):
            reasons.append(_reason("V6_NOT_LAN", INTERFACE_RULES, detail=a))
            continue
        v6global = True
        if net is not None and net.prefixlen not in (64, 127, 128):
            reasons.append(_reason("V6_PREFIX_LEN", INTERFACE_RULES, detail=a, prefixlen=net.prefixlen))
        if t == "documentation":
            reasons.append(_reason("V6_DOC_PREFIX", INTERFACE_RULES, detail=a))
    if f.get("autoconfig6"):
        v6global = True       # gets its address from SLAAC/DHCPv6
    if f.get("dhcp4"):
        v4ok = True
    has_any = f["ipv4"] or f["ipv6"] or f.get("ipv6_enabled") or f.get("errors") or f.get("autoconfig6") or f.get("dhcp4")
    if not has_any:
        return None, [], "none"
    if v4ok and not v6global and not _is_loopback(f["name"]):
        if v6ll or f.get("ipv6_enabled"):
            reasons.append(_reason("LINK_LOCAL_ONLY", INTERFACE_RULES))
        else:
            reasons.append(_reason("NO_IPV6", INTERFACE_RULES))
    status = "dual" if v4ok and v6global else "v4only" if v4ok else "v6only" if v6global else "none"
    return max(0, 100 - sum(r["points"] for r in reasons)), reasons, status


def score_device(d):
    ifaces, scored, statuses = [], [], set()
    for f in d["interfaces"]:
        s, reasons, st = score_interface(f)
        ifaces.append({"name": f["name"], "score": s, "status": st, "reasons": reasons})
        if s is not None:
            scored.append(s)
        if st in ("dual", "v4only", "v6only") and not _is_loopback(f["name"]):
            statuses.add(st)
    reasons = []
    has_v6 = any(f["ipv6"] for f in d["interfaces"])
    if d["kind"] == "router" and d.get("ipv6_routing") is False and has_v6:
        reasons.append(_reason("NO_UNICAST_ROUTING", DEVICE_RULES))
    for acl in d.get("icmpv6_blocked_acls", []):
        reasons.append(_reason("ICMPV6_BLOCKED", DEVICE_RULES, detail=acl))
    if d["kind"] == "host" and d.get("gateway4") and not d.get("gateway6"):
        reasons.append(_reason("NO_V6_GATEWAY", DEVICE_RULES))
    status = ("dual" if statuses == {"dual"} else "v4only" if statuses == {"v4only"} else
              "v6only" if statuses == {"v6only"} else "partial" if statuses else "unknown")
    if d.get("observed"):
        return {"name": d["name"], "kind": d["kind"], "score": None, "weight": 0, "status": status,
                "observed": True, "reasons": [], "interfaces": ifaces}
    if not scored:
        score = None
    else:
        score = max(0, round(sum(scored) / len(scored)) - sum(r["points"] for r in reasons))
    return {"name": d["name"], "kind": d["kind"], "score": score, "weight": len(scored), "status": status,
            "observed": False, "reasons": reasons, "interfaces": ifaces}


def score_inventory(inv):
    devices = [score_device(d) for d in inv["devices"]]
    total_w = sum(d["weight"] for d in devices if d["score"] is not None)
    project_reasons, seen = [], set()
    for s in inv.get("subnets", []):
        for o in s.get("overlaps", []):
            pair = tuple(sorted((s["cidr"], o)))
            if pair not in seen:
                seen.add(pair)
                project_reasons.append(_reason("SUBNET_OVERLAP", PROJECT_RULES, detail=f"{pair[0]} overlaps {pair[1]}"))
    overlap_pts = min(30, sum(r["points"] for r in project_reasons))
    if total_w == 0:
        score, contributions = None, []
    else:
        avg = sum(d["score"] * d["weight"] for d in devices if d["score"] is not None) / total_w
        score = max(0, round(avg) - overlap_pts)
        # How many of the project's lost points each device is responsible for.
        contributions = [{"device": d["name"], "points": round((100 - d["score"]) * d["weight"] / total_w, 1)}
                         for d in devices if d["score"] is not None and d["score"] < 100]
    counts = {"devices": len(devices), "interfaces": sum(len(d["interfaces"]) for d in devices),
              "dual": 0, "v4only": 0, "v6only": 0}
    for d in devices:
        for f in d["interfaces"]:
            if f["status"] in counts:
                counts[f["status"]] += 1
    return {"score": score, "formula": FORMULA, "devices": devices, "project_reasons": project_reasons,
            "project_deduction": overlap_pts, "contributions": contributions, "counts": counts}


def rules_table():
    rows = []
    for scope, rules in (("interface", INTERFACE_RULES), ("device", DEVICE_RULES), ("project", PROJECT_RULES)):
        rows += [{"scope": scope, "code": c, "points": p, "message": m} for c, (p, m) in rules.items()]
    return rows


def is_v6(a):
    try:
        return ipaddress.ip_interface(a).version == 6
    except ValueError:
        return False
