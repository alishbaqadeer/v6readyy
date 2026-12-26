"""Dual-stack planner: one IPv6 /64 per IPv4 subnet, carved from the site prefix.

Stability: every IPv4 subnet keeps its subnet ID (stored in the Assignment
table) for as long as the project exists, even if the scan changes or the site
prefix is renumbered. A subnet that disappears from the scans stays reserved
until you release it.

Growth: with stride N, subnet IDs are handed out as N, 2N, 3N..., so the N-1
IDs after each one stay free for that segment to grow (e.g. a new VLAN next to
it). Subnet ID 0 is reserved for infrastructure (loopbacks, links).
"""
import csv
import io
import ipaddress

from .extensions import db
from .models import Assignment
from .netrules import parse_cidr

STRIDES = (1, 2, 4, 8, 16, 32, 64, 256)


class PlanError(ValueError):
    pass


def site_network(text):
    try:
        net, _ = parse_cidr(text)
    except ValueError as e:
        raise PlanError(f"Site prefix: {e}")
    if net.version != 6 or not 32 <= net.prefixlen <= 64:
        raise PlanError("Site prefix must be IPv6, between /32 and /64 (for example a /48 or /56).")
    return net


def capacity(net):
    return 1 << (64 - net.prefixlen)


def prefix_for(net, index):
    return ipaddress.IPv6Network((int(net.network_address) | (index << 64), 64))


def ipv4_subnets(inv):
    """IPv4 subnets from a scan, with a name taken from the first member."""
    out = []
    for s in inv.get("subnets", []):
        if s["family"] == 4 and ipaddress.ip_network(s["cidr"]).prefixlen <= 31:
            m = s["members"][0] if s["members"] else {}
            out.append((s["cidr"], f"{m.get('device', '')} {m.get('interface', '')}".strip()))
    return out


def existing_v6(inv, site):
    """From a scan: (IPv4 subnet -> /64 index already in use with it, set of all
    /64 indexes in the site prefix that are already in use)."""
    pairs, used = {}, set()
    for d in (inv or {}).get("devices", []):
        for f in d["interfaces"]:
            v6idx = None
            for a in f["ipv6"]:
                try:
                    ip = ipaddress.ip_interface(a if "/" in a else a + "/64").ip
                except ValueError:
                    continue
                if ip.version == 6 and ip in site:
                    v6idx = (int(ip) - int(site.network_address)) >> 64
                    used.add(v6idx)
            if v6idx is None:
                continue
            for a in f["ipv4"]:
                try:
                    n = ipaddress.ip_interface(a).network
                except ValueError:
                    continue
                if "/" in a and n.prefixlen <= 31:
                    pairs.setdefault(str(n), v6idx)
    return pairs, used


def run_plan(project, subnets, inv=None):
    """Keep stored assignments; adopt /64s already configured in the scan;
    give the rest the next free ID aligned to the growth stride."""
    net = site_network(project.site_prefix or "")
    stride = project.plan_stride if project.plan_stride in STRIDES else 16
    cap = capacity(net)
    existing = {a.ipv4: a for a in Assignment.query.filter_by(project_id=project.id)}
    used = {a.subnet_index for a in existing.values()}
    in_use_pairs, in_use = existing_v6(inv, net)
    reserved = used | in_use | {0}
    if used and max(used) >= cap:
        raise PlanError(f"A /{net.prefixlen} holds only {cap} /64s, but subnet ID {max(used):x} is already "
                        "assigned. Use a shorter site prefix or release assignments.")
    present = set()
    for cidr, name in subnets:
        try:
            n, _ = parse_cidr(cidr)
        except ValueError as e:
            raise PlanError(f"{cidr}: {e}")
        if n.version != 4:
            raise PlanError(f"{cidr}: not an IPv4 subnet")
        key = str(n)
        present.add(key)
        if key in existing:
            if name and not existing[key].name:
                existing[key].name = name[:80]
            continue
        idx = in_use_pairs.get(key)
        if idx is None or idx in used or idx >= cap:
            k = 1
            while k * stride in reserved:
                k += 1
            idx = k * stride
            if idx >= cap:
                raise PlanError(f"No room left: a /{net.prefixlen} with stride {stride} fits {(cap - 1) // stride} subnets.")
        used.add(idx)
        reserved.add(idx)
        a = Assignment(project_id=project.id, ipv4=key, name=name[:80], subnet_index=idx)
        db.session.add(a)
        existing[key] = a
    db.session.commit()
    return plan_rows(project, present)


def plan_rows(project, present=None):
    rows = []
    try:
        net = site_network(project.site_prefix or "")
    except PlanError:
        net = None
    for a in Assignment.query.filter_by(project_id=project.id).order_by(Assignment.subnet_index):
        p = prefix_for(net, a.subnet_index) if net else None
        rows.append({"id": a.id, "name": a.name, "ipv4": a.ipv4, "subnet_id": f"{a.subnet_index:04x}",
                     "ipv6": str(p) if p else "", "router": str(p.network_address + 1) if p else "",
                     "growth": project.plan_stride - 1,
                     "in_latest_scan": present is None or a.ipv4 in present})
    return rows


def lookup(project):
    """IPv4 subnet -> IPv6 /64 network, for the fix generator."""
    try:
        net = site_network(project.site_prefix or "")
    except PlanError:
        return {}
    return {a.ipv4: prefix_for(net, a.subnet_index) for a in Assignment.query.filter_by(project_id=project.id)}


def to_csv(rows):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["name", "ipv4_subnet", "subnet_id_hex", "ipv6_prefix", "router_address", "growth_ids_reserved", "in_latest_scan"])
    for r in rows:
        # Leading = + - @ would turn into formulas in Excel; neutralise them.
        name = ("'" + r["name"]) if r["name"][:1] in "=+-@" else r["name"]
        w.writerow([name, r["ipv4"], r["subnet_id"], r["ipv6"], r["router"], r["growth"], "yes" if r["in_latest_scan"] else "no"])
    return buf.getvalue()
