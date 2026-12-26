"""Cisco IOS commands that fix the problems the scorer found.

These are suggestions to review and paste by hand. V6READY never connects to a
device to apply them.
"""
from .netrules import parse_addr

HEADER = ("! V6READY suggested fixes. Review every line before use.\n"
          "! Nothing here is applied automatically. Test in a maintenance window.\n")

ND_PERMITS = ["permit icmp any any nd-ns", "permit icmp any any nd-na",
              "permit icmp any any router-solicitation", "permit icmp any any router-advertisement",
              "permit icmp any any packet-too-big", "permit icmp any any time-exceeded",
              "permit icmp any any parameter-problem", "permit icmp any any echo-request",
              "permit icmp any any echo-reply"]


def _v4_net(addrs):
    """(network, host offset) of the first IPv4 address with a prefix."""
    for a in addrs:
        try:
            ip, net, _ = parse_addr(a)
            if net is not None and net.prefixlen < 32:
                return net, int(ip) - int(net.network_address)
        except ValueError:
            pass
    return None, 1


def _v6_for(prefix, offset):
    """Same host number as on IPv4: 10.20.0.10 -> <prefix>::a. Unique per subnet."""
    return f"{prefix.network_address + max(offset, 1)}/64"


def device_fixes(dev, scored, plan):
    """Return a list of {problem, commands} for one device."""
    out = []
    ios = dev["kind"] in ("router", "switch", "firewall")
    by_name = {f["name"]: f for f in dev["interfaces"]}
    for r in scored["reasons"]:
        if r["code"] == "NO_UNICAST_ROUTING":
            out.append({"problem": r["message"], "commands": ["ipv6 unicast-routing"]})
        elif r["code"] == "ICMPV6_BLOCKED":
            acl = r.get("detail", "ACL")
            cmds = [f"ipv6 access-list {acl}"] + [f" sequence {i * 10 + 1} {p}" for i, p in enumerate(ND_PERMITS)]
            cmds.insert(1, " ! Sequence numbers below 10 put these before the existing deny.")
            out.append({"problem": f"{r['message']} (ACL {acl})", "commands": cmds})
        elif r["code"] == "NO_V6_GATEWAY":
            out.append({"problem": r["message"], "commands": [
                "! On the router for this host's LAN (not on the host itself):",
                "ipv6 unicast-routing",
                "interface <LAN interface>",
                " no ipv6 nd ra suppress",
                " ! and give it an IPv6 /64 from the Planner tab"]})
    for fs in scored["interfaces"]:
        f = by_name.get(fs["name"])
        if not f:
            continue
        for r in fs["reasons"]:
            code, cmds = r["code"], []
            v4, offset = _v4_net(f["ipv4"])
            planned = plan.get(str(v4)) if v4 else None
            if code in ("NO_IPV6", "LINK_LOCAL_ONLY"):
                if not ios:
                    where = f" (planned prefix {planned})" if planned else ""
                    cmds = [f"! {dev['name']} {f['name']} is not a router or switch: on the host, enable SLAAC "
                            f"or set {_v6_for(planned, offset) if planned else 'an address from the Planner tab'}"
                            f"{where}, and make sure the router on {v4 or 'this LAN'} sends router advertisements."]
                elif planned:
                    cmds = [f"interface {f['name']}", f" ipv6 address {_v6_for(planned, offset)}"]
                else:
                    cmds = [f"interface {f['name']}",
                            " ipv6 address <prefix from the Planner tab>::1/64",
                            " ! Set a site prefix in the Planner tab to fill this in."]
                if ios and dev["kind"] == "router":
                    cmds.append(" no ipv6 nd ra suppress")
            elif code == "V6_PREFIX_LEN":
                ip, _, _ = parse_addr(r["detail"])
                if ios:
                    cmds = [f"interface {f['name']}", f" no ipv6 address {r['detail']}", f" ipv6 address {ip}/64",
                            " ! Same address, now on a /64. Check that the /64 is not used elsewhere."]
                else:
                    cmds = [f"! {dev['name']} {f['name']}: change {r['detail']} to {ip}/64 in the host settings."]
            elif code == "V6_DOC_PREFIX":
                cmds = [f"! {f['name']}: {r['detail']} is a documentation address (2001:db8::/32).",
                        "! Before production, renumber into your ISP/RIR prefix: set it as the site prefix in",
                        "! the Planner tab; subnet IDs stay the same, so only the first 48 bits change."]
            elif code == "V6_INVALID":
                cmds = [f"! {f['name']}: fix or remove the invalid IPv6 address: {r.get('detail', '')}"]
            elif code == "V4_INVALID":
                cmds = [f"! {f['name']}: fix the IPv4 address or mask: {r.get('detail', '')}"]
            elif code == "V6_NOT_LAN":
                cmds = ([f"interface {f['name']}", f" no ipv6 address {r['detail']}"] if ios else
                        [f"! {dev['name']} {f['name']}: remove {r['detail']} from the host settings."])
            if cmds:
                out.append({"problem": f"{f['name']}: {r['message']}", "commands": cmds})
    return out


def build_fixes(inv, results, plan):
    """All fixes for a scan, grouped by device, plus the text file version."""
    groups = []
    for dev, scored in zip(inv["devices"], results["devices"]):
        if scored.get("observed"):
            continue
        items = device_fixes(dev, scored, plan)
        if items:
            groups.append({"device": dev["name"], "kind": dev["kind"], "fixes": items})
    text = [HEADER]
    for g in groups:
        text.append(f"!\n! ===== {g['device']} =====\n!")
        for fx in g["fixes"]:
            text.append(f"! Problem: {fx['problem']}")
            text += fx["commands"]
            text.append("!")
    if not groups:
        text.append("! No problems found that need configuration changes.")
    return {"groups": groups, "text": "\n".join(text) + "\n"}
