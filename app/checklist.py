"""The eleven transition steps, the same list as the original index.html."""
STEPS = [
    ("Inventory", "List every host, router, firewall and application; mark which support IPv6."),
    ("Obtain prefix", "Get a /48 (or /56) from the ISP or RIR, or pick a ULA /48 for the lab."),
    ("Address plan", "One /64 per VLAN, recorded in the address plan."),
    ("Routing", "Enable IPv6 routing; add static routes or OSPFv3; set the default route."),
    ("Host configuration", "Choose SLAAC, stateless DHCPv6 or stateful DHCPv6 per segment."),
    ("DNS", "Publish AAAA and ip6.arpa records; confirm resolvers work over IPv6."),
    ("Firewall", "Mirror the IPv4 policy; permit required ICMPv6 (types 1, 2, 3, 4, 128, 129, 133 to 136)."),
    ("Dual-stack testing", "Ping, traceroute and curl with -4 and -6 from each segment."),
    ("Monitoring", "Add IPv6 to SNMP, flow export and logging; watch neighbor table size."),
    ("Transition aids", "If IPv6-only segments are planned, deploy and test NAT64/DNS64."),
    ("Review", "Record changes, rollback plan and sign-off."),
]


def merged(saved):
    saved = saved if isinstance(saved, dict) else {}
    out = []
    for i, (title, hint) in enumerate(STEPS):
        e = saved.get(str(i)) if isinstance(saved.get(str(i)), dict) else {}
        out.append({"index": i, "title": title, "hint": hint, "done": e.get("done") is True,
                    "note": str(e.get("note", ""))[:300]})
    return out
