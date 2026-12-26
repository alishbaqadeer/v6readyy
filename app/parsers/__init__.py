"""Importers. Each turns one input format into the normalised inventory
(see app/inventory.py). parse_any() picks the format automatically."""
import csv
import io
import ipaddress
import json
import re

from ..inventory import InventoryError, clean_mac, clean_name
from ..netrules import check_config
from ..sanitize import sanitize_obj, sanitize_text

FORMATS = ("auto", "cisco", "brief", "csv", "json")


# --------------------------------------------------------------------------- detect
def detect(text):
    s = text.lstrip()
    if s.startswith("{") or s.startswith("["):
        return "json"
    if re.search(r"^Interface\s+IP-Address\s+OK\?", text, re.M | re.I) or \
       re.search(r"^\S+\s+\[(?:up|down|administratively down)/(?:up|down)\]\s*$", text, re.M | re.I):
        return "brief"
    if re.search(r"^(?:hostname\s+\S+|interface\s+\S+)\s*$", text, re.M | re.I):
        return "cisco"
    first = s.splitlines()[0] if s else ""
    if "," in first and re.search(r"device|host|interface|ipv4|ipv6", first, re.I):
        return "csv"
    raise InventoryError("Could not recognise the format. Choose it from the list, or use manual entry.")


def parse_any(text, fmt="auto", device_name=""):
    """Returns (inventory_dict_without_subnets, sanitized_text, redactions, format)."""
    if "\x00" in text:
        raise InventoryError("This looks like a binary file. Packet captures go in the Traffic tab.")
    fmt = detect(text) if fmt == "auto" else fmt
    if fmt == "json":
        try:
            obj = json.loads(text)
        except json.JSONDecodeError as e:
            raise InventoryError(f"Invalid JSON: {e.msg} (line {e.lineno}).")
        obj, n = sanitize_obj(obj)
        return parse_json(obj), json.dumps(obj, indent=1)[:200_000], n, fmt
    clean, n = sanitize_text(text)
    parser = {"cisco": parse_cisco, "brief": parse_brief, "csv": parse_csv}.get(fmt)
    if parser is None:
        raise InventoryError("Unknown format.")
    return parser(clean, device_name), clean[:200_000], n, fmt


# --------------------------------------------------------------------------- Cisco running-config
def _mask_to_len(mask):
    return ipaddress.IPv4Network(f"0.0.0.0/{mask}").prefixlen   # raises on bad / non-contiguous masks


def parse_cisco(text, device_name=""):
    """Parse one Cisco IOS running-config into one router."""
    dev = {"name": device_name or "router", "kind": "router", "source": "cisco", "ipv6_routing": False,
           "icmpv6_blocked_acls": [], "interfaces": []}
    ifc, acl, acl_permit_icmp = None, None, False
    for raw in text.splitlines()[:20000]:
        line = raw.rstrip()
        s = line.strip()
        top = bool(line) and not line[0].isspace()
        if top:
            ifc = acl = None
        m = re.match(r"hostname\s+(\S+)", s, re.I)
        if top and m and not device_name:
            dev["name"] = clean_name(m.group(1), "router")
            continue
        if top and re.match(r"ipv6\s+unicast-routing\b", s, re.I):
            dev["ipv6_routing"] = True
            continue
        m = re.match(r"interface\s+(\S{1,48})", s, re.I)
        if top and m:
            ifc = {"name": m.group(1), "ipv4": [], "ipv6": [], "status": "up", "description": "", "errors": []}
            dev["interfaces"].append(ifc)
            continue
        m = re.match(r"ipv6\s+access-list\s+(\S+)", s, re.I)
        if top and m:
            acl, acl_permit_icmp = m.group(1), False
            continue
        if acl:
            if re.match(r"(?:sequence\s+\d+\s+)?permit\s+icmp\b", s, re.I):
                acl_permit_icmp = True
            if re.match(r"(?:sequence\s+\d+\s+)?deny\s+icmp\s+any\s+any\s*(?:log)?$", s, re.I) and not acl_permit_icmp:
                if acl not in dev["icmpv6_blocked_acls"]:
                    dev["icmpv6_blocked_acls"].append(acl)
            continue
        if not ifc:
            continue
        if re.match(r"shutdown$", s, re.I):
            ifc["status"] = "admin-down"
        elif m := re.match(r"description\s+(.*)", s, re.I):
            ifc["description"] = m.group(1)[:120]
        elif m := re.match(r"ip\s+address\s+(\S+)\s+(\S+)(?:\s+secondary)?$", s, re.I):
            if m.group(1).lower() == "dhcp":
                ifc["dhcp4"] = True
                continue
            try:
                ipaddress.IPv4Address(m.group(1))
                ifc["ipv4"].append(f"{m.group(1)}/{_mask_to_len(m.group(2))}")
            except ValueError:
                ifc["errors"].append(f"Invalid IPv4 address or mask: {m.group(1)} {m.group(2)}"[:150])
        elif re.match(r"ip\s+address\s+dhcp", s, re.I):
            ifc["dhcp4"] = True
        elif m := re.match(r"ipv6\s+address\s+(\S+)(?:\s+(eui-64|link-local|anycast))?", s, re.I):
            a = m.group(1)
            if a.lower() in ("autoconfig", "dhcp"):
                ifc["autoconfig6"] = True
            elif re.fullmatch(r"[0-9A-Fa-f:./]{2,49}", a):
                ifc["ipv6"].append(a.lower())
            else:
                ifc["errors"].append(f"Invalid IPv6 address: {a}"[:150])
        elif re.match(r"ipv6\s+enable$", s, re.I):
            ifc["ipv6_enabled"] = True
        elif re.match(r"ipv6\s+nd\s+(?:ra\s+suppress|suppress-ra)", s, re.I):
            ifc["ra_suppressed"] = True
        elif m := re.match(r"ipv6\s+traffic-filter\s+(\S+)\s+in", s, re.I):
            ifc["acl_in"] = m.group(1)
        elif m := re.match(r"mac-address\s+(\S+)", s, re.I):
            ifc["mac"] = clean_mac(m.group(1))
    # Keep the original V6READY config check results for display.
    dev["config_findings"] = [list(f) for f in check_config(text)]
    if not dev["interfaces"]:
        raise InventoryError("No 'interface' sections found in this config.")
    return {"devices": [dev]}


# --------------------------------------------------------------------------- show ip / ipv6 interface brief
_BRIEF4 = re.compile(r"^(\S+)\s+(\S+)\s+(?:YES|NO)\s+\S+\s+(up|down|administratively down|deleted)\s+(up|down)\s*$", re.I)
_BRIEF6 = re.compile(r"^(\S+)\s+\[(up|down|administratively down)/(up|down)\]\s*$", re.I)
_PROMPT = re.compile(r"^([A-Za-z0-9_.\-]{1,64})[#>]\s*(?:sh|show)\b", re.I)


def parse_brief(text, device_name=""):
    devices, order = {}, []

    def dev(name):
        if name not in devices:
            devices[name] = {"name": name, "kind": "router", "source": "brief", "ipv6_routing": None,
                             "interfaces": {}, "_order": []}
            order.append(name)
        return devices[name]

    current = device_name or "router"
    ifc6 = None
    for raw in text.splitlines()[:20000]:
        line = raw.rstrip()
        if m := _PROMPT.match(line):
            current = device_name or m.group(1)
            ifc6 = None
            continue
        d = dev(current) if line.strip() else None
        if m := _BRIEF4.match(line):
            ifc6 = None
            name, ip, st, proto = m.groups()
            f = d["interfaces"].setdefault(name, {"name": name, "ipv4": [], "ipv6": []})
            if name not in d["_order"]:
                d["_order"].append(name)
            if ip.lower() != "unassigned":
                f["ipv4"].append(ip)
            f["status"] = "admin-down" if st.lower().startswith("admin") else ("up" if proto.lower() == "up" else "down")
        elif m := _BRIEF6.match(line):
            name, st, proto = m.groups()
            ifc6 = d["interfaces"].setdefault(name, {"name": name, "ipv4": [], "ipv6": []})
            if name not in d["_order"]:
                d["_order"].append(name)
            ifc6["status"] = "admin-down" if st.lower().startswith("admin") else ("up" if proto.lower() == "up" else "down")
        elif ifc6 is not None and re.match(r"^\s+([0-9A-Fa-f:]{2,39})\s*(?:\[.*\])?$", line):
            a = line.split()[0].lower()
            if a not in ifc6["ipv6"]:
                ifc6["ipv6"].append(a)
            ifc6["ipv6_enabled"] = True
        elif ifc6 is not None and re.match(r"^\s+unassigned", line, re.I):
            continue
    out = []
    for name in order:
        d = devices[name]
        d["interfaces"] = [d["interfaces"][n] for n in d.pop("_order")]
        if d["interfaces"]:
            out.append(d)
    if not out:
        raise InventoryError("No interface lines found. Paste the full 'show ip interface brief' output.")
    return {"devices": out}


# --------------------------------------------------------------------------- CSV
_COLS = {
    "device": ("device", "hostname", "host", "name", "device_name"),
    "interface": ("interface", "ifname", "port", "iface", "interface_name"),
    "ipv4": ("ipv4", "ip", "ipv4_address", "ipv4_addresses", "ip_address"),
    "ipv6": ("ipv6", "ipv6_address", "ipv6_addresses"),
    "status": ("status", "state"),
    "description": ("description", "desc"),
    "kind": ("kind", "type", "role"),
    "ipv6_routing": ("ipv6_routing", "ipv6_unicast_routing"),
}


def parse_csv(text, device_name=""):
    rdr = csv.reader(io.StringIO(text))
    try:
        header = [h.strip().lower().replace(" ", "_").replace("-", "_") for h in next(rdr)]
    except StopIteration:
        raise InventoryError("The CSV file is empty.")
    idx = {}
    for key, names in _COLS.items():
        for i, h in enumerate(header):
            if h in names:
                idx[key] = i
                break
    if "interface" not in idx or ("ipv4" not in idx and "ipv6" not in idx):
        raise InventoryError("CSV needs a header with at least: device, interface, ipv4 and/or ipv6.")
    devices = {}
    for n, row in enumerate(rdr, 2):
        if n > 5001:
            break
        if not any(c.strip() for c in row):
            continue
        get = lambda k: row[idx[k]].strip() if k in idx and idx[k] < len(row) else ""  # noqa: E731
        dname = get("device") or device_name or "device"
        d = devices.setdefault(dname, {"name": dname, "kind": (get("kind").lower() or "other"), "source": "csv",
                                       "ipv6_routing": None, "interfaces": []})
        r6 = get("ipv6_routing").lower()
        if r6 in ("yes", "true", "1", "y"):
            d["ipv6_routing"] = True
        elif r6 in ("no", "false", "0", "n"):
            d["ipv6_routing"] = False
        st = get("status").lower()
        st = "admin-down" if st.startswith("admin") else st if st in ("up", "down") else None
        d["interfaces"].append({"name": get("interface") or f"if{n}", "ipv4": get("ipv4"), "ipv6": get("ipv6"),
                                "status": st, "description": get("description")})
    if not devices:
        raise InventoryError("The CSV file has a header but no rows.")
    return {"devices": list(devices.values())}


# --------------------------------------------------------------------------- JSON (agent or V6READY export)
def parse_json(obj):
    if isinstance(obj, dict) and obj.get("agent") == "v6ready-discover":
        return parse_agent(obj)
    if isinstance(obj, dict) and isinstance(obj.get("devices"), list):
        for d in obj["devices"]:
            if isinstance(d, dict):
                d.setdefault("source", "json")
        return {"devices": obj["devices"]}
    raise InventoryError("JSON must be agent output or an object with a 'devices' list.")


def parse_agent(obj):
    """Agent upload -> the scanning host, the routers whose configs were pulled,
    and neighbours seen in the neighbour table or the ping sweep."""
    if obj.get("schema") != 1:
        raise InventoryError("Unsupported agent schema version. Download the current agent.")
    host = obj.get("host") or {}
    gws = obj.get("gateways") or {}
    me = {"name": clean_name(host.get("name"), "agent-host"), "kind": "host", "source": "agent",
          "gateway4": gws.get("ipv4") or "", "gateway6": gws.get("ipv6") or "", "interfaces": []}
    my_nets = []
    for f in (obj.get("interfaces") or [])[:64]:
        if not isinstance(f, dict):
            continue
        v4 = [a for a in f.get("ipv4") or [] if isinstance(a, str)]
        v6 = [a for a in f.get("ipv6") or [] if isinstance(a, str)]
        me["interfaces"].append({"name": f.get("name"), "ipv4": v4, "ipv6": v6, "mac": f.get("mac"),
                                 "status": "up" if f.get("up", True) else "down"})
        for a in v4 + v6:
            try:
                n = ipaddress.ip_interface(a).network
                if n.prefixlen < n.max_prefixlen and not n.network_address.is_link_local:
                    my_nets.append(n)
            except ValueError:
                pass
    devices = [me]

    def with_prefix(ip):
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return None
        for n in my_nets:
            if n.version == a.version and a in n:
                return f"{a}/{n.prefixlen}"
        return str(a) if not a.is_link_local else str(a)

    by_mac = {}
    for nb in (obj.get("neighbors") or [])[:2000]:
        if not isinstance(nb, dict) or not nb.get("ip"):
            continue
        key = clean_mac(nb.get("mac")) or str(nb.get("ip"))
        by_mac.setdefault(key, {"mac": clean_mac(nb.get("mac")), "ips": []})["ips"].append(str(nb["ip"]).split("%")[0])
    for ip in (obj.get("sweep") or [])[:1024]:
        if not any(ip in v["ips"] for v in by_mac.values()):
            by_mac[str(ip)] = {"mac": "", "ips": [str(ip)]}
    gw = {str(gws.get("ipv4") or ""), str(gws.get("ipv6") or "").split("%")[0]}
    for v in list(by_mac.values())[:400]:
        v4 = [with_prefix(i) for i in v["ips"] if ":" not in i]
        v6 = [with_prefix(i) for i in v["ips"] if ":" in i]
        is_gw = bool(gw & set(v["ips"]))
        first = sorted(v["ips"], key=lambda i: (":" in i, i))[0]
        devices.append({"name": ("gateway " if is_gw else "") + first, "kind": "router" if is_gw else "neighbor",
                        "source": "agent", "observed": True,
                        "interfaces": [{"name": "observed", "ipv4": [a for a in v4 if a],
                                        "ipv6": [a for a in v6 if a], "mac": v["mac"], "status": "up"}]})
    for c in (obj.get("configs") or [])[:20]:
        if isinstance(c, dict) and isinstance(c.get("text"), str):
            try:
                d = parse_cisco(sanitize_text(c["text"])[0], clean_name(c.get("device"), ""))["devices"][0]
                d["source"] = "agent"
                devices.append(d)
            except InventoryError:
                pass
    return {"devices": devices}
