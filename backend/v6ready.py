#!/usr/bin/env python3
"""V6READY backend: local validator with SQLite history.

Uses Python's standard `ipaddress` module as an independent implementation,
so results can be cross-checked against the JavaScript validator in index.html.

Usage:
  python v6ready.py check  plans.txt            # validate an address plan
  python v6ready.py plan   2001:db8:1000::/48 subnets.txt
  python v6ready.py config router.cfg
  python v6ready.py history [N]                 # last N stored runs
"""
import ipaddress, json, re, sqlite3, sys, time
from pathlib import Path

DB = Path(__file__).with_name("v6ready.db")
MAX_LINES = 500

R6 = [("::1/128", "loopback"), ("::/128", "unspecified"), ("fe80::/10", "link-local"),
      ("fc00::/7", "ULA (private)"), ("ff00::/8", "multicast"),
      ("2001:db8::/32", "documentation"), ("2000::/3", "global unicast")]
R4 = [("10.0.0.0/8", "private"), ("172.16.0.0/12", "private"), ("192.168.0.0/16", "private"),
      ("127.0.0.0/8", "loopback"), ("169.254.0.0/16", "link-local"), ("100.64.0.0/10", "CGNAT space"),
      ("192.0.2.0/24", "documentation"), ("198.51.100.0/24", "documentation"),
      ("203.0.113.0/24", "documentation"), ("224.0.0.0/4", "multicast")]
R6 = [(ipaddress.ip_network(a), n) for a, n in R6]
R4 = [(ipaddress.ip_network(a), n) for a, n in R4]

CIDR_RE = re.compile(r"^([^/]+)/(\d{1,3})$")


def parse_cidr(text):
    """Return (network, host_bits_set) or raise ValueError. Mirrors the JS rules."""
    m = CIDR_RE.match(text.strip())
    if not m:
        raise ValueError("Expected address/prefix")
    addr, plen = m.group(1), int(m.group(2))
    if "%" in addr:
        raise ValueError("Zone IDs not accepted")
    ip = ipaddress.ip_address(addr)          # raises ValueError if invalid
    if plen > ip.max_prefixlen:
        raise ValueError("Prefix too long")
    net = ipaddress.ip_network(f"{ip}/{plen}", strict=False)
    return net, net.network_address != ip


def classify(net):
    table = R6 if net.version == 6 else R4
    for base, name in table:
        if net.prefixlen >= base.prefixlen and net.network_address in base:
            return name
    return "unallocated" if net.version == 6 else "public"


def split_label(line):
    if "," in line:
        lab, txt = line.rsplit(",", 1)
        return lab.strip()[:60], txt.strip()
    return "", line.strip()


def read_lines(path):
    out = []
    for raw in Path(path).read_text().splitlines():
        s = raw.strip()
        if s and not s.startswith("#"):
            out.append(s)
    return out[:MAX_LINES]


def check_plan(lines):
    rows = []
    for ln in lines:
        lab, txt = split_label(ln)
        r = {"label": lab, "input": txt, "level": "ok", "notes": []}
        try:
            net, host = parse_cidr(txt)
        except ValueError as e:
            r.update(level="er", notes=[str(e)])
            rows.append(r); continue
        r["net"], r["type"] = str(net), classify(net)
        def warn(m):
            r["notes"].append(m)
            if r["level"] == "ok": r["level"] = "wn"
        if host: warn(f"Host bits set; network is {net}")
        if net.version == 6:
            p = net.prefixlen
            if 64 < p < 127: warn("Longer than /64 breaks SLAAC")
            if p == 127: r["notes"].append("Point-to-point link (RFC 6164)")
            if p < 48: warn("Shorter than /48: an allocation, not a site or subnet")
            if r["type"] in ("documentation", "link-local", "multicast", "loopback"):
                warn("Not valid for LAN planning" if r["type"] != "documentation" else "Documentation range, not routable")
        elif r["type"] in ("documentation", "loopback"):
            warn("Not valid for LAN planning")
        rows.append(r)
    nets = [ipaddress.ip_network(r["net"]) if "net" in r else None for r in rows]   # parse once, not per pair
    for i, a in enumerate(rows):
        if nets[i] is None: continue
        for j in range(i + 1, len(rows)):
            if nets[j] is None or nets[i].version != nets[j].version: continue
            if nets[i].overlaps(nets[j]):
                a["notes"].append(f"Overlaps row {j+1}"); a["level"] = "er"
                rows[j]["notes"].append(f"Overlaps row {i+1}"); rows[j]["level"] = "er"
    return rows


def dual_stack_map(prefix_text, lines):
    pf = ipaddress.ip_network(prefix_text, strict=False)
    if pf.version != 6 or pf.prefixlen > 64:
        raise ValueError("Site prefix must be IPv6 and /64 or shorter")
    subs = pf.subnets(new_prefix=64)
    out = []
    for ln in lines:
        name, txt = split_label(ln)
        net, _ = parse_cidr(txt)
        if net.version != 4:
            raise ValueError(f"{txt}: not an IPv4 subnet")
        try:
            v6 = next(subs)
        except StopIteration:
            raise ValueError("Not enough /64 subnets in the site prefix")
        hosts = "n/a" if net.prefixlen >= 31 else net.num_addresses - 2
        out.append({"name": name, "ipv4": str(net), "ipv6": str(v6), "hosts_v4": hosts})
    return out


def check_config(text):
    F, ifc, uni, any6, permit_icmp = [], None, False, False, False
    def fin():
        if ifc and ifc["v4"] and not ifc["v6"] and not re.match(r"(loop|lo)", ifc["name"], re.I):
            F.append(("wn", ifc["line"], f'{ifc["name"]} is IPv4-only (no dual-stack)'))
    for n, raw in enumerate(text.splitlines()[:2000], 1):
        l = raw.strip()
        if re.match(r"ipv6\s+unicast-routing", l, re.I): uni = True
        if re.match(r"permit\s+icmp", l, re.I): permit_icmp = True
        m = re.match(r"interface\s+(\S{1,40})", l, re.I)
        if m:
            fin(); ifc = {"name": m.group(1), "line": n, "v4": False, "v6": False}; continue
        if l == "!": continue
        m = re.match(r"ip address\s+(\S+)\s+(\S+)", l, re.I)
        if ifc and m:
            ifc["v4"] = True
            try:
                ipaddress.IPv4Address(m.group(1)); ipaddress.ip_network(f"0.0.0.0/{m.group(2)}")
            except ValueError:
                F.append(("er", n, "Invalid IPv4 address or mask"))
        m = re.match(r"ipv6 address\s+(\S+)", l, re.I)
        if ifc and m:
            ifc["v6"] = any6 = True
            try:
                net, _ = parse_cidr(m.group(1))
                if net.version != 6: raise ValueError("not IPv6")
                if net.prefixlen not in (64, 127, 128):
                    F.append(("wn", n, f"/{net.prefixlen} on {ifc['name']}: SLAAC needs /64"))
                else:
                    F.append(("ok", n, f"{ifc['name']}: {m.group(1)} OK"))
            except ValueError as e:
                F.append(("er", n, f"Bad IPv6 address: {e}"))
        if re.match(r"deny\s+icmp\s+any\s+any", l, re.I) and not permit_icmp:
            F.append(("wn", n, "Blanket ICMP deny with no earlier permit: breaks NDP and path MTU discovery"))
    fin()
    if any6 and not uni: F.append(("er", 0, 'IPv6 addresses configured but "ipv6 unicast-routing" is missing'))
    if uni: F.append(("ok", 0, "IPv6 routing enabled"))
    if not any6: F.append(("wn", 0, "No IPv6 addresses found in this config"))
    return F


# ---------- persistent storage (parameterised queries only) ----------
def db():
    con = sqlite3.connect(DB)
    con.execute("CREATE TABLE IF NOT EXISTS runs (id INTEGER PRIMARY KEY, ts TEXT, kind TEXT, "
                "source TEXT, errors INTEGER, warnings INTEGER, result TEXT)")
    return con


def store(kind, source, errors, warnings, result):
    with db() as con:
        con.execute("INSERT INTO runs (ts, kind, source, errors, warnings, result) VALUES (?,?,?,?,?,?)",
                    (time.strftime("%Y-%m-%d %H:%M:%S"), kind, source, errors, warnings, json.dumps(result)))


def main(argv):
    if len(argv) < 2: print(__doc__); return 2
    cmd = argv[1]
    if cmd == "check":
        rows = check_plan(read_lines(argv[2]))
        for i, r in enumerate(rows, 1):
            print(f"{i:>3} {r['level'].upper():<3} {r['input']:<32} {r.get('net',''):<28} {r.get('type',''):<14} {'; '.join(r['notes']) or 'OK'}")
        e = sum(r["level"] == "er" for r in rows); w = sum(r["level"] == "wn" for r in rows)
        store("check", argv[2], e, w, rows); print(f"\n{e} error(s), {w} warning(s). Saved to {DB.name}")
    elif cmd == "plan":
        out = dual_stack_map(argv[2], read_lines(argv[3]))
        for o in out: print(f"{o['name']:<12} {o['ipv4']:<18} {o['ipv6']:<28} hosts={o['hosts_v4']}")
        store("plan", argv[3], 0, 0, out)
    elif cmd == "config":
        F = check_config(Path(argv[2]).read_text())
        for lv, n, m in sorted(F, key=lambda f: "er wn ok".index(f[0])):
            print(f"{ {'er':'FAIL','wn':'WARN','ok':'OK'}[lv]:<5} " + (f"line {n}: " if n else "") + m)
        e = sum(f[0] == "er" for f in F); w = sum(f[0] == "wn" for f in F)
        store("config", argv[2], e, w, F)
    elif cmd == "history":
        n = int(argv[2]) if len(argv) > 2 else 10
        for row in db().execute("SELECT id, ts, kind, source, errors, warnings FROM runs ORDER BY id DESC LIMIT ?", (n,)):
            print(row)
    else:
        print(__doc__); return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
