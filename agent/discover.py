#!/usr/bin/env python3
"""V6READY discovery agent. Runs on a computer inside YOUR network.

It collects, from this computer only:
  * network interfaces with their IPv4/IPv6 addresses and MAC addresses
  * the IPv4 and IPv6 default gateways
  * the neighbour table (ARP / IPv6 neighbour cache)
  * optional: a ping sweep of this computer's own IPv4 subnet   (--sweep)
  * optional: running-configs pulled over SSH with Netmiko       (--ssh HOST ...)

Then it SHOWS you exactly what it will send, asks for confirmation, and uploads
it over HTTPS with a per-project token (create and revoke tokens in the web app,
Agent tab). Passwords are asked for interactively, used only for the SSH
session and never stored or uploaded; configs are cleaned of passwords, keys
and SNMP strings before they leave this computer.

Python 3.8+, no extra packages needed. For --ssh:  pip install netmiko

Examples:
  python discover.py --server https://NAME.pythonanywhere.com
  python discover.py --server https://NAME.pythonanywhere.com --sweep
  python discover.py --server https://NAME.pythonanywhere.com --ssh 192.168.10.1 --ssh-user admin
  python discover.py --output scan.json          # save only; import the file in the web app
"""
import argparse
import concurrent.futures
import getpass
import ipaddress
import json
import os
import platform
import re
import socket
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

SCHEMA = 1
MAX_SWEEP_HOSTS = 1024

# ---------------------------------------------------------------- sanitizer
# Same rules as app/sanitize.py on the server (a test keeps them identical).
MARK = "<removed>"
_PATTERNS = (
    r"^(\s*enable\s+(?:secret|password))\b.*$",
    r"^(\s*username\s+\S+)\s.*\b(?:password|secret)\b.*$",
    r"^(\s*password)\b.*$",
    r"^(\s*snmp-server\s+community)\b.*$",
    r"^(\s*snmp-server\s+user\s+\S+)\b.*$",
    r"^(\s*snmp-server\s+host\s+\S+)\s.*$",
    r"^(\s*(?:tacacs-server|radius-server)\s+(?:host\s+\S+\s+)?key)\b.*$",
    r"^(\s*key)\s+[067]\s+\S+.*$",
    r"^(\s*key-string)\b.*$",
    r"^(\s*ip\s+ospf\s+authentication-key)\b.*$",
    r"^(\s*ip\s+ospf\s+message-digest-key\s+\d+)\b.*$",
    r"^(\s*ipv6\s+ospf\s+(?:authentication|encryption))\b.*$",
    r"^(\s*ntp\s+authentication-key\s+\d+)\b.*$",
    r"^(\s*standby\s+(?:\d+\s+)?authentication)\b.*$",
    r"^(\s*vrrp\s+\d+\s+authentication)\b.*$",
    r"^(\s*ppp\s+(?:chap|pap)\s+(?:password|sent-username))\b.*$",
    r"^(\s*neighbor\s+\S+\s+password)\b.*$",
    r"^(\s*crypto\s+isakmp\s+key)\b.*$",
    r"^(\s*(?:pre-shared-key|wpa-psk|authentication\s+text|domain-password|area-password|isis\s+password))\b.*$",
    r"^(\s*ip\s+(?:ftp|http\s+\S+)\s+password)\b.*$",
    r"^(\s*server-private\s+\S+).*\bkey\b.*$",
    r"^(\s*(?:secret|community)\s*[:=]).*$",
)
_KEEP_CMD = [re.compile(p, re.I) for p in _PATTERNS]
_CERT_START = re.compile(r"^\s*certificate\s+(?:ca\s+|self-signed\s+)?\S+\s*$", re.I)
_CERT_END = re.compile(r"^\s*quit\s*$", re.I)
_PEM_START = re.compile(r"-----BEGIN [A-Z0-9 ]*(?:PRIVATE KEY|CERTIFICATE)-----")
_PEM_END = re.compile(r"-----END [A-Z0-9 ]*(?:PRIVATE KEY|CERTIFICATE)-----")


def sanitize_text(text):
    out, n, in_cert, in_pem = [], 0, False, False
    for line in text.splitlines():
        if in_pem:
            if _PEM_END.search(line):
                in_pem = False
            continue
        if _PEM_START.search(line):
            out.append(f"! {MARK} (key or certificate block)")
            n += 1
            in_pem = not _PEM_END.search(line)
            continue
        if in_cert:
            if _CERT_END.match(line):
                in_cert = False
                out.append(line)
            continue
        if _CERT_START.match(line):
            out.append(line + f"  ! {MARK} certificate data")
            n += 1
            in_cert = True
            continue
        for rx in _KEEP_CMD:
            m = rx.match(line)
            if m:
                line = f"{m.group(1)} {MARK}"
                n += 1
                break
        out.append(line)
    return "\n".join(out), n


# ---------------------------------------------------------------- helpers
def run(cmd, timeout=15):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.stdout if r.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError):
        return ""


def norm_mac(m):
    m = (m or "").lower().replace("-", ":")
    return m if re.fullmatch(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}", m) and m != "00:00:00:00:00:00" else ""


def strip_zone(a):
    return (a or "").split("%")[0]


# ---------------------------------------------------------------- collectors
def collect_linux():
    ifaces = []
    for i in json.loads(run(["ip", "-j", "addr", "show"]) or "[]"):
        if i.get("ifname") == "lo":
            continue
        f = {"name": i.get("ifname"), "mac": norm_mac(i.get("address")),
             "up": "UP" in (i.get("flags") or []), "ipv4": [], "ipv6": []}
        for a in i.get("addr_info", []):
            fam = "ipv4" if a.get("family") == "inet" else "ipv6" if a.get("family") == "inet6" else None
            if fam:
                f[fam].append(f"{a['local']}/{a['prefixlen']}")
        ifaces.append(f)
    gw = {"ipv4": "", "ipv6": ""}
    for fam, flag in (("ipv4", "-4"), ("ipv6", "-6")):
        routes = json.loads(run(["ip", "-j", flag, "route", "show", "default"]) or "[]")
        if routes:
            gw[fam] = strip_zone(routes[0].get("gateway", ""))
    neigh = []
    for n in json.loads(run(["ip", "-j", "neigh", "show"]) or "[]"):
        if n.get("dst") and "FAILED" not in (n.get("state") or []):
            neigh.append({"ip": strip_zone(n["dst"]), "mac": norm_mac(n.get("lladdr")),
                          "state": ",".join(n.get("state") or [])})
    return ifaces, gw, neigh


def collect_windows():
    def ps(cmd):
        out = run(["powershell", "-NoProfile", "-Command", cmd + " | ConvertTo-Json -Depth 3"], timeout=30)
        try:
            v = json.loads(out or "[]")
            return v if isinstance(v, list) else [v]
        except ValueError:
            return []
    adapters = {a.get("ifIndex"): a for a in ps("Get-NetAdapter | Select-Object ifIndex,Name,MacAddress,Status")}
    by_idx = {}
    for a in ps("Get-NetIPAddress | Select-Object InterfaceIndex,InterfaceAlias,IPAddress,PrefixLength,AddressFamily"):
        idx = a.get("InterfaceIndex")
        if str(a.get("InterfaceAlias", "")).lower().startswith("loopback"):
            continue
        ad = adapters.get(idx, {})
        f = by_idx.setdefault(idx, {"name": a.get("InterfaceAlias"), "mac": norm_mac(ad.get("MacAddress")),
                                    "up": ad.get("Status", "Up") == "Up", "ipv4": [], "ipv6": []})
        fam = "ipv6" if ":" in str(a.get("IPAddress")) else "ipv4"
        f[fam].append(f"{strip_zone(a.get('IPAddress'))}/{a.get('PrefixLength')}")
    gw = {"ipv4": "", "ipv6": ""}
    for r in ps("Get-NetRoute -DestinationPrefix 0.0.0.0/0,::/0 -ErrorAction SilentlyContinue | "
                "Select-Object DestinationPrefix,NextHop,RouteMetric"):
        fam = "ipv6" if r.get("DestinationPrefix") == "::/0" else "ipv4"
        nh = r.get("NextHop") or ""
        if nh not in ("0.0.0.0", "::") and not gw[fam]:
            gw[fam] = strip_zone(nh)
    neigh = [{"ip": strip_zone(n.get("IPAddress")), "mac": norm_mac(n.get("LinkLayerAddress")), "state": str(n.get("State"))}
             for n in ps("Get-NetNeighbor -ErrorAction SilentlyContinue | Select-Object IPAddress,LinkLayerAddress,State")
             if str(n.get("State")) not in ("Unreachable", "Permanent", "1", "5")]
    return list(by_idx.values()), gw, neigh


def collect_bsd():
    """macOS and other BSD-like systems: parse ifconfig / route / arp / ndp."""
    ifaces, cur = [], None
    for line in run(["ifconfig"]).splitlines():
        m = re.match(r"^([\w.\-]+): flags=\d+<([^>]*)>", line)
        if m:
            cur = {"name": m.group(1), "mac": "", "up": "UP" in m.group(2).split(","), "ipv4": [], "ipv6": []}
            if not cur["name"].startswith("lo"):
                ifaces.append(cur)
            continue
        if not cur:
            continue
        s = line.strip()
        if m := re.match(r"ether\s+(\S+)", s):
            cur["mac"] = norm_mac(m.group(1))
        elif m := re.match(r"inet\s+(\S+)\s+netmask\s+(0x[0-9a-f]+|\S+)", s):
            mask = m.group(2)
            plen = bin(int(mask, 16)).count("1") if mask.startswith("0x") else ipaddress.IPv4Network(f"0.0.0.0/{mask}").prefixlen
            cur["ipv4"].append(f"{m.group(1)}/{plen}")
        elif m := re.match(r"inet6\s+(\S+)\s+prefixlen\s+(\d+)", s):
            cur["ipv6"].append(f"{strip_zone(m.group(1))}/{m.group(2)}")
    gw = {"ipv4": "", "ipv6": ""}
    for fam, args in (("ipv4", ["route", "-n", "get", "default"]), ("ipv6", ["route", "-n", "get", "-inet6", "default"])):
        m = re.search(r"gateway:\s+(\S+)", run(args))
        if m:
            gw[fam] = strip_zone(m.group(1))
    neigh = []
    for line in run(["arp", "-an"]).splitlines():
        m = re.search(r"\(([\d.]+)\) at ([0-9a-f:]+)", line)
        if m:
            neigh.append({"ip": m.group(1), "mac": norm_mac(":".join(x.zfill(2) for x in m.group(2).split(":"))), "state": ""})
    for line in run(["ndp", "-an"]).splitlines()[1:]:
        p = line.split()
        if len(p) >= 2 and ":" in p[0]:
            neigh.append({"ip": strip_zone(p[0]), "mac": norm_mac(p[1]), "state": ""})
    return ifaces, gw, neigh


def collect():
    system = platform.system()
    if system == "Linux":
        return collect_linux()
    if system == "Windows":
        return collect_windows()
    return collect_bsd()


# ---------------------------------------------------------------- ping sweep
def own_subnet(ifaces, gw4):
    """The IPv4 subnet of the interface that holds the default gateway."""
    for f in ifaces:
        for a in f["ipv4"]:
            n = ipaddress.ip_interface(a).network
            if gw4 and ipaddress.ip_address(gw4) in n:
                return n
    for f in ifaces:
        for a in f["ipv4"]:
            n = ipaddress.ip_interface(a).network
            if n.is_private and n.prefixlen < 32:
                return n
    return None


def ping(ip):
    system = platform.system()
    cmd = (["ping", "-n", "1", "-w", "800", ip] if system == "Windows" else
           ["ping", "-c", "1", "-t", "1", ip] if system == "Darwin" else ["ping", "-c", "1", "-W", "1", ip])
    try:
        return subprocess.run(cmd, capture_output=True, timeout=3).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def sweep(net):
    hosts = [str(h) for h in net.hosts()]
    if len(hosts) > MAX_SWEEP_HOSTS:
        raise SystemExit(f"Your subnet {net} has {len(hosts)} addresses; the sweep is limited to {MAX_SWEEP_HOSTS}.")
    print(f"Pinging {len(hosts)} addresses in {net} (your own subnet only)...")
    with concurrent.futures.ThreadPoolExecutor(64) as ex:
        return [ip for ip, ok in zip(hosts, ex.map(ping, hosts)) if ok]


# ---------------------------------------------------------------- SSH config pull
def pull_configs(hosts, user, device_type):
    try:
        from netmiko import ConnectHandler
    except ImportError:
        raise SystemExit("--ssh needs Netmiko:  pip install netmiko")
    password = getpass.getpass(f"SSH password for {user} (used only for this session, never saved): ")
    secret = getpass.getpass("Enable secret (press Enter if not needed): ")
    out = []
    for host in hosts:
        print(f"Connecting to {host} ...")
        try:
            params = {"device_type": device_type, "host": host, "username": user, "password": password}
            if secret:
                params["secret"] = secret
            with ConnectHandler(**params) as conn:
                if secret:
                    conn.enable()
                text = conn.send_command("show running-config", read_timeout=60)
            clean, n = sanitize_text(text)
            out.append({"device": host, "text": clean, "redacted_lines": n})
            print(f"  got {len(clean.splitlines())} lines, {n} secret line(s) removed")
        except Exception as e:  # noqa: BLE001  (report and continue with the next device)
            print(f"  failed: {type(e).__name__}: {e}")
    del password, secret
    return out


# ---------------------------------------------------------------- payload, review, upload
FORBIDDEN_KEYS = {"password", "passwd", "secret", "community", "token", "api_key", "private_key", "psk"}


def check_no_secrets(obj):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k).lower() in FORBIDDEN_KEYS:
                raise SystemExit(f"Refusing to send: field '{k}' looks like a secret.")
            check_no_secrets(v)
    elif isinstance(obj, list):
        for v in obj:
            check_no_secrets(v)


def build_payload(args):
    ifaces, gw, neigh = collect()
    payload = {"agent": "v6ready-discover", "schema": SCHEMA,
               "collected_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
               "host": {"name": socket.gethostname()[:64], "os": platform.system()},
               "interfaces": ifaces, "gateways": gw, "neighbors": neigh, "sweep": [], "configs": []}
    if args.sweep:
        net = own_subnet(ifaces, gw["ipv4"])
        if net is None:
            print("No IPv4 subnet found to sweep; skipping.")
        else:
            payload["sweep"] = sweep(net)
    if args.ssh:
        payload["configs"] = pull_configs(args.ssh, args.ssh_user or input("SSH username: "), args.ssh_type)
    check_no_secrets(payload)
    return payload


def summary(p):
    lines = [f"Host: {p['host']['name']} ({p['host']['os']})",
             f"Default gateways: IPv4 {p['gateways']['ipv4'] or '-'}   IPv6 {p['gateways']['ipv6'] or '-'}"]
    for f in p["interfaces"]:
        lines.append(f"  {f['name']:<16} {'up' if f['up'] else 'down':<5} {', '.join(f['ipv4'] + f['ipv6']) or '(no addresses)'}")
    lines.append(f"Neighbours: {len(p['neighbors'])}   Ping sweep replies: {len(p['sweep'])}   Configs: {len(p['configs'])}")
    return "\n".join(lines)


def check_server(url):
    u = urllib.parse.urlparse(url)
    local = u.hostname in ("localhost", "127.0.0.1", "::1")
    if u.scheme != "https" and not (u.scheme == "http" and local):
        raise SystemExit("The server address must start with https:// (http:// is only allowed for localhost).")
    return url.rstrip("/") + "/api/agent/upload"


def upload(url, token, payload):
    req = urllib.request.Request(url, data=json.dumps(payload).encode(), method="POST", headers={
        "Content-Type": "application/json", "Authorization": f"Bearer {token}",
        "User-Agent": "v6ready-discover/1"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        try:
            msg = json.loads(e.read().decode()).get("error")
        except ValueError:
            msg = e.reason
        raise SystemExit(f"Upload failed ({e.code}): {msg}")
    except urllib.error.URLError as e:
        raise SystemExit(f"Could not reach the server: {e.reason}")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--server", help="web app address, e.g. https://NAME.pythonanywhere.com")
    ap.add_argument("--token", help="project token (default: $V6READY_TOKEN, else asked)")
    ap.add_argument("--sweep", action="store_true", help="ping every address in this computer's own IPv4 subnet")
    ap.add_argument("--ssh", nargs="+", metavar="HOST", help="pull running-config from these devices with Netmiko")
    ap.add_argument("--ssh-user", help="SSH username")
    ap.add_argument("--ssh-type", default="cisco_ios", help="Netmiko device type (default cisco_ios)")
    ap.add_argument("--output", help="also save the JSON to this file")
    ap.add_argument("--show-json", action="store_true", help="print the full JSON, not only the summary")
    args = ap.parse_args(argv)
    if not args.server and not args.output:
        ap.error("give --server to upload, or --output to save to a file")
    url = check_server(args.server) if args.server else None

    payload = build_payload(args)
    body = json.dumps(payload, indent=2)
    print("\n===== This is what will be sent =====")
    print(summary(payload))
    if args.show_json:
        print(body)
    else:
        print(f"(full JSON: {len(body)} bytes; run with --show-json to see every field)")
    print("No passwords are included. Config secrets were removed before this point.\n")

    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(body)
        print(f"Saved to {args.output}")
    if not url:
        return 0
    if input(f"Upload this to {args.server}? Type yes to continue: ").strip().lower() != "yes":
        print("Cancelled. Nothing was sent.")
        return 1
    token = args.token or os.environ.get("V6READY_TOKEN") or getpass.getpass("Project token (input hidden): ")
    res = upload(url, token.strip(), payload)
    print(f"Uploaded. Scan {res.get('scan_id')} created, readiness score {res.get('score')}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
