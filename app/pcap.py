"""Read a packet capture (.pcap or .pcapng) from memory and keep only statistics:
IPv4 vs IPv6 share, and who sent IPv6 Router Advertisements.

The capture is never written to disk by V6READY and is discarded after this
function returns; only the returned dictionary is stored.
"""
import ipaddress
import struct

MAX_BYTES = 5 * 1024 * 1024
MAX_PACKETS = 200_000


class PcapError(ValueError):
    pass


def _iter_pcap(data):
    magic = data[:4]
    endian = {b"\xd4\xc3\xb2\xa1": "<", b"\x4d\x3c\xb2\xa1": "<",
              b"\xa1\xb2\xc3\xd4": ">", b"\xa1\xb2\x3c\x4d": ">"}.get(magic)
    if endian is None or len(data) < 24:
        raise PcapError("Not a pcap file.")
    nano = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
    linktype = struct.unpack(endian + "I", data[20:24])[0] & 0x0FFFFFFF
    off = 24
    while off + 16 <= len(data):
        sec, frac, incl, orig = struct.unpack(endian + "IIII", data[off:off + 16])
        off += 16
        if incl > 262144 or off + incl > len(data):
            yield None
            return
        yield linktype, sec + frac / (1e9 if nano else 1e6), data[off:off + incl], orig
        off += incl


def _iter_pcapng(data):
    off, endian, links = 0, "<", []
    while off + 12 <= len(data):
        btype = struct.unpack("<I", data[off:off + 4])[0]
        if btype == 0x0A0D0D0A:
            bom = data[off + 8:off + 12]
            endian = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">" if bom == b"\x1a\x2b\x3c\x4d" else None
            if endian is None:
                raise PcapError("Damaged pcapng header.")
            links = []
        btype, blen = struct.unpack(endian + "II", data[off:off + 8])
        if blen < 12 or blen % 4 or off + blen > len(data):
            yield None
            return
        body = data[off + 8:off + blen - 4]
        if btype == 1 and len(body) >= 8:                       # Interface Description
            links.append(struct.unpack(endian + "H", body[:2])[0])
        elif btype == 6 and len(body) >= 20:                    # Enhanced Packet
            iface, hi, lo, cap, orig = struct.unpack(endian + "IIIII", body[:20])
            lt = links[iface] if iface < len(links) else 1
            yield lt, ((hi << 32) | lo) / 1e6, body[20:20 + cap], orig
        elif btype == 3 and len(body) >= 4:                     # Simple Packet
            orig = struct.unpack(endian + "I", body[:4])[0]
            yield (links[0] if links else 1), None, body[4:4 + orig], orig
        off += blen


def _l3(linktype, pkt):
    """Return (ethertype-ish 'v4'/'v6'/'arp'/'other', l3 bytes, source MAC)."""
    mac = ""
    if linktype == 1:                                           # Ethernet
        if len(pkt) < 14:
            return "other", b"", ""
        mac = pkt[6:12].hex(":")
        et, off = struct.unpack("!H", pkt[12:14])[0], 14
        while et in (0x8100, 0x88A8, 0x9100) and len(pkt) >= off + 4:
            et, off = struct.unpack("!H", pkt[off + 2:off + 4])[0], off + 4
        body = pkt[off:]
    elif linktype == 113 and len(pkt) >= 16:                    # Linux cooked
        alen = struct.unpack("!H", pkt[4:6])[0]
        mac = pkt[6:6 + min(alen, 6)].hex(":") if alen == 6 else ""
        et, body = struct.unpack("!H", pkt[14:16])[0], pkt[16:]
    elif linktype == 276 and len(pkt) >= 20:                    # Linux cooked v2
        mac = pkt[12:18].hex(":") if pkt[11] == 6 else ""
        et, body = struct.unpack("!H", pkt[0:2])[0], pkt[20:]
    elif linktype in (0, 108) and len(pkt) >= 4:                # BSD loopback
        fam = struct.unpack("<I" if linktype == 0 else "!I", pkt[:4])[0]
        et, body = (0x0800 if fam == 2 else 0x86DD if fam in (10, 24, 28, 30) else 0), pkt[4:]
    elif linktype in (101, 12, 14, 228, 229):                   # raw IP
        v = pkt[0] >> 4 if pkt else 0
        et, body = (0x0800 if v == 4 else 0x86DD if v == 6 else 0), pkt
    else:
        return "unsupported", b"", ""
    return {0x0800: "v4", 0x86DD: "v6", 0x0806: "arp"}.get(et, "other"), body, mac


def _router_advert(ip6):
    """If this IPv6 packet is a Router Advertisement return its details."""
    if len(ip6) < 40:
        return None
    nh, off = ip6[6], 40
    for _ in range(8):                                          # skip extension headers
        if nh in (0, 43, 60) and len(ip6) >= off + 2:
            nh, off = ip6[off], off + (ip6[off + 1] + 1) * 8
        elif nh == 44 and len(ip6) >= off + 8:
            if struct.unpack("!H", ip6[off + 2:off + 4])[0] & 0xFFF8:
                return None
            nh, off = ip6[off], off + 8
        else:
            break
    if nh != 58 or len(ip6) < off + 16 or ip6[off] != 134:
        return None
    icmp = ip6[off:]
    ra = {"src": str(ipaddress.IPv6Address(ip6[8:24])), "lifetime": struct.unpack("!H", icmp[6:8])[0],
          "prefixes": [], "mac": ""}
    o = 16
    while o + 2 <= len(icmp) and icmp[o + 1]:
        t, ln = icmp[o], icmp[o + 1] * 8
        if t == 1 and ln >= 8:
            ra["mac"] = icmp[o + 2:o + 8].hex(":")
        elif t == 3 and ln >= 32 and o + 32 <= len(icmp):
            ra["prefixes"].append(f"{ipaddress.IPv6Address(icmp[o + 16:o + 32])}/{icmp[o + 2]}")
        o += ln
    return ra


def normalise_approved(items):
    out = set()
    for it in items or []:
        s = str(it).strip().lower().replace("-", ":")
        try:
            out.add(str(ipaddress.ip_address(s.split("%")[0])))
        except ValueError:
            if len(s) == 17:
                out.add(s)
    return out


def analyse(data, approved=()):
    if len(data) > MAX_BYTES:
        raise PcapError("Capture is larger than 5 MB.")
    if data[:4] == b"\x0a\x0d\x0d\x0a":
        it, fmt = _iter_pcapng(data), "pcapng"
    else:
        it, fmt = _iter_pcap(data), "pcap"
    approved = normalise_approved(approved)
    c = {k: {"packets": 0, "bytes": 0} for k in ("ipv4", "ipv6", "other")}
    tunnels, truncated, unsupported, first, last, n = 0, False, 0, None, None, 0
    ras = {}
    for rec in it:
        if rec is None:
            truncated = True
            break
        n += 1
        if n > MAX_PACKETS:
            truncated = True
            break
        lt, ts, pkt, orig = rec
        if ts is not None:
            first = ts if first is None else min(first, ts)
            last = ts if last is None else max(last, ts)
        kind, body, mac = _l3(lt, pkt)
        if kind == "unsupported":
            unsupported += 1
        bucket = "ipv4" if kind == "v4" else "ipv6" if kind == "v6" else "other"
        c[bucket]["packets"] += 1
        c[bucket]["bytes"] += orig
        if kind == "v4" and len(body) >= 20 and body[9] == 41:
            tunnels += 1
        if kind == "v6":
            ra = _router_advert(body)
            if ra:
                src_mac = ra["mac"] or mac
                key = (src_mac, ra["src"])
                e = ras.setdefault(key, {"mac": src_mac, "ip": ra["src"], "count": 0, "prefixes": [],
                                         "lifetime": ra["lifetime"]})
                e["count"] += 1
                e["prefixes"] = sorted(set(e["prefixes"]) | set(ra["prefixes"]))[:16]
    if n == 0:
        raise PcapError("The capture contains no packets.")
    ip_pk = c["ipv4"]["packets"] + c["ipv6"]["packets"]
    ip_by = c["ipv4"]["bytes"] + c["ipv6"]["bytes"]
    sources = []
    for e in ras.values():
        e["approved"] = bool(approved & {e["mac"], e["ip"]})
        sources.append(e)
    sources.sort(key=lambda e: (e["approved"], -e["count"]))
    return {
        "format": fmt, "packets": n, "truncated": truncated, "unsupported_link_packets": unsupported,
        "duration_s": round(last - first, 3) if first is not None else None,
        "counts": c, "ipv6_in_ipv4_tunnel_packets": tunnels,
        "share": {"ipv6_packets_pct": round(100 * c["ipv6"]["packets"] / ip_pk, 1) if ip_pk else None,
                  "ipv6_bytes_pct": round(100 * c["ipv6"]["bytes"] / ip_by, 1) if ip_by else None},
        "router_advertisements": sources,
        "unapproved_ra_sources": sum(not e["approved"] for e in sources),
        "approved_list_empty": not approved,
    }
