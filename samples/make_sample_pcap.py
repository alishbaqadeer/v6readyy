"""Write samples/demo/sample.pcap: a small capture with IPv4 and IPv6 traffic,
one Router Advertisement from the approved HQ router and one from a rogue
device. Run: python samples/make_sample_pcap.py"""
import ipaddress
import struct
from pathlib import Path

OUT = Path(__file__).resolve().parent / "demo" / "sample.pcap"


def mac(s):
    return bytes.fromhex(s.replace(":", ""))


def eth(src, dst, ethertype, payload):
    return mac(dst) + mac(src) + struct.pack("!H", ethertype) + payload


def ipv4(src, dst, proto, payload):
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 1, 0, 64, proto, 0,
                      ipaddress.IPv4Address(src).packed, ipaddress.IPv4Address(dst).packed)
    return hdr + payload


def ipv6(src, dst, nh, payload, hop=64):
    return (struct.pack("!IHBB", 0x60000000, len(payload), nh, hop)
            + ipaddress.IPv6Address(src).packed + ipaddress.IPv6Address(dst).packed + payload)


def router_adv(src_mac, prefix):
    body = struct.pack("!BBHBBHII", 134, 0, 0, 64, 0, 1800, 0, 0)
    body += struct.pack("!BB", 1, 1) + mac(src_mac)                     # source link-layer address
    net = ipaddress.IPv6Network(prefix)
    body += struct.pack("!BBBBIII", 3, 4, net.prefixlen, 0xC0, 2592000, 604800, 0) + net.network_address.packed
    return body


def tcp(n):
    return struct.pack("!HHIIBBHHH", 50000, 443, 1, 0, 0x50, 0x18, 65535, 0, 0) + b"x" * n


def packets():
    A, R, ROGUE, ALLN = "3c:22:fb:10:20:30", "00:1b:54:aa:00:01", "de:ad:be:ef:00:66", "33:33:00:00:00:01"
    for _ in range(30):
        yield eth(A, R, 0x0800, ipv4("192.168.10.57", "203.0.113.10", 6, tcp(400)))
    for _ in range(10):
        yield eth(A, R, 0x86DD, ipv6("2001:db8:1000:10::57", "2001:db8:ffff::10", 6, tcp(400)))
    yield eth(R, ALLN, 0x86DD, ipv6("fe80::1", "ff02::1", 58, router_adv(R, "2001:db8:1000:10::/64"), 255))
    yield eth(ROGUE, ALLN, 0x86DD, ipv6("fe80::dead:beef", "ff02::1", 58, router_adv(ROGUE, "fd66::/64"), 255))
    yield eth(A, "ff:ff:ff:ff:ff:ff", 0x0806, b"\x00" * 28)


def write(path=OUT):
    out = [struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)]
    for n, p in enumerate(packets()):
        out.append(struct.pack("<IIII", 1766224800 + n, 0, len(p), len(p)) + p)
    path.write_bytes(b"".join(out))
    return path


if __name__ == "__main__":
    print("wrote", write())
