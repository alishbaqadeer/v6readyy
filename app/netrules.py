"""The original V6READY rules (backend/v6ready.py) are the single source of
truth for address validation. The web app imports them from here."""
import ipaddress

from backend.v6ready import check_config, check_plan, classify, parse_cidr  # noqa: F401


def parse_addr(text):
    """Parse 'addr/len' or a bare 'addr'. Returns (ip, network or None, host_bits)
    or raises ValueError. Uses the original parse_cidr when a prefix is given."""
    text = text.strip()
    if "/" in text:
        net, host = parse_cidr(text)
        ip = ipaddress.ip_address(text.split("/")[0])
        return ip, net, host
    if "%" in text:
        raise ValueError("Zone IDs not accepted")
    return ipaddress.ip_address(text), None, False


def addr_type(ip):
    """Type label for a single address, using the original classification table."""
    return classify(ipaddress.ip_network(f"{ip}/{ip.max_prefixlen}"))
