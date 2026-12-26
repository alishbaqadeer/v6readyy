"""Remove passwords, keys and SNMP community strings from configs BEFORE
anything is parsed or saved. agent/discover.py carries a copy of these rules
(tests check both give the same result)."""
import re

MARK = "<removed>"

# Each pattern keeps group 1 (the command) and replaces the rest of the line.
_KEEP_CMD = [re.compile(p, re.I) for p in (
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
)]
_CERT_START = re.compile(r"^\s*certificate\s+(?:ca\s+|self-signed\s+)?\S+\s*$", re.I)
_CERT_END = re.compile(r"^\s*quit\s*$", re.I)
_PEM_START = re.compile(r"-----BEGIN [A-Z0-9 ]*(?:PRIVATE KEY|CERTIFICATE)-----")
_PEM_END = re.compile(r"-----END [A-Z0-9 ]*(?:PRIVATE KEY|CERTIFICATE)-----")

SECRET_KEYS = {"password", "passwd", "pass", "secret", "community", "token", "api_key", "apikey",
               "private_key", "psk", "key_string", "enable_secret", "snmp_community"}


def sanitize_text(text):
    """Return (clean_text, number_of_lines_changed)."""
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


def sanitize_obj(obj):
    """Clean a parsed JSON value: drop secret-looking keys, clean config text."""
    count = 0

    def walk(v):
        nonlocal count
        if isinstance(v, dict):
            res = {}
            for k, x in v.items():
                if str(k).lower().replace("-", "_") in SECRET_KEYS:
                    count += 1
                    continue
                res[k] = walk(x)
            return res
        if isinstance(v, list):
            return [walk(x) for x in v]
        if isinstance(v, str) and "\n" in v:
            t, c = sanitize_text(v)
            count += c
            return t
        return v

    return walk(obj), count
