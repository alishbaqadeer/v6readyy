"""Cross-check the JavaScript validator (index.html) against Python's ipaddress module.
Question type	How many	What was compared
Random IPv4 addresses	15,000	valid or not, network address, host bits set, type
Random IPv6 addresses (written in different styles)	15,000	same
Addresses inside special ranges (private, documentation...)	10,000	same, to test the Type table
Deliberately broken addresses (300.1.1.1, 2001:::1, prefix /200)	10,000	both must say "invalid"
"""
import ipaddress, json, random, statistics, subprocess, sys, tempfile, time, itertools
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent / "backend"))
import v6ready as B

random.seed(20261218)
HTML = str(Path(__file__).parent.parent / "index.html")
TMP = str(Path(tempfile.gettempdir()) / "v6ready_js_in.json")   # works on Windows, macOS and Linux

def rv4():
    return f"{ipaddress.IPv4Address(random.getrandbits(32))}/{random.randint(0,32)}"

def rv6():
    g = [random.choice([0, 0, 0, random.getrandbits(16), random.getrandbits(16)]) for _ in range(8)]
    ip = ipaddress.IPv6Address(sum(x << (16 * (7 - i)) for i, x in enumerate(g)))
    form = random.choice(["comp", "exp", "upper", "strip"])
    s = {"comp": ip.compressed, "exp": ip.exploded, "upper": ip.compressed.upper(),
         "strip": ":".join(f"{x:x}" for x in g)}[form]
    return f"{s}/{random.randint(0,128)}"

def special():
    base, _ = random.choice(B.R6 + B.R4)
    ip = base.network_address + random.getrandbits(max(base.max_prefixlen - base.prefixlen, 1)) % base.num_addresses
    p = random.randint(max(base.prefixlen - 4, 0), base.max_prefixlen)
    return f"{ip}/{p}"

def bad():
    ch = random.choice(range(14))
    v4, v6 = rv4(), rv6()
    a, p = v4.split("/"); b, q = v6.split("/")
    return [f"{random.randint(256,999)}.{a.split('.',1)[1]}/{p}", a + ".5/" + p, a.rsplit(".",1)[0] + "/" + p, a + "/" + str(random.randint(33,200)),
            a, "01." + a.split(".",1)[1] + "/" + p, a + "/", a + "/x", b.replace(":", ":::",1) + "/" + q if ":" in b else "::1:::2/64",
            b + ":1:2:3:4:5/" + q, b + "/" + str(random.randint(129,200)), b.replace("0","g",1) + "/" + q, "1" + b + "/" + q if False else "abcde::1/64",
            ":1:2:3:4:5:6:7/64"][ch]

cases = [rv4() for _ in range(15000)] + [rv6() for _ in range(15000)] + [special() for _ in range(10000)] + [bad() for _ in range(10000)]
known = ["::ffff:192.0.2.1/96", "64:ff9b::192.0.2.33/96", "fe80::1%eth0/64", "::1.2.3.4/96"]   # forms the page intentionally rejects
cases += known

# overlap sets
def nets(fam):
    out = []
    for _ in range(300):
        if fam == 4:
            p = random.choice([8, 12, 16, 16, 20, 22, 24, 24, 24]); addr = 0x0A000000 | (random.getrandbits(24) & random.choice([0xFFFFFF, 0xFF0000, 0xFFF000]))
            out.append(str(ipaddress.ip_network((addr, p), strict=False)))
        else:
            p = random.choice([32, 40, 48, 48, 56, 60, 64, 64, 64, 72]); addr = (0x20010db8 << 96) | (random.getrandbits(96) & random.choice([(1<<96)-1, 0xFFFF << 80, 0xFFFFFF << 72]))
            out.append(str(ipaddress.ip_network((addr, p), strict=False)))
    return out
net_sets = [nets(4) for _ in range(3)] + [nets(6) for _ in range(3)]

plans = []
for _ in range(600):
    p = random.randint(32, 64)
    pf = ipaddress.IPv6Address(0x20010db8 << 96 | random.getrandbits(96))
    mx = 2 ** (64 - p)
    plans.append({"prefix": f"{pf}/{p}", "count": random.choice([1, 2, min(mx, 50), min(mx, 200), mx + 1 if mx < 300 else 5])})
plans.append({"prefix": "10.0.0.0/8", "count": 3}); plans.append({"prefix": "2001:db8::/80", "count": 3})

bench = []
while len(bench) < 500:
    s = rv4() if random.random() < .5 else rv6()
    bench.append(s)

Path(TMP).write_text(json.dumps({"cases": cases, "nets": net_sets, "plans": plans, "bench": bench}))
r = subprocess.run(["node", str(Path(__file__).parent / "run_js.js"), HTML, TMP], capture_output=True, text=True)
if r.returncode: print(r.stderr); sys.exit(1)
js = json.loads(r.stdout)

# ---- compare validity / network / host-bits / classification
mism = {"validity": [], "network": [], "host_bits": [], "type": []}; known_diff = []
valid_n = invalid_n = 0
for s, j in zip(cases, js["cases"]):
    try:
        net, host = B.parse_cidr(s); py = {"ok": True, "net": str(net), "host": host, "type": B.classify(net)}
    except ValueError:
        py = {"ok": False}
    if s in known:
        known_diff.append((s, py["ok"], j["ok"])); continue
    valid_n += py["ok"]; invalid_n += not py["ok"]
    if py["ok"] != j["ok"]: mism["validity"].append((s, py, j)); continue
    if not py["ok"]: continue
    if py["net"] != j["net"]: mism["network"].append((s, py["net"], j["net"]))
    if py["host"] != j["host"]: mism["host_bits"].append((s, py["host"], j["host"]))
    if py["type"] != j["type"]: mism["type"].append((s, py["type"], j["type"]))

total = len(cases) - len(known)
print(f"inputs tested: {total}  (valid {valid_n}, invalid {invalid_n}) + {len(known)} known-difference forms")
for k, v in mism.items(): print(f"  {k:<10} mismatches: {len(v)}")
for k, v in mism.items():
    for e in v[:5]: print("   ", k, e)
print("known-difference forms (python accepts?, page accepts?):", known_diff)

# ---- overlaps
pairs_total = pairs_ov = ov_mism = 0
for lst, jp in zip(net_sets, js["overlaps"]):
    ns = [ipaddress.ip_network(x) for x in lst]
    pyp = {f"{i},{j}" for i, j in itertools.combinations(range(len(ns)), 2) if ns[i].version == ns[j].version and ns[i].overlaps(ns[j])}
    pairs_total += len(ns) * (len(ns) - 1) // 2; pairs_ov += len(pyp)
    ov_mism += len(pyp ^ set(jp))
print(f"overlap: {pairs_total} pairs compared, {pairs_ov} true overlaps, {ov_mism} disagreements")

# ---- dual-stack map
plan_mism = refused = 0
for p, j in zip(plans, js["plans"]):
    try:
        pf = ipaddress.ip_network(p["prefix"], strict=False)
        if pf.version != 6 or pf.prefixlen > 64 or p["count"] > 2 ** (64 - pf.prefixlen): py = {"refuse": True}
        else: py = {"refuse": False, "subnets": [str(x) for x in itertools.islice(pf.subnets(new_prefix=64), p["count"])]}
    except ValueError: py = {"refuse": True}
    refused += py["refuse"]
    if py != j: plan_mism += 1
print(f"dual-stack map: {len(plans)} plans compared ({refused} correctly refused), {plan_mism} disagreements")

# ---- timing
def stat(a): a = sorted(a); return statistics.median(a), a[int(len(a) * .95) - 1]
print("JS  parse+classify 500 lines  median/p95 ms: %.2f / %.2f" % stat(js["bench"]["parse"]))
print("JS  + overlap pass 500 lines  median/p95 ms: %.2f / %.2f" % stat(js["bench"]["full"]))
tp, tf = [], []
for _ in range(60):
    s = time.perf_counter(); 
    for l in bench:
        n, _ = B.parse_cidr(l); B.classify(n)
    tp.append((time.perf_counter() - s) * 1000)
    s = time.perf_counter(); B.check_plan(bench); tf.append((time.perf_counter() - s) * 1000)
print("PY  parse+classify 500 lines  median/p95 ms: %.2f / %.2f" % stat(tp))
print("PY  full check_plan 500 lines median/p95 ms: %.2f / %.2f" % stat(tf))
