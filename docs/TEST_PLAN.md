# V6READY test plan and results

Measured in a Linux container (Node.js 22, Python 3.12). Timings depend on the machine, so treat them as
indicative. Everything in sections 1 to 4 was **executed**; section 5 (the virtual lab) needs a Linux host
or Packet Tracer and its result cells are left for you to fill in.

## 1. Correctness against a reference implementation

The validator in `index.html` is compared with Python's standard `ipaddress` module on generated input
(`tests/crosscheck.py`, fixed random seed so it is repeatable). The JavaScript is loaded straight out of
`index.html`, so the test always covers the deployed code.

| Test | Size | Result |
|---|---|---|
| Valid/invalid decision, network address, host-bits flag, address type | 50,000 inputs (40,047 valid, 9,953 invalid) | **0 disagreements** |
| Overlap detection | 269,100 network pairs (56,259 true overlaps) | **0 disagreements** |
| Dual-stack /64 assignment | 602 plans (44 correctly refused as too large or not IPv6) | **0 disagreements** |

Input mix: random IPv4 and IPv6 CIDRs (compressed, expanded, upper-case and zero-stripped spellings),
10,000 addresses placed inside the special ranges (private, ULA, documentation, link-local, multicast and so
on), and 10,000 deliberately invalid strings (octet over 255, extra or missing groups, `:::`, bad hex,
prefix out of range, missing prefix, leading zeros).

**Known difference (by design).** Python accepts IPv6 text with an embedded IPv4 part
(`::ffff:192.0.2.1`) and the page rejects it. Zone IDs (`fe80::1%eth0`) are rejected by both. This is listed
under limitations.

## 2. Functional and security tests (page driven like a user)

`tests/ui_tests.js` runs the real `index.html` in a headless DOM and clicks the buttons: **25 of 25 passed.**

| No. | Check | Result |
|---|---|---|
| 1 | `192.168.30.5/24` flags host bits and shows `192.168.30.0/24` | Pass |
| 2 | `2001:db8:1000:30::/80` warns about SLAAC and documentation range | Pass |
| 3 | `/64` inside a `/60` marks both rows as overlapping | Pass |
| 4 | `300.1.1.1/24` rejected | Pass |
| 5 | `10.0.0.0/33` rejected | Pass |
| 6 | `2001:::1/64` rejected | Pass |
| 7 | `fd12:3456:789a::/48` accepted as ULA | Pass |
| 8 | Four IPv4 subnets get `::/64`, `:1::/64`, `:2::/64`, `:3::/64` | Pass |
| 9 | `/22` shows 1022 hosts; too many subnets refused; IPv4 site prefix refused | Pass |
| 10 | Interface with only IPv4 is warned | Pass |
| 11 | `deny icmp any any` without a permit is warned | Pass |
| 12 | IPv6 address without `ipv6 unicast-routing` is a FAIL; non-contiguous mask rejected; valid config gives 0 failures | Pass |
| 13 | `<script>` and `<img onerror>` in input stay as text, no active element is created | Pass |
| 14 | Checklist progress is saved | Pass |
| 15, 16 | Tampered or corrupt saved data is ignored; over-long note cut to 300 characters | Pass |
| 17, 18 | Input over 500 lines truncated to 500 rows; text boxes have size limits | Pass |
| 19 | Static scan of the shipped file: no `fetch`, `XMLHttpRequest`, `WebSocket`, `innerHTML`, `eval`, `new Function`, `document.write`, cookies or external URLs | Pass |
| 20, 21 | CSP `default-src 'none'` and `no-referrer` present | Pass |

**Do the tests catch bugs?** Three deliberate faults were put into copies of the page: the host-bits warning
removed, `innerHTML` used for output, and overlap detection broken. The suite failed each one
(3 of 3 detected).

## 3. Performance (500-line plan)

Median over 200 repetitions per run, five independent runs, in Node.js (not measured in a browser).

| Operation | Time for 500 lines | Throughput |
|---|---|---|
| JavaScript: parse and classify | 4.3 to 8.3 ms | about 60,000 to 115,000 lines/s |
| JavaScript: parse, classify and overlap check (125,000 pairs) | 5.8 to 10.1 ms | |
| Python: parse and classify | 9.9 to 16.6 ms | |
| Python: full check including overlaps | 85 to 178 ms (four runs) | |

**Defect found by measuring.** The first Python version took about **1,487 ms** for 500 lines because the
overlap pass re-parsed every network inside the nested loop. Parsing each network once cut this to
85 to 178 ms (roughly 8 to 17 times faster). Results were re-verified afterwards (0 disagreements above).

## 4. Detection accuracy

| Measure | Result |
|---|---|
| Agreement with the reference on 50,000 labelled inputs | 100% (0 false accepts, 0 false rejects) |
| Seeded configuration faults detected (missing `ipv6 unicast-routing`, bad mask, IPv4-only interface, blanket ICMP deny, bad prefix length) | all caught in test cases 10 to 12 |

## 5. Virtual lab (to be run by you)

Setup: `sudo lab/lab_netns.sh up`, then `sudo lab/measure.sh 5`. Or use `lab/packet_tracer_gns3.md`.
The lab scripts were syntax-checked but not run, because the build environment has no `ip` command.

| Family | Packet loss (%) | RTT min / avg / max (ms) | Throughput (Mbit/s) |
|---|---|---|---|
| IPv4 | | | |
| IPv6 | | | |

| Event | Measured |
|---|---|
| SLAAC address appears on h1 after `up-slaac` (seconds) | |
| Time to restore IPv6 after removing the ICMPv6 DROP rule (seconds) | |

Screenshots to attach: Wireshark views listed in `lab/capture_and_filters.md`.
