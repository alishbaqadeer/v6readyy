# Demo video script (about 3 minutes)

Record the screen plus your voice. Keep the page at 100% zoom and the browser window wide.

| Time | On screen | Say |
|---|---|---|
| 0:00 | Title slide or the repo page | "V6READY is a tool for planning an IPv4 to IPv6 move. It checks address plans, maps subnets, tracks the steps and validates router configs. It runs entirely in the browser." |
| 0:20 | Address check tab, run the sample | "These are IPv4 and IPv6 blocks. Row 3 has host bits set, row 6 is a /80 which breaks SLAAC, and rows 4 and 8 overlap." Point at each. |
| 0:55 | Edit a line to `300.1.1.1/24`, run again | "Invalid input is rejected, not guessed." |
| 1:10 | Dual-stack map tab | "One site prefix, one /64 per IPv4 subnet, in order. These are the addresses I used in the lab." |
| 1:30 | Config check tab, run the sample | "It finds a missing `ipv6 unicast-routing`, a /80 on an interface, an IPv4-only interface and an ACL that blocks all ICMP, which would break Neighbor Discovery." |
| 1:55 | Checklist tab, tick two steps, refresh the page | "Progress is saved in the browser only." |
| 2:05 | Terminal: `python v6ready.py check plans.txt`, then `history` | "The Python backend uses the standard ipaddress module and stores each run in SQLite." |
| 2:25 | Terminal: `python tests/crosscheck.py` output | "I compared the two implementations on 50,000 inputs: zero disagreements." |
| 2:40 | Wireshark with the pcap, filters from `lab/capture_and_filters.md` | "In the lab, IPv4 and IPv6 pings both work through the router, and you can see Router Advertisements and Neighbor Discovery." |
| 2:55 | Back to the repo | "Security: HTTPS, a strict Content-Security-Policy, no innerHTML and no outside requests. Thanks for watching." |
