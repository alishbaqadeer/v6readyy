#!/usr/bin/env bash
# Measures delay, loss and throughput over IPv4 and IPv6 across the lab router.
# Needs: ping, iperf3, python3.  Run after:  sudo ./lab_netns.sh up
# Usage: sudo ./measure.sh [runs]   -> prints a CSV you can paste into docs/TEST_PLAN.md
set -euo pipefail
RUNS="${1:-5}"; T4=10.20.0.10; T6=2001:db8:1000:1::10
ip netns exec h2 iperf3 -s -D --pidfile /tmp/iperf-h2.pid >/dev/null
trap 'kill $(cat /tmp/iperf-h2.pid) 2>/dev/null || true' EXIT; sleep 1
echo "family,run,loss_pct,rtt_min_ms,rtt_avg_ms,rtt_max_ms,throughput_mbps"
for r in $(seq "$RUNS"); do
  for fam in 4 6; do
    tgt=$T4; [ "$fam" = 6 ] && tgt=$T6
    p=$(ip netns exec h1 ping -"$fam" -c 100 -i 0.05 -q "$tgt" | tr '\n' ' ')
    loss=$(sed -E 's/.* ([0-9.]+)% packet loss.*/\1/' <<<"$p")
    rtt=$(sed -E 's/.*= ([0-9.]+)\/([0-9.]+)\/([0-9.]+)\/.*/\1,\2,\3/' <<<"$p")
    mbps=$(ip netns exec h1 iperf3 -"$fam" -c "$tgt" -t 10 -J | python3 -c 'import sys,json; print(round(json.load(sys.stdin)["end"]["sum_received"]["bits_per_second"]/1e6,1))')
    echo "IPv$fam,$r,$loss,$rtt,$mbps"
  done
done
