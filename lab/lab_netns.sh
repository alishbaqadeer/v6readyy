#!/usr/bin/env bash
# Dual-stack lab on one Linux machine using network namespaces:   h1 --- r1 --- h2
# Addresses come from the V6READY "Dual-stack map" output.
#   LAN A: 192.168.10.0/24 + 2001:db8:1000::/64      LAN B: 10.20.0.0/22 + 2001:db8:1000:1::/64
# Usage: sudo ./lab_netns.sh up | up-slaac | down | status
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "Run as root: sudo $0 $*"; exit 1; }
HERE="$(cd "$(dirname "$0")" && pwd)"

up() {
  local slaac="${1:-no}"
  for n in h1 r1 h2; do ip netns add "$n"; ip -n "$n" link set lo up; done
  ip link add h1-r1 type veth peer name r1-h1
  ip link add h2-r1 type veth peer name r1-h2
  ip link set h1-r1 netns h1; ip link set r1-h1 netns r1
  ip link set h2-r1 netns h2; ip link set r1-h2 netns r1

  ip -n r1 addr add 192.168.10.1/24 dev r1-h1;        ip -n r1 addr add 2001:db8:1000::1/64 dev r1-h1 nodad
  ip -n r1 addr add 10.20.0.1/22 dev r1-h2;           ip -n r1 addr add 2001:db8:1000:1::1/64 dev r1-h2 nodad
  ip -n h1 addr add 192.168.10.10/24 dev h1-r1
  ip -n h2 addr add 10.20.0.10/22 dev h2-r1
  if [ "$slaac" = "no" ]; then
    ip -n h1 addr add 2001:db8:1000::10/64 dev h1-r1 nodad
    ip -n h2 addr add 2001:db8:1000:1::10/64 dev h2-r1 nodad
  fi
  for spec in h1:h1-r1 r1:r1-h1 r1:r1-h2 h2:h2-r1; do ip -n "${spec%%:*}" link set "${spec##*:}" up; done

  ip netns exec r1 sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
  ip -n h1 route add default via 192.168.10.1
  ip -n h2 route add default via 10.20.0.1
  if [ "$slaac" = "no" ]; then
    ip -n h1 -6 route add default via 2001:db8:1000::1
    ip -n h2 -6 route add default via 2001:db8:1000:1::1
  else
    # SLAAC: radvd on r1 sends Router Advertisements; hosts build their own addresses
    command -v radvd >/dev/null || { echo "install radvd first: sudo apt install radvd"; exit 1; }
    ip netns exec r1 radvd -C "$HERE/radvd.conf" -p /tmp/radvd-r1.pid
  fi
  echo "Lab is up. Try: sudo ip netns exec h1 ping -6 -c3 2001:db8:1000:1::10"
}
down() { [ -f /tmp/radvd-r1.pid ] && kill "$(cat /tmp/radvd-r1.pid)" 2>/dev/null || true
         for n in h1 r1 h2; do ip netns del "$n" 2>/dev/null || true; done; echo "Lab removed."; }
status() { for n in h1 r1 h2; do echo "== $n"; ip -n "$n" -br addr; done; }

case "${1:-}" in up) up no;; up-slaac) up yes;; down) down;; status) status;; *) echo "usage: $0 up|up-slaac|down|status"; exit 1;; esac
