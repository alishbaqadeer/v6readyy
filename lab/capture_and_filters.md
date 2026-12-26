# Capturing the lab traffic

Capture on the router's interface towards LAN A while you generate traffic:

    sudo ip netns exec r1 tcpdump -i r1-h1 -w lab/dualstack.pcap &
    sudo ip netns exec h1 ping -4 -c3 10.20.0.10
    sudo ip netns exec h1 ping -6 -c3 2001:db8:1000:1::10
    sudo pkill tcpdump

Open `dualstack.pcap` in Wireshark and screenshot these views (one screenshot each):

| What to show | Display filter |
|---|---|
| IPv4 and IPv6 pings side by side | `icmp || icmpv6.type == 128 || icmpv6.type == 129` |
| Router Advertisements (SLAAC) | `icmpv6.type == 134` |
| Router Solicitation from a host | `icmpv6.type == 133` |
| Neighbor Discovery (replaces ARP) | `icmpv6.type == 135 || icmpv6.type == 136` |
| Only IPv6 traffic | `ipv6` |
| Only IPv4 traffic | `ip` |

For the SLAAC screenshot start the lab with `sudo ./lab_netns.sh up-slaac`, then run
`sudo ip netns exec h1 ip -6 addr` to show the self-built `2001:db8:1000:0:xxxx` address.

## Firewall demonstration (ties back to the Config check tab)

Show that blocking ICMPv6 breaks IPv6 even though the link is up:

    sudo ip netns exec r1 ip6tables -A FORWARD -p icmpv6 -j DROP
    sudo ip netns exec h1 ping -6 -c3 2001:db8:1000:1::10     # fails
    sudo ip netns exec r1 ip6tables -F FORWARD                # restore

Then paste the equivalent `deny icmp any any` ACL into the Config check tab and screenshot the warning.
