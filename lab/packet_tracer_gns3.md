# Same lab in Cisco Packet Tracer / GNS3

Topology: PC-A --- R1 --- PC-B  (two LANs, one router)

## R1 configuration

    enable
    configure terminal
    hostname R1
    ipv6 unicast-routing
    interface GigabitEthernet0/0
     ip address 192.168.10.1 255.255.255.0
     ipv6 address 2001:DB8:1000::1/64
     no shutdown
    interface GigabitEthernet0/1
     ip address 10.20.0.1 255.255.252.0
     ipv6 address 2001:DB8:1000:1::1/64
     no shutdown
    end

With `ipv6 unicast-routing` on, R1 sends Router Advertisements, so PCs set to
"IPv6 Automatic Configuration" build their own address (SLAAC).

## Verify (screenshot each)

    show ipv6 interface brief
    show ipv6 neighbors
    show ip interface brief
    ping ipv6 2001:DB8:1000:1::10        (from PC-A command line: ping 2001:DB8:1000:1::10)

Paste this config into the V6READY **Config check** tab. It should report 0 failures.
