# V6READY readiness score

The score runs from 0 to 100 and is computed at three levels. Every point that is
lost is listed with its reason in the web app (Overview tab) and in the API.

## Formula

    interface = max(0, 100 - sum of interface deductions)
    device    = max(0, round(mean of its interface scores) - device deductions)
    project   = max(0, round(sum(device score x scored interfaces) / sum(scored interfaces))
                       - project deductions)

* A device with more scored interfaces counts more in the project score.
* Not scored: shut-down interfaces, interfaces with no address, and devices that
  were only seen in the agent's neighbour table or ping sweep ("observed").
* A loopback interface with only IPv4 is not penalised (same rule as the
  original V6READY config check).
* The Overview tab also shows how many of the project's lost points come from
  each device: `(100 - device score) x device weight / total weight`.

## Interface deductions

| Code | Points | Reason |
|---|---|---|
| NO_IPV6 | 50 | Has IPv4 but no global IPv6 address (IPv4-only). |
| LINK_LOCAL_ONLY | 40 | IPv6 is enabled but only a link-local address exists. |
| V6_INVALID | 25 | An IPv6 address is not valid. |
| V6_PREFIX_LEN | 15 | IPv6 prefix is not /64 (/127 and /128 are accepted). |
| V6_NOT_LAN | 10 | Multicast, loopback or unspecified address on an interface. |
| V4_INVALID | 10 | An IPv4 address or mask is not valid (includes non-contiguous masks). |
| V6_DOC_PREFIX | 5 | Uses 2001:db8::/32, the documentation prefix. |

## Device deductions

| Code | Points | Reason |
|---|---|---|
| NO_UNICAST_ROUTING | 30 | Router has IPv6 addresses but no `ipv6 unicast-routing`. |
| NO_V6_GATEWAY | 20 | Host has an IPv4 default gateway but no IPv6 default route. |
| ICMPV6_BLOCKED | 15 | An IPv6 ACL denies all ICMPv6 with no earlier permit (per ACL). |

## Project deductions

| Code | Points | Reason |
|---|---|---|
| SUBNET_OVERLAP | 10 | Two different subnets overlap; once per pair, at most 30 in total. |

## Why these weights

Missing IPv6 on an interface is the main blocker, so it costs half the points.
Problems that stop IPv6 working for a whole device (no routing, blocked
Neighbor Discovery) are charged once at device level. Cosmetic or lab-only
issues (documentation prefix) cost little. The weights are a planning aid,
not a standard.
