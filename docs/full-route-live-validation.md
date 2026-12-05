# Full Route authorization: live validation

This runbook is for a **disposable test environment**, not a production gateway. PR #29 added nftables source entitlement guards and PR #30 tests their rule structure. Neither proves kernel-level behavior.

## Preconditions

- Run as root on a dedicated Debian/Linux test host with nftables and conntrack installed.
- Deploy the current Edge Agent build; enable Full Route source enforcement.
- Have a separate authorized test client and a separate unauthorized test client. Do **not** test remote PREROUTING exclusively from the Edge Agent host: local traffic takes OUTPUT instead.
- Use a test-only allocated IPv4 or IPv6 address and test origin service. Verify both can be safely accessed. Do not reuse a production destination.
- Record the exact lease ID, edge IP, origin IP, client IPs, and the local OUTPUT setting.
- Keep an out-of-band management session open. Never flush production firewall tables or the entitlement set to simulate revocation.

## Read-only inspection

```sh
sudo nft -a list table ip wraplink
sudo nft -a list chain ip wraplink guard_prerouting
sudo nft -a list chain ip wraplink guard_output
sudo nft list set ip wraplink entitled_v4
sudo conntrack -L -f ipv4 2>/dev/null
```

Expected: guard_prerouting is a filter chain on prerouting at mangle priority, after conntrack and before DNAT. When local OUTPUT routing is enabled, guard_output is also present. Each protected destination has a rule matching its allocated IPv4 address, followed by an inverted lookup of the source in entitled_v4, followed by drop. DNAT rules are in the separate NAT chain.

## Test matrix

| Scenario | Action | Required observation |
| --- | --- | --- |
| No grant | From unauthorized client, initiate TCP and UDP traffic to allocated IP | Packets are dropped; origin sees no traffic |
| Grant added | Grant test client access via the normal control plane; inspect entitled_v4 | Client IP appears and new TCP/UDP flows work |
| Wrong client | From a second client with no grant, retry | Still dropped |
| Grant revoked | Disconnect/revoke through the normal control plane; inspect entitled_v4 | Client IP disappears; new flows blocked |
| Existing TCP flow | Establish a long-running authorized flow; revoke while it is active | New packets must stop reaching origin; document any surviving flow |
| Existing UDP flow | Send repeated datagrams while authorized; revoke | Subsequent datagrams must stop reaching origin |
| Agent restart | Restart Edge Agent while route remains configured | No period of unauthorized access, including during startup/reconciliation |
| Agent unavailable | Stop agent/control plane in isolated test environment | Define and verify expected fail-closed behavior |
| Reassignment | Change lease to a different origin/lease ID for same allocated IP | No stale NAT or guard rule permits unauthorized traffic |

For each scenario, capture source/destination IPs, UTC timestamp, nftables counters or trace, packet captures at origin, and connection state. A successful TCP connect alone is insufficient evidence of source authorization.

## Capture evidence

```sh
sudo nft -a list table ip wraplink
sudo conntrack -L -f ipv4 2>/dev/null
sudo nft monitor trace
```

Tracing requires explicitly configured nftrace rules. Only enable temporary tracing on a disposable test host, and remove it afterward. Prefer narrowly scoped packet captures at the test origin rather than broad production captures.

## Release gate

Do not claim production-ready authorization until all matrix cases are reproduced, including restart and established-session revocation. A failing test should produce a dedicated fix PR with a regression test. Document kernel and nftables versions and whether the test was remote PREROUTING or local OUTPUT.

## Known design questions

- Each family has an nftables entitlement set with per-address kernel timeouts. Verify expiry and disconnect for the family under test.
- A rule matched against the original destination before DNAT may not cover all reply-direction packets. Validate actual bidirectional flow behavior.
- Reconciliation currently removes and reinstalls some lease rules in separate flush operations. Verify restart and replacement fail-closed properties under real traffic.
- Old or orphaned lease rules must not bypass source checks.

## Full Route IPs on separate interfaces

Enable automatic host egress setup with `edge.auto_route_egress: true`.
The agent discovers the interface that uniquely owns each allocated IP and
uses its default gateway when exactly one IPv4 next hop is available on that
interface. A default route on another interface is insufficient. Supply a
gateway override if the interface has no unambiguous default next hop.

```yaml
edge:
  auto_route_egress: true
  route_egress:
    "192.0.2.2":
      gateway: "192.0.2.1"
```

All override fields are optional. Set `interface`, `gateway`, `table` or
`rule_priority` when needed. Existing explicit mappings also enable egress
setup. The helper chooses stable IDs from 20000–21999 for omitted routing IDs,
skips occupied slots, and reuses installed rules for the same address.
Keep this range free of explicit mappings when using discovery and reserve
the high 16 bits of the packet mark for this helper.

The Docker deployment requires host networking, effective `NET_ADMIN`, and
Docker's `DOCKER-USER` chain. The standalone edge-agent Compose file sets
`user: "0:0"`. If using Platform Compose, set that user on the edge-agent
service before enabling this feature. For native deployment, install Bash,
iproute2, nftables, iptables and flock and run the agent with host network
administration privileges. Verify that IPv4 forwarding is enabled and each
gateway is reachable through its configured interface.

Before applying each new lease, the agent selects the mapping by the latest
assigned public IP and applies the helper. It acknowledges activation after
both host egress setup and DNAT installation succeed. Rules are reusable
across leases and the existing lease reconciliation applies new origin and
port settings when DNS Control replaces an assignment. The next lease after
an agent or host restart rechecks the helper setup. Active connections may
retain their original conntrack translations until they close or expire.

The helper marks authorized TCP and UDP DNAT flows in both directions. It routes
them through the address's interface, permits those marked flows through
Docker's forwarding chain, and source-NATs the origin-facing traffic to the
allocated IP. If removing an IP from the agent configuration, retire its route
and remove its host settings. Use the interface, gateway, table and priority
printed in the agent's `Full Route egress ready` log:

```bash
sudo bash scripts/full-route-egress.sh remove 192.0.2.2 eth2 192.0.2.1 10102 11002
```

Verify with a client on an active entitlement and a capture that shows the
original SYN, the translated SYN to the origin, the origin reply and the
translated reply to the client all on the expected interface. Check UDP
separately with an application request that expects a response.

## IPv6 validation

Repeat the IPv4 checks with an IPv6 client, a dedicated IPv6 edge address and an IPv6 origin. Inspect `sudo nft list table ip6 wraplink` and `sudo conntrack -L -f ipv6`. The guards should match the 16-byte source address against `entitled_v6`. Verify that only authorized clients can use TCP and UDP forwarding, that DNS answers with the edge AAAA address after agent acknowledgement, and that usage counters increase for the IPv6 entitlement. For automatic egress, also inspect `ip -6 rule show` and the IPv6 Docker forwarding and SNAT rules.

## Shared allocation validation

Repeat the kernel-level tests in a disposable shared-mode deployment. Verify backend route activation and generation fencing, both DNS controllers returning the assigned IP, lease withdrawal, edge restart and authorized versus unauthorized client traffic. Verify dataplane cleanup before switching allocation modes. Passing backend PostgreSQL and DNS HTTP tests does not replace these live checks.
