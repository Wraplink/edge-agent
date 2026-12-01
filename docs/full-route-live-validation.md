# Full Route authorization: live validation

This runbook is for a **disposable test environment**, not a production gateway. PR #29 added nftables source entitlement guards and PR #30 tests their rule structure. Neither proves kernel-level behavior.

## Preconditions

- Run as root on a dedicated Debian/Linux test host with nftables and conntrack installed.
- Deploy the current Edge Agent build; enable Full Route source enforcement.
- Have a separate authorized test client and a separate unauthorized test client. Do **not** test remote PREROUTING exclusively from the Edge Agent host: local traffic takes OUTPUT instead.
- Use a test-only allocated IPv4 address and test origin service. Verify both can be safely accessed. Do not reuse a production destination.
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

Expected: guard_prerouting is a filter chain on prerouting at raw priority, before conntrack and DNAT. When local OUTPUT routing is enabled, guard_output is also present. Each protected destination has a rule matching its allocated IPv4 address, followed by an inverted lookup of the source in entitled_v4, followed by drop. DNAT rules are in the separate NAT chain.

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

- An nftables set contains IPv4 addresses, not grant expiration timestamps. Verify that the agent/control plane refreshes it promptly on expiry and disconnect.
- A rule matched against the original destination before DNAT may not cover all reply-direction packets. Validate actual bidirectional flow behavior.
- Reconciliation currently removes and reinstalls some lease rules in separate flush operations. Verify restart and replacement fail-closed properties under real traffic.
- Old or orphaned lease rules must not bypass source checks.

## Full Route IPs on separate interfaces

On a Docker edge with a separate uplink for each Full Route IPv4 address, use
`scripts/full-route-egress.sh` as root on the host after Docker and the edge agent
have started. The helper requires Bash, iproute2, nftables, iptables using the
host's Docker firewall backend, and flock. Enable IPv4 forwarding and verify that
the provider gateway is reachable on each interface before applying the setup.

For each dedicated route address, choose an unused routing table and rule
priority. Reserve the high 16 bits of the packet mark for this helper on the
host. Use the same arguments with `remove` to undo that address's setup.

```bash
sudo bash scripts/full-route-egress.sh apply 192.0.2.2 eth2 192.0.2.1 10102 11002
```

The helper marks authorized TCP and UDP DNAT flows in both directions. It routes
them through the address's interface, permits those marked flows through
Docker's forwarding chain, and source-NATs the origin-facing traffic to the
allocated IP. It matches the original connection destination, so Backend may
change the upstream origin without regenerating the host configuration.

Reapply after a host reboot or after the host firewall or the agent's nftables
table is recreated. On systems with a startup manager, run the same command
after Docker and once the agent has created `ip wraplink entitled_v4`. Verify
with a client on an active entitlement and a capture that shows the original
SYN, the translated SYN to the origin, the origin reply and the translated reply
to the client all on the expected interface. Check UDP separately with an
application request that expects a response.
