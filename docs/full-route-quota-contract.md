# Full Route shared allowance contract (opt-in staging)

Full Route must not use post-forwarding reports as authorization. The existing
route_accounting FORWARD chain is observational, and prerouting entitlement
guards alone do not enforce a byte budget on established flows.

## Required invariants

- Reserve against the same locked subscription balance as SNI and Proxy.
- Bind each reservation to the authenticated node, entitlement, address family
  and forwarding path. Do not infer ownership from an ambiguous client IP.
- Activate before installing any forwarding permission. Never admit traffic
  on reserve/activate failure, expiration, or unknown entitlement.
- Match original conntrack client and allocated destination in both directions;
  include TCP and UDP and established flows. Unrelated forwarding must remain
  unaffected. Local OUTPUT routes require equivalent enforcement or must be
  disabled in strict mode.
- Both directions must consume one shared kernel budget, not independent
  per-rule copies of the full allowance. Count accepted L3 bytes, including
  retransmissions; document the difference from stream payload accounting.
- Kernel expiry must stop traffic even when the agent is killed or disconnected.
  An entitlement refresh must not extend an existing reservation.
- Close admission before reading final counters. Preserve counters until a
  durable settlement record exists. Retry settlement with the same ID.
- Never recycle an activated allowance with unknown usage automatically.
  Quarantine it for explicit reconciliation; do not silently charge or refund
  uncertain bytes.
- Do not advertise strict quota capability until all forwarding paths are
  protected. Legacy agents must be drained or excluded from strict allocation.

## Kernel design to validate

Use a dedicated forwarding filter before any observational accounting. Scope
rules to WrapLink-owned DNAT connections using conntrack original tuples.
Evaluate a shared named quota object and an expiry gate before admitting a
packet. A failed quota match must reach a scoped drop rule, not fall through
to an unrelated accept. Validate kernel quota semantics (including rejected
packet accounting) before relying on its consumed counter for billing.
Install or replace permission atomically; do not reset live quota objects
during entitlement refresh. Use a separate persistent reservation journal.
For a first implementation, disable strict-mode local OUTPUT forwarding until
equivalent output/input coverage is proven.

## Acceptance matrix

Run in isolated Linux network namespaces with CAP_NET_ADMIN and real nftables:
TCP and UDP, IPv4 and IPv6, both directions, simultaneous flows sharing a
budget, packet larger than remaining quota, exact boundary, expiry with agent
SIGKILL, entitlement revocation, established conntrack after lease removal,
restart with stale rules, unrelated traffic, local OUTPUT bypass, and backend
unavailability. Verify accepted packet bytes at the destination, not merely
reported counters. Repeat with concurrent SNI and Proxy reservations against
one subscription. Unlimited plans must report actual usage without a data cap.
Test duplicate settlement, journal recovery and missing kernel counters.

Opt-in staging now installs a dedicated strict guard, a shared kernel quota per route allowance, and boot-aware settlement journals. The isolated UDP DNAT test uses a 100-byte lease and verifies that direct traffic to the same origin remains unaffected. The production gate stays closed until mixed-node admission and reconciliation for missing counters are verified.
