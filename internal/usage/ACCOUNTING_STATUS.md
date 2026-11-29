# Full Route accounting

The Edge Agent can collect IPv4 FORWARD traffic when
`backend.route_usage_enabled` is enabled. It requires an outbox and the
dedicated Backend usage ingestion key. Apply Backend migration 000102
before enabling it.

- Named nftables counters are scoped to DNAT direction, public IP, origin,
  protocol, destination port range, and the client grant.
- When a client's entitlement changes, the agent detaches the old grant's
  rules in the same transaction that replaces the kernel allowlist. It
  checkpoints detached counters before deleting them.
- The outbox journals the sample and its reports together and resumes
  interrupted writes before sending. Backend verifies the entitlement ID
  and measurement interval. The isolated Linux test verifies that a real
  bidirectional UDP exchange is counted while direct forwarding to the same
  origin is excluded.

An interval that overlaps a Backend entitlement revocation can be rejected
because grant updates are delivered asynchronously. A kernel restart can
also erase bytes that were counted after the last durable sample. Treat
the counters as usage reporting while those boundary cases are unresolved.
