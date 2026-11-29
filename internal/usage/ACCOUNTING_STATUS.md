# Full Route accounting status

This branch is an implementation foundation, not production billing support.

- The IPv4 FORWARD accounting chain is created by the dataplane.
- Route counter rendering and reading are not wired into the agent runtime.
- The rule installer refuses to flush an occupied chain because that would discard unreported bytes.
- The outbox journals sampler checkpoints and reports together, and resumes interrupted commits before sending reports.
- The installer currently requires an external nft executable and must be validated against the deployed image.
- Counter rules match destination port ranges. The kernel test verifies that a named counter retains its final value after its rule is detached. Live TCP/UDP forwarding and counter lifecycle integration remain outstanding.

**Do not enable this feature for billing or merge as production-ready until the above gaps are resolved.**
