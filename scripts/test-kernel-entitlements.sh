#!/usr/bin/env bash
set -euo pipefail

# Run as root on a disposable Linux test host; no host firewall tables are modified.
command -v unshare >/dev/null || { echo "unshare is required" >&2; exit 1; }
command -v ip >/dev/null || { echo "iproute2 is required" >&2; exit 1; }
command -v nft >/dev/null || { echo "nft is required" >&2; exit 1; }
command -v go >/dev/null || { echo "go is required" >&2; exit 1; }

cd "$(dirname "$0")/.."
exec unshare --net --mount --fork -- bash -c '
  set -euo pipefail
  ip link set lo up
  ip -6 addr add fd42::2/128 dev lo
  ip -6 addr add fd42::3/128 dev lo
  sysctl -q -w net.ipv4.ip_forward=1
  export WRAPLINK_KERNEL_TEST=1
  go test -count=1 -run "^TestKernel(EntitlementExpiresWithoutRefresh|RestartRevokesStaleEntitlements|EstablishedUDPRevocation|EstablishedUDPRevocationIPv6|EstablishedTCPRevocation|EstablishedTCPRevocationIPv6|PreroutingUDPRevocation|PreroutingEstablishedUDPRevocation|PreroutingEstablishedTCPRevocation|RouteCounterSurvivesRuleRemoval|RouteUsageReconcilesGrantOwnership|RouteUsageReconcilesGrantOwnershipIPv6|RouteUsageCountsOnlyForwardedDNAT)$" -v ./internal/dataplane
'
