#!/usr/bin/env bash
# Configure host routing for one dedicated Full Route IP.
set -euo pipefail
export LC_ALL=C

if [[ $# != 6 || ( $1 != apply && $1 != remove ) ]]; then
    echo "Usage: $0 apply|remove PUBLIC_IP INTERFACE GATEWAY TABLE RULE_PRIORITY" >&2
    exit 2
fi
action=$1
address=$2
device=$3
gateway=$4
table=$5
priority=$6

valid_ipv4() {
    local octet
    local -a octets
    [[ $1 =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
    IFS=. read -r -a octets <<< "$1"
    for octet in "${octets[@]}"; do
        (( 10#$octet <= 255 )) || return 1
    done
}

if ! valid_ipv4 "$address" || ! valid_ipv4 "$gateway" ||
    [[ ! $device =~ ^[a-zA-Z0-9_.-]{1,15}$ ||
       ! $table =~ ^[1-9][0-9]{3,4}$ ||
       ! $priority =~ ^[1-9][0-9]{3,4}$ ]] ||
    (( table > 32765 || priority >= 32766 )); then
    echo "Invalid Full Route interface, addresses, table or rule priority" >&2
    exit 2
fi

# Reserve the high half of the packet mark for this configuration.
printf -v mark '0x%08x' "$(( (0x8000 | table) << 16 ))"
mask=0xffff0000
chain="egress_${table}"
flow=(-m conntrack --ctstate DNAT --ctorigdst "$address")
forward=(-i "$device" -o "$device" -m mark --mark "$mark/$mask" "${flow[@]}" -m comment --comment "wraplink-$chain" -j ACCEPT)
snat=(-o "$device" -m mark --mark "$mark/$mask" "${flow[@]}" --ctdir ORIGINAL       -m comment --comment "wraplink-$chain" -j SNAT --to-source "$address")
lookup=(pref "$priority" fwmark "$mark/$mask" lookup "$table")
route=(table "$table" default via "$gateway" dev "$device" onlink)

normalize_ip_output() {
    sed -E 's/[[:blank:]]+$//; s/[[:blank:]]+/ /g'
}

# Use the iptables backend that owns Docker's forwarding chain.
iptables_command=
for candidate in iptables iptables-nft iptables-legacy; do
    if "$candidate" -w 5 -S DOCKER-USER >/dev/null 2>&1; then
        iptables_command=$candidate
        break
    fi
done
if [[ -z $iptables_command ]]; then
    echo "Docker's DOCKER-USER chain was not found" >&2
    exit 1
fi

# Serialize repeated invocations on the same host.
exec 9>/run/wraplink-full-route-egress.lock
flock -x -w 5 9

if [[ $action == remove ]]; then
    if nft list chain ip wraplink "$chain" >/dev/null 2>&1; then
        nft -f - <<RULES
flush chain ip wraplink $chain
delete chain ip wraplink $chain
RULES
    fi
    if "$iptables_command" -w 5 -t nat -C POSTROUTING "${snat[@]}" 2>/dev/null; then
        "$iptables_command" -w 5 -t nat -D POSTROUTING "${snat[@]}"
    fi
    if "$iptables_command" -w 5 -C DOCKER-USER "${forward[@]}" 2>/dev/null; then
        "$iptables_command" -w 5 -D DOCKER-USER "${forward[@]}"
    fi
    if ip -4 rule show pref "$priority" | grep -Fq "fwmark $mark/$mask lookup $table"; then
        ip -4 rule del "${lookup[@]}"
    fi
    if ip -4 route show table "$table" 2>/dev/null | normalize_ip_output | grep -Fxq "default via $gateway dev $device onlink"; then
        ip -4 route del "${route[@]}"
    fi
    exit 0
fi

if ! ip -o -4 addr show dev "$device" | awk -v ip="$address" '
    { split($4, addr, "/"); if (addr[1] == ip) found=1 }
    END { exit !found }
'; then
    echo "$address is not configured on $device" >&2
    exit 1
fi

nft list set ip wraplink entitled_v4 >/dev/null
existing_route=$({ ip -4 route show table "$table" 2>/dev/null || true; } | normalize_ip_output)
existing_rule=$(ip -4 rule show pref "$priority" | normalize_ip_output)
if [[ -n $existing_route && $existing_route != "default via $gateway dev $device onlink" ]]; then
    echo "Routing table $table is already in use" >&2
    exit 1
fi
expected_rule="$priority: from all fwmark $mark/$mask lookup $table"
if [[ -n $existing_rule && $existing_rule != "$expected_rule" ]]; then
    echo "Routing rule priority $priority is already in use" >&2
    exit 1
fi

route_added=false rule_added=false forward_added=false snat_added=false
rollback() {
    if $snat_added; then "$iptables_command" -w 5 -t nat -D POSTROUTING "${snat[@]}" || true; fi
    if $forward_added; then "$iptables_command" -w 5 -D DOCKER-USER "${forward[@]}" || true; fi
    if $rule_added; then ip -4 rule del "${lookup[@]}" || true; fi
    if $route_added; then ip -4 route del "${route[@]}" || true; fi
}
trap rollback EXIT

if [[ -z $existing_route ]]; then
    ip -4 route add "${route[@]}"
    route_added=true
fi
if [[ -z $existing_rule ]]; then
    ip -4 rule add "${lookup[@]}"
    rule_added=true
fi
if ! "$iptables_command" -w 5 -C DOCKER-USER "${forward[@]}" 2>/dev/null; then
    "$iptables_command" -w 5 -I DOCKER-USER 1 "${forward[@]}"
    forward_added=true
fi
if ! "$iptables_command" -w 5 -t nat -C POSTROUTING "${snat[@]}" 2>/dev/null; then
    "$iptables_command" -w 5 -t nat -I POSTROUTING 1 "${snat[@]}"
    snat_added=true
fi

# Run after DNAT and before route lookup. Check the original client against
# the live entitlement set on every packet, including the reply direction.
if nft list chain ip wraplink "$chain" >/dev/null 2>&1; then
    setup="flush chain ip wraplink $chain"
else
    setup="add chain ip wraplink $chain { type filter hook prerouting priority -90; policy accept; }"
fi
nft -f - <<RULES
$setup
add rule ip wraplink $chain iifname "$device" meta l4proto { tcp, udp } ct status dnat ct original ip daddr $address ct original ip saddr @entitled_v4 meta mark set meta mark & 0x0000ffff | $mark
RULES

trap - EXIT
