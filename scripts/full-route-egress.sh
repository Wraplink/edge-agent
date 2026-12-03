#!/usr/bin/env bash
# Configure host routing for one dedicated Full Route IP.
set -euo pipefail
export LC_ALL=C

if [[ $# != 6 || ( $1 != apply && $1 != remove ) ]]; then
    echo "Usage: $0 apply|remove PUBLIC_IP INTERFACE GATEWAY TABLE RULE_PRIORITY (empty apply fields are discovered)" >&2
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

valid_ipv6() {
    [[ $1 =~ ^[0-9a-fA-F:]+$ && $1 == *:* ]]
}

ip_family=-4
nft_family=ip
entitled_set=entitled_v4
iptables_base=iptables
valid_ip=valid_ipv4
if [[ $address == *:* ]]; then
    ip_family=-6
    nft_family=ip6
    entitled_set=entitled_v6
    iptables_base=ip6tables
    valid_ip=valid_ipv6
fi
if ! "$valid_ip" "$address"; then
    echo "Invalid Full Route address: $address" >&2
    exit 2
fi

# Hold the lock over discovery and installation so two allocations cannot
# select the same empty priority or table.
exec 9>/run/wraplink-full-route-egress.lock
flock -x -w 5 9

if [[ $action == apply ]]; then
    if [[ -z $device ]]; then
        device=$(ip -o "$ip_family" addr show | awk -v ip="$address" '
            { split($4, addr, "/"); if (addr[1] == ip) print $2 }
        ' | sort -u)
        if [[ ! $device =~ ^[a-zA-Z0-9_.-]{1,15}$ ]]; then
            echo "Cannot uniquely discover interface for $address; set edge.route_egress interface" >&2
            exit 1
        fi
    fi
    if [[ -z $gateway ]]; then
        gateway=$(ip -o "$ip_family" route show table all default dev "$device" | awk '
            $1 == "default" && $2 == "via" { print $3 }
        ' | sort -u)
        if ! "$valid_ip" "$gateway"; then
            echo "Cannot uniquely discover a gateway on $device for $address; set edge.route_egress gateway" >&2
            exit 1
        fi
    fi
fi

for id in "$table" "$priority"; do
    if [[ -n $id ]] && { [[ ! $id =~ ^[1-9][0-9]{3,4}$ ]] || (( id > 32765 )); }; then
        echo "Invalid Full Route routing ID: $id" >&2
        exit 2
    fi
done

if [[ $action == apply && ( -z $table || -z $priority ) ]]; then
    # Prefer the chain already installed for this IP even if a slot that was
    # occupied at the time has since become free.
    chains=$(nft list table $nft_family wraplink)
    previous_table=$(awk -v ip="$address" -v family="$nft_family" '
        $1 == "chain" { chain=($2 ~ /^egress_[0-9]+$/ ? substr($2,8) : "") }
        index($0, "ct original " family " daddr " ip " ") && chain { print chain; exit }
    ' <<< "$chains")
    rules=$(ip "$ip_family" rule show)
    if [[ -n $previous_table && ( -z $table || $table == "$previous_table" ) ]]; then
        table=${table:-$previous_table}
        printf -v previous_mark '0x%08x' "$(( (0x8000 | previous_table) << 16 ))"
        previous_priority=$(awk -v mark="$previous_mark/0xffff0000" -v table="$previous_table" '
            $4 == "fwmark" && $5 == mark && $6 == "lookup" && $7 == table {
                sub(/:$/, "", $1); print $1; exit
            }
        ' <<< "$rules")
        priority=${priority:-$previous_priority}
    fi
    if [[ -z $table || -z $priority ]]; then
        read -r checksum _ < <(printf '%s' "$address" | cksum)
        for ((offset=0; offset<2000; offset++)); do
            candidate=$(( 20000 + (checksum + offset) % 2000 ))
            if [[ -z $table ]] && { [[ -n $(ip "$ip_family" route show table "$candidate" 2>/dev/null || true) ]] ||
                grep -Eq "[[:space:]]lookup $candidate([[:space:]]|$)" <<< "$rules" ||
                grep -Eq "[[:space:]]chain egress_$candidate([[:space:]]|$)" <<< "$chains"; }; then
                continue
            fi
            if [[ -z $priority ]] && grep -q "^$candidate:" <<< "$rules"; then
                continue
            fi
            table=${table:-$candidate}
            priority=${priority:-$candidate}
            break
        done
    fi
fi

if ! "$valid_ip" "$gateway" ||
    [[ ! $device =~ ^[a-zA-Z0-9_.-]{1,15}$ || -z $table || -z $priority ]]; then
    echo "Missing Full Route interface, gateway, table or rule priority for $address" >&2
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

normalize_route_output() {
    normalize_ip_output | sed -E 's/ metric [0-9]+//; s/ pref (low|medium|high)$//'
}

normalize_ip_output() {
    sed -E 's/[[:blank:]]+$//; s/[[:blank:]]+/ /g'
}

# Use the iptables backend that owns Docker's forwarding chain.
iptables_command=
for candidate in "$iptables_base" "$iptables_base-nft" "$iptables_base-legacy"; do
    if "$candidate" -w 5 -S DOCKER-USER >/dev/null 2>&1; then
        iptables_command=$candidate
        break
    fi
done
if [[ -z $iptables_command ]]; then
    echo "Docker's DOCKER-USER chain was not found" >&2
    exit 1
fi

existing_chain=$(nft list chain $nft_family wraplink "$chain" 2>/dev/null || true)
if [[ -n $existing_chain && $existing_chain != *"ct original $nft_family daddr $address "* ]]; then
    echo "Full Route chain $chain is already in use for another address" >&2
    exit 1
fi

if [[ $action == remove ]]; then
    if [[ -n $existing_chain ]]; then
        nft -f - <<RULES
flush chain $nft_family wraplink $chain
delete chain $nft_family wraplink $chain
RULES
    fi
    if "$iptables_command" -w 5 -t nat -C POSTROUTING "${snat[@]}" 2>/dev/null; then
        "$iptables_command" -w 5 -t nat -D POSTROUTING "${snat[@]}"
    fi
    if "$iptables_command" -w 5 -C DOCKER-USER "${forward[@]}" 2>/dev/null; then
        "$iptables_command" -w 5 -D DOCKER-USER "${forward[@]}"
    fi
    if ip "$ip_family" rule show pref "$priority" | grep -Fq "fwmark $mark/$mask lookup $table"; then
        ip "$ip_family" rule del "${lookup[@]}"
    fi
    if ip "$ip_family" route show table "$table" 2>/dev/null | normalize_route_output | grep -Fxq "default via $gateway dev $device onlink"; then
        ip "$ip_family" route del "${route[@]}"
    fi
    exit 0
fi

if ! ip -o "$ip_family" addr show dev "$device" | awk -v ip="$address" '
    { split($4, addr, "/"); if (addr[1] == ip) found=1 }
    END { exit !found }
'; then
    echo "$address is not configured on $device" >&2
    exit 1
fi

nft list set $nft_family wraplink "$entitled_set" >/dev/null
existing_route=$({ ip "$ip_family" route show table "$table" 2>/dev/null || true; } | normalize_route_output)
existing_rule=$(ip "$ip_family" rule show pref "$priority" | normalize_ip_output)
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
    if $rule_added; then ip "$ip_family" rule del "${lookup[@]}" || true; fi
    if $route_added; then ip "$ip_family" route del "${route[@]}" || true; fi
}
trap rollback EXIT
trap 'exit 143' TERM

if [[ -z $existing_route ]]; then
    ip "$ip_family" route add "${route[@]}"
    route_added=true
fi
if [[ -z $existing_rule ]]; then
    ip "$ip_family" rule add "${lookup[@]}"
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
if [[ -n $existing_chain ]]; then
    setup="flush chain $nft_family wraplink $chain"
else
    setup="add chain $nft_family wraplink $chain { type filter hook prerouting priority -90; policy accept; }"
fi
nft -f - <<RULES
$setup
add rule $nft_family wraplink $chain iifname "$device" meta l4proto { tcp, udp } ct status dnat ct original $nft_family daddr $address ct original $nft_family saddr @$entitled_set meta mark set meta mark & 0x0000ffff | $mark
RULES

trap - EXIT
printf 'Full Route egress ready ip=%s interface=%s gateway=%s table=%s priority=%s\n' "$address" "$device" "$gateway" "$table" "$priority"
