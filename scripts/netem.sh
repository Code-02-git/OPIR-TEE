#!/usr/bin/env bash
# Shapes a network interface to the paper's WAN setting (Section 6):
# 10 Gbit/s and 2.2 ms round-trip time.
#
# Usage: sudo scripts/netem.sh on  [IFACE]   (default IFACE=lo)
#        sudo scripts/netem.sh off [IFACE]
#        scripts/netem.sh show [IFACE]
#
# On loopback, both directions pass through the same qdisc, so each packet
# is delayed 1.1 ms and one round trip costs 2.2 ms. On a real NIC between
# two VMs, run it on both VMs, also with 1.1 ms.
set -euo pipefail
ACTION=${1:?usage: netem.sh on|off|show [IFACE]}
IFACE=${2:-lo}
DELAY=${OPIR_NETEM_DELAY:-1.1ms}
RATE=${OPIR_NETEM_RATE:-10gbit}

case "$ACTION" in
  on)
    tc qdisc del dev "$IFACE" root 2>/dev/null || true
    # A large limit keeps netem from dropping packets of the 200k-item
    # preprocessing batches.
    tc qdisc add dev "$IFACE" root netem delay "$DELAY" rate "$RATE" limit 1000000
    tc qdisc show dev "$IFACE"
    ;;
  off)
    tc qdisc del dev "$IFACE" root 2>/dev/null || true
    echo "netem removed from $IFACE"
    ;;
  show)
    tc qdisc show dev "$IFACE"
    ;;
  *) echo "unknown action $ACTION" >&2; exit 2 ;;
esac
