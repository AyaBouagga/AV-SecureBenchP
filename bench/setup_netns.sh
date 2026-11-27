#!/usr/bin/env bash
# Two Linux network namespaces linked by a veth pair (Chapter 3, Section 3.5).
#   sudo bash setup_netns.sh up      create avtx (10.10.0.1) <-> avrx (10.10.0.2), MTU 1500
#   sudo bash setup_netns.sh down    remove them
#   sudo bash setup_netns.sh loss 5  E3: 5 % packet loss on the sender side (loss 0 = remove)
set -euo pipefail
case "${1:-}" in
  up)
    ip netns add avtx; ip netns add avrx
    ip link add veth-tx type veth peer name veth-rx
    ip link set veth-tx netns avtx; ip link set veth-rx netns avrx
    ip -n avtx addr add 10.10.0.1/24 dev veth-tx; ip -n avrx addr add 10.10.0.2/24 dev veth-rx
    ip -n avtx link set veth-tx mtu 1500 up; ip -n avrx link set veth-rx mtu 1500 up
    ip -n avtx link set lo up; ip -n avrx link set lo up
    # large UDP socket buffers, so that a LiDAR scan (hundreds of packets) is not dropped by the kernel
    sysctl -w net.core.rmem_max=67108864 net.core.wmem_max=67108864
    ip netns exec avtx ping -c 2 -q 10.10.0.2 && echo "namespaces OK"
    ;;
  down)
    ip netns del avtx 2>/dev/null || true; ip netns del avrx 2>/dev/null || true
    echo "namespaces removed"
    ;;
  loss)
    p="${2:?give a loss rate in percent}"
    ip netns exec avtx tc qdisc del dev veth-tx root 2>/dev/null || true
    if [ "$p" != "0" ]; then ip netns exec avtx tc qdisc add dev veth-tx root netem loss "${p}%"; fi
    ip netns exec avtx tc qdisc show dev veth-tx
    ;;
  *) echo "usage: sudo bash setup_netns.sh up|down|loss <pct>"; exit 1 ;;
esac
