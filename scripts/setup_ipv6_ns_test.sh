#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

NS1="ns1"
NS2="ns2"
VETH1="veth1"
VETH2="veth2"

echo "[*] Cleaning up any existing namespaces and veth..."
ip netns del "${NS1}" 2>/dev/null || true
ip netns del "${NS2}" 2>/dev/null || true
ip link del "${VETH1}" 2>/dev/null || true
ip link del "${VETH2}" 2>/dev/null || true

echo "[*] Creating namespaces ${NS1} and ${NS2}..."
ip netns add "${NS1}"
ip netns add "${NS2}"

echo "[*] Creating veth pair ${VETH1} <-> ${VETH2}..."
ip link add "${VETH1}" type veth peer name "${VETH2}"

echo "[*] Moving veth into namespaces..."
ip link set "${VETH1}" netns "${NS1}"
ip link set "${VETH2}" netns "${NS2}"

echo "[*] Configuring IPv6 addresses..."
# ns1 side
ip netns exec "${NS1}" ip -6 addr add fc00::1/64 dev "${VETH1}"
ip netns exec "${NS1}" ip link set "${VETH1}" up
ip netns exec "${NS1}" ip link set lo up

# ns2 side
ip netns exec "${NS2}" ip -6 addr add fc00::2/64 dev "${VETH2}"
ip netns exec "${NS2}" ip link set "${VETH2}" up
ip netns exec "${NS2}" ip link set lo up

echo "[*] Building IPv6 eBPF object..."
cd "${ROOT_DIR}"
make ipv6

OBJ="${ROOT_DIR}/dscp_ipv6.bpf.o"

echo "[*] Attaching dscp_ipv6.bpf.o to ${VETH1} in ${NS1} (ingress+egress)..."
ip netns exec "${NS1}" tc qdisc add dev "${VETH1}" clsact 2>/dev/null || true

ip netns exec "${NS1}" tc filter replace dev "${VETH1}" ingress prio 1 handle 1 \
    bpf da obj "${OBJ}" sec "tc/ingress"

ip netns exec "${NS1}" tc filter replace dev "${VETH1}" egress prio 1 handle 1 \
    bpf da obj "${OBJ}" sec "tc/egress"

echo "[+] tc filters in ${NS1}:${VETH1}:"
ip netns exec "${NS1}" tc filter show dev "${VETH1}" ingress || true
ip netns exec "${NS1}" tc filter show dev "${VETH1}" egress || true

echo
echo "[+] Setup complete."
echo "    ns1: ${VETH1} with fc00::1/64"
echo "    ns2: ${VETH2} with fc00::2/64"
echo
echo "Run in separate terminals:"
echo "  1) sudo ./scripts/tcpdump_ipv6_ns.sh"
echo "  2) sudo ./scripts/send_ipv6_ns_ping.sh"

