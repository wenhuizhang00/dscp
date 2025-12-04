#!/usr/bin/env bash
set -euo pipefail

NS2="${1:-ns2}"
IFACE="${2:-veth2}"

echo "[*] Running tcpdump in namespace ${NS2} on ${IFACE} (IPv4 ICMP only)..."
echo "    Filter: icmp and (src 10.0.0.1 or src 10.0.0.2)"
echo "    Look for: tos 0x28 (DSCP 10 / AF11)"
echo

exec ip netns exec "${NS2}" tcpdump -i "${IFACE}" -vv \
  'icmp and (src 10.0.0.1 or src 10.0.0.2)'

