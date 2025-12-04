#!/usr/bin/env bash
set -euo pipefail

NS2="${1:-ns2}"
IFACE="${2:-veth2}"

echo "[*] Running tcpdump in namespace ${NS2} on ${IFACE} (ICMPv6 only)..."
echo "    Filter: icmp6 and (src fc00::1 or src fc00::2)"
echo

exec ip netns exec "${NS2}" tcpdump -i "${IFACE}" -vv \
  'icmp6 and (src fc00::1 or src fc00::2)'

