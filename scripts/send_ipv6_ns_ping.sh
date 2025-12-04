#!/usr/bin/env bash
set -euo pipefail

NS1="${1:-ns1}"
SRC_ADDR="${2:-fc00::1}"
DST_ADDR="${3:-fc00::2}"
INTERVAL="${4:-0.2}"

echo "[*] Sending IPv6 pings from ${SRC_ADDR} to ${DST_ADDR} in namespace ${NS1}"
echo "    Command: ping -6 -I ${SRC_ADDR} ${DST_ADDR} -i ${INTERVAL}"
echo "    (Ctrl-C to stop)"
echo

exec ip netns exec "${NS1}" ping -6 -I "${SRC_ADDR}" "${DST_ADDR}" -i "${INTERVAL}"

