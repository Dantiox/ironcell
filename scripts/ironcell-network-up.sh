#!/usr/bin/env bash
set -euo pipefail

BRIDGE="${IRONCELL_BRIDGE:-irbr0}"
BRIDGE_CIDR="${IRONCELL_BRIDGE_CIDR:-10.77.0.1/24}"
SUBNET_CIDR="${IRONCELL_SUBNET_CIDR:-10.77.0.0/24}"
NFT_TABLE="${IRONCELL_NFT_TABLE:-ironcell}"
API_PORT="${IRONCELL_API_PORT:-9443}"

if ! ip link show "$BRIDGE" >/dev/null 2>&1; then
  ip link add name "$BRIDGE" type bridge
  ip addr add "$BRIDGE_CIDR" dev "$BRIDGE"
  ip link set "$BRIDGE" up
fi

echo 1 > /proc/sys/net/ipv4/ip_forward

nft -f - <<EOF
add table inet ${NFT_TABLE}
add chain inet ${NFT_TABLE} prerouting { type nat hook prerouting priority dstnat; policy accept; }
add chain inet ${NFT_TABLE} postrouting { type nat hook postrouting priority srcnat; policy accept; }
add chain inet ${NFT_TABLE} forward { type filter hook forward priority filter; policy accept; }
EOF

if ! nft list chain inet "${NFT_TABLE}" postrouting | grep -q "${SUBNET_CIDR}"; then
  nft add rule inet "${NFT_TABLE}" postrouting ip saddr "${SUBNET_CIDR}" oifname != "${BRIDGE}" masquerade
fi

if command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld; then
  firewall-cmd --add-port="${API_PORT}/tcp" --permanent >/dev/null 2>&1 || true
  firewall-cmd --reload >/dev/null 2>&1 || true
fi
