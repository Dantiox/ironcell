#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Only the disposable real_network_namespace_bridge_mac test invokes this.
set -euo pipefail
[[ -n "${IRONCELL_OUTER_NETNS:-}" && "$(readlink /proc/self/ns/net)" != "$IRONCELL_OUTER_NETNS" && "$(id -u)" = 0 ]]
[[ $# = 2 && -d "$1" && ! -L "$1" && "$2" =~ ^([0-9a-f]{2}:){5}[0-9a-f]{2}$ ]]
signals=$1
expected=$2
fixture_dir="$(cd "$(dirname "$0")" && pwd)"
cleanup() {
  for pid in $(jobs -pr); do kill "$pid" 2>/dev/null || true; done
  wait 2>/dev/null || true
}
trap cleanup EXIT
ip link set lo up
unshare -n sleep 120 &
guest=$!
for _ in {1..100}; do
  ns="$(readlink "/proc/$guest/ns/net" 2>/dev/null || true)"
  if [[ -n "$ns" && "$ns" != "$(readlink /proc/self/ns/net)" ]] && kill -0 "$guest"; then break; fi
  sleep .02
done
[[ -n "$ns" && "$ns" != "$(readlink /proc/self/ns/net)" ]] && kill -0 "$guest"
ip link set icgmac netns "$guest"
nsenter -t "$guest" -n ip link set lo up
nsenter -t "$guest" -n ip link set icgmac address 02:49:43:01:00:01
nsenter -t "$guest" -n ip addr add 10.77.0.10/24 dev icgmac
nsenter -t "$guest" -n ip link set icgmac up
nsenter -t "$guest" -n ip route add default via 10.77.0.1
nsenter -t "$guest" -n python3 -B "$fixture_dir/network-bridge-mac-session.py" server "$signals" "$expected" &
server=$!
for _ in {1..100}; do [[ -f "$signals/listening" ]] && break; sleep .05; done
[[ -f "$signals/listening" ]]
python3 -B "$fixture_dir/network-bridge-mac-session.py" client "$signals" "$expected"
wait "$server"
