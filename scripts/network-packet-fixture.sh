#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Invoked only by real_network_namespace_policy. No external traffic or host
# resources: all interfaces and test processes are local to the test namespaces.
set -euo pipefail
[[ -n "${IRONCELL_OUTER_NETNS:-}" && "$(readlink /proc/self/ns/net)" != "$IRONCELL_OUTER_NETNS" && "$(id -u)" == 0 ]]
pids=()
work="$(mktemp -d)"
cleanup() {
  for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
  wait 2>/dev/null || true
  rm -rf "$work"
}
trap cleanup EXIT
printf 'ironcell-packet-fixture\n' > "$work/index.html"
ip link set lo up
new_namespace() {
  unshare -n sleep 60 &
  last_pid=$!
  pids+=("$last_pid")
  for i in {1..100}; do
    if [[ "$(readlink "/proc/$last_pid/ns/net" 2>/dev/null || true)" != "$(readlink /proc/self/ns/net)" ]]; then return; fi
    sleep .02
  done
  return 1
}
new_namespace; guest1="$last_pid"
new_namespace; guest2="$last_pid"
new_namespace; external="$last_pid"
attach_guest() {
  local outer="$1" inner="$2" pid="$3" addr="$4"
  ip link add "$outer" type veth peer name "$inner"
  ip link set "$inner" netns "$pid"
  ip link set "$outer" master icbrtest
  bridge link set dev "$outer" isolated on
  ip link set "$outer" up
  nsenter -t "$pid" -n ip link set lo up
  nsenter -t "$pid" -n ip addr add "$addr/24" dev "$inner"
  nsenter -t "$pid" -n ip link set "$inner" up
  nsenter -t "$pid" -n ip route add default via 10.77.0.1
}
attach_guest icv1 icg1 "$guest1" 10.77.0.10
attach_guest icv2 icg2 "$guest2" 10.77.0.11
ip link add icext type veth peer name icclient
ip link set icclient netns "$external"
ip addr add 192.0.2.1/24 dev icext
ip link set icext up
nsenter -t "$external" -n ip link set lo up
nsenter -t "$external" -n ip addr add 192.0.2.2/24 dev icclient
nsenter -t "$external" -n ip link set icclient up
nsenter -t "$external" -n ip route add 10.77.0.0/24 via 192.0.2.1
serve() {
  nsenter -t "$1" -n python3 -m http.server "$2" --bind "$3" --directory "$work" >"$work/server-$2.log" 2>&1 &
  pids+=("$!")
}
serve "$guest1" 18080 10.77.0.10
serve "$guest2" 18082 10.77.0.11
serve "$external" 18081 192.0.2.2
python3 -m http.server 18083 --bind 10.77.0.1 --directory "$work" >"$work/host-server.log" 2>&1 &
pids+=("$!")
curl_args=(--noproxy '*' -fsS --connect-timeout 1 --max-time 2)
for i in {1..20}; do
  if curl "${curl_args[@]}" http://10.77.0.10:18080/ >/dev/null 2>&1; then break; fi
  sleep .1
done
curl "${curl_args[@]}" http://10.77.0.10:18080/ | grep -q '^ironcell-packet-fixture$'
curl "${curl_args[@]}" http://10.77.0.11:18082/ | grep -q '^ironcell-packet-fixture$'
curl "${curl_args[@]}" http://10.77.0.1:18083/ | grep -q '^ironcell-packet-fixture$'
nsenter -t "$external" -n curl "${curl_args[@]}" http://192.0.2.1:18080/ | grep -q '^ironcell-packet-fixture$'
echo "PASS published DNAT from external namespace"
nsenter -t "$guest1" -n curl "${curl_args[@]}" http://192.0.2.2:18081/ | grep -q '^ironcell-packet-fixture$'
echo "PASS guest egress"
deny() {
  if nsenter -t "$1" -n curl "${curl_args[@]}" "$2" >/dev/null 2>&1; then
    echo "FAIL unexpectedly reachable: $2" >&2; return 1
  fi
}
deny "$guest1" http://10.77.0.11:18082/
echo "PASS cross-guest L2 isolation"
deny "$guest1" http://10.77.0.1:18083/
echo "PASS guest-to-host new connection denied"
deny "$external" http://10.77.0.10:18080/
echo "PASS direct ingress without DNAT denied"
deny "$external" http://10.77.0.11:18082/
echo "PASS unpublished guest ingress denied"
