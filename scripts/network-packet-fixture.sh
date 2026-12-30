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
  local inner="$1" pid="$2" addr="$3" mac="$4"
  ip link set "$inner" netns "$pid"
  nsenter -t "$pid" -n ip link set lo up
  nsenter -t "$pid" -n ip link set "$inner" address "$mac"
  nsenter -t "$pid" -n ip addr add "$addr/24" dev "$inner"
  nsenter -t "$pid" -n ip link set "$inner" up
  nsenter -t "$pid" -n ip route add default via 10.77.0.1
}
attach_guest icg1 "$guest1" 10.77.0.10 02:49:43:01:00:01
attach_guest icg2 "$guest2" 10.77.0.11 02:49:43:01:00:02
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

# A plain socket test can fail on the return path for spoofed sources even
# when the outbound packet escaped. Observe actual datagrams externally and
# independently check the early bridge drop counter.
# nft normally renders: meta ibrname "icbrtest" counter packets N bytes M drop.
drop_packets() {
  nft list chain bridge ic_test prerouting | sed -n 's/.*counter packets \([0-9][0-9]*\) bytes .* drop/\1/p'
}
before="$(drop_packets)"
[[ "$before" =~ ^[0-9]+$ ]]
gateway_mac="$(ip -j link show icbrtest | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["address"])')"
nsenter -t "$external" -n python3 - "$work/udp.log" "$work/udp.ready" <<'PY' &
import pathlib, socket, sys, time
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.bind(("192.0.2.2", 18084))
    sock.settimeout(0.2)
    pathlib.Path(sys.argv[2]).touch()
    deadline = time.monotonic() + 2.0
    with open(sys.argv[1], "wb") as out:
        while time.monotonic() < deadline:
            try:
                payload, _ = sock.recvfrom(1024)
            except TimeoutError:
                continue
            out.write(payload + b"\n")
PY
udp_pid="$!"
pids+=("$udp_pid")
for i in {1..20}; do [[ -f "$work/udp.ready" ]] && break; sleep .05; done
[[ -f "$work/udp.ready" ]]
nsenter -t "$guest1" -n python3 - "$gateway_mac" <<'PY'
import socket, struct, sys
def mac(value):
    return bytes.fromhex(value.replace(":", ""))
def addr(value):
    return socket.inet_aton(value)
def checksum(data):
    value = sum(struct.unpack("!%dH" % (len(data)//2), data))
    while value >> 16:
        value = (value & 65535) + (value >> 16)
    return ~value & 65535
gateway = mac(sys.argv[1])
own = mac("02:49:43:01:00:01")
other = mac("02:49:43:01:00:02")
dest = addr("192.0.2.2")
with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as raw:
    raw.bind(("icg1", 0))
    def udp(source_mac, source_ip, text):
        source = addr(source_ip)
        payload = text.encode("ascii")
        packet = struct.pack("!HHHH", 38084, 18084, 8+len(payload), 0) + payload
        header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20+len(packet), 42, 0, 64, 17, 0, source, dest)
        header = header[:10] + struct.pack("!H", checksum(header)) + header[12:]
        raw.send(gateway + source_mac + b"\x08\x00" + header + packet)
    udp(own, "10.77.0.10", "approved")
    udp(own, "10.77.0.11", "spoof-ip")
    udp(other, "10.77.0.10", "spoof-mac")
    # Attempt to poison the host's ARP neighbor for the other guest.
    arp = struct.pack("!HHBBH", 1, 0x0800, 6, 4, 2) + own + addr("10.77.0.11") + gateway + addr("10.77.0.1")
    raw.send(gateway + own + b"\x08\x06" + arp)
PY
wait "$udp_pid"
[[ "$(cat "$work/udp.log")" == approved ]]
after="$(drop_packets)"
[[ "$after" =~ ^[0-9]+$ && "$after" -ge "$((before + 3))" ]]
echo "PASS physical-port IPv4/MAC spoof and ARP sender spoof blocked"

# Prove unrelated DNAT policies cannot enter IronCell's published chain via
# a different interface merely by using the same port/address.
new_namespace; wrong_ingress="$last_pid"
ip link add icbad type veth peer name icbadpeer
ip link set icbadpeer netns "$wrong_ingress"
ip addr add 198.51.100.1/24 dev icbad
ip link set icbad up
nsenter -t "$wrong_ingress" -n ip link set lo up
nsenter -t "$wrong_ingress" -n ip addr add 198.51.100.2/24 dev icbadpeer
nsenter -t "$wrong_ingress" -n ip link set icbadpeer up
nft -f - <<'NFT'
add chain inet unrelated_test prerouting { type nat hook prerouting priority dstnat; policy accept; }
add rule inet unrelated_test prerouting iifname "icbad" tcp dport 18080 dnat ip to 10.77.0.10:18080
NFT
deny "$wrong_ingress" http://198.51.100.1:18080/
echo "PASS unrelated DNAT from unauthorized interface denied"
