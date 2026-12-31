#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Invoked only by the two real_network_namespace policy tests. No external traffic or host
# resources: all interfaces and test processes are local to the test namespaces.
set -euo pipefail
[[ -n "${IRONCELL_OUTER_NETNS:-}" && "$(readlink /proc/self/ns/net)" != "$IRONCELL_OUTER_NETNS" && "$(id -u)" == 0 ]]
pids=()
policy=${IRONCELL_TEST_EGRESS_POLICY:-unrestricted}
[[ "$policy" = unrestricted || "$policy" = internet_only ]]
fixture_dir="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
cleanup() {
  # Only running jobs owned by this shell; never signal a reaped PID.
  for pid in $(jobs -pr); do kill "$pid" 2>/dev/null || true; done
  wait 2>/dev/null || true
  rm -rf "$work"
}
trap cleanup EXIT
printf 'ironcell-packet-fixture\n' > "$work/index.html"
ip link set lo up
new_namespace() {
  unshare -n sleep 180 &
  last_pid=$!
  pids+=("$last_pid")
  for i in {1..100}; do
    local child_ns
    child_ns="$(readlink "/proc/$last_pid/ns/net" 2>/dev/null || true)"
    if [[ -n "$child_ns" && "$child_ns" != "$(readlink /proc/self/ns/net)" ]] && kill -0 "$last_pid"; then return; fi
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
# Unbound third physical port with a syntactically valid known identity:
# the bridge anti-spoof policy must deny it independent of address values.
new_namespace; unknown_guest="$last_pid"
ip link add icunknown type veth peer name icg3
ip link set icunknown master icbrtest
bridge link set dev icunknown isolated on
ip link set icunknown up
ip link set icg3 netns "$unknown_guest"
nsenter -t "$unknown_guest" -n ip link set icg3 up
# The topology is now complete before any test socket/ARP exchange.
# A late bridge port could change its automatic MAC and invalidate a cached
# gateway neighbor, making an unrelated socket test fail spuriously.
gateway_mac="$(ip -j link show icbrtest | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["address"])')"
ip link add icext type veth peer name icclient
ip link set icclient netns "$external"
ip addr add 192.0.2.1/24 dev icext
ip link set icext up
nsenter -t "$external" -n ip link set lo up
nsenter -t "$external" -n ip addr add 192.0.2.2/24 dev icclient
nsenter -t "$external" -n ip link set icclient up
nsenter -t "$external" -n ip route add 10.77.0.0/24 via 192.0.2.1
# Every destination is an interface alias in a second disposable namespace;
# no default route or uplink exists. Even the synthetic public address is
# never sent to an external network.
public=11.0.0.2
private=192.168.10.2
blocked=(10.1.2.3 172.16.0.2 "$private" 100.64.0.2 169.254.1.2 169.254.169.254
         192.0.0.2 192.0.2.2 192.88.99.2 198.18.0.2 198.51.100.3 203.0.113.2)
if [[ "$policy" = internet_only ]]; then
  [[ -z "$(ip route show default)" && -z "$(nsenter -t "$external" -n ip route show default)" ]]
  for address in "$public" 11.0.0.3 192.168.10.3 "${blocked[@]}"; do
    [[ "$address" != 192.0.2.2 ]] || continue
    nsenter -t "$external" -n ip addr add "$address/32" dev icclient
    ip route add "$address/32" dev icext
  done
fi
serve() {
  nsenter -t "$1" -n python3 -m http.server "$2" --bind "$3" --directory "$work" >"$work/server-$2.log" 2>&1 &
  pids+=("$!")
}
serve "$guest1" 18080 10.77.0.10
guest_http_pid=$!
serve "$guest2" 18082 10.77.0.11
if [[ "$policy" = internet_only ]]; then
  serve "$external" 18081 0.0.0.0
  serve "$external" 443 0.0.0.0
else
  serve "$external" 18081 192.0.2.2
fi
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
if [[ "$policy" = internet_only ]]; then
  # Prove the private source's published DNAT reply still works, while
  # guest-originated connections to the same private destination do not.
  nsenter -t "$external" -n curl "${curl_args[@]}" --interface "$private" http://192.0.2.1:18080/ | grep -q '^ironcell-packet-fixture$'
  nsenter -t "$guest1" -n curl "${curl_args[@]}" "http://$public:18081/" | grep -q '^ironcell-packet-fixture$'
  nsenter -t "$guest1" -n curl "${curl_args[@]}" "http://$public:443/" | grep -q '^ironcell-packet-fixture$'
  echo "PASS synthetic public TCP and private-client published DNAT reply"
else
  nsenter -t "$guest1" -n curl "${curl_args[@]}" http://192.0.2.2:18081/ | grep -q '^ironcell-packet-fixture$'
  echo "PASS guest egress"
fi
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
if [[ "$policy" = internet_only ]]; then
  for address in "${blocked[@]}"; do
    # Host direct access is a positive control for route/listener reachability.
    curl "${curl_args[@]}" "http://$address:18081/" | grep -q '^ironcell-packet-fixture$'
    deny "$guest1" "http://$address:18081/"
  done
  echo "PASS private/CGNAT/link-local/metadata/special destination denial"
  # Destination policy must inspect both conntrack original and post-DNAT
  # address: unrelated NAT to/from a public address cannot bypass either.
  nft -f - <<'NFT'
add chain inet unrelated_test egress_dnat { type nat hook prerouting priority dstnat - 5; policy accept; }
add rule inet unrelated_test egress_dnat iifname "icbrtest" ip daddr 192.168.10.3 tcp dport 18081 counter dnat ip to 11.0.0.2:18081 comment "fixture-original-private"
add rule inet unrelated_test egress_dnat iifname "icbrtest" ip daddr 11.0.0.3 tcp dport 18081 counter dnat ip to 192.168.10.2:18081 comment "fixture-translated-private"
NFT
  for address in 192.168.10.3 11.0.0.3; do
    curl "${curl_args[@]}" "http://$address:18081/" | grep -q '^ironcell-packet-fixture$'
    deny "$guest1" "http://$address:18081/"
  done
  nft list chain inet unrelated_test egress_dnat | grep -Eq 'counter packets [1-9][0-9]* bytes [0-9]+ dnat.*comment "fixture-original-private"'
  nft list chain inet unrelated_test egress_dnat | grep -Eq 'counter packets [1-9][0-9]* bytes [0-9]+ dnat.*comment "fixture-translated-private"'
  echo "PASS original and translated private destination denied after real DNAT"
fi

# A plain socket test can fail on the return path for spoofed sources even
# when the outbound packet escaped. Observe actual datagrams externally and
# independently check the early bridge drop counter.
# nft normally renders: meta ibrname "icbrtest" counter packets N bytes M drop.
drop_packets() {
  nft list chain bridge ic_test prerouting | sed -n 's/.*counter packets \([0-9][0-9]*\) bytes .* drop/\1/p'
}
before="$(drop_packets)"
[[ "$before" =~ ^[0-9]+$ ]]
[[ "$gateway_mac" = "$(ip -j link show icbrtest | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["address"])')" ]]
udp_destination=192.0.2.2
udp_port=18084
if [[ "$policy" = internet_only ]]; then udp_destination="$public"; udp_port=53; fi
nsenter -t "$external" -n python3 - "$work/udp.log" "$work/udp.ready" "$udp_destination" "$udp_port" <<'PY' &
import pathlib, socket, sys, time
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.bind((sys.argv[3], int(sys.argv[4])))
    sock.settimeout(0.2)
    pathlib.Path(sys.argv[2]).touch()
    deadline = time.monotonic() + 4.0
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
nsenter -t "$guest1" -n python3 - "$gateway_mac" "$udp_destination" "$udp_port" <<'PY'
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
dest = addr(sys.argv[2])
port = int(sys.argv[3])
with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as raw:
    raw.bind(("icg1", 0))
    def udp(source_mac, source_ip, text):
        source = addr(source_ip)
        payload = text.encode("ascii")
        packet = struct.pack("!HHHH", 38084, port, 8+len(payload), 0) + payload
        header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20+len(packet), 42, 0, 64, 17, 0, source, dest)
        header = header[:10] + struct.pack("!H", checksum(header)) + header[12:]
        raw.send(gateway + source_mac + b"\x08\x00" + header + packet)
    udp(own, "10.77.0.10", "approved")
    udp(own, "10.77.0.11", "spoof-ip")
    udp(other, "10.77.0.10", "spoof-mac")
    # Attempt to poison the host's ARP neighbor for the other guest.
    arp = struct.pack("!HHBBH", 1, 0x0800, 6, 4, 2) + own + addr("10.77.0.11") + gateway + addr("10.77.0.1")
    raw.send(gateway + own + b"\x08\x06" + arp)
    # Valid IPv6 base header from the known port; IPv6 remains unsupported.
    ipv6 = struct.pack("!IHBB16s16s", 6 << 28, 0, 59, 64,
        socket.inet_pton(socket.AF_INET6, "2001:db8:1::10"),
        socket.inet_pton(socket.AF_INET6, "2001:db8:2::2"))
    raw.send(gateway + own + b"\x86\xdd" + ipv6)
PY
nsenter -t "$unknown_guest" -n python3 - "$gateway_mac" "$udp_destination" "$udp_port" <<'PY'
import socket, struct, sys
gateway=bytes.fromhex(sys.argv[1].replace(":",""))
source=socket.inet_aton("10.77.0.10")
destination=socket.inet_aton(sys.argv[2])
payload=b"unknown-ingress"
udp=struct.pack("!HHHH", 38085, int(sys.argv[3]), 8+len(payload), 0)+payload
header=struct.pack("!BBHHHBBH4s4s",0x45,0,20+len(udp),43,0,64,17,0,source,destination)
value=sum(struct.unpack("!10H",header))
while value>>16: value=(value&65535)+(value>>16)
header=header[:10]+struct.pack("!H",~value&65535)+header[12:]
with socket.socket(socket.AF_PACKET,socket.SOCK_RAW) as raw:
    raw.bind(("icg3",0))
    raw.send(gateway+bytes.fromhex("024943010001")+b"\x08\x00"+header+udp)
PY
wait "$udp_pid"
[[ "$(cat "$work/udp.log")" == approved ]]
after="$(drop_packets)"
[[ "$after" =~ ^[0-9]+$ && "$after" -ge "$((before + 5))" ]]
echo "PASS physical-port IPv4/MAC spoof, ARP sender spoof, unknown port and IPv6 blocked"
if [[ "$policy" = internet_only ]]; then
  [[ "$gateway_mac" = "$(ip -j link show icbrtest | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["address"])')" ]]
  # Public UDP reply path as well as the raw one-way anti-spoof witness.
  # Port 53 is synthetic only; this does not claim DNS protocol resolution.
  # Two unrelated, counter-only filter chains bracket IronCell's filter
  # priority. They diagnose direction without changing a single verdict.
  nft -f - <<'NFT'
add chain inet unrelated_test udp_before { type filter hook forward priority -1; policy accept; }
add chain inet unrelated_test udp_after { type filter hook forward priority 1; policy accept; }
add rule inet unrelated_test udp_before iifname "icbrtest" oifname "icext" ip saddr 10.77.0.10 ip daddr 11.0.0.2 udp dport 53 counter comment "fixture-udp-query-before"
add rule inet unrelated_test udp_after iifname "icbrtest" oifname "icext" ip saddr 10.77.0.10 ip daddr 11.0.0.2 udp dport 53 counter comment "fixture-udp-query-after"
add rule inet unrelated_test udp_before iifname "icext" oifname "icbrtest" ip saddr 11.0.0.2 ip daddr 10.77.0.10 udp sport 53 counter comment "fixture-udp-reply-before"
add rule inet unrelated_test udp_after iifname "icext" oifname "icbrtest" ip saddr 11.0.0.2 ip daddr 10.77.0.10 udp sport 53 counter comment "fixture-udp-reply-after"
add rule inet unrelated_test udp_before iifname "icext" oifname "icbrtest" ip saddr 11.0.0.2 ip daddr 10.77.0.10 udp sport 53 ct direction reply ct state established counter comment "fixture-udp-reply-established"
add rule inet unrelated_test udp_before iifname "icext" oifname "icbrtest" ip saddr 11.0.0.2 ip daddr 10.77.0.10 udp sport 53 ct status dnat counter comment "fixture-udp-reply-dnat"
NFT
  nsenter -t "$external" -n python3 - "$work" <<'PY' &
import pathlib,socket,sys
work=pathlib.Path(sys.argv[1])
with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
    sock.bind(("11.0.0.2",53))
    sock.settimeout(4)
    (work/"udp-echo.ready").touch()
    try:
        data,peer=sock.recvfrom(64)
    except TimeoutError:
        raise RuntimeError("fixed UDP echo query not received") from None
    if data!=b"public-query" or peer[0]!="192.0.2.1":
        raise RuntimeError("fixed UDP echo query or SNAT identity mismatch")
    (work/"udp-echo.received").touch()
    sock.sendto(b"public-reply",peer)
    (work/"udp-echo.sent").touch()
PY
  echo_pid=$!
  for _ in {1..20}; do [[ -f "$work/udp-echo.ready" ]] && break; sleep .05; done
  [[ -f "$work/udp-echo.ready" ]]
  client_ok=false
  if nsenter -t "$guest1" -n python3 - <<'PY'
import socket
with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
    sock.settimeout(3)
    sock.bind(("10.77.0.10",0))
    sock.connect(("11.0.0.2",53))
    sock.send(b"public-query")
    try:
        data=sock.recv(64)
    except TimeoutError:
        raise RuntimeError("fixed public UDP reply not received") from None
    if data!=b"public-reply":
        raise RuntimeError("fixed public UDP reply identity mismatch")
PY
  then client_ok=true; fi
  server_ok=false
  if wait "$echo_pid"; then server_ok=true; fi
  # Always report only fixed observation booleans, even on failure. No
  # packet payload, addresses, handles or unbounded nft data is emitted.
  received=false; sent=false
  [[ ! -f "$work/udp-echo.received" ]] || received=true
  [[ ! -f "$work/udp-echo.sent" ]] || sent=true
  printf 'UDP echo observed query_received=%s reply_sent=%s client_ok=%s server_ok=%s\n' "$received" "$sent" "$client_ok" "$server_ok"
  counter_mode=()
  if [[ "$client_ok" = true && "$server_ok" = true ]]; then counter_mode=(--require-exchange); fi
  nft -j list table inet unrelated_test | python3 -B "$fixture_dir/network-packet-counter.py" "${counter_mode[@]}"
  [[ "$client_ok" = true && "$server_ok" = true && "$received" = true && "$sent" = true ]]
  echo "PASS synthetic public UDP/53 request and reply"
fi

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


# Additional restrictive tests must run only with the explicit Rust-owned
# publication synchronization directory and real production withdrawal.
if [[ "$policy" = internet_only ]]; then
  signal_dir=${IRONCELL_TEST_PUBLICATION_SIGNAL_DIR:?missing restrictive publication signal directory}
  [[ -d "$signal_dir" && ! -L "$signal_dir" && ! -e "$signal_dir/ready" && ! -e "$signal_dir/removed" ]]
  wait_marker() {
    local path=$1
    for _ in {1..300}; do
      [[ ! -L "$path" ]] || return 1
      [[ ! -f "$path" ]] || return 0
      sleep .05
    done
    return 1
  }
  session() {
    local namespace=$1 mode=$2
    shift 2
    nsenter -t "$namespace" -n python3 -B "$fixture_dir/network-packet-session.py" "$mode" "$work" "$@" &
    last_session=$!
    pids+=("$last_session")
  }
  # Establish one real original-direction private TCP flow under an explicit
  # temporary, tightly scoped TEST-ONLY rule. Remove it before transmitting
  # the second byte on the same socket. This proves an already established
  # conntrack flow cannot bypass the actual restrictive egress chain.
  nft -f - <<'NFT'
insert rule inet ic_test forward iifname "icbrtest" oifname "icext" ip saddr 10.77.0.10 ip daddr 192.168.10.2 tcp dport 18085 ct direction original accept comment "fixture-private-preexisting"
NFT
  session "$external" original-server; original_server_pid="$last_session"
  wait_marker "$work/original-listen"
  session "$guest1" original-client; original_client_pid="$last_session"
  wait_marker "$work/original-ready"
  handle="$(nft -j -a list chain inet ic_test forward | python3 -c '
import json,sys
matches=[item["rule"]["handle"] for item in json.load(sys.stdin)["nftables"]
         if "rule" in item and item["rule"].get("comment")=="fixture-private-preexisting"]
assert len(matches)==1 and type(matches[0]) is int and matches[0]>0
print(matches[0])')"
  [[ "$handle" =~ ^[1-9][0-9]*$ ]]
  nft delete rule inet ic_test forward handle "$handle"
  if grep -Fq 'fixture-private-preexisting' <<<"$(nft list chain inet ic_test forward)"; then exit 1; fi
  touch "$work/original-removed"
  wait "$original_server_pid"
  wait "$original_client_pid"
  [[ -f "$work/original-attempted" && -f "$work/original-drop" ]]
  echo "PASS existing private original-direction TCP flow blocked after test bypass withdrawal"

  # Reuse the actual publication installed by Rust. The private client
  # receives one byte before the production remove_port_forward call. The
  # guest then attempts an unsolicited second byte on the still-open socket,
  # proving stale conntrack DNAT reply cannot escape after withdrawal.
  kill "$guest_http_pid"
  wait "$guest_http_pid" 2>/dev/null || true
  session "$guest1" publication-server "$signal_dir"; publication_server_pid="$last_session"
  wait_marker "$work/publication-listen"
  session "$external" publication-client "$signal_dir"; publication_client_pid="$last_session"
  wait "$publication_client_pid"
  [[ -f "$signal_dir/ready" && -f "$signal_dir/removed" && -f "$work/publication-attempted" && -f "$work/publication-drop" ]]
  # Direct host connection proves the guest listener still exists. Do not
  # confuse an HTTP failure with TCP denial on the raw session test server.
  python3 -c 'import socket; socket.create_connection(("10.77.0.10",18080),timeout=2).close()'
  nsenter -t "$external" -n python3 - <<'PY'
import socket
with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as conn:
    conn.settimeout(2)
    conn.bind(("192.168.10.2",0))
    try:
        conn.connect(("192.0.2.1",18080))
    except (TimeoutError,ConnectionRefusedError):
        pass
    else:
        raise RuntimeError("withdrawn publication accepted a new TCP connection")
PY
  touch "$work/publication-new-probed"
  wait "$publication_server_pid"
  echo "PASS established private DNAT reply denied after actual publication withdrawal"
fi
