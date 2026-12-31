#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Exact disposable, hosted, manual fixture only after ordinary KVM timing.
set -euo pipefail
stage=preflight
daemon=""
work=""
alias_added=false
host_route=false
peer_route=false
table_added=false
state=/var/lib/ironcell/state.json
config=/etc/ironcell/config.toml
port=23031
private_cell=iso-guest-only
public_cell=iso-guest-public
public_ip=""
image='docker.io/nginx/nginx-unprivileged@sha256:eacb615ec4fa54e6b5d0781606f43b015fcee40016a309be63f22b41464d0ec8'
ctl() { target/debug/ironcellctl --json "$@"; }
cleanup() {
  local result=$?
  trap - EXIT
  if [[ -n "$daemon" ]]; then
    # Only the daemon spawned by this fixture; API cleanup exact names.
    if jobs -pr | grep -Fx "$daemon" >/dev/null; then
      timeout 8 target/debug/ironcellctl --json container delete guest-only >/dev/null 2>&1 || true
      timeout 8 target/debug/ironcellctl --json cell delete "$private_cell" >/dev/null 2>&1 || true
      timeout 8 target/debug/ironcellctl --json container delete guest-public >/dev/null 2>&1 || true
      timeout 8 target/debug/ironcellctl --json cell delete "$public_cell" >/dev/null 2>&1 || true
      stop_daemon >/dev/null 2>&1 || result=1
    fi
  fi
  if "$table_added"; then nft delete table inet ic_guest_only_witness >/dev/null 2>&1 || result=1; fi
  if "$peer_route"; then ip netns exec client ip route del 10.77.0.0/24 via 192.0.2.1 dev ic-peer >/dev/null 2>&1 || result=1; fi
  if "$host_route"; then ip route del 10.66.0.2/32 dev ic-host >/dev/null 2>&1 || result=1; fi
  if "$alias_added"; then ip netns exec client ip addr del 10.66.0.2/32 dev ic-peer >/dev/null 2>&1 || result=1; fi
  if [[ -n "$work" ]]; then rm -rf -- "$work"; fi
  if ((result)); then printf 'Guest-only KVM acceptance failed at %s\n' "$stage"; fi
  exit "$result"
}
trap cleanup EXIT
trap 'exit 1' TERM INT
test "${GITHUB_ACTIONS:-}" = true
test "${RUNNER_ENVIRONMENT:-}" = github-hosted
test "${GITHUB_EVENT_NAME:-}" = workflow_dispatch
test "${IRONCELL_KVM_GUEST_ONLY_ACCEPTANCE:-}" = guest-only-v1
test -z "${IRONCELL_KVM_KERNEL_TRIAL:-}"
test "$(id -u)" = 0
[[ "${IRONCELL_BUILD_COMMIT:-}" =~ ^[0-9a-f]{40}$ ]]
grep -qx 'trust_unix_socket = false' "$config"
grep -qx 'host_update_enabled = false' "$config"
grep -qx 'external_interface = "ic-host"' "$config"
grep -qx 'egress_policy = "unrestricted"' "$config"
grep -Fq "$PWD/dist/guest/" "$config"
jq -e '(.cells|length==0) and (.containers|length==0) and (.pending_deployments|length==0) and (.port_forwards|length==0) and ((.guest_only_owners//{})|length==0)' "$state" >/dev/null
if ctl status >/dev/null 2>&1; then exit 1; fi
if nft list table inet ic_guest_only_witness >/dev/null 2>&1; then exit 1; fi
for cell in "$private_cell" "$public_cell"; do
  test ! -e "/var/lib/ironcell/vms/$cell"
  test ! -e "/run/ironcell/vms/$cell.sock"
done
python3 -B scripts/verify-guest-assets.py dist/guest --production-variant standard --expected-source "$IRONCELL_BUILD_COMMIT" >/dev/null
work=$(mktemp -d /tmp/ironcell-guest-only.XXXXXX)
# No external API TCP listener in this dedicated phase. No proxy or host bind.
sed 's/^listen_tcp = true$/listen_tcp = false/' "$config" >"$work/config.toml"
grep -qx 'listen_tcp = false' "$work/config.toml"
start_daemon() {
  target/debug/ironcelld --config "$work/config.toml" >"$work/daemon.log" 2>&1 &
  daemon=$!
  for _ in {1..100}; do if ctl status >/dev/null 2>&1; then break; fi; kill -0 "$daemon"; sleep .2; done
  ctl status >/dev/null
}
stop_daemon() {
  test -n "$daemon"
  if ! jobs -pr | grep -Fx "$daemon" >/dev/null; then
    wait "$daemon" || true
    daemon=""
    return 1
  fi
  kill "$daemon"
  local i
  for i in {1..120}; do
    if ! jobs -pr | grep -Fx "$daemon" >/dev/null; then break; fi
    sleep .5
  done
  if jobs -pr | grep -Fx "$daemon" >/dev/null; then
    kill -KILL "$daemon"
    wait "$daemon" || true
    daemon=""
    return 1
  fi
  wait "$daemon" || true
  daemon=""
}
auth_header() {
  local token
  token=$(< /etc/ironcell/auth/bootstrap-token)
  [[ "$token" =~ ^ic_[0-9a-f]{64}$ ]]
  printf 'Authorization: Bearer %s\n' "$token"
}
api() {
  local verb=$1 path=$2 data=$3 result=$4 deadline=$5
  auth_header | curl -q --noproxy '*' --header @- --unix-socket /run/ironcell/api.sock --request "$verb" -H 'Content-Type: application/json' --data-binary "$data" --max-time "$deadline" --max-filesize 1048576 -sS -o "$result" -w '%{http_code}' "http://localhost$path"
}
plan_apply() {
  local body=$1 created_cell=$2 before digest manifest
  manifest=$(jq -cn --argjson body "$body" '{containers:[$body]}')
  before=$(sha256sum "$state")
  test "$(api POST /v1/containers/plan "$manifest" "$work/plan.json" 30)" = 200
  jq -e --argjson create "$created_cell" '.mode=="live_registered_preview" and .maintenance_enabled==false and .persistence_healthy==true and
    (.entries|length==1 and .[0].action=="create" and .[0].creates_cell==$create) and (.plan_digest|type=="string" and test("^[0-9a-f]{64}$"))' "$work/plan.json" >/dev/null
  digest=$(jq -er .plan_digest "$work/plan.json")
  test "$(sha256sum "$state")" = "$before"
  manifest=$(jq -c --arg digest "$digest" '.+{plan_digest:$digest}' <<<"$manifest")
  test "$(api POST /v1/containers/apply "$manifest" "$work/apply.json" 300)" = 200
  jq -e '.mode=="checked_registered_apply" and .complete==true and
    (.entries|length==1 and .[0].action=="created" and .[0].registered_state=="running")' "$work/apply.json" >/dev/null
}
cell_ip() {
  ctl cell list | jq -er --arg cell "$1" '.[]|select(.name==$cell and .state=="running")|.ip_address'
}
host_http() {
  curl -q --noproxy '*' --retry 5 --retry-connrefused --connect-timeout 2 --max-time 8 --max-filesize 1048576 -fsS "http://$private_ip:$port/" | grep -i 'Welcome to nginx' >/dev/null
}
peer_http() {
  ip netns exec client curl -q --noproxy '*' --interface 10.66.0.2 --retry 5 --retry-connrefused --connect-timeout 2 --max-time 8 --max-filesize 1048576 -fsS "http://192.0.2.1:$port/" | grep -i 'Welcome to nginx' >/dev/null
}
peer_denied() {
  local url=$1 status=0
  ip netns exec client curl -q --noproxy '*' --interface 10.66.0.2 --connect-timeout 2 --max-time 3 --max-filesize 1048576 -sS -o /dev/null "$url" || status=$?
  # Only transport connection refusal or timeout; HTTP errors are not denial.
  [[ "$status" = 7 || "$status" = 28 ]]
}
counter() {
  nft -j list counter inet ic_guest_only_witness "$1" | jq -er --arg n "$1" '
    [.nftables[]|.counter?|select(.family=="inet" and .table=="ic_guest_only_witness" and .name==$n)] |
    if length==1 and (.[0].packets|type=="number" and .>=0 and floor==.) then .[0].packets else error("invalid counter") end'
}
no_private_publication() {
  local public=$1
  jq -e --argjson public "$public" --argjson port "$port" --arg cell "$private_cell" --arg public_ip "$public_ip" '
    .schema_version==9 and .guest_only_owners=={($cell):"guest-only"}
    and (.pending_deployments|length==0)
    and (if $public then (.port_forwards|length==1 and .[0].container_name=="guest-public" and .[0].cell_name=="iso-guest-public" and .[0].target_ip==$public_ip and .[0].host_port==$port and .[0].container_port==8080 and .[0].protocol=="tcp" and .[0].active)
         else (.port_forwards|length==0) end)' "$state" >/dev/null
  ctl ports | jq -e --argjson public "$public" --argjson port "$port" --arg public_ip "$public_ip" '
    if $public then length==1 and .[0].container_name=="guest-public" and .[0].target_ip==$public_ip and .[0].host_port==$port and .[0].active else length==0 end' >/dev/null
  nft -j list table inet ironcell | jq -e --argjson public "$public" --arg ip "$private_ip" --arg public_ip "$public_ip" '
    [.nftables[]|.rule?|select(.chain=="prerouting" or .chain=="published" or .chain=="published_reply")] |
    all(.[]; ((.comment//"")|contains("iso-guest-only")|not) and ([.expr|..|strings|select(.==$ip or startswith($ip+":"))]|length==0))
    and (if $public then length==2 and (map(select((.comment//"")=="ic:iso-guest-public:guest-public:tcp:23031" and ([.expr|..|strings|select(.==$public_ip or startswith($public_ip+":"))]|length>0))|.chain)|sort)==["prerouting","published"]
         else length==0 end)' >/dev/null
}
scope_running() {
  ctl container list | jq -e --argjson port "$port" '[.[]|select(.name=="guest-only")]|length==1 and .[0].cell_name=="iso-guest-only" and
      .[0].publication_scope=="guest_only" and .[0].state=="running" and .[0].ports==[{host_port:$port,container_port:8080,protocol:"tcp"}]' >/dev/null
}
direct_denied() {
  local before after
  host_http
  if "$public_ready"; then peer_http; fi
  before=$(counter direct_before);after=$(counter direct_after)
  peer_denied "http://$private_ip:$port/"
  (( $(counter direct_before) > before ))
  test "$(counter direct_after)" = "$after"
  host_http
  if "$public_ready"; then peer_http; fi
}
stage='private checked deployment'
start_daemon
private=$(jq -cn --arg image "$image" --argjson port "$port" '{name:"guest-only",image:$image,identity_policy:"image_user_acknowledged",placement:"isolated",publication_scope:"guest_only",vcpus:1,memory_mib:128,cap_add:[],ports:[{host_port:$port,container_port:8080,protocol:"tcp"}]}')
public=$(jq -cn --arg image "$image" --argjson port "$port" '{name:"guest-public",image:$image,identity_policy:"image_user_acknowledged",placement:"isolated",vcpus:1,memory_mib:128,cap_add:[],ports:[{host_port:$port,container_port:8080,protocol:"tcp"}]}')
plan_apply "$private" true
private_ip=$(cell_ip "$private_cell")
[[ "$private_ip" =~ ^10\.77\.0\.([1-9][0-9]{0,2})$ ]]
(( BASH_REMATCH[1] >= 2 && BASH_REMATCH[1] <= 254 ))
scope_running
host_http
no_private_publication false
stage='routed peer denial before public'
ip netns exec client ip addr add 10.66.0.2/32 dev ic-peer
alias_added=true
ip route add 10.66.0.2/32 dev ic-host
host_route=true
ip netns exec client ip route add 10.77.0.0/24 via 192.0.2.1 dev ic-peer src 10.66.0.2
peer_route=true
ip netns exec client ip -j route get "$private_ip" from 10.66.0.2 | jq -e 'length==1 and .[0].dev=="ic-peer" and .[0].gateway=="192.0.2.1"' >/dev/null
# Exact SYN before/after managed priority 0. No rule verdict or NAT.
nft -f - <<NFT
add table inet ic_guest_only_witness
add counter inet ic_guest_only_witness direct_before
add counter inet ic_guest_only_witness direct_after
add counter inet ic_guest_only_witness node_before
add chain inet ic_guest_only_witness before { type filter hook forward priority -1; policy accept; }
add chain inet ic_guest_only_witness after { type filter hook forward priority 1; policy accept; }
add chain inet ic_guest_only_witness node { type filter hook prerouting priority -101; policy accept; }
add rule inet ic_guest_only_witness before iifname "ic-host" oifname "irbr0" ip saddr 10.66.0.2 ip daddr $private_ip tcp dport $port tcp flags & (syn | ack) == syn counter name direct_before
add rule inet ic_guest_only_witness after iifname "ic-host" oifname "irbr0" ip saddr 10.66.0.2 ip daddr $private_ip tcp dport $port tcp flags & (syn | ack) == syn counter name direct_after
add rule inet ic_guest_only_witness node iifname "ic-host" ip saddr 10.66.0.2 ip daddr 192.0.2.1 tcp dport $port tcp flags & (syn | ack) == syn counter name node_before
NFT
table_added=true
public_ready=false
host_http
before=$(counter node_before)
peer_denied "http://192.0.2.1:$port/"
(( $(counter node_before) > before ))
host_http
direct_denied
stage='unrelated same tuple public HTTP'
plan_apply "$public" true
public_ip=$(cell_ip "$public_cell")
[[ "$public_ip" =~ ^10\.77\.0\.([1-9][0-9]{0,2})$ ]]
(( BASH_REMATCH[1] >= 2 && BASH_REMATCH[1] <= 254 ))
test "$private_ip" != "$public_ip"
public_ready=true
peer_http
no_private_publication true
direct_denied
stage='daemon restart'
created=$(ctl cell list | jq -er --arg cell "$private_cell" '.[]|select(.name==$cell)|.created_at')
stop_daemon
start_daemon
# Recovery serves inventory before deferred startup is finished; wait for both actual HTTP paths.
host_http
peer_http
test "$(cell_ip "$private_cell")" = "$private_ip"
test "$(cell_ip "$public_cell")" = "$public_ip"
test "$(ctl cell list | jq -er --arg cell "$private_cell" '.[]|select(.name==$cell)|.created_at')" = "$created"
scope_running
no_private_publication true
direct_denied
stage='private cell stop snapshot restore start'
ctl cell stop "$private_cell" | jq -e '.state=="stopped"' >/dev/null
peer_http
no_private_publication true
snapshot_sha=$(ctl snapshot create "$private_cell" scope-before |
  jq -er --arg cell "$private_cell" 'select(.cell_name==$cell and .snapshot_id=="scope-before") | .sha256 | select(type=="string" and test("^[0-9a-f]{64}$"))')
ctl snapshot restore "$private_cell" scope-before --confirm |
  jq -e --arg cell "$private_cell" --arg digest "$snapshot_sha" '.cell_name==$cell and .snapshot_id=="scope-before" and .restored_sha256==$digest' >/dev/null
ctl snapshot delete "$private_cell" scope-before --confirm |
  jq -e --arg cell "$private_cell" '.deleted==true and .cell_name==$cell and .snapshot_id=="scope-before"' >/dev/null
ctl cell start "$private_cell" | jq -e '.state=="running"' >/dev/null
test "$(cell_ip "$private_cell")" = "$private_ip"
scope_running
no_private_publication true
direct_denied
stage='retained owner and promotion denial'
ctl container delete guest-only >/dev/null
no_private_publication true
peer_http
status=0
curl -q --noproxy '*' --connect-timeout 2 --max-time 3 -sS -o /dev/null "http://$private_ip:$port/" || status=$?
[[ "$status" = 7 || "$status" = 28 ]]
# A different *unused* host tuple excludes a false generic publication conflict.
promotion=$(jq -c 'del(.publication_scope)|.ports[0].host_port=23032' <<<"$private")
before=$(sha256sum "$state")
test "$(api POST /v1/containers "$promotion" "$work/denied.json" 30)" = 409
jq -e '.error=="guest-only cell retained by its canonical owner; public promotion or alternate cell is unsupported"' "$work/denied.json" >/dev/null
test "$(sha256sum "$state")" = "$before"
peer_http
plan_apply "$private" false
test "$(cell_ip "$private_cell")" = "$private_ip"
scope_running
no_private_publication true
direct_denied
stage='teardown'
ctl container delete guest-only >/dev/null
no_private_publication true
ctl cell delete "$private_cell" >/dev/null
peer_http
ctl container delete guest-public >/dev/null
ctl cell delete "$public_cell" >/dev/null
jq -e '.schema_version==9 and ((.guest_only_owners//{})|length==0) and (.cells|length==0) and (.containers|length==0) and (.port_forwards|length==0) and (.pending_deployments|length==0)' "$state" >/dev/null
for cell in "$private_cell" "$public_cell"; do
  test ! -e "/var/lib/ironcell/vms/$cell"
  test ! -e "/run/ironcell/vms/$cell.sock"
done
nft -j list table inet ironcell | jq -e '[.nftables[]|.rule?|select(.chain=="prerouting" or .chain=="published" or .chain=="published_reply")]|length==0' >/dev/null
nft delete table inet ic_guest_only_witness
table_added=false
ip netns exec client ip route del 10.77.0.0/24 via 192.0.2.1 dev ic-peer
peer_route=false
ip route del 10.66.0.2/32 dev ic-host
host_route=false
ip netns exec client ip addr del 10.66.0.2/32 dev ic-peer
alias_added=false
stop_daemon
echo 'Guest-only dedicated KVM acceptance completed'
