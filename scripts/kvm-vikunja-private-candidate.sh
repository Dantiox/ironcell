#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Held private Vikunja disposable hosted app persistence fixture; no catalog activation.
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
port=3456
private_cell=iso-vikunja-private
# Previously hash-verified Linux/amd64 child config sha256:e6331f7da8f3aaf681640e2d04544cf768773f81d7756bc92317ae14d0348345.
image='ghcr.io/go-vikunja/vikunja@sha256:9b267e4fa1c8545c95cdd1431168b6eaff8e5227298e4a6d3213b29808136f70'
ctl() { target/debug/ironcellctl --json "$@"; }
cleanup() {
  local result=$?
  trap - EXIT
  if [[ -n "$daemon" ]]; then
    # Only the daemon spawned by this fixture; API cleanup exact names.
    if jobs -pr | grep -Fx "$daemon" >/dev/null; then
      timeout 8 target/debug/ironcellctl --json container delete vikunja-private >/dev/null 2>&1 || true
      timeout 8 target/debug/ironcellctl --json cell delete "$private_cell" >/dev/null 2>&1 || true
      stop_daemon >/dev/null 2>&1 || result=1
    fi
  fi
  if "$table_added"; then nft delete table inet ic_vikunja_witness >/dev/null 2>&1 || result=1; fi
  if "$peer_route"; then ip netns exec client ip route del 10.77.0.0/24 via 192.0.2.1 dev ic-peer >/dev/null 2>&1 || result=1; fi
  if "$host_route"; then ip route del 10.66.0.2/32 dev ic-host >/dev/null 2>&1 || result=1; fi
  if "$alias_added"; then ip netns exec client ip addr del 10.66.0.2/32 dev ic-peer >/dev/null 2>&1 || result=1; fi
  if [[ -n "$work" ]]; then rm -rf -- "$work"; fi
  if ((result)); then printf 'Vikunja private KVM feasibility failed at %s\n' "$stage"; fi
  exit "$result"
}
trap cleanup EXIT
trap 'exit 1' TERM INT
test "${GITHUB_ACTIONS:-}" = true
test "${RUNNER_ENVIRONMENT:-}" = github-hosted
test "${GITHUB_EVENT_NAME:-}" = workflow_dispatch
test "${GITHUB_REPOSITORY:-}" = Dantiox/ironcell
test "${GITHUB_REF:-}" = refs/heads/feat/ironcell-roadmap
test "${GITHUB_REF_TYPE:-}" = branch
test "${IRONCELL_KVM_VIKUNJA_ACCEPTANCE:-}" = vikunja-private-v1
test -z "${IRONCELL_KVM_KERNEL_TRIAL:-}"
test "$(id -u)" = 0
[[ "${IRONCELL_BUILD_COMMIT:-}" =~ ^[0-9a-f]{40}$ ]]
test "$IRONCELL_BUILD_COMMIT" = "${GITHUB_SHA:-}"
test "$(git -c safe.directory="$PWD" rev-parse HEAD)" = "$IRONCELL_BUILD_COMMIT"
grep -qx 'trust_unix_socket = false' "$config"
grep -qx 'host_update_enabled = false' "$config"
grep -qx 'external_interface = "ic-host"' "$config"
grep -qx 'egress_policy = "unrestricted"' "$config"
grep -Fq "$PWD/dist/guest/" "$config"
jq -e '(.cells|length==0) and (.containers|length==0) and (.pending_deployments|length==0) and (.port_forwards|length==0) and ((.guest_only_owners//{})|length==0)' "$state" >/dev/null
if ctl status >/dev/null 2>&1; then exit 1; fi
if nft list table inet ic_vikunja_witness >/dev/null 2>&1; then exit 1; fi
for cell in "$private_cell"; do
  test ! -e "/var/lib/ironcell/vms/$cell"
  test ! -e "/run/ironcell/vms/$cell.sock"
done
python3 -B scripts/verify-guest-assets.py dist/guest --production-variant standard --expected-source "$IRONCELL_BUILD_COMMIT" >/dev/null
work=$(mktemp -d /tmp/ironcell-vikunja-private.XXXXXX)
# No external API TCP listener in this dedicated phase. No proxy or host bind.
sed -e 's/^listen_tcp = true$/listen_tcp = false/' \
    -e 's/^egress_policy = "unrestricted"$/egress_policy = "internet_only"/' "$config" >"$work/config.toml"
grep -qx 'listen_tcp = false' "$work/config.toml"
grep -qx 'egress_policy = "internet_only"' "$work/config.toml"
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
api_get() {
  local path=$1 result=$2 deadline=$3
  auth_header | curl -q --noproxy '*' --header @- --unix-socket /run/ironcell/api.sock --request GET --max-time "$deadline" --max-filesize 4096 -sS -o "$result" -w '%{http_code}' "http://localhost$path"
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
host_health() {
  local status
  status=$(curl -q --noproxy '*' --retry 5 --retry-connrefused --connect-timeout 2 --max-time 8 --max-filesize 4096 -sS -o "$work/health" -w '%{http_code}' "http://$private_ip:$port/health")
  test "$status" = 200
  # Exact pinned upstream healthcheck writes OK without newline.
  cmp -s "$work/health" <(printf 'OK')
}
peer_denied() {
  local url=$1 status=0
  ip netns exec client curl -q --noproxy '*' --interface 10.66.0.2 --connect-timeout 2 --max-time 3 --max-filesize 1048576 -sS -o /dev/null "$url" || status=$?
  # Only transport connection refusal or timeout; HTTP errors are not denial.
  [[ "$status" = 7 || "$status" = 28 ]]
}
counter() {
  nft -j list counter inet ic_vikunja_witness "$1" | jq -er --arg n "$1" '
    [.nftables[]|.counter?|select(.family=="inet" and .table=="ic_vikunja_witness" and .name==$n)] |
    if length==1 and (.[0].packets|type=="number" and .>=0 and floor==.) then .[0].packets else error("invalid counter") end'
}
assert_scope() {
  jq -e --arg cell "$private_cell" --arg image "$image" --argjson port "$port" '
    .schema_version==9 and .guest_only_owners=={($cell):"vikunja-private"}
    and (.cells|length==1) and .cells[$cell].volume_owner=="vikunja-private"
    and (.containers|length==1) and (.containers["vikunja-private"]|.cell_name==$cell and .image==$image
      and .publication_scope=="guest_only" and .state=="running" and .volumes==["db:/db","files:/app/vikunja/files"]
      and .ports==[{host_port:$port,container_port:$port,protocol:"tcp"}])
    and (.pending_deployments|length==0) and (.port_forwards|length==0)' "$state" >/dev/null
  ctl container list | jq -e --arg image "$image" --argjson port "$port" '
    length==1 and .[0].name=="vikunja-private" and .[0].image==$image and .[0].publication_scope=="guest_only"
    and .[0].state=="running" and .[0].volumes==["db:/db","files:/app/vikunja/files"]
    and .[0].ports==[{host_port:$port,container_port:$port,protocol:"tcp"}]' >/dev/null
  no_publication
}
no_publication() {
  jq -e '(.port_forwards|length==0) and (.pending_deployments|length==0)' "$state" >/dev/null
  ctl ports | jq -e 'length==0' >/dev/null
  nft -j list table inet ironcell | jq -e '
    [.nftables[]|.rule?|select(.chain=="prerouting" or .chain=="published" or .chain=="published_reply")]|length==0' >/dev/null
}
node_denied() {
  local before
  before=$(counter node_before)
  peer_denied "http://192.0.2.1:$port/health"
  (( $(counter node_before) > before ))
}
direct_denied() {
  local before after
  host_health
  before=$(counter direct_before);after=$(counter direct_after)
  peer_denied "http://$private_ip:$port/health"
  (( $(counter direct_before) > before ))
  test "$(counter direct_after)" = "$after"
  host_health
}
stage='private network before deployment'
start_daemon
no_publication
ip netns exec client ip addr add 10.66.0.2/32 dev ic-peer
alias_added=true
ip route add 10.66.0.2/32 dev ic-host
host_route=true
ip netns exec client ip route add 10.77.0.0/24 via 192.0.2.1 dev ic-peer src 10.66.0.2
peer_route=true
nft -f - <<NFT
add table inet ic_vikunja_witness
add counter inet ic_vikunja_witness node_before
add counter inet ic_vikunja_witness direct_before
add counter inet ic_vikunja_witness direct_after
add chain inet ic_vikunja_witness node { type filter hook prerouting priority -101; policy accept; }
add chain inet ic_vikunja_witness before { type filter hook forward priority -1; policy accept; }
add chain inet ic_vikunja_witness after { type filter hook forward priority 1; policy accept; }
add rule inet ic_vikunja_witness node iifname "ic-host" ip saddr 10.66.0.2 ip daddr 192.0.2.1 tcp dport $port tcp flags & (syn | ack) == syn counter name node_before
NFT
table_added=true
node_denied

stage='immutable provider metadata'
before_metadata=$(sha256sum "$state")
test "$(api_get '/v1/catalog/ghcr/resolve?repository=go-vikunja%2Fvikunja&tag=2.9.1' "$work/resolve.json" 30)" = 200
jq -e --arg image "$image" '.registry=="ghcr.io" and .repository=="go-vikunja/vikunja" and .tag=="2.9.1" and .platform=="linux/amd64"
  and .index_digest=="sha256:16a1048ae97df4a591b5f58e7481445c96a1fbc66bf63c0d76533259612f200a"
  and .manifest_digest=="sha256:9b267e4fa1c8545c95cdd1431168b6eaff8e5227298e4a6d3213b29808136f70"
  and .image_reference==$image and .verification=="manifest_bytes_verified_publisher_unverified"
  and (.resolution_ticket|type=="string" and test("^v1\\.[0-9]{1,12}\\.[a-f0-9]{64}\\.[a-f0-9]{64}$"))' "$work/resolve.json" >/dev/null
metadata_body=$(jq -c '{repository,tag,manifest_digest,resolution_ticket}' "$work/resolve.json")
test "$(api POST /v1/catalog/ghcr/inspect "$metadata_body" "$work/inspect.json" 30)" = 200
jq -e '.registry=="ghcr.io" and .repository=="go-vikunja/vikunja" and .tag=="2.9.1" and .platform=="linux/amd64"
  and .manifest_digest=="sha256:9b267e4fa1c8545c95cdd1431168b6eaff8e5227298e4a6d3213b29808136f70"
  and .config_digest=="sha256:e6331f7da8f3aaf681640e2d04544cf768773f81d7756bc92317ae14d0348345"
  and .verification=="metadata_digest_verified" and .volumes=="none_declared"' "$work/inspect.json" >/dev/null
test "$(sha256sum "$state")" = "$before_metadata"
stage='fresh private checked deployment'
request=$(jq -cn --arg image "$image" --argjson port "$port" '
  {name:"vikunja-private",image:$image,user:"1000:1000",identity_policy:"non_root_numeric",placement:"isolated",
   publication_scope:"guest_only",sensitive:true,privileged:false,cap_add:[],vcpus:1,memory_mib:512,command:[],
   env:{VIKUNJA_SERVICE_PUBLICURL:"http://127.0.0.1:3456/",VIKUNJA_SERVICE_ENABLEREGISTRATION:"true",
        VIKUNJA_DATABASE_TYPE:"sqlite",VIKUNJA_DATABASE_PATH:"/db/vikunja.db",
        VIKUNJA_FILES_BASEPATH:"/app/vikunja/files",VIKUNJA_FILES_TYPE:"local",
        VIKUNJA_SERVICE_ENABLELINKSHARING:"false",VIKUNJA_SERVICE_ENABLECALDAV:"false",
        VIKUNJA_SERVICE_ENABLEPUBLICTEAMS:"false",VIKUNJA_MAILER_ENABLED:"false"},
   volumes:["db:/db","files:/app/vikunja/files"],ports:[{host_port:$port,container_port:$port,protocol:"tcp"}]}')
plan_apply "$request" true
private_ip=$(cell_ip "$private_cell")
[[ "$private_ip" =~ ^10\.77\.0\.([1-9][0-9]{0,2})$ ]]
(( BASH_REMATCH[1] >= 2 && BASH_REMATCH[1] <= 254 ))
assert_scope
stage='fresh health and two volume metadata'
host_health
test "$(api_get /v1/containers/vikunja-private/volumes "$work/volume.json" 20)" = 200
jq -e '.name=="vikunja-private" and .declared_claims==["db","files"] and .status=="verified_metadata" and .reason=="metadata_matches"' "$work/volume.json" >/dev/null
stage='routed direct and node denial'
ip netns exec client ip -j route get "$private_ip" from 10.66.0.2 | jq -e 'length==1 and .[0].dev=="ic-peer" and .[0].gateway=="192.0.2.1"' >/dev/null
nft -f - <<NFT
add rule inet ic_vikunja_witness before iifname "ic-host" oifname "irbr0" ip saddr 10.66.0.2 ip daddr $private_ip tcp dport $port tcp flags & (syn | ack) == syn counter name direct_before
add rule inet ic_vikunja_witness after iifname "ic-host" oifname "irbr0" ip saddr 10.66.0.2 ip daddr $private_ip tcp dport $port tcp flags & (syn | ack) == syn counter name direct_after
NFT
node_denied
direct_denied
assert_scope
stage='private first user project task attachment'
python3 -B scripts/kvm-vikunja-private-app.py initialize "$private_ip" "$work/app-state.json"
assert_scope
node_denied
direct_denied
stage='same cell restart health and persistence'
ctl cell stop "$private_cell" | jq -e '.state=="stopped" and .pid==null and .process_identity==null' >/dev/null
ctl cell start "$private_cell" | jq -e '.state=="running"' >/dev/null
test "$(cell_ip "$private_cell")" = "$private_ip"
host_health
python3 -B scripts/kvm-vikunja-private-app.py verify-setup "$private_ip" "$work/app-state.json"
assert_scope
node_denied
direct_denied
stage='same owner recreation with signup disabled'
# No public endpoint and no new privileges. Delete only the workload;
# retain its owner-pinned cell and both managed volume claims. Change
# just the reviewed non-secret registration setting in a fresh checked
# same-owner request. If platform refuses, fail and discard fixture.
ctl container delete vikunja-private >/dev/null
jq -e --arg cell "$private_cell" '.schema_version==9 and .guest_only_owners=={($cell):"vikunja-private"} and .cells[$cell].volume_owner=="vikunja-private" and (.containers|length==0)' "$state" >/dev/null
no_publication
node_denied
closed_request=$(jq -c '.env.VIKUNJA_SERVICE_ENABLEREGISTRATION="false"' <<<"$request")
plan_apply "$closed_request" false
test "$(cell_ip "$private_cell")" = "$private_ip"
host_health
assert_scope
node_denied
direct_denied
stage='closed signup and retained app data'
python3 -B scripts/kvm-vikunja-private-app.py verify-closed "$private_ip" "$work/app-state.json"
assert_scope
node_denied
direct_denied
stage='teardown'
ctl container delete vikunja-private >/dev/null
jq -e --arg cell "$private_cell" '.schema_version==9 and .guest_only_owners=={($cell):"vikunja-private"} and .cells[$cell].volume_owner=="vikunja-private" and (.containers|length==0)' "$state" >/dev/null
no_publication
ctl cell delete "$private_cell" >/dev/null
jq -e '.schema_version==9 and ((.guest_only_owners//{})|length==0) and (.cells|length==0) and (.containers|length==0) and (.port_forwards|length==0) and (.pending_deployments|length==0)' "$state" >/dev/null
test ! -e "/var/lib/ironcell/vms/$private_cell"
test ! -e "/run/ironcell/vms/$private_cell.sock"
no_publication
node_denied
nft delete table inet ic_vikunja_witness
table_added=false
ip netns exec client ip route del 10.77.0.0/24 via 192.0.2.1 dev ic-peer
peer_route=false
ip route del 10.66.0.2/32 dev ic-host
host_route=false
ip netns exec client ip addr del 10.66.0.2/32 dev ic-peer
alias_added=false
stop_daemon
echo 'Vikunja private KVM feasibility completed'
