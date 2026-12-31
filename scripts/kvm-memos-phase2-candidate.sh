#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Held Memos phase-two disposable hosted app persistence fixture.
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
port=5230
private_cell=iso-memos-phase2
# Previously hash-verified Linux/amd64 child config sha256:a950c1e80f4f9df9baf7f65a21590b076bab594045b588e2b92aea8e155a3eb3.
image='docker.io/neosmemo/memos@sha256:5466b9cc0b652b7f93bba3a3e5f4d77fd8552420c6e98ea07508a04d4bcef86a'
ctl() { target/debug/ironcellctl --json "$@"; }
cleanup() {
  local result=$?
  trap - EXIT
  if [[ -n "$daemon" ]]; then
    # Only the daemon spawned by this fixture; API cleanup exact names.
    if jobs -pr | grep -Fx "$daemon" >/dev/null; then
      timeout 8 target/debug/ironcellctl --json container delete memos-phase2 >/dev/null 2>&1 || true
      timeout 8 target/debug/ironcellctl --json cell delete "$private_cell" >/dev/null 2>&1 || true
      stop_daemon >/dev/null 2>&1 || result=1
    fi
  fi
  if "$table_added"; then nft delete table inet ic_memos_phase2_witness >/dev/null 2>&1 || result=1; fi
  if "$peer_route"; then ip netns exec client ip route del 10.77.0.0/24 via 192.0.2.1 dev ic-peer >/dev/null 2>&1 || result=1; fi
  if "$host_route"; then ip route del 10.66.0.2/32 dev ic-host >/dev/null 2>&1 || result=1; fi
  if "$alias_added"; then ip netns exec client ip addr del 10.66.0.2/32 dev ic-peer >/dev/null 2>&1 || result=1; fi
  if [[ -n "$work" ]]; then rm -rf -- "$work"; fi
  if ((result)); then printf 'Memos private phase-two KVM acceptance failed at %s\n' "$stage"; fi
  exit "$result"
}
trap cleanup EXIT
trap 'exit 1' TERM INT
test "${GITHUB_ACTIONS:-}" = true
test "${RUNNER_ENVIRONMENT:-}" = github-hosted
test "${GITHUB_EVENT_NAME:-}" = workflow_dispatch
test "${IRONCELL_KVM_MEMOS_PHASE_TWO_ACCEPTANCE:-}" = memos-phase2-v1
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
if nft list table inet ic_memos_phase2_witness >/dev/null 2>&1; then exit 1; fi
for cell in "$private_cell"; do
  test ! -e "/var/lib/ironcell/vms/$cell"
  test ! -e "/run/ironcell/vms/$cell.sock"
done
python3 -B scripts/verify-guest-assets.py dist/guest --production-variant standard --expected-source "$IRONCELL_BUILD_COMMIT" >/dev/null
work=$(mktemp -d /tmp/ironcell-memos-phase2.XXXXXX)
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
  status=$(curl -q --noproxy '*' --retry 5 --retry-connrefused --connect-timeout 2 --max-time 8 --max-filesize 4096 -sS -o "$work/health" -w '%{http_code}' "http://$private_ip:$port/healthz")
  test "$status" = 200
  # Exact pinned source httphandler.Text writes bytes without newline.
  cmp -s "$work/health" <(printf 'Service ready.')
}
host_profile() {
  local status expects="$1"
  status=$(curl -q --noproxy '*' --connect-timeout 2 --max-time 8 --max-filesize 4096 -sS -o "$work/profile" -w '%{http_code}' "http://$private_ip:$port/api/instance/profile")
  test "$status" = 200
  jq -e --argjson expects "$expects" '.version=="26.11.3" and .needsSetup==$expects and .demo==false and .accessMode=="INSTANCE_ACCESS_MODE_PRIVATE"' "$work/profile" >/dev/null
}
peer_denied() {
  local url=$1 status=0
  ip netns exec client curl -q --noproxy '*' --interface 10.66.0.2 --connect-timeout 2 --max-time 3 --max-filesize 1048576 -sS -o /dev/null "$url" || status=$?
  # Only transport connection refusal or timeout; HTTP errors are not denial.
  [[ "$status" = 7 || "$status" = 28 ]]
}
counter() {
  nft -j list counter inet ic_memos_phase2_witness "$1" | jq -er --arg n "$1" '
    [.nftables[]|.counter?|select(.family=="inet" and .table=="ic_memos_phase2_witness" and .name==$n)] |
    if length==1 and (.[0].packets|type=="number" and .>=0 and floor==.) then .[0].packets else error("invalid counter") end'
}
assert_scope() {
  jq -e --arg cell "$private_cell" --arg image "$image" --argjson port "$port" '
    .schema_version==9 and .guest_only_owners=={($cell):"memos-phase2"}
    and (.cells|length==1) and .cells[$cell].volume_owner=="memos-phase2"
    and (.containers|length==1) and (.containers["memos-phase2"]|.cell_name==$cell and .image==$image
      and .publication_scope=="guest_only" and .state=="running" and .volumes==["data:/var/opt/memos"]
      and .ports==[{host_port:$port,container_port:$port,protocol:"tcp"}])
    and (.pending_deployments|length==0) and (.port_forwards|length==0)' "$state" >/dev/null
  ctl container list | jq -e --arg image "$image" --argjson port "$port" '
    length==1 and .[0].name=="memos-phase2" and .[0].image==$image and .[0].publication_scope=="guest_only"
    and .[0].state=="running" and .[0].volumes==["data:/var/opt/memos"]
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
  peer_denied "http://192.0.2.1:$port/healthz"
  (( $(counter node_before) > before ))
}
direct_denied() {
  local before after
  host_health
  before=$(counter direct_before);after=$(counter direct_after)
  peer_denied "http://$private_ip:$port/healthz"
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
add table inet ic_memos_phase2_witness
add counter inet ic_memos_phase2_witness node_before
add counter inet ic_memos_phase2_witness direct_before
add counter inet ic_memos_phase2_witness direct_after
add chain inet ic_memos_phase2_witness node { type filter hook prerouting priority -101; policy accept; }
add chain inet ic_memos_phase2_witness before { type filter hook forward priority -1; policy accept; }
add chain inet ic_memos_phase2_witness after { type filter hook forward priority 1; policy accept; }
add rule inet ic_memos_phase2_witness node iifname "ic-host" ip saddr 10.66.0.2 ip daddr 192.0.2.1 tcp dport $port tcp flags & (syn | ack) == syn counter name node_before
NFT
table_added=true
node_denied
stage='fresh catalog preview and acknowledgement'
# The catalog accepts only name+ack, never client-specified image,
# resources, placement or privileges. Prove rejected and read-only
# requests leave even the durable bytes and fresh paths unchanged.
catalog_body='{"name":"memos-phase2","trusted_host_access_acknowledged":true}'
catalog_unacknowledged='{"name":"memos-phase2","trusted_host_access_acknowledged":false}'
assert_fresh_catalog_state() {
  test "$(sha256sum "$state")" = "$catalog_before"
  test ! -e "/var/lib/ironcell/vms/$private_cell"; test ! -L "/var/lib/ironcell/vms/$private_cell"
  test ! -e "/var/lib/ironcell/snapshots/$private_cell"; test ! -L "/var/lib/ironcell/snapshots/$private_cell"
  test ! -e "/run/ironcell/vms/$private_cell.sock"; test ! -L "/run/ironcell/vms/$private_cell.sock"
  no_publication
}
catalog_before=$(sha256sum "$state")
assert_fresh_catalog_state
test "$(api POST /v1/catalog/memos/plan "$catalog_unacknowledged" "$work/catalog-invalid.json" 30)" = 400
jq -e '.error=="invalid catalog name or missing trusted-host access acknowledgement"' "$work/catalog-invalid.json" >/dev/null
assert_fresh_catalog_state
test "$(api POST /v1/catalog/memos/plan "$catalog_body" "$work/catalog-plan.json" 30)" = 200
jq -e --arg cell "$private_cell" '.mode=="live_registered_preview" and .maintenance_enabled==false and .persistence_healthy==true and
  .live_guest_checked==false and (.entries|length==1 and .[0].entry==1 and .[0].name=="memos-phase2" and .[0].action=="create"
    and .[0].creates_cell==true and .[0].proposed_cell==$cell and .[0].registered_cell==null and .[0].registered_state==null and .[0].pending_cell==null)
  and (.plan_digest|type=="string" and test("^[0-9a-f]{64}$"))' "$work/catalog-plan.json" >/dev/null
catalog_digest=$(jq -er .plan_digest "$work/catalog-plan.json")
assert_fresh_catalog_state
catalog_apply=$(jq -c --arg digest "$catalog_digest" '.+{plan_digest:$digest}' <<<"$catalog_body")
catalog_bad_apply=$(jq -c '.trusted_host_access_acknowledged=false' <<<"$catalog_apply")
test "$(api POST /v1/catalog/memos/apply "$catalog_bad_apply" "$work/catalog-invalid.json" 30)" = 400
jq -e '.error=="invalid catalog name or missing trusted-host access acknowledgement"' "$work/catalog-invalid.json" >/dev/null
assert_fresh_catalog_state
node_denied
stage='checked catalog nonroot volume deployment'
test "$(api POST /v1/catalog/memos/apply "$catalog_apply" "$work/catalog-apply.json" 300)" = 200
jq -e --arg cell "$private_cell" '.mode=="checked_registered_apply" and .complete==true and .live_guest_checked==false and
  (.entries|length==1 and .[0].entry==1 and .[0].name=="memos-phase2" and .[0].action=="created"
    and .[0].registered_cell==$cell and .[0].registered_state=="running" and .[0].pending_cell==null and .[0].failure_status==null)' "$work/catalog-apply.json" >/dev/null
# Exact generic descriptor is used only for explicit retained-owner
# recovery below; catalog fresh deployment is server-generated.
request=$(jq -cn --arg image "$image" --argjson port "$port" '
  {name:"memos-phase2",image:$image,user:"10001:10001",identity_policy:"non_root_numeric",placement:"isolated",
   publication_scope:"guest_only",sensitive:true,privileged:false,cap_add:[],vcpus:1,memory_mib:512,
   command:["--data=/var/opt/memos","--driver=sqlite","--port=5230","--trusted-proxies=none","--config-apply=off"],
   volumes:["data:/var/opt/memos"],ports:[{host_port:$port,container_port:$port,protocol:"tcp"}]}')
private_ip=$(cell_ip "$private_cell")
[[ "$private_ip" =~ ^10\.77\.0\.([1-9][0-9]{0,2})$ ]]
(( BASH_REMATCH[1] >= 2 && BASH_REMATCH[1] <= 254 ))
assert_scope
stage='catalog descriptor receipt'
# The generic preview compares its typed request digest against the
# persisted request hash. This independently proves the exact requested
# image/user/command/resources/security/volume/port descriptor; it is
# read-only and does not infer a live guest process identity.
catalog_before=$(sha256sum "$state")
descriptor_manifest=$(jq -cn --argjson body "$request" '{containers:[$body]}')
test "$(api POST /v1/containers/plan "$descriptor_manifest" "$work/catalog-descriptor.json" 30)" = 200
jq -e --arg cell "$private_cell" '.mode=="live_registered_preview" and .maintenance_enabled==false and .persistence_healthy==true
  and .live_guest_checked==false and (.entries|length==1 and .[0].name=="memos-phase2" and .[0].action=="match"
    and .[0].registered_cell==$cell and .[0].registered_state=="running"
    and .[0].reason=="recorded request digest matches; runtime not checked")' "$work/catalog-descriptor.json" >/dev/null
test "$(sha256sum "$state")" = "$catalog_before"
assert_scope
stage='catalog replay denial'
catalog_before=$(sha256sum "$state")
test "$(api POST /v1/catalog/memos/apply "$catalog_apply" "$work/catalog-replay.json" 30)" = 409
jq -e '.error=="plan stale or not applicable; obtain a new preview; no entry attempted"' "$work/catalog-replay.json" >/dev/null
test "$(sha256sum "$state")" = "$catalog_before"
assert_scope
stage='fresh database health and volume metadata'
host_health
host_profile true
test "$(api_get /v1/containers/memos-phase2/volumes "$work/volume.json" 20)" = 200
jq -e '.name=="memos-phase2" and .declared_claims==["data"] and .status=="verified_metadata" and .reason=="metadata_matches"' "$work/volume.json" >/dev/null
stage='routed direct and node denial'
ip netns exec client ip -j route get "$private_ip" from 10.66.0.2 | jq -e 'length==1 and .[0].dev=="ic-peer" and .[0].gateway=="192.0.2.1"' >/dev/null
nft -f - <<NFT
add rule inet ic_memos_phase2_witness before iifname "ic-host" oifname "irbr0" ip saddr 10.66.0.2 ip daddr $private_ip tcp dport $port tcp flags & (syn | ack) == syn counter name direct_before
add rule inet ic_memos_phase2_witness after iifname "ic-host" oifname "irbr0" ip saddr 10.66.0.2 ip daddr $private_ip tcp dport $port tcp flags & (syn | ack) == syn counter name direct_after
NFT
host_health
node_denied
host_health
direct_denied
host_profile true
assert_scope
stage='first private admin memo attachment'
python3 -B scripts/kvm-memos-phase2-app.py initialize "$private_ip" "$work/app-state.json"
assert_scope
node_denied
direct_denied
stage='stopped snapshot database ownership'
# Never inspect a live guest disk. Stop through the authenticated lifecycle,
# create the daemon's checksummed snapshot, then read inode metadata only.
ctl cell stop "$private_cell" | jq -e '.state=="stopped" and .pid==null and .process_identity==null' >/dev/null
snapshot_sha=$(ctl snapshot create "$private_cell" memos-initial | jq -er --arg cell "$private_cell" '
  select(.cell_name==$cell and .snapshot_id=="memos-initial" and .disk_bytes==8589934592) | .sha256 | select(type=="string" and test("^[0-9a-f]{64}$"))')
disk="/var/lib/ironcell/snapshots/$private_cell/memos-initial/rootfs.ext4"
test -f "$disk"; test ! -L "$disk"
test "$(timeout 120 sha256sum "$disk" | cut -d' ' -f1)" = "$snapshot_sha"
physical=$(printf 'ironcell-workload-volume-v1\0memos-phase2\0data' | sha256sum | cut -d' ' -f1)
[[ "$physical" =~ ^[0-9a-f]{64}$ ]]
# Exact app source path; debugfs default is read-only, no -w or content reads.
LC_ALL=C timeout 30 debugfs -R "stat /var/lib/containers/storage/volumes/ironcell-vol-$physical/_data/memos_prod.db" "$disk" >"$work/db-stat" 2>/dev/null
python3 -B scripts/verify-memos-db-stat.py <"$work/db-stat"
ctl snapshot delete "$private_cell" memos-initial --confirm | jq -e --arg cell "$private_cell" '.deleted==true and .cell_name==$cell and .snapshot_id=="memos-initial"' >/dev/null
stage='same cell restart health'
ctl cell start "$private_cell" | jq -e '.state=="running"' >/dev/null
test "$(cell_ip "$private_cell")" = "$private_ip"
host_health
host_profile false
assert_scope
node_denied
direct_denied
stage='restart authenticated persistence'
python3 -B scripts/kvm-memos-phase2-app.py verify "$private_ip" "$work/app-state.json"
assert_scope
node_denied
direct_denied
stage='same owner recreation'
ctl container delete memos-phase2 >/dev/null
jq -e --arg cell "$private_cell" '.schema_version==9 and .guest_only_owners=={($cell):"memos-phase2"} and .cells[$cell].volume_owner=="memos-phase2" and (.containers|length==0)' "$state" >/dev/null
no_publication
node_denied
stage='retained owner catalog denial'
catalog_before=$(sha256sum "$state")
test "$(api POST /v1/catalog/memos/plan "$catalog_body" "$work/catalog-retained.json" 30)" = 200
jq -e '.mode=="live_registered_preview" and .maintenance_enabled==false and .persistence_healthy==true
  and .live_guest_checked==false and (has("plan_digest")|not)
  and (.entries|length==1 and .[0].name=="memos-phase2" and .[0].action=="conflict"
    and .[0].reason=="catalog requires a fresh isolated cell; retained data recovery is manual")' "$work/catalog-retained.json" >/dev/null
test "$(sha256sum "$state")" = "$catalog_before"
test "$(api POST /v1/catalog/memos/apply "$catalog_apply" "$work/catalog-replay.json" 30)" = 409
jq -e '.error=="plan stale or not applicable; obtain a new preview; no entry attempted"' "$work/catalog-replay.json" >/dev/null
test "$(sha256sum "$state")" = "$catalog_before"
no_publication
stage='same owner recreation'
plan_apply "$request" false
test "$(cell_ip "$private_cell")" = "$private_ip"
host_health
host_profile false
assert_scope
node_denied
direct_denied
stage='recreation authenticated persistence'
python3 -B scripts/kvm-memos-phase2-app.py verify "$private_ip" "$work/app-state.json"
assert_scope
node_denied
direct_denied
stage='teardown'
ctl container delete memos-phase2 >/dev/null
jq -e --arg cell "$private_cell" '.schema_version==9 and .guest_only_owners=={($cell):"memos-phase2"} and .cells[$cell].volume_owner=="memos-phase2" and (.containers|length==0)' "$state" >/dev/null
no_publication
ctl cell delete "$private_cell" >/dev/null
jq -e '.schema_version==9 and ((.guest_only_owners//{})|length==0) and (.cells|length==0) and (.containers|length==0) and (.port_forwards|length==0) and (.pending_deployments|length==0)' "$state" >/dev/null
test ! -e "/var/lib/ironcell/vms/$private_cell"
test ! -e "/run/ironcell/vms/$private_cell.sock"
no_publication
node_denied
nft delete table inet ic_memos_phase2_witness
table_added=false
ip netns exec client ip route del 10.77.0.0/24 via 192.0.2.1 dev ic-peer
peer_route=false
ip route del 10.66.0.2/32 dev ic-host
host_route=false
ip netns exec client ip addr del 10.66.0.2/32 dev ic-peer
alias_added=false
stop_daemon
echo 'Memos private phase-two KVM acceptance completed'
