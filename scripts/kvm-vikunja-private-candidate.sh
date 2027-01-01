#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Held private Vikunja dedicated catalog + app persistence fixture; no store activation.
set -euo pipefail
umask 077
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
      if [[ -n "$work" ]] && declare -F revoke_catalog_actor >/dev/null; then
        local actor
        for actor in viewer operator other-admin; do
          if [[ -f "$work/$actor.json" && ! -L "$work/$actor.json" ]]; then
            revoke_catalog_actor "$actor" >/dev/null 2>&1 || result=1
          fi
        done
      fi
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
  if ((result)); then printf 'Vikunja private catalog KVM acceptance failed at %s\n' "$stage"; fi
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
# Both disposable policy checks keep the external API TCP listener off.
# First prove unrestricted admission is denied, then explicitly restart
# the owned daemon with InternetOnly. Never modify the runner's baseline.
sed -e 's/^listen_tcp = true$/listen_tcp = false/' "$config" >"$work/config.toml"
grep -qx 'listen_tcp = false' "$work/config.toml"
grep -qx 'egress_policy = "unrestricted"' "$work/config.toml"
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
# No scoped bearer in argv or output. The only accepted actor files are
# generated within this fixture's mode-0700 work directory.
catalog_header() {
  local actor=$1 token
  case "$actor" in
    bootstrap) auth_header ;;
    none) : ;;
    viewer|operator|other-admin)
      token=$(jq -er '.token | select(type=="string" and test("^ic_[0-9a-f]{64}$"))' "$work/$actor.json") || return 1
      printf 'Authorization: Bearer %s\n' "$token"
      ;;
    *) return 1 ;;
  esac
}
catalog_api() {
  local actor=$1 path=$2 data=$3 result=$4 deadline=$5 status count
  case "$path" in /v1/catalog/vikunja/plan|/v1/catalog/vikunja/apply) ;; *) return 1 ;; esac
  status=$(catalog_header "$actor" | curl -q --noproxy '*' --header @- --unix-socket /run/ironcell/api.sock \
    --request POST -H 'Content-Type: application/json' --data-binary "$data" \
    --max-time "$deadline" --max-filesize 1048576 -sS -D "$work/catalog.headers" -o "$result" -w '%{http_code}' "http://localhost$path") || return 1
  [[ "$status" =~ ^[0-9]{3}$ ]] || return 1
  count=$(tr -d '\r' <"$work/catalog.headers" | grep -ic '^cache-control: no-store$') || return 1
  test "$count" = 1 || return 1
  test "$(tr -d '\r' <"$work/catalog.headers" | grep -ic '^cache-control:')" = 1 || return 1
  printf '%s' "$status"
}
issue_catalog_actor() {
  local actor=$1 role=$2
  ctl token issue --label "kvm-vikunja-$actor" --role "$role" --ttl-seconds 600 >"$work/$actor.json"
  jq -e --arg role "$role" '.credential.role==$role and (.credential.id|type=="string" and test("^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$")) and (.token|type=="string" and test("^ic_[0-9a-f]{64}$"))' "$work/$actor.json" >/dev/null
}
revoke_catalog_actor() {
  local actor=$1 id
  id=$(jq -er '.credential.id|select(type=="string" and test("^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$"))' "$work/$actor.json")
  ctl token revoke "$id" >/dev/null
  rm -- "$work/$actor.json"
}
assert_fresh_catalog_state() {
  test "$(sha256sum "$state")" = "$catalog_before"
  local path
  for path in "/var/lib/ironcell/vms/$private_cell" "/var/lib/ironcell/snapshots/$private_cell" "/run/ironcell/vms/$private_cell.sock"; do
    test ! -e "$path"; test ! -L "$path"
  done
  no_publication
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
catalog_body='{"name":"vikunja-private","trusted_host_access_acknowledged":true,"private_registration_setup_acknowledged":true}'
catalog_plan_path=/v1/catalog/vikunja/plan
catalog_apply_path=/v1/catalog/vikunja/apply
catalog_placeholder_apply=$(jq -c '.+{plan_digest:("a"*64)}' <<<"$catalog_body")
stage='catalog InternetOnly policy denial'
start_daemon
catalog_before=$(sha256sum "$state")
assert_fresh_catalog_state
test "$(catalog_api bootstrap "$catalog_plan_path" "$catalog_body" "$work/catalog-denied.json" 30)" = 409
jq -e '.error=="private Vikunja requires configured internet_only network policy"' "$work/catalog-denied.json" >/dev/null
assert_fresh_catalog_state
test "$(catalog_api bootstrap "$catalog_apply_path" "$catalog_placeholder_apply" "$work/catalog-denied.json" 30)" = 409
jq -e '.error=="private Vikunja requires configured internet_only network policy"' "$work/catalog-denied.json" >/dev/null
assert_fresh_catalog_state
stop_daemon
sed -e 's/^listen_tcp = true$/listen_tcp = false/' \
    -e 's/^egress_policy = "unrestricted"$/egress_policy = "internet_only"/' "$config" >"$work/config.toml"
grep -qx 'listen_tcp = false' "$work/config.toml"
grep -qx 'egress_policy = "internet_only"' "$work/config.toml"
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
stage='catalog Admin acknowledgements and domain denial'
request=$(jq -cn --arg image "$image" --argjson port "$port" '
  {name:"vikunja-private",image:$image,user:"1000:1000",identity_policy:"non_root_numeric",placement:"isolated",
   publication_scope:"guest_only",sensitive:true,privileged:false,cap_add:[],vcpus:1,memory_mib:512,command:[],
   env:{VIKUNJA_SERVICE_PUBLICURL:"http://127.0.0.1:3456/",VIKUNJA_SERVICE_ENABLEREGISTRATION:"true",
        VIKUNJA_DATABASE_TYPE:"sqlite",VIKUNJA_DATABASE_PATH:"/db/vikunja.db",
        VIKUNJA_FILES_BASEPATH:"/app/vikunja/files",VIKUNJA_FILES_TYPE:"local",
        VIKUNJA_SERVICE_ENABLELINKSHARING:"false",VIKUNJA_SERVICE_ENABLECALDAV:"false",
        VIKUNJA_SERVICE_ENABLEPUBLICTEAMS:"false",VIKUNJA_MAILER_ENABLED:"false"},
   volumes:["db:/db","files:/app/vikunja/files"],ports:[{host_port:$port,container_port:$port,protocol:"tcp"}]}')
catalog_before=$(sha256sum "$state")
assert_fresh_catalog_state
issue_catalog_actor viewer viewer
issue_catalog_actor operator operator
issue_catalog_actor other-admin admin
for actor in none viewer operator; do
  expected=403; [[ "$actor" != none ]] || expected=401
  test "$(catalog_api "$actor" "$catalog_plan_path" "$catalog_body" "$work/catalog-denied.json" 30)" = "$expected"
  assert_fresh_catalog_state
  test "$(catalog_api "$actor" "$catalog_apply_path" "$catalog_placeholder_apply" "$work/catalog-denied.json" 30)" = "$expected"
  assert_fresh_catalog_state
done
for bad in "$(jq -c '.trusted_host_access_acknowledged=false' <<<"$catalog_body")" \
           "$(jq -c '.private_registration_setup_acknowledged=false' <<<"$catalog_body")" \
           "$(jq -c 'del(.private_registration_setup_acknowledged)' <<<"$catalog_body")" \
           "$(jq -c '.+{publication_scope:"node"}' <<<"$catalog_body")"; do
  test "$(catalog_api bootstrap "$catalog_plan_path" "$bad" "$work/catalog-denied.json" 30)" = 400
  assert_fresh_catalog_state
done
test "$(catalog_api bootstrap "$catalog_plan_path" "$catalog_body" "$work/catalog-plan.json" 30)" = 200
jq -e --arg cell "$private_cell" '.mode=="live_registered_preview" and .maintenance_enabled==false and .persistence_healthy==true and
  .live_guest_checked==false and (.entries|length==1 and .[0].entry==1 and .[0].name=="vikunja-private" and .[0].action=="create"
    and .[0].creates_cell==true and .[0].proposed_cell==$cell and .[0].registered_cell==null and .[0].registered_state==null and .[0].pending_cell==null)
  and (.plan_digest|type=="string" and test("^[0-9a-f]{64}$"))' "$work/catalog-plan.json" >/dev/null
catalog_digest=$(jq -er .plan_digest "$work/catalog-plan.json")
catalog_apply=$(jq -c --arg digest "$catalog_digest" '.+{plan_digest:$digest}' <<<"$catalog_body")
assert_fresh_catalog_state
for bad in "$(jq -c '.trusted_host_access_acknowledged=false' <<<"$catalog_apply")" \
           "$(jq -c '.private_registration_setup_acknowledged=false' <<<"$catalog_apply")" \
           "$(jq -c 'del(.trusted_host_access_acknowledged)' <<<"$catalog_apply")" \
           "$(jq -c '.+{publication_scope:"node"}' <<<"$catalog_apply")"; do
  test "$(catalog_api bootstrap "$catalog_apply_path" "$bad" "$work/catalog-denied.json" 30)" = 400
  assert_fresh_catalog_state
done
test "$(catalog_api other-admin "$catalog_apply_path" "$catalog_apply" "$work/catalog-denied.json" 30)" = 409
assert_fresh_catalog_state
changed_catalog=$(jq -c '.name="vikunja-other"' <<<"$catalog_apply")
test "$(catalog_api bootstrap "$catalog_apply_path" "$changed_catalog" "$work/catalog-denied.json" 30)" = 409
assert_fresh_catalog_state
for alternate in /var/lib/ironcell/vms/iso-vikunja-other /var/lib/ironcell/snapshots/iso-vikunja-other /run/ironcell/vms/iso-vikunja-other.sock; do
  test ! -e "$alternate"; test ! -L "$alternate"
done
descriptor_manifest=$(jq -cn --argjson body "$request" '{containers:[$body]}')
test "$(api POST /v1/containers/plan "$descriptor_manifest" "$work/catalog-generic-plan.json" 30)" = 200
generic_digest=$(jq -er '.plan_digest|select(type=="string" and test("^[0-9a-f]{64}$"))' "$work/catalog-generic-plan.json")
test "$generic_digest" != "$catalog_digest"
foreign_catalog=$(jq -c --arg digest "$generic_digest" '.plan_digest=$digest' <<<"$catalog_apply")
test "$(catalog_api bootstrap "$catalog_apply_path" "$foreign_catalog" "$work/catalog-denied.json" 30)" = 409
assert_fresh_catalog_state
foreign_generic=$(jq -c --arg digest "$catalog_digest" '.+{plan_digest:$digest}' <<<"$descriptor_manifest")
test "$(api POST /v1/containers/apply "$foreign_generic" "$work/catalog-denied.json" 30)" = 409
assert_fresh_catalog_state
for actor in viewer operator other-admin; do revoke_catalog_actor "$actor"; done
assert_fresh_catalog_state
node_denied
stage='fresh private catalog checked deployment'
test "$(catalog_api bootstrap "$catalog_apply_path" "$catalog_apply" "$work/catalog-apply.json" 300)" = 200
jq -e --arg cell "$private_cell" '.mode=="checked_registered_apply" and .complete==true and .live_guest_checked==false and
  (.entries|length==1 and .[0].entry==1 and .[0].name=="vikunja-private" and .[0].action=="created"
    and .[0].registered_cell==$cell and .[0].registered_state=="running" and .[0].pending_cell==null and .[0].failure_status==null)' "$work/catalog-apply.json" >/dev/null
private_ip=$(cell_ip "$private_cell")
[[ "$private_ip" =~ ^10\.77\.0\.([1-9][0-9]{0,2})$ ]]
(( BASH_REMATCH[1] >= 2 && BASH_REMATCH[1] <= 254 ))
assert_scope
stage='catalog descriptor and replay denial'
catalog_before=$(sha256sum "$state")
test "$(api POST /v1/containers/plan "$descriptor_manifest" "$work/catalog-descriptor.json" 30)" = 200
jq -e --arg cell "$private_cell" '.mode=="live_registered_preview" and .maintenance_enabled==false and .persistence_healthy==true
  and .live_guest_checked==false and (.entries|length==1 and .[0].name=="vikunja-private" and .[0].action=="match"
    and .[0].registered_cell==$cell and .[0].registered_state=="running"
    and .[0].reason=="recorded request digest matches; runtime not checked")' "$work/catalog-descriptor.json" >/dev/null
test "$(sha256sum "$state")" = "$catalog_before"
test "$(catalog_api bootstrap "$catalog_apply_path" "$catalog_apply" "$work/catalog-denied.json" 30)" = 409
jq -e '.error=="plan stale or not applicable; obtain a new preview; no entry attempted"' "$work/catalog-denied.json" >/dev/null
test "$(sha256sum "$state")" = "$catalog_before"
assert_scope
node_denied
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
stage='retained owner catalog denial'
catalog_before=$(sha256sum "$state")
test "$(catalog_api bootstrap "$catalog_plan_path" "$catalog_body" "$work/catalog-retained.json" 30)" = 200
jq -e '.plan_digest==null and (.entries|length==1 and .[0].name=="vikunja-private" and .[0].action=="conflict"
  and .[0].reason=="catalog requires a fresh isolated cell; retained data recovery is manual")' "$work/catalog-retained.json" >/dev/null
test "$(catalog_api bootstrap "$catalog_apply_path" "$catalog_apply" "$work/catalog-denied.json" 30)" = 409
test "$(sha256sum "$state")" = "$catalog_before"
no_publication
node_denied
stage='same owner recreation with signup disabled'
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
echo 'Vikunja private catalog KVM acceptance completed'
