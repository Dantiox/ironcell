#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Only after ordinary successful timed KVM on a disposable hosted runner.
set -euo pipefail
stage=preflight
daemon=""
cleanup() {
  local result=$?
  if [[ -n "$daemon" ]]; then kill "$daemon" 2>/dev/null || true; wait "$daemon" 2>/dev/null || true; fi
  if [[ "$result" != 0 ]]; then printf 'Typed container start KVM acceptance failed at %s\n' "$stage"; fi
}
trap cleanup EXIT
test "${GITHUB_ACTIONS:-}" = true
test "${RUNNER_ENVIRONMENT:-}" = github-hosted
test "${GITHUB_EVENT_NAME:-}" = workflow_dispatch
test "${IRONCELL_KVM_CONTAINER_START_ACCEPTANCE:-}" = typed-start-v1
test -z "${IRONCELL_KVM_KERNEL_TRIAL:-}"
test "$(id -u)" = 0
[[ "${IRONCELL_BUILD_COMMIT:-}" =~ ^[0-9a-f]{40}$ ]]
state_file=/var/lib/ironcell/state.json
config=/etc/ironcell/config.toml
grep -qx 'trust_unix_socket = false' "$config"
grep -qx 'host_update_enabled = false' "$config"
grep -Fq "$PWD/dist/guest/" "$config"
jq -e '.schema_version==5 and (.cells|length==0) and (.containers|length==0) and (.pending_deployments|length==0) and (.port_forwards|length==0)' "$state_file" >/dev/null
python3 -B scripts/verify-guest-assets.py dist/guest-container-start --production-variant standard --expected-source "$IRONCELL_BUILD_COMMIT" >/dev/null
python3 -B scripts/verify-guest-assets.py dist/guest-remap-v1 --production-variant workload_root_remap_v1 --expected-source "$IRONCELL_BUILD_COMMIT" >/dev/null
installed=/usr/share/ironcell/guest-remap-v1
test ! -e "$installed"; test ! -L "$installed"
install -d -m 0755 "$installed"
for file in vmlinux rootfs.ext4 GUEST-BUILD.txt GUEST-RPMS.txt SHA256SUMS.txt; do
  install -m 0644 "dist/guest-remap-v1/$file" "$installed/$file"
  cmp -s "dist/guest-remap-v1/$file" "$installed/$file"
done
python3 -B scripts/verify-guest-assets.py "$installed" --production-variant workload_root_remap_v1 --expected-source "$IRONCELL_BUILD_COMMIT" >/dev/null
bundle_manifest=$(sha256sum "$installed/SHA256SUMS.txt" | cut -d' ' -f1)
bundle_kernel=$(sha256sum "$installed/vmlinux" | cut -d' ' -f1)
bundle_rootfs=$(sha256sum "$installed/rootfs.ext4" | cut -d' ' -f1)
sed -i "s|$PWD/dist/guest/|$PWD/dist/guest-container-start/|g" "$config"
target/debug/ironcelld >/tmp/ironcelld-typed-start.log 2>&1 &
daemon=$!
ctl() { target/debug/ironcellctl --json "$@"; }
for i in {1..100}; do if ctl status >/dev/null 2>&1; then break; fi; kill -0 "$daemon"; sleep .2; done
ctl status | jq -e '.cells_total==0 and .containers_total==0' >/dev/null
auth_header() {
  (
    set +x
    local token="${1:-}"
    if [[ -z "$token" ]]; then token=$(< /etc/ironcell/auth/bootstrap-token); fi
    [[ "$token" =~ ^ic_[0-9a-f]{64}$ ]]
    printf 'Authorization: Bearer %s\n' "$token"
  )
}
post() {
  auth_header "${4:-}" | curl -q --noproxy '*' --header @- --unix-socket /run/ironcell/api.sock --request POST -H 'Content-Type: application/json' --data-binary "$2" --max-time "$3" --max-filesize 1048576 -fsS "http://localhost$1"
}
status() {
  auth_header "${3:-}" | curl -q --noproxy '*' --header @- --unix-socket /run/ironcell/api.sock --request POST -H 'Content-Type: application/json' --data-binary '{}' --max-time 60 --max-filesize 4096 -sS -o /dev/null -w '%{http_code}' "http://localhost$1" | grep -Fxq "$2"
}
no_change() {
  local before
  before=$(sha256sum "$state_file")
  status "$@"
  test "$(sha256sum "$state_file")" = "$before"
}
http_up() {
  local port=$1 pattern=$2
  ip netns exec client curl -q --noproxy '*' --retry 5 --retry-connrefused --connect-timeout 2 --max-time 10 --max-filesize 1048576 -fsS "http://192.0.2.1:$port/" | grep -F "$pattern" >/dev/null
}
http_down() {
  local port=$1
  if ip netns exec client curl -q --noproxy '*' --connect-timeout 2 --max-time 3 -fsS -o /dev/null "http://192.0.2.1:$port/"; then exit 1; fi
  if nft list chain inet ironcell prerouting | grep -q "dport $port "; then exit 1; fi
}
cell_identity() {
  ctl cell list | jq -Sce --arg c "$1" '.[]|select(.name==$c and .state=="running" and .pid!=null and .process_identity!=null)|{name,created_at,pid,process_identity,ip_address}'
}
guest_inventory() {
  local cell=$1 ip
  ip=$(ctl cell list | jq -er --arg cell "$cell" '.[]|select(.name==$cell and .state=="running")|.ip_address')
  [[ "$ip" =~ ^10\.77\.0\.[0-9]{1,3}$ ]]
  auth_header "$(jq -er --arg cell "$cell" '.guest_tokens[$cell]' "$state_file")" | curl -q --noproxy '*' --header @- --max-time 10 --max-filesize 1048576 -fsS "http://$ip:9444/guest/v1/containers"
}
assert_state() {
  local name=$1 port=$2 target=$3 expected=$4 active=false
  if [[ "$expected" == running ]]; then active=true; fi
  jq -e --arg name "$name" --arg cell "iso-$name" --arg expected "$expected" --argjson port "$port" --argjson target "$target" --argjson active "$active" '
    .containers[$name].state==$expected and (.pending_deployments|has($name)|not)
    and ((.desired_containers|index($name)!=null)==$active)
    and ([.port_forwards[]|select(.container_name==$name)]==[{host_port:$port,container_port:$target,protocol:"tcp",cell_name:$cell,target_ip:.cells[$cell].ip_address,container_name:$name,active:$active}])
  ' "$state_file" >/dev/null
  test "$(ctl ports | jq -Sce .)" = "$(jq -Sce '.port_forwards' "$state_file")"
}
check_sibling() {
  test "$(cell_identity iso-start-generic)" = "$sibling_identity"
  http_up 23013 hello-world
}
deploy() {
  local request=$1 name
  name=$(jq -er '.name' <<<"$request")
  post /v1/containers "$request" 300 | jq -e --arg name "$name" '.name==$name and .state=="running"' >/dev/null
}
guest_observe() {
  local ip
  ip=$(ctl cell list | jq -er '.[] | select(.name=="iso-start-remap" and .state=="running") | .ip_address')
  [[ "$ip" =~ ^10\.77\.0\.[0-9]{1,3}$ ]]
  # The unauthenticated fixed route must deny before inspecting Podman.
  test "$(curl -q --noproxy '*' --max-time 5 -sS -o /dev/null -w '%{http_code}' \
    "http://$ip:9444/guest/v1/containers/start-remap/remap-proof")" = 401
  # No debug observer route in this real production release guest.
  test "$(curl -q --noproxy '*' --max-time 5 -sS -o /dev/null -w '%{http_code}' "http://$ip:9444/guest/v1/kvm/remap-observe")" = 404
  guest_auth() {
    (
      set +x
      local token
      token=$(jq -er '.guest_tokens["iso-start-remap"]' "$state_file")
      [[ "$token" =~ ^ic_[0-9a-f]{64}$ ]] || exit 1
      printf 'Authorization: Bearer %s\n' "$token"
    )
  }
  guest_auth | curl -q --noproxy '*' --header @- --max-time 10 --max-filesize 4096 -fsS "http://$ip:9444/guest/v1/health" |
    jq -e '.guest_variant=="workload_root_remap_v1" and .http_echo_remap_profile==1' >/dev/null
  guest_auth | curl -q --noproxy '*' --header @- --max-time 5 -sS -o /dev/null -w '%{http_code}' \
    "http://$ip:9444/guest/v1/containers/unknown-proof/remap-proof" | grep -Fxq 503
  local proof
  proof=$(
    (
      set +x
      local token
      token=$(jq -er '.guest_tokens["iso-start-remap"]' "$state_file")
      [[ "$token" =~ ^ic_[0-9a-f]{64}$ ]] || exit 1
      printf 'Authorization: Bearer %s\n' "$token"
    ) | curl -q --noproxy '*' --header @- --max-time 15 --max-filesize 4096 -fsS \
      "http://$ip:9444/guest/v1/containers/start-remap/remap-proof"
  )
  jq -e '(.container_id_sha256 | type=="string" and test("^[0-9a-f]{64}$")) and
    (del(.container_id_sha256) == {profile:"http_echo_remap_v1",version:1,
      manifest_digest:"sha256:2c213d6c05a0f68adfe9c7fe1a78a314e5c4fee783e2ee8592d49f10d0c4513f",
      config_digest:"sha256:04fa556e62bddac2a783622a3cccc35d6d5c599199eecf75b6b4f2bc76c8c825",
      outer_uid_count:131072,outer_gid_count:131072,child_uid_base:65536,child_gid_base:65536,
      child_uid_count:65536,child_gid_count:65536,guest_uid:65536,guest_gid:65536,
      distinct_user_namespace:true,zero_capabilities:true,no_new_privileges:true,seccomp_filter:true,pids_limit:512})' <<<"$proof" >/dev/null
  jq -er '.container_id_sha256' <<<"$proof"

}

stage='generic denial'
echo_image='docker.io/hashicorp/http-echo@sha256:2c213d6c05a0f68adfe9c7fe1a78a314e5c4fee783e2ee8592d49f10d0c4513f'
generic=$(jq -cn --arg image "$echo_image" '{name:"start-generic",image:$image,user:"0:0",identity_policy:"explicit_user_acknowledged",placement:"isolated",vcpus:1,memory_mib:128,ports:[{host_port:23013,container_port:5678,protocol:"tcp"}]}')
deploy "$generic"
sibling_identity=$(cell_identity iso-start-generic)
http_up 23013 hello-world
ctl container stop start-generic >/dev/null
http_down 23013
no_change /v1/containers/start-generic/start 409
ctl container delete start-generic >/dev/null
ctl cell delete iso-start-generic >/dev/null
deploy "$generic"
sibling_identity=$(cell_identity iso-start-generic)
viewer_issued=$(post /v1/auth/credentials '{"label":"typed-start-viewer","role":"viewer","ttl_seconds":1800}' 30)
operator_issued=$(post /v1/auth/credentials '{"label":"typed-start-operator","role":"operator","ttl_seconds":1800}' 30)
viewer=$(jq -er '.token' <<<"$viewer_issued")
operator=$(jq -er '.token' <<<"$operator_issued")
no_change /v1/containers/unknown-start/start 404
exercise() {
  local request=$1 name=$2 port=$3 target=$4 pattern=$5 profile=$6 cell="iso-$2" identity before after
  # Only these literal fixture profiles may contribute diagnostic labels.
  # Each shared phase is assigned before its original assertion(s).
  local profile_stage
  case "$profile" in
    nginx_readonly_v1) profile_stage=nginx ;;
    whoami_readonly_v1) profile_stage=whoami ;;
    cyberchef_readonly_v1) profile_stage=cyberchef ;;
    http_echo_remap_v1) profile_stage=remap ;;
    *) exit 1 ;;
  esac
  stage="$profile_stage deploy"
  deploy "$request"
  stage="$profile_stage initial identity"
  identity=$(cell_identity "$cell")
  before=$(ctl container list | jq -Sce --arg n "$name" '.[]|select(.name==$n)|{name,created_at,image,runtime_profile,cell_name,ports}')
  stage="$profile_stage initial state and HTTP"
  assert_state "$name" "$port" "$target" running
  http_up "$port" "$pattern"
  stage="$profile_stage running denial"
  no_change "/v1/containers/$name/start" 409 "$operator"
  if [[ "$profile" = http_echo_remap_v1 ]]; then
    stage="remap initial proof"
    proof_id=$(guest_observe)
    stage="remap initial durable pin"
    jq -e --arg proof "$proof_id" --arg manifest "$bundle_manifest" --arg kernel "$bundle_kernel" --arg rootfs "$bundle_rootfs" '
      .schema_version==8 and .remap_container_ids["start-remap"]==$proof and .cells["iso-start-remap"].remap_owner=="start-remap"
      and .cells["iso-start-remap"].guest_bundle_pin=={manifest_sha256:$manifest,kernel_sha256:$kernel,rootfs_sha256:$rootfs}' "$state_file" >/dev/null
  fi
  stage="$profile_stage explicit stop"
  ctl container stop "$name" >/dev/null
  assert_state "$name" "$port" "$target" stopped
  http_down "$port"
  test "$(cell_identity "$cell")" = "$identity"
  stage="$profile_stage authentication denial"
  test "$(curl -q --noproxy '*' --unix-socket /run/ironcell/api.sock --request POST -H 'Content-Type: application/json' --data-binary '{}' --max-time 10 -sS -o /dev/null -w '%{http_code}' "http://localhost/v1/containers/$name/start")" = 401
  no_change "/v1/containers/$name/start" 403 "$viewer"
  stage="$profile_stage maintenance denial"
  ctl maintenance enable >/dev/null
  no_change "/v1/containers/$name/start" 503 "$operator"
  ctl maintenance disable >/dev/null
  stage="$profile_stage maintenance recovery"
  assert_state "$name" "$port" "$target" stopped
  http_down "$port"
  check_sibling
  stage="$profile_stage checked start"
  post "/v1/containers/$name/start" '{}' 90 "$operator" | jq -e --arg name "$name" --arg profile "$profile" '.name==$name and .state=="running" and .runtime_profile==$profile' >/dev/null
  stage="$profile_stage same object and VMM"
  after=$(ctl container list | jq -Sce --arg n "$name" '.[]|select(.name==$n)|{name,created_at,image,runtime_profile,cell_name,ports}')
  test "$before" = "$after"
  test "$(cell_identity "$cell")" = "$identity"
  stage="$profile_stage restarted state and HTTP"
  assert_state "$name" "$port" "$target" running
  http_up "$port" "$pattern"
  if [[ "$profile" = cyberchef_readonly_v1 ]]; then
    stage="cyberchef restarted asset"
    timeout 45 ip netns exec client /usr/bin/python3 -B scripts/kvm-cyberchef-http.py
  fi
  stage="$profile_stage restarted inventory and sibling"
  guest_inventory "$cell" | jq -e --arg n "$name" 'length==1 and .[0].name==$n and .[0].status=="running"' >/dev/null
  check_sibling
  if [[ "$profile" = http_echo_remap_v1 ]]; then
    stage="remap restarted proof"
    test "$(guest_observe)" = "$proof_id"
    stage="remap restarted durable pin"
    jq -e --arg proof "$proof_id" '.remap_container_ids["start-remap"]==$proof and .cells["iso-start-remap"].remap_owner=="start-remap"' "$state_file" >/dev/null
  fi
  stage="$profile_stage cell stop and denial"
  ctl container stop "$name" >/dev/null
  ctl cell stop "$cell" >/dev/null
  no_change "/v1/containers/$name/start" 409 "$operator"
  http_down "$port"
  stage="$profile_stage cell restart keeps workload stopped"
  ctl cell start "$cell" >/dev/null
  assert_state "$name" "$port" "$target" stopped
  http_down "$port"
  stage="$profile_stage profile teardown"
  ctl container delete "$name" >/dev/null
  ctl cell delete "$cell" >/dev/null
  check_sibling
}
stage='nginx request'
nginx=$(jq -cn '{name:"start-nginx",image:"docker.io/nginx/nginx-unprivileged@sha256:eacb615ec4fa54e6b5d0781606f43b015fcee40016a309be63f22b41464d0ec8",runtime_profile:"nginx_readonly_v1",placement:"isolated",vcpus:1,memory_mib:128,ports:[{host_port:23014,container_port:8080,protocol:"tcp"}]}')
exercise "$nginx" start-nginx 23014 8080 'Welcome to nginx!' nginx_readonly_v1
stage="whoami request"
whoami=$(jq -cn '{name:"start-whoami",image:"ghcr.io/traefik/whoami@sha256:4f90b33ddca9c4d4f06527070d6e503b16d71016edea036842be2a84e60c91cb",runtime_profile:"whoami_readonly_v1",identity_policy:"non_root_numeric",user:"65534:65534",command:["--port=8080"],placement:"isolated",vcpus:1,memory_mib:128,ports:[{host_port:23015,container_port:8080,protocol:"tcp"}]}')
exercise "$whoami" start-whoami 23015 8080 'Hostname:' whoami_readonly_v1
stage="cyberchef request"
cyber=$(jq -cn '{name:"start-cyberchef",image:"ghcr.io/gchq/cyberchef@sha256:5b13e8c8bd766da40d9905987a6dc84059975535aa1f313bc82fe668ce3b9947",runtime_profile:"cyberchef_readonly_v1",identity_policy:"non_root_numeric",user:"101:101",placement:"isolated",vcpus:1,memory_mib:128,ports:[{host_port:23011,container_port:8080,protocol:"tcp"}]}')
exercise "$cyber" start-cyberchef 23011 8080 '<title>CyberChef</title>' cyberchef_readonly_v1
stage='remap request'
remap=$(jq -cn --arg image "$echo_image" '{name:"start-remap",image:$image,user:"0:0",identity_policy:"remapped_root_acknowledged",runtime_profile:"http_echo_remap_v1",placement:"isolated",vcpus:1,memory_mib:128,ports:[{host_port:23016,container_port:5678,protocol:"tcp"}]}')
exercise "$remap" start-remap 23016 5678 hello-world http_echo_remap_v1
stage=cleanup
for issued in "$viewer_issued" "$operator_issued"; do
  credential_id=$(jq -er '.credential.id' <<<"$issued")
  [[ "$credential_id" =~ ^[a-zA-Z0-9_-]+$ ]]
  auth_header | curl -q --noproxy '*' --header @- --unix-socket /run/ironcell/api.sock --request DELETE --max-time 10 -fsS -o /dev/null "http://localhost/v1/auth/credentials/$credential_id"
done
ctl container delete start-generic >/dev/null
ctl cell delete iso-start-generic >/dev/null
jq -e '.schema_version==8 and (.cells|length==0) and (.containers|length==0) and (.pending_deployments|length==0) and (.port_forwards|length==0) and (.remap_container_ids|length==0)' "$state_file" >/dev/null
for name in start-nginx start-whoami start-cyberchef start-remap start-generic; do
  test ! -e "/var/lib/ironcell/vms/iso-$name"
  test ! -e "/run/ironcell/vms/iso-$name.sock"
done
for port in 23011 23013 23014 23015 23016; do http_down "$port"; done
printf 'Typed container start KVM acceptance completed\n'
