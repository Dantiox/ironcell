#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Only after the ordinary KVM fixture succeeds on a disposable hosted runner.
set -euo pipefail
stage=preflight
daemon=""
cleanup() {
  local result=$?
  if [[ -n "$daemon" ]]; then kill "$daemon" 2>/dev/null || true; wait "$daemon" 2>/dev/null || true; fi
  if [[ "$result" != 0 ]]; then
    printf 'Production remap KVM acceptance failed at %s\n' "$stage"
  fi
}
trap cleanup EXIT
test "${GITHUB_ACTIONS:-}" = true
test "${RUNNER_ENVIRONMENT:-}" = github-hosted
test "${GITHUB_EVENT_NAME:-}" = workflow_dispatch
test "${IRONCELL_KVM_PRODUCTION_REMAP_ACCEPTANCE:-}" = production-v1
test "$(id -u)" = 0
test -f dist/guest-remap-v1/SHA256SUMS.txt
[[ "${IRONCELL_BUILD_COMMIT:-}" =~ ^[0-9a-f]{40}$ ]]
python3 -B scripts/verify-guest-assets.py dist/guest-remap-v1 --production-variant workload_root_remap_v1 --expected-source "$IRONCELL_BUILD_COMMIT" >/dev/null
test -f /var/lib/ironcell/state.json
test -f /etc/ironcell/config.toml
grep -qx 'trust_unix_socket = false' /etc/ironcell/config.toml
grep -qx 'host_update_enabled = false' /etc/ironcell/config.toml
test -S /run/ironcell/api.sock || test ! -e /run/ironcell/api.sock
ctl() { target/debug/ironcellctl --json "$@"; }
state_file=/var/lib/ironcell/state.json
# Default suite has cleaned up all workloads; retain the sticky checked
# shared-admission schema 5 across the fixture (no state reset).
jq -e '.schema_version == 5 and (.cells|length==0) and (.containers|length==0)
  and (.pending_deployments|length==0) and (.port_forwards|length==0)' "$state_file" >/dev/null
test ! -e /var/lib/ironcell/vms/iso-remap-production
grep -Fq "$PWD/dist/guest/" /etc/ironcell/config.toml
# No global guest path override. The normal daemon config stays untouched.
installed=/usr/share/ironcell/guest-remap-v1
test ! -e "$installed"
test ! -L "$installed"
config_sha=$(sha256sum /etc/ironcell/config.toml)
target/debug/ironcelld >/tmp/ironcelld-production-remap.log 2>&1 &
daemon=$!
for i in {1..100}; do
  if ctl status >/dev/null 2>&1; then break; fi
  kill -0 "$daemon"
  sleep .2
done
ctl status | jq -e '.cells_total==0 and .containers_total==0 and .port_forwards_total==0' >/dev/null
jq -e '.schema_version == 5' "$state_file" >/dev/null
auth_header() {
  (
    set +x
    local token
    token=$(< /etc/ironcell/auth/bootstrap-token)
    [[ "$token" =~ ^ic_[0-9a-f]{64}$ ]] || exit 1
    printf 'Authorization: Bearer %s\n' "$token"
  )
}
api_post() {
  local path=$1 body=$2 deadline=$3
  auth_header | curl -q --noproxy '*' --header @- --unix-socket /run/ironcell/api.sock \
    --max-time "$deadline" --max-filesize 1048576 -fsS -H 'Content-Type: application/json' \
    --request POST --data-binary "$body" "http://localhost$path"
}
api_status() {
  local method=$1 path=$2 body=$3 output=${4:-/dev/null}
  auth_header | curl -q --noproxy '*' --header @- --unix-socket /run/ironcell/api.sock \
    --max-time 60 --max-filesize 4096 -sS -o "$output" -w '%{http_code}' -H 'Content-Type: application/json' \
    --request "$method" --data-binary "$body" "http://localhost$path"
}
api_get() {
  auth_header | curl -q --noproxy '*' --header @- --unix-socket /run/ironcell/api.sock \
    --max-time 30 --max-filesize 4096 -fsS "http://localhost$1"
}
image='docker.io/hashicorp/http-echo@sha256:2c213d6c05a0f68adfe9c7fe1a78a314e5c4fee783e2ee8592d49f10d0c4513f'
request=$(jq -cn --arg image "$image" '{name:"remap-production",image:$image,user:"0:0",identity_policy:"remapped_root_acknowledged",runtime_profile:"http_echo_remap_v1",
   placement:"isolated",vcpus:1,memory_mib:128,ports:[{host_port:23009,container_port:5678,protocol:"tcp"}]}')
manifest=$(jq -cn --argjson request "$request" '{containers:[$request]}')
stage='missing or wrong production bundle denial'
before=$(sha256sum "$state_file")
test "$(api_status POST /v1/containers "$request")" = 503
test "$(sha256sum "$state_file")" = "$before"
test ! -e /var/lib/ironcell/vms/iso-remap-production
install -d -m 0755 "$installed"
for name in vmlinux rootfs.ext4 GUEST-BUILD.txt GUEST-RPMS.txt SHA256SUMS.txt; do
  install -m 0644 "dist/guest/$name" "$installed/$name"
done
test "$(api_status POST /v1/containers "$request")" = 503
test "$(sha256sum "$state_file")" = "$before"
test ! -e /var/lib/ironcell/vms/iso-remap-production
if nft list chain inet ironcell prerouting | grep -q 'dport 23009 '; then exit 1; fi
# Only fixture-owned copies at the previously absent path are removed.
for name in vmlinux rootfs.ext4 GUEST-BUILD.txt GUEST-RPMS.txt SHA256SUMS.txt; do
  rm -- "$installed/$name"
done
rmdir -- "$installed"
install -d -m 0755 "$installed"
for name in vmlinux rootfs.ext4 GUEST-BUILD.txt GUEST-RPMS.txt SHA256SUMS.txt; do
  install -m 0644 "dist/guest-remap-v1/$name" "$installed/$name"
  cmp -s "dist/guest-remap-v1/$name" "$installed/$name"
done
python3 -B scripts/verify-guest-assets.py "$installed" --production-variant workload_root_remap_v1 --expected-source "$IRONCELL_BUILD_COMMIT" >/dev/null
bundle_manifest=$(sha256sum "$installed/SHA256SUMS.txt" | cut -d' ' -f1)
bundle_kernel=$(sha256sum "$installed/vmlinux" | cut -d' ' -f1)
bundle_rootfs=$(sha256sum "$installed/rootfs.ext4" | cut -d' ' -f1)
stage='exact checked deployment'
for invalid in "$(jq -c '.volumes=["data:/data"]' <<<"$request")" "$(jq -c '.placement="shared"' <<<"$request")" "$(jq -c '.user="1000:1000"' <<<"$request")" "$(jq -c '.image="docker.io/hashicorp/http-echo:1.0.0"' <<<"$request")"; do
  test "$(api_status POST /v1/containers "$invalid")" = 400
done
test "$(sha256sum "$state_file")" = "$before"
plan=$(api_post /v1/containers/plan "$manifest" 30)
test "$(sha256sum "$state_file")" = "$before"
digest=$(jq -er 'select(.entries[0].action=="create" and .entries[0].proposed_cell=="iso-remap-production") | .plan_digest | select(test("^[0-9a-f]{64}$"))' <<<"$plan")
apply=$(jq -c --arg digest "$digest" '.+{plan_digest:$digest}' <<<"$manifest")
api_post /v1/containers/apply "$apply" 300 | jq -e '.complete and .entries[0].action=="created" and .entries[0].registered_state=="running"' >/dev/null
assert_registry() {
  ctl container list | jq -e --arg image "$image" 'length==1 and .[0].name=="remap-production" and .[0].image==$image
    and .[0].runtime_profile=="http_echo_remap_v1" and .[0].cell_name=="iso-remap-production" and .[0].state=="running" and ((.[0].volumes // [])|length==0)' >/dev/null
  jq -e --arg manifest "$bundle_manifest" --arg kernel "$bundle_kernel" --arg rootfs "$bundle_rootfs" '
    .schema_version==7 and (.cells|length==1) and (.containers|length==1) and (.pending_deployments|length==0)
    and .cells["iso-remap-production"].guest_variant=="workload_root_remap_v1"
    and .cells["iso-remap-production"].remap_owner=="remap-production"
    and .cells["iso-remap-production"].guest_bundle_pin=={manifest_sha256:$manifest,kernel_sha256:$kernel,rootfs_sha256:$rootfs}
    and .containers["remap-production"].runtime_profile=="http_echo_remap_v1"
    and (.port_forwards|length==1)
    and .port_forwards[0]=={host_port:23009,container_port:5678,protocol:"tcp",cell_name:"iso-remap-production",
      target_ip:.cells["iso-remap-production"].ip_address,container_name:"remap-production",active:true}
  ' "$state_file" >/dev/null
}
assert_registry
incarnation=$(ctl cell list | jq -er '.[0] | select(.name=="iso-remap-production" and .state=="running") | .created_at')
guest_observe() {
  local ip
  ip=$(ctl cell list | jq -er '.[0] | select(.name=="iso-remap-production" and .state=="running") | .ip_address')
  [[ "$ip" =~ ^10\.77\.0\.[0-9]{1,3}$ ]]
  # The unauthenticated fixed route must deny before inspecting Podman.
  test "$(curl -q --noproxy '*' --max-time 5 -sS -o /dev/null -w '%{http_code}' \
    "http://$ip:9444/guest/v1/containers/remap-production/remap-proof")" = 401
  # No debug observer route in this real production release guest.
  test "$(curl -q --noproxy '*' --max-time 5 -sS -o /dev/null -w '%{http_code}' "http://$ip:9444/guest/v1/kvm/remap-observe")" = 404
  guest_auth() {
    (
      set +x
      local token
      token=$(jq -er '.guest_tokens["iso-remap-production"]' "$state_file")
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
      token=$(jq -er '.guest_tokens["iso-remap-production"]' "$state_file")
      [[ "$token" =~ ^ic_[0-9a-f]{64}$ ]] || exit 1
      printf 'Authorization: Bearer %s\n' "$token"
    ) | curl -q --noproxy '*' --header @- --max-time 15 --max-filesize 4096 -fsS \
      "http://$ip:9444/guest/v1/containers/remap-production/remap-proof"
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
http_probe() {
  ip netns exec client curl -q --noproxy '*' --retry 5 --retry-connrefused --max-time 10 \
    --max-filesize 65536 -fsS http://192.0.2.1:23009/ | grep -Fxq 'hello-world'
}
stage='actual HTTP and kernel namespace observation'
http_probe
proof_id=$(guest_observe)
if [[ -n "${IRONCELL_KVM_KERNEL_TRIAL:-}" ]]; then
  python3 -B scripts/kvm-kernel-live-evidence.py record --mode "$IRONCELL_KVM_KERNEL_TRIAL" --stage remap
fi
jq -e --arg proof "$proof_id" '.remap_container_ids=={"remap-production":$proof}' "$state_file" >/dev/null
# The stable private fingerprint is never projected in public inventory.
if ctl container list | grep -Fq "$proof_id"; then exit 1; fi
stage='real cell restart and repeated observation'
ctl cell stop iso-remap-production | jq -e --arg incarnation "$incarnation" '.state=="stopped" and .created_at==$incarnation
  and .pid==null and .process_identity==null' >/dev/null
# A running-cell rejection could mask the special remap fence. Establish a
# genuinely stopped cell, then demand the exact remap-only denial without
# changing the registry, data disk or creating any snapshot artifacts.
jq -e --arg proof "$proof_id" '
  .cells["iso-remap-production"].state=="stopped"
  and .containers["remap-production"].state=="stopped"
  and (.desired_cells|index("iso-remap-production")|not)
  and (.desired_containers|index("remap-production")!=null)
  and (.pending_deployments|length==0)
  and (.port_forwards|length==1 and all(.active==false))
  and .remap_container_ids=={"remap-production":$proof}
' "$state_file" >/dev/null
snapshot_before=$(sha256sum "$state_file")
snapshot_disk_identity=$(stat -c '%d:%i' /var/lib/ironcell/vms/iso-remap-production/rootfs.ext4)
snapshot_path=/var/lib/ironcell/snapshots/iso-remap-production
test ! -e "$snapshot_path"; test ! -L "$snapshot_path"
for route in /v1/cells/iso-remap-production/snapshots/fixture /v1/cells/iso-remap-production/snapshots/fixture/restore; do
  test "$(api_status POST "$route" '{}' /tmp/ironcell-remap-snapshot-denial.json)" = 409
  jq -e '.error=="remap cell snapshots and restore are unsupported"' /tmp/ironcell-remap-snapshot-denial.json >/dev/null
  test "$(sha256sum "$state_file")" = "$snapshot_before"
  test "$(stat -c '%d:%i' /var/lib/ironcell/vms/iso-remap-production/rootfs.ext4)" = "$snapshot_disk_identity"
  test ! -e "$snapshot_path"; test ! -L "$snapshot_path"
done
if ip netns exec client curl -q --noproxy '*' --connect-timeout 2 --max-time 3 \
  -fsS -o /dev/null http://192.0.2.1:23009/; then exit 1; fi
ctl cell start iso-remap-production | jq -e --arg incarnation "$incarnation" '.state=="running" and .created_at==$incarnation' >/dev/null
assert_registry
http_probe
test "$(guest_observe)" = "$proof_id"
jq -e --arg proof "$proof_id" '.remap_container_ids=={"remap-production":$proof}' "$state_file" >/dev/null
stage='ordinary guest remains independent'
ordinary=$(jq -cn --arg image "$image" '{name:"remap-ordinary",image:$image,user:"0:0",identity_policy:"explicit_user_acknowledged",placement:"isolated",vcpus:1,memory_mib:128,ports:[{host_port:23010,container_port:5678,protocol:"tcp"}]}')
api_post /v1/containers "$ordinary" 300 | jq -e '.name=="remap-ordinary" and .state=="running" and .runtime_profile==null' >/dev/null
ordinary_ip=$(ctl cell list | jq -er '.[]|select(.name=="iso-remap-ordinary" and .state=="running")|.ip_address')
[[ "$ordinary_ip" =~ ^10\.77\.0\.[0-9]{1,3}$ ]]
(
  set +x
  token=$(jq -er '.guest_tokens["iso-remap-ordinary"]' "$state_file")
  [[ "$token" =~ ^ic_[0-9a-f]{64}$ ]]
  printf 'Authorization: Bearer %s\n' "$token"
) | curl -q --noproxy '*' --header @- --max-time 5 -sS -o /dev/null -w '%{http_code}' "http://$ordinary_ip:9444/guest/v1/containers/remap-ordinary/remap-proof" | grep -Fxq 404
ip netns exec client curl -q --noproxy '*' --retry 5 --retry-connrefused --max-time 10 --max-filesize 65536 -fsS http://192.0.2.1:23010/ | grep -Fxq 'hello-world'
jq -e '.schema_version==7 and .cells["iso-remap-ordinary"].guest_variant==null and .cells["iso-remap-ordinary"].guest_bundle_pin==null' "$state_file" >/dev/null
ctl container delete remap-ordinary >/dev/null
ctl cell delete iso-remap-ordinary >/dev/null
assert_registry
test "$(guest_observe)" = "$proof_id"
stage='cleanup'
ctl container delete remap-production >/dev/null
# Retained owner/bundle pin survive workload deletion until cell deletion.
jq -e --arg manifest "$bundle_manifest" --arg kernel "$bundle_kernel" --arg rootfs "$bundle_rootfs" '
  .schema_version==7 and (.containers|length==0) and (.cells|length==1)
  and .cells["iso-remap-production"].remap_owner=="remap-production"
  and .cells["iso-remap-production"].guest_variant=="workload_root_remap_v1"
  and .cells["iso-remap-production"].guest_bundle_pin=={manifest_sha256:$manifest,kernel_sha256:$kernel,rootfs_sha256:$rootfs}
  and (.port_forwards|length==0) and (.remap_container_ids|length==0)' "$state_file" >/dev/null
test "$(api_status POST /v1/containers "$request")" = 409
ctl cell delete iso-remap-production >/dev/null
ctl status | jq -e '.cells_total==0 and .containers_total==0 and .port_forwards_total==0' >/dev/null
test ! -e /var/lib/ironcell/vms/iso-remap-production
test ! -e /run/ironcell/vms/iso-remap-production.sock
test ! -e /var/lib/ironcell/vms/iso-remap-ordinary
test ! -e /run/ironcell/vms/iso-remap-ordinary.sock
jq -e '.schema_version==7 and (.cells|length==0) and (.containers|length==0)
  and (.pending_deployments|length==0) and (.port_forwards|length==0)' "$state_file" >/dev/null
if nft list chain inet ironcell prerouting | grep -Eq 'dport (23009|23010) '; then exit 1; fi
if ip netns exec client curl -q --noproxy '*' --connect-timeout 2 --max-time 3 \
  -fsS -o /dev/null http://192.0.2.1:23009/; then exit 1; fi
test "$(sha256sum /etc/ironcell/config.toml)" = "$config_sha"
printf 'Production remap KVM acceptance completed (workload root only)\n'
