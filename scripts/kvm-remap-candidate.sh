#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Only after the ordinary KVM fixture succeeds on a disposable hosted runner.
set -euo pipefail
test "${GITHUB_ACTIONS:-}" = true
test "${RUNNER_ENVIRONMENT:-}" = github-hosted
test "${GITHUB_EVENT_NAME:-}" = workflow_dispatch
test "${IRONCELL_KVM_REMAP_ACCEPTANCE:-}" = fixture-v1
test "$(id -u)" = 0
test -f dist/guest-remap-fixture/SHA256SUMS.txt
test -f /var/lib/ironcell/state.json
test -f /etc/ironcell/config.toml
grep -qx 'trust_unix_socket = false' /etc/ironcell/config.toml
grep -qx 'host_update_enabled = false' /etc/ironcell/config.toml
test -S /run/ironcell/api.sock || test ! -e /run/ironcell/api.sock
stage=preflight
daemon=""
cleanup() {
  local result=$?
  if [[ -n "$daemon" ]]; then kill "$daemon" 2>/dev/null || true; wait "$daemon" 2>/dev/null || true; fi
  if [[ "$result" != 0 ]]; then
    printf 'Remap KVM fixture failed at %s\n' "$stage"
  fi
}
trap cleanup EXIT
ctl() { target/debug/ironcellctl --json "$@"; }
state_file=/var/lib/ironcell/state.json
# Default suite has cleaned up all workloads; retain the sticky checked
# shared-admission schema 5 across the fixture (no state reset).
jq -e '.schema_version == 5 and (.cells|length==0) and (.containers|length==0)
  and (.pending_deployments|length==0) and (.port_forwards|length==0)' "$state_file" >/dev/null
test ! -e /var/lib/ironcell/vms/iso-remap-demo
grep -Fq "$PWD/dist/guest/" /etc/ironcell/config.toml
# Switch only the disposable daemon's guest assets after the default guest
# normal run, preserving its actual state and all network/security defaults.
sed -i "s|$PWD/dist/guest/|$PWD/dist/guest-remap-fixture/|g" /etc/ironcell/config.toml
grep -Fq "$PWD/dist/guest-remap-fixture/" /etc/ironcell/config.toml
target/debug/ironcelld >/tmp/ironcelld-remap-fixture.log 2>&1 &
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
api_get() {
  auth_header | curl -q --noproxy '*' --header @- --unix-socket /run/ironcell/api.sock \
    --max-time 30 --max-filesize 4096 -fsS "http://localhost$1"
}
image='docker.io/hashicorp/http-echo@sha256:2c213d6c05a0f68adfe9c7fe1a78a314e5c4fee783e2ee8592d49f10d0c4513f'
request=$(jq -cn --arg image "$image" '{name:"remap-demo",image:$image,user:"0:0",identity_policy:"explicit_user_acknowledged",
   placement:"isolated",vcpus:1,memory_mib:128,ports:[{host_port:23006,container_port:5678,protocol:"tcp"}]}')
manifest=$(jq -cn --argjson request "$request" '{containers:[$request]}')
stage='exact checked deployment'
plan=$(api_post /v1/containers/plan "$manifest" 30)
digest=$(jq -er 'select(.entries[0].action=="create" and .entries[0].proposed_cell=="iso-remap-demo") | .plan_digest | select(test("^[0-9a-f]{64}$"))' <<<"$plan")
apply=$(jq -c --arg digest "$digest" '.+{plan_digest:$digest}' <<<"$manifest")
api_post /v1/containers/apply "$apply" 300 | jq -e '.complete and .entries[0].action=="created" and .entries[0].registered_state=="running"' >/dev/null
assert_registry() {
  ctl container list | jq -e --arg image "$image" 'length==1 and .[0].name=="remap-demo" and .[0].image==$image
    and .[0].cell_name=="iso-remap-demo" and .[0].state=="running" and ((.[0].volumes // [])|length==0)' >/dev/null
  jq -e '.schema_version==5 and (.cells|length==1) and (.containers|length==1) and (.pending_deployments|length==0)' "$state_file" >/dev/null
}
assert_registry
incarnation=$(ctl cell list | jq -er '.[0] | select(.name=="iso-remap-demo" and .state=="running") | .created_at')
guest_observe() {
  local ip
  ip=$(ctl cell list | jq -er '.[0] | select(.name=="iso-remap-demo" and .state=="running") | .ip_address')
  [[ "$ip" =~ ^10\.77\.0\.[0-9]{1,3}$ ]]
  # The unauthenticated fixed route must deny before inspecting Podman.
  test "$(curl -q --noproxy '*' --max-time 5 -sS -o /dev/null -w '%{http_code}' \
    "http://$ip:9444/guest/v1/kvm/remap-observe")" = 401
  (
    set +x
    local token
    token=$(jq -er '.guest_tokens["iso-remap-demo"]' "$state_file")
    [[ "$token" =~ ^ic_[0-9a-f]{64}$ ]] || exit 1
    printf 'Authorization: Bearer %s\n' "$token"
  ) | curl -q --noproxy '*' --header @- --max-time 15 --max-filesize 4096 -fsS \
      "http://$ip:9444/guest/v1/kvm/remap-observe" |
    jq -e '. == {verified:true,outer_ids:131072,child_ids:65536,child_root_guest_uid:65536,
       child_root_guest_gid:65536,distinct_user_namespace:true,zero_capabilities:true,seccomp_filter:true}' >/dev/null
}
http_probe() {
  ip netns exec client curl -q --noproxy '*' --retry 5 --retry-connrefused --max-time 10 \
    --max-filesize 65536 -fsS http://192.0.2.1:23006/ | grep -Fxq 'hello-world'
}
stage='actual HTTP and kernel namespace observation'
http_probe
guest_observe
stage='real cell restart and repeated observation'
ctl cell stop iso-remap-demo | jq -e '.state=="stopped"' >/dev/null
if ip netns exec client curl -q --noproxy '*' --connect-timeout 2 --max-time 3 \
  -fsS -o /dev/null http://192.0.2.1:23006/; then exit 1; fi
ctl cell start iso-remap-demo | jq -e --arg incarnation "$incarnation" '.state=="running" and .created_at==$incarnation' >/dev/null
assert_registry
http_probe
guest_observe
stage='cleanup'
ctl container delete remap-demo >/dev/null
ctl cell delete iso-remap-demo >/dev/null
ctl status | jq -e '.cells_total==0 and .containers_total==0 and .port_forwards_total==0' >/dev/null
test ! -e /var/lib/ironcell/vms/iso-remap-demo
test ! -e /run/ironcell/vms/iso-remap-demo.sock
jq -e '.schema_version==5 and (.cells|length==0) and (.containers|length==0)
  and (.pending_deployments|length==0) and (.port_forwards|length==0)' "$state_file" >/dev/null
if nft list chain inet ironcell prerouting | grep -q 'dport 23006 '; then exit 1; fi
if ip netns exec client curl -q --noproxy '*' --connect-timeout 2 --max-time 3 \
  -fsS -o /dev/null http://192.0.2.1:23006/; then exit 1; fi
printf 'Remap fixture completed (workload root only)\n'
