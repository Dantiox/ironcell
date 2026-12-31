#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Only after the ordinary KVM fixture succeeds on a disposable hosted runner.
set -euo pipefail
test "${GITHUB_ACTIONS:-}" = true
test "${RUNNER_ENVIRONMENT:-}" = github-hosted
test "${GITHUB_EVENT_NAME:-}" = workflow_dispatch
test "${IRONCELL_KVM_READONLY_ACCEPTANCE:-}" = nginx-readonly
test "$(id -u)" = 0
test -f dist/guest-readonly-fixture/SHA256SUMS.txt
test -f /var/lib/ironcell/state.json
test -f /etc/ironcell/config.toml
grep -qx 'trust_unix_socket = false' /etc/ironcell/config.toml
grep -qx 'host_update_enabled = false' /etc/ironcell/config.toml
test -S /run/ironcell/api.sock || test ! -e /run/ironcell/api.sock
stage=preflight
daemon=""
receipt_tmp=""
cleanup() {
  local result=$?
  if [[ -n "$daemon" ]]; then kill "$daemon" 2>/dev/null || true; wait "$daemon" 2>/dev/null || true; fi
  if [[ -n "$receipt_tmp" ]]; then rm -f -- "$receipt_tmp"; fi
  if [[ "$result" != 0 ]]; then
    printf 'Readonly profile KVM acceptance failed at %s\n' "$stage"
  fi
}
trap cleanup EXIT
ctl() { target/debug/ironcellctl --json "$@"; }
state_file=/var/lib/ironcell/state.json
# No state reset or deletion. The preceding real checked shared stack
# established sticky schema 5; typed profile and named volume admission
# must retain that newer fence rather than downgrade the registry.
jq -e '.schema_version == 5 and (.cells|length==0) and (.containers|length==0)
  and (.pending_deployments|length==0) and (.port_forwards|length==0)' "$state_file" >/dev/null
test ! -e /var/lib/ironcell/vms/iso-readonly-demo
test ! -e /var/lib/ironcell/vms/iso-readonly-schema-volume
grep -Fq "$PWD/dist/guest/" /etc/ironcell/config.toml
# Switch only the disposable daemon's guest assets after the default guest
# normal run, preserving its actual state and all network/security defaults.
sed -i "s|$PWD/dist/guest/|$PWD/dist/guest-readonly-fixture/|g" /etc/ironcell/config.toml
grep -Fq "$PWD/dist/guest-readonly-fixture/" /etc/ironcell/config.toml
target/debug/ironcelld >/tmp/ironcelld-readonly-fixture.log 2>&1 &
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
image='docker.io/nginx/nginx-unprivileged@sha256:eacb615ec4fa54e6b5d0781606f43b015fcee40016a309be63f22b41464d0ec8'
request=$(jq -cn --arg image "$image" '
  {name:"readonly-demo",image:$image,runtime_profile:"nginx_readonly_v1",
   placement:"isolated",vcpus:1,memory_mib:128,
   ports:[{host_port:23005,container_port:8080,protocol:"tcp"}]}')
manifest=$(jq -cn --argjson request "$request" '{containers:[$request]}')
stage='checked fresh typed deployment'
before=$(sha256sum "$state_file")
plan=$(api_post /v1/containers/plan "$manifest" 30)
test "$(sha256sum "$state_file")" = "$before"
digest=$(jq -er 'select(.mode=="live_registered_preview" and .live_guest_checked==false
  and (.entries|length==1) and .entries[0].name=="readonly-demo"
  and .entries[0].action=="create" and .entries[0].proposed_cell=="iso-readonly-demo")
  | .plan_digest | select(type=="string" and test("^[0-9a-f]{64}$"))' <<<"$plan")
apply=$(jq -c --arg digest "$digest" '.+{plan_digest:$digest}' <<<"$manifest")
api_post /v1/containers/apply "$apply" 300 |
  jq -e '.complete and (.entries|length==1) and .entries[0].name=="readonly-demo"
    and .entries[0].action=="created" and .entries[0].registered_cell=="iso-readonly-demo"
    and .entries[0].registered_state=="running"' >/dev/null
assert_registry() {
  ctl container list | jq -e --arg image "$image" 'length==1 and .[0].name=="readonly-demo"
    and .[0].image==$image and .[0].runtime_profile=="nginx_readonly_v1"
    and .[0].cell_name=="iso-readonly-demo" and .[0].state=="running" and .[0].last_error==null
    and ((.[0].volumes // [])|length==0)' >/dev/null
  jq -e '.schema_version==5 and (.cells|length==1) and (.containers|length==1)
    and .containers["readonly-demo"].runtime_profile=="nginx_readonly_v1"
    and (.pending_deployments|length==0)' "$state_file" >/dev/null
  ctl ports | jq -e 'length==1 and .[0].container_name=="readonly-demo" and .[0].active
    and .[0].host_port==23005 and .[0].container_port==8080' >/dev/null
}
assert_registry
incarnation=$(ctl cell list | jq -er '.[0] | select(.name=="iso-readonly-demo" and .state=="running") | .created_at')
guest_observe() {
  local phase=$1 ip status
  [[ "$phase" = initial || "$phase" = restart ]]
  stage="$phase unauthenticated observer denial"
  ip=$(ctl cell list | jq -er '.[0] | select(.name=="iso-readonly-demo" and .state=="running") | .ip_address')
  [[ "$ip" =~ ^10\.77\.0\.[0-9]{1,3}$ ]]
  # The unauthenticated fixed route must deny before inspecting Podman.
  test "$(curl -q --noproxy '*' --max-time 5 -sS -o /dev/null -w '%{http_code}' \
    "http://$ip:9444/guest/v1/kvm/readonly-observe")" = 401
  stage="$phase authenticated observer transport"
  # Keep the bearer, raw body and status private. A failed transfer remains
  # fatal; HTTP status is decoded separately so exact fixed 503 categories
  # can be reported without passing through arbitrary guest-controlled text.
  receipt_tmp=$(mktemp /tmp/ironcell-readonly-receipt.XXXXXX)
  status=$(
    (
      set +x
      local token
      token=$(jq -er '.guest_tokens["iso-readonly-demo"]' "$state_file")
      [[ "$token" =~ ^ic_[0-9a-f]{64}$ ]] || exit 1
      printf 'Authorization: Bearer %s\n' "$token"
    ) | curl -q --noproxy '*' --header @- --max-time 15 --max-filesize 4096 -sS \
      -o "$receipt_tmp" -w '%{http_code}' "http://$ip:9444/guest/v1/kvm/readonly-observe"
  )
  stage="$phase authenticated observer HTTP status"
  [[ "$status" =~ ^[0-9]{3}$ ]]
  if [[ "$status" = 200 ]]; then stage="$phase authenticated observer response contract"; fi
  python3 -B scripts/verify-readonly-observer-receipt.py "$status" <"$receipt_tmp"
  rm -f -- "$receipt_tmp"
  receipt_tmp=""
}
http_probe() {
  ip netns exec client curl -q --noproxy '*' --retry 5 --retry-connrefused --max-time 10 \
    --max-filesize 65536 -fsS http://192.0.2.1:23005/ | grep -iq 'Welcome to nginx'
}
stage='initial HTTP response'
http_probe
guest_observe initial
if [[ -n "${IRONCELL_KVM_KERNEL_TRIAL:-}" ]]; then
  stage='live kernel boot identity evidence'
  python3 -B scripts/kvm-kernel-live-evidence.py record --mode "$IRONCELL_KVM_KERNEL_TRIAL" --stage readonly
fi
stage='real cell restart and repeated observation'
ctl cell stop iso-readonly-demo | jq -e '.state=="stopped"' >/dev/null
if ip netns exec client curl -q --noproxy '*' --connect-timeout 2 --max-time 3 \
  -fsS -o /dev/null http://192.0.2.1:23005/; then exit 1; fi
ctl cell start iso-readonly-demo | jq -e --arg incarnation "$incarnation" '.state=="running" and .created_at==$incarnation' >/dev/null
assert_registry
http_probe
guest_observe restart
stage='readonly cleanup and sticky schema'
ctl container delete readonly-demo >/dev/null
ctl cell delete iso-readonly-demo >/dev/null
ctl status | jq -e '.cells_total==0 and .containers_total==0 and .port_forwards_total==0' >/dev/null
jq -e '.schema_version==5 and (.cells|length==0) and (.containers|length==0)' "$state_file" >/dev/null
test ! -e /var/lib/ironcell/vms/iso-readonly-demo
test ! -e /run/ironcell/vms/iso-readonly-demo.sock
if nft list chain inet ironcell prerouting | grep -q 'dport 23005 '; then exit 1; fi
stage='schema five named volume coexistence'
volume_image='docker.io/library/busybox@sha256:b7f3d86d6e84fc17718c48bcde1450807faa2d56704205c697b4bd5df7b9e29f'
volume=$(jq -cn --arg image "$volume_image" '
  {name:"readonly-schema-volume",image:$image,placement:"isolated",identity_policy:"image_user_acknowledged",vcpus:1,memory_mib:128,
   volumes:["data:/data"],command:["/bin/sh","-ec","printf fixture >/data/marker; exec sleep 3600"]}')
api_post /v1/containers "$volume" 300 |
  jq -e '.name=="readonly-schema-volume" and .state=="running" and .runtime_profile==null
    and .volumes==["data:/data"]' >/dev/null
api_get /v1/containers/readonly-schema-volume/volumes |
  jq -e '.status=="verified_metadata" and .declared_claims==["data"]' >/dev/null
jq -e '.schema_version==5 and .cells["iso-readonly-schema-volume"].volume_owner=="readonly-schema-volume"' "$state_file" >/dev/null
ctl container delete readonly-schema-volume >/dev/null
ctl cell delete iso-readonly-schema-volume >/dev/null
ctl status | jq -e '.cells_total==0 and .containers_total==0 and .port_forwards_total==0' >/dev/null
jq -e '.schema_version==5 and (.cells|length==0) and (.containers|length==0)
  and (.pending_deployments|length==0)' "$state_file" >/dev/null
test ! -e /var/lib/ironcell/vms/iso-readonly-schema-volume
printf 'Readonly profile dedicated KVM acceptance completed (no write probe)\n'
