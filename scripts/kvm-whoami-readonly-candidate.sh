#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Only after the ordinary KVM fixture succeeds on a disposable hosted runner.
set -euo pipefail
stage=preflight
daemon=""
receipt_tmp=""
cleanup() {
  local result=$?
  if [[ -n "$daemon" ]]; then kill "$daemon" 2>/dev/null || true; wait "$daemon" 2>/dev/null || true; fi
  if [[ -n "$receipt_tmp" ]]; then rm -f -- "$receipt_tmp"; fi
  if [[ "$result" != 0 ]]; then
    printf 'Whoami readonly KVM acceptance failed at %s\n' "$stage"
  fi
}
trap cleanup EXIT
test "${GITHUB_ACTIONS:-}" = true
test "${RUNNER_ENVIRONMENT:-}" = github-hosted
test "${GITHUB_EVENT_NAME:-}" = workflow_dispatch
test "${IRONCELL_KVM_WHOAMI_READONLY_ACCEPTANCE:-}" = whoami-readonly
test "$(id -u)" = 0
test -f dist/guest-whoami-readonly-fixture/SHA256SUMS.txt
python3 -B scripts/verify-guest-assets.py dist/guest-whoami-readonly-fixture >/dev/null
test -f /var/lib/ironcell/state.json
test -f /etc/ironcell/config.toml
grep -qx 'trust_unix_socket = false' /etc/ironcell/config.toml
grep -qx 'host_update_enabled = false' /etc/ironcell/config.toml
test -S /run/ironcell/api.sock || test ! -e /run/ironcell/api.sock
ctl() { target/debug/ironcellctl --json "$@"; }
state_file=/var/lib/ironcell/state.json
# No state reset or deletion. The preceding real checked shared stack
# established sticky schema 5; the distinct Whoami profile must raise it to sticky schema 6.
jq -e '.schema_version == 5 and (.cells|length==0) and (.containers|length==0)
  and (.pending_deployments|length==0) and (.port_forwards|length==0)' "$state_file" >/dev/null
test ! -e /var/lib/ironcell/vms/iso-whoami-ro
test ! -e /var/lib/ironcell/vms/iso-whoami-schema-volume
test ! -e /var/lib/ironcell/vms/iso-whoami-mixed-nginx
grep -Fq "$PWD/dist/guest/" /etc/ironcell/config.toml
# Switch only the disposable daemon's guest assets after the default guest
# normal run, preserving its actual state and all network/security defaults.
sed -i "s|$PWD/dist/guest/|$PWD/dist/guest-whoami-readonly-fixture/|g" /etc/ironcell/config.toml
grep -Fq "$PWD/dist/guest-whoami-readonly-fixture/" /etc/ironcell/config.toml
target/debug/ironcelld >/tmp/ironcelld-whoami-readonly-fixture.log 2>&1 &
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
image='ghcr.io/traefik/whoami@sha256:4f90b33ddca9c4d4f06527070d6e503b16d71016edea036842be2a84e60c91cb'
request=$(jq -cn --arg image "$image" '
  {name:"whoami-ro",image:$image,runtime_profile:"whoami_readonly_v1",
   placement:"isolated",vcpus:1,memory_mib:128,identity_policy:"non_root_numeric",
   user:"65534:65534",command:["--port=8080"],
   ports:[{host_port:23007,container_port:8080,protocol:"tcp"}]}')
manifest=$(jq -cn --argjson request "$request" '{containers:[$request]}')
stage='checked fresh typed deployment'
before=$(sha256sum "$state_file")
# Default no publication remains a valid preview, not a deployment.
no_publish=$(jq -c '.containers[0] |= del(.ports)' <<<"$manifest")
api_post /v1/containers/plan "$no_publish" 30 | jq -e '.entries[0].action=="create" and (.plan_digest|type=="string")' >/dev/null
test "$(sha256sum "$state_file")" = "$before"
plan=$(api_post /v1/containers/plan "$manifest" 30)
test "$(sha256sum "$state_file")" = "$before"
digest=$(jq -er 'select(.mode=="live_registered_preview" and .live_guest_checked==false
  and (.entries|length==1) and .entries[0].name=="whoami-ro"
  and .entries[0].action=="create" and .entries[0].proposed_cell=="iso-whoami-ro")
  | .plan_digest | select(type=="string" and test("^[0-9a-f]{64}$"))' <<<"$plan")
apply=$(jq -c --arg digest "$digest" '.+{plan_digest:$digest}' <<<"$manifest")
api_post /v1/containers/apply "$apply" 300 |
  jq -e '.complete and (.entries|length==1) and .entries[0].name=="whoami-ro"
    and .entries[0].action=="created" and .entries[0].registered_cell=="iso-whoami-ro"
    and .entries[0].registered_state=="running"' >/dev/null
assert_registry() {
  ctl container list | jq -e --arg image "$image" 'length==1 and .[0].name=="whoami-ro"
    and .[0].image==$image and .[0].runtime_profile=="whoami_readonly_v1"
    and .[0].cell_name=="iso-whoami-ro" and .[0].state=="running" and .[0].last_error==null
    and ((.[0].volumes // [])|length==0)' >/dev/null
  jq -e '.schema_version==6 and (.cells|length==1) and (.containers|length==1)
    and .containers["whoami-ro"].runtime_profile=="whoami_readonly_v1"
    and (.pending_deployments|length==0)
    and (.cells["iso-whoami-ro"].ip_address | type=="string")
    and .port_forwards==[{host_port:23007,container_port:8080,protocol:"tcp",
      cell_name:"iso-whoami-ro",target_ip:.cells["iso-whoami-ro"].ip_address,
      container_name:"whoami-ro",active:true}]' "$state_file" >/dev/null
  test "$(ctl ports | jq -Sce .)" = "$(jq -Sce '.port_forwards' "$state_file")"
}
assert_registry
incarnation=$(ctl cell list | jq -er '.[] | select(.name=="iso-whoami-ro" and .state=="running") | .created_at')
guest_observe() {
  local phase=$1 ip status
  stage="$phase observer inventory"
  ip=$(ctl cell list | jq -er '.[] | select(.name=="iso-whoami-ro" and .state=="running") | .ip_address')
  [[ "$ip" =~ ^10\.77\.0\.[0-9]{1,3}$ ]]
  # The unauthenticated fixed route must deny before inspecting Podman.
  stage="$phase unauthenticated observer denial"
  test "$(curl -q --noproxy '*' --max-time 5 -sS -o /dev/null -w '%{http_code}' \
    "http://$ip:9444/guest/v1/debug/whoami-readonly")" = 401
  stage="$phase authenticated observer transport"
  receipt_tmp=$(mktemp /tmp/ironcell-whoami-receipt.XXXXXX)
  status=$(
    (
      set +x
      local token
      token=$(jq -er '.guest_tokens["iso-whoami-ro"]' "$state_file")
      [[ "$token" =~ ^ic_[0-9a-f]{64}$ ]] || exit 1
      printf 'Authorization: Bearer %s\n' "$token"
    ) | curl -q --noproxy '*' --header @- --max-time 15 --max-filesize 4096 -sS \
      -o "$receipt_tmp" -w '%{http_code}' "http://$ip:9444/guest/v1/debug/whoami-readonly"
  )
  stage="$phase authenticated observer HTTP status"
  [[ "$status" =~ ^[0-9]{3}$ ]]
  if [[ "$status" = 200 ]]; then stage="$phase authenticated observer response contract"; fi
  python3 -B scripts/verify-readonly-observer-receipt.py "$status" whoami <"$receipt_tmp"
  rm -f -- "$receipt_tmp"
  receipt_tmp=""
}
http_probe() {
  ip netns exec client curl -q --noproxy '*' --retry 5 --retry-connrefused --max-time 10 \
    --max-filesize 65536 -fsS http://192.0.2.1:23007/ | grep -q '^Hostname: '
}
stage='initial HTTP response'
http_probe
guest_observe initial
stage='real cell restart and repeated observation'
ctl cell stop iso-whoami-ro | jq -e '.state=="stopped"' >/dev/null
if ip netns exec client curl -q --noproxy '*' --connect-timeout 2 --max-time 3 \
  -fsS -o /dev/null http://192.0.2.1:23007/; then exit 1; fi
ctl cell start iso-whoami-ro | jq -e --arg incarnation "$incarnation" '.state=="running" and .created_at==$incarnation' >/dev/null
assert_registry
stage='restart HTTP response'
http_probe
guest_observe restart
stage='schema six mixed profile and named volume coexistence'
# Keep Whoami registered and running while admitting the original readonly
# profile and legacy named volume. This is actual coexistence, not a reset.
nginx_image='docker.io/nginx/nginx-unprivileged@sha256:eacb615ec4fa54e6b5d0781606f43b015fcee40016a309be63f22b41464d0ec8'
nginx=$(jq -cn --arg image "$nginx_image" '
  {name:"whoami-mixed-nginx",image:$image,runtime_profile:"nginx_readonly_v1",
   placement:"isolated",vcpus:1,memory_mib:128,ports:[{host_port:23008,container_port:8080,protocol:"tcp"}]}')
nginx_manifest=$(jq -cn --argjson request "$nginx" '{containers:[$request]}')
nginx_plan=$(api_post /v1/containers/plan "$nginx_manifest" 30)
nginx_digest=$(jq -er 'select(.entries[0].action=="create")|.plan_digest' <<<"$nginx_plan")
api_post /v1/containers/apply "$(jq -c --arg digest "$nginx_digest" '.+{plan_digest:$digest}' <<<"$nginx_manifest")" 300 |
  jq -e '.complete and .entries[0].action=="created" and .entries[0].registered_state=="running"' >/dev/null
ip netns exec client curl -q --noproxy '*' --retry 5 --retry-connrefused --max-time 10 --max-filesize 65536 -fsS http://192.0.2.1:23008/ | grep -iq 'Welcome to nginx'
volume_image='docker.io/library/busybox@sha256:b7f3d86d6e84fc17718c48bcde1450807faa2d56704205c697b4bd5df7b9e29f'
volume=$(jq -cn --arg image "$volume_image" '
  {name:"whoami-schema-volume",image:$image,placement:"isolated",identity_policy:"image_user_acknowledged",vcpus:1,memory_mib:128,
   volumes:["data:/data"],command:["/bin/sh","-ec","printf fixture >/data/marker; exec sleep 3600"]}')
api_post /v1/containers "$volume" 300 |
  jq -e '.name=="whoami-schema-volume" and .state=="running" and .runtime_profile==null
    and .volumes==["data:/data"]' >/dev/null
api_get /v1/containers/whoami-schema-volume/volumes |
  jq -e '.status=="verified_metadata" and .declared_claims==["data"]' >/dev/null
jq -e '.schema_version==6 and (.cells|length==3) and (.containers|length==3)
  and .containers["whoami-ro"].runtime_profile=="whoami_readonly_v1"
  and .containers["whoami-mixed-nginx"].runtime_profile=="nginx_readonly_v1"
  and .cells["iso-whoami-schema-volume"].volume_owner=="whoami-schema-volume"
  and (.pending_deployments|length==0)
  and (.cells["iso-whoami-ro"].ip_address | type=="string")
  and (.cells["iso-whoami-mixed-nginx"].ip_address | type=="string")
  and (.port_forwards | sort_by(.host_port))==[
    {host_port:23007,container_port:8080,protocol:"tcp",cell_name:"iso-whoami-ro",
      target_ip:.cells["iso-whoami-ro"].ip_address,container_name:"whoami-ro",active:true},
    {host_port:23008,container_port:8080,protocol:"tcp",cell_name:"iso-whoami-mixed-nginx",
      target_ip:.cells["iso-whoami-mixed-nginx"].ip_address,container_name:"whoami-mixed-nginx",active:true}
  ]' "$state_file" >/dev/null
test "$(ctl ports | jq -Sce 'sort_by(.host_port)')" = "$(jq -Sce '.port_forwards | sort_by(.host_port)' "$state_file")"
stage='mixed HTTP response'
http_probe
guest_observe mixed
stage='readonly cleanup and sticky schema'
ctl container delete whoami-ro >/dev/null
ctl cell delete iso-whoami-ro >/dev/null
ctl container delete whoami-mixed-nginx >/dev/null
ctl cell delete iso-whoami-mixed-nginx >/dev/null
ctl container delete whoami-schema-volume >/dev/null
ctl cell delete iso-whoami-schema-volume >/dev/null
ctl status | jq -e '.cells_total==0 and .containers_total==0 and .port_forwards_total==0' >/dev/null
jq -e '.schema_version==6 and (.cells|length==0) and (.containers|length==0)
  and (.pending_deployments|length==0) and (.port_forwards|length==0)' "$state_file" >/dev/null
test ! -e /var/lib/ironcell/vms/iso-whoami-schema-volume
test ! -e /var/lib/ironcell/vms/iso-whoami-ro
test ! -e /var/lib/ironcell/vms/iso-whoami-mixed-nginx
test ! -e /run/ironcell/vms/iso-whoami-ro.sock
test ! -e /run/ironcell/vms/iso-whoami-mixed-nginx.sock
test ! -e /run/ironcell/vms/iso-whoami-schema-volume.sock
if nft list chain inet ironcell prerouting | grep -Eq 'dport (23007|23008) '; then exit 1; fi
printf 'Whoami readonly dedicated KVM acceptance completed (no write probe)\n'
