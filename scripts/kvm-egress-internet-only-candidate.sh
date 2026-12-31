#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Run only after successful ordinary KVM, on the same disposable hosted runner.
set -euo pipefail
stage=preflight
daemon=""
work=""
alias_added=false
route_added=false
table_added=false
config_changed=false
config=/etc/ironcell/config.toml
state=/var/lib/ironcell/state.json
ctl() { target/debug/ironcellctl --json "$@"; }
empty_state() {
  jq -e '(.cells|length==0) and (.containers|length==0) and
    (.pending_deployments|length==0) and (.port_forwards|length==0)' "$state" >/dev/null
}
cleanup() {
  local result=$?
  trap - EXIT
  if [[ -n "$daemon" ]]; then
    if kill -0 "$daemon" 2>/dev/null; then
      ctl container delete egress-nginx >/dev/null 2>&1 || true
      ctl cell delete iso-egress-nginx >/dev/null 2>&1 || true
      kill "$daemon" 2>/dev/null || true
      wait "$daemon" 2>/dev/null || true
    fi
  fi
  if "$table_added"; then nft delete table inet ic_egress_witness >/dev/null 2>&1 || result=1; fi
  if "$route_added"; then ip route del 10.66.0.2/32 dev ic-host >/dev/null 2>&1 || result=1; fi
  if "$alias_added"; then ip netns exec client ip addr del 10.66.0.2/32 dev ic-peer >/dev/null 2>&1 || result=1; fi
  if "$config_changed"; then cp -- "$work/config.toml" "$config" || result=1; fi
  if [[ -n "$work" ]]; then rm -rf -- "$work"; fi
  if ((result)); then printf 'InternetOnly KVM acceptance failed at %s\n' "$stage"; fi
  exit "$result"
}
trap cleanup EXIT
test "${GITHUB_ACTIONS:-}" = true
test "${RUNNER_ENVIRONMENT:-}" = github-hosted
test "${GITHUB_EVENT_NAME:-}" = workflow_dispatch
test "${IRONCELL_KVM_EGRESS_ACCEPTANCE:-}" = internet-only-v1
test -z "${IRONCELL_KVM_KERNEL_TRIAL:-}"
test "$(id -u)" = 0
[[ "${IRONCELL_BUILD_COMMIT:-}" =~ ^[0-9a-f]{40}$ ]]
grep -qx 'trust_unix_socket = false' "$config"
grep -qx 'host_update_enabled = false' "$config"
grep -qx 'egress_policy = "unrestricted"' "$config"
grep -qx 'external_interface = "ic-host"' "$config"
grep -Fq "$PWD/dist/guest/" "$config"
empty_state
test ! -e /var/lib/ironcell/vms/iso-egress-nginx
test ! -e /run/ironcell/vms/iso-egress-nginx.sock
python3 -B scripts/verify-guest-assets.py dist/guest --production-variant standard --expected-source "$IRONCELL_BUILD_COMMIT" >/dev/null
if ctl status >/dev/null 2>&1; then exit 1; fi
if nft list table inet ic_egress_witness >/dev/null 2>&1; then exit 1; fi
work=$(mktemp -d /tmp/ironcell-egress-candidate.XXXXXX)
cp -- "$config" "$work/config.toml"
stage='restrictive restart'
sed -i 's/^egress_policy = "unrestricted"$/egress_policy = "internet_only"/' "$config"
config_changed=true
grep -qx 'egress_policy = "internet_only"' "$config"
target/debug/ironcelld >"$work/daemon.log" 2>&1 &
daemon=$!
for i in {1..100}; do if ctl status >/dev/null 2>&1; then break; fi; kill -0 "$daemon"; sleep .2; done
ctl status | jq -e '.cells_total==0 and .containers_total==0 and .port_forwards_total==0' >/dev/null
# Check structured nft output, not human-readable statement rendering.
# nftables 1.0.9 (including the historical hosted runner's
# 1.0.9-1ubuntu0.2) emits key "ip daddr" and dir "original".
# Upstream src/json.c ct_expr_json and tests/py/inet/ct.t.json prove
# this older shape. Accept only that exact form or the structured
# family form documented by libnftables-json, never IPv6/other directions.
nft -j list chain inet ironcell forward | jq -e '
  [.nftables[] | .rule? | select(.family=="inet" and .table=="ironcell" and .chain=="forward")
    | .expr | select(any(.[]; .match?.left?.ct? == {"key":"direction"} and .match.op=="==" and .match.right=="original")
      and any(.[]; (.match?.left?.ct? == {"key":"ip daddr","dir":"original"}
        or .match?.left?.ct? == {"key":"daddr","family":"ip","dir":"original"}) and .match.op=="==")
      and .[-1] == {"drop":null})] | length==1' >/dev/null
ip netns exec client ip addr add 10.66.0.2/32 dev ic-peer
alias_added=true
ip route add 10.66.0.2/32 dev ic-host
route_added=true
# Passive counters only, at priority +1 AFTER the IronCell filter (0).
# No rule accepts, overrides, proxies, or creates a NAT mapping.
nft -f - <<'NFT'
add table inet ic_egress_witness
add counter inet ic_egress_witness dns_udp
add counter inet ic_egress_witness dns_tcp
add counter inet ic_egress_witness tls
add counter inet ic_egress_witness private_reply
add chain inet ic_egress_witness forward { type filter hook forward priority 1; policy accept; }
add rule inet ic_egress_witness forward iifname "irbr0" ip saddr 10.77.0.0/24 ct direction original udp dport 53 counter name dns_udp
add rule inet ic_egress_witness forward iifname "irbr0" ip saddr 10.77.0.0/24 ct direction original tcp dport 53 counter name dns_tcp
add rule inet ic_egress_witness forward iifname "irbr0" ip saddr 10.77.0.0/24 ct direction original tcp dport 443 counter name tls
NFT
table_added=true
count() {
  nft -j list counter inet ic_egress_witness "$1" | jq -er --arg n "$1" '
    [.nftables[]|.counter? | select(.name==$n and .family=="inet" and .table=="ic_egress_witness")] |
    if length==1 and (.[0].packets|type=="number" and .>=0 and floor==.) then .[0].packets else error("invalid counter") end'
}
for counter in dns_udp dns_tcp tls private_reply; do test "$(count "$counter")" = 0; done
stage='fresh immutable deploy'
image='docker.io/nginx/nginx-unprivileged@sha256:eacb615ec4fa54e6b5d0781606f43b015fcee40016a309be63f22b41464d0ec8'
# Checked stack request; fixed previously accepted image, new dedicated disk.
cat >"$work/stack.toml" <<'TOML'
[[containers]]
name = "egress-nginx"
image = "docker.io/nginx/nginx-unprivileged@sha256:eacb615ec4fa54e6b5d0781606f43b015fcee40016a309be63f22b41464d0ec8"
identity_policy = "image_user_acknowledged"
placement = "isolated"
vcpus = 1
memory_mib = 128
cap_add = []
ports = [{host_port=23015,container_port=8080,protocol="tcp"}]
TOML
before=$(sha256sum "$state")
ctl stack "$work/stack.toml" --plan >"$work/plan.json"
jq -e '.mode=="live_registered_preview" and .maintenance_enabled==false and .persistence_healthy==true and
  (.entries|length==1 and .[0].action=="create" and .[0].creates_cell==true and .[0].proposed_cell=="iso-egress-nginx")' "$work/plan.json" >/dev/null
digest=$(jq -er '.plan_digest|select(test("^[0-9a-f]{64}$"))' "$work/plan.json")
test "$(sha256sum "$state")" = "$before"
ctl stack "$work/stack.toml" --apply-plan "$digest" >"$work/apply.json"
jq -e '.mode=="checked_registered_apply" and .complete==true and (.entries|length==1 and .[0].action=="created" and .[0].registered_state=="running")' "$work/apply.json" >/dev/null
ctl container list | jq -e --arg image "$image" 'length==1 and .[0].name=="egress-nginx" and .[0].image==$image and .[0].cell_name=="iso-egress-nginx" and .[0].state=="running"' >/dev/null
stage='public forwarded DNS and TLS'
(( $(count dns_udp) + $(count dns_tcp) > 0 ))
(( $(count tls) > 0 ))
stage='private published HTTP reply'
# The host DNAT destination is the VM-side published port, not the
# container port (Podman translates 23015 to 8080 inside the guest).
cell_ip=$(ctl cell list | jq -er '
  if length==1 and .[0].name=="iso-egress-nginx" and .[0].state=="running" then .[0].ip_address else error("invalid cell inventory") end')
[[ "$cell_ip" =~ ^10\.77\.0\.([1-9][0-9]{0,2})$ ]]
(( BASH_REMATCH[1] >= 2 && BASH_REMATCH[1] <= 254 ))
ctl ports | jq -e 'length==1 and .[0].container_name=="egress-nginx" and .[0].cell_name=="iso-egress-nginx" and .[0].host_port==23015 and .[0].container_port==8080 and .[0].protocol=="tcp" and .[0].active' >/dev/null
nft add rule inet ic_egress_witness forward iifname irbr0 oifname ic-host ip saddr "$cell_ip" ip daddr 10.66.0.2 ct direction reply ct status dnat tcp sport 23015 ct original proto-dst 23015 counter name private_reply
test "$(count private_reply)" = 0
ip netns exec client curl -q --noproxy '*' --interface 10.66.0.2 --retry 5 --retry-connrefused --connect-timeout 3 --max-time 10 --max-filesize 1048576 -fsS http://192.0.2.1:23015/ | grep -i 'Welcome to nginx' >/dev/null
(( $(count private_reply) > 0 ))
stage='teardown'
ctl container delete egress-nginx >/dev/null
ctl cell delete iso-egress-nginx >/dev/null
empty_state
ctl status | jq -e '.cells_total==0 and .containers_total==0 and .port_forwards_total==0' >/dev/null
test ! -e /var/lib/ironcell/vms/iso-egress-nginx
test ! -e /run/ironcell/vms/iso-egress-nginx.sock
nft list chain inet ironcell prerouting >"$work/prerouting"
if grep -q 'dport 23015 ' "$work/prerouting"; then exit 1; fi
nft delete table inet ic_egress_witness
table_added=false
ip route del 10.66.0.2/32 dev ic-host
route_added=false
ip netns exec client ip addr del 10.66.0.2/32 dev ic-peer
alias_added=false
kill "$daemon"
wait "$daemon" || true
daemon=""
cp -- "$work/config.toml" "$config"
config_changed=false
echo 'InternetOnly dedicated KVM acceptance completed'
