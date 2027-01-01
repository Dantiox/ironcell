#!/usr/bin/env bash
# Run only on a fresh disposable amd64 runner.
set -euo pipefail
test "${GITHUB_ACTIONS:-}" = true
test ! -e /var/lib/ironcell
if [[ -n "${IRONCELL_KVM_KERNEL_TRIAL:-}" ]]; then
  [[ "$IRONCELL_KVM_KERNEL_TRIAL" = stock || "$IRONCELL_KVM_KERNEL_TRIAL" = hardened ]]
  test "${RUNNER_ENVIRONMENT:-}" = github-hosted
  test "${GITHUB_EVENT_NAME:-}" = workflow_dispatch
  if [[ "$IRONCELL_KVM_KERNEL_TRIAL" = hardened ]]; then
    [[ "${IRONCELL_KVM_KERNEL_CONFIG_SHA256:-}" =~ ^[0-9a-f]{64}$ ]]
  else
    test -z "${IRONCELL_KVM_KERNEL_CONFIG_SHA256:-}"
  fi
fi
stateful_candidate="${IRONCELL_KVM_STATEFUL_ACCEPTANCE:-}"
vikunja_candidate="${IRONCELL_KVM_VIKUNJA_ACCEPTANCE:-}"
memos_phase2_candidate="${IRONCELL_KVM_MEMOS_PHASE_TWO_ACCEPTANCE:-}"
memos_phase1_candidate="${IRONCELL_KVM_MEMOS_PHASE_ONE_ACCEPTANCE:-}"
guest_only_candidate="${IRONCELL_KVM_GUEST_ONLY_ACCEPTANCE:-}"
interrupted_candidate="${IRONCELL_KVM_INTERRUPTED_LAUNCH_ACCEPTANCE:-}"
egress_candidate="${IRONCELL_KVM_EGRESS_ACCEPTANCE:-}"
public_candidate="${IRONCELL_KVM_PUBLIC_ACCEPTANCE:-}"
provider_candidate="${IRONCELL_KVM_PROVIDER_ACCEPTANCE:-}"
readonly_candidate="${IRONCELL_KVM_READONLY_ACCEPTANCE:-}"
remap_candidate="${IRONCELL_KVM_REMAP_ACCEPTANCE:-}"
whoami_candidate="${IRONCELL_KVM_WHOAMI_READONLY_ACCEPTANCE:-}"
production_remap_candidate="${IRONCELL_KVM_PRODUCTION_REMAP_ACCEPTANCE:-}"
cyberchef_candidate="${IRONCELL_KVM_CYBERCHEF_READONLY_ACCEPTANCE:-}"
container_start_candidate="${IRONCELL_KVM_CONTAINER_START_ACCEPTANCE:-}"
if [[ -n "$vikunja_candidate" ]]; then
  test "$vikunja_candidate" = vikunja-private-v1
  test "${RUNNER_ENVIRONMENT:-}" = github-hosted
  test "${GITHUB_EVENT_NAME:-}" = workflow_dispatch
  test -z "${IRONCELL_KVM_KERNEL_TRIAL:-}"
  for other in "$memos_phase2_candidate" "$memos_phase1_candidate" "$guest_only_candidate" "$interrupted_candidate" "$egress_candidate" "$container_start_candidate" "$cyberchef_candidate" "$production_remap_candidate" "$whoami_candidate" "$remap_candidate" "$readonly_candidate" "$provider_candidate" "$public_candidate" "$stateful_candidate"; do test -z "$other"; done
fi
if [[ -n "$memos_phase2_candidate" ]]; then
  test "$memos_phase2_candidate" = memos-phase2-v1
  test "${RUNNER_ENVIRONMENT:-}" = github-hosted
  test "${GITHUB_EVENT_NAME:-}" = workflow_dispatch
  test -z "${IRONCELL_KVM_KERNEL_TRIAL:-}"
  for other in "$memos_phase1_candidate" "$guest_only_candidate" "$interrupted_candidate" "$egress_candidate" "$container_start_candidate" "$cyberchef_candidate" "$production_remap_candidate" "$whoami_candidate" "$remap_candidate" "$readonly_candidate" "$provider_candidate" "$public_candidate" "$stateful_candidate"; do test -z "$other"; done
fi

if [[ -n "$memos_phase1_candidate" ]]; then
  test "$memos_phase1_candidate" = memos-phase1-v1
  test "${RUNNER_ENVIRONMENT:-}" = github-hosted
  test "${GITHUB_EVENT_NAME:-}" = workflow_dispatch
  test -z "${IRONCELL_KVM_KERNEL_TRIAL:-}"
  for other in "$guest_only_candidate" "$interrupted_candidate" "$egress_candidate" "$container_start_candidate" "$cyberchef_candidate" "$production_remap_candidate" "$whoami_candidate" "$remap_candidate" "$readonly_candidate" "$provider_candidate" "$public_candidate" "$stateful_candidate"; do test -z "$other"; done
fi
if [[ -n "$guest_only_candidate" ]]; then
  test "$guest_only_candidate" = guest-only-v1
  test "${RUNNER_ENVIRONMENT:-}" = github-hosted
  test "${GITHUB_EVENT_NAME:-}" = workflow_dispatch
  test -z "${IRONCELL_KVM_KERNEL_TRIAL:-}"
  for other in "$interrupted_candidate" "$egress_candidate" "$container_start_candidate" "$cyberchef_candidate" "$production_remap_candidate" "$whoami_candidate" "$remap_candidate" "$readonly_candidate" "$provider_candidate" "$public_candidate" "$stateful_candidate"; do test -z "$other"; done
fi
if [[ -n "$interrupted_candidate" ]]; then
  test "$interrupted_candidate" = fixture-v1
  test "${RUNNER_ENVIRONMENT:-}" = github-hosted
  test "${GITHUB_EVENT_NAME:-}" = workflow_dispatch
  test -z "${IRONCELL_KVM_KERNEL_TRIAL:-}"
  for other in "$egress_candidate" "$container_start_candidate" "$cyberchef_candidate" "$production_remap_candidate" "$whoami_candidate" "$remap_candidate" "$readonly_candidate" "$provider_candidate" "$public_candidate" "$stateful_candidate"; do test -z "$other"; done
fi
if [[ -n "$egress_candidate" ]]; then
  test "$egress_candidate" = internet-only-v1
  test "${RUNNER_ENVIRONMENT:-}" = github-hosted
  test "${GITHUB_EVENT_NAME:-}" = workflow_dispatch
  test -z "${IRONCELL_KVM_KERNEL_TRIAL:-}"
  for other in "$container_start_candidate" "$cyberchef_candidate" "$production_remap_candidate" "$whoami_candidate" "$remap_candidate" "$readonly_candidate" "$provider_candidate" "$public_candidate" "$stateful_candidate"; do test -z "$other"; done
fi
if [[ -n "$container_start_candidate" ]]; then
  test "$container_start_candidate" = typed-start-v1
  test -z "${IRONCELL_KVM_KERNEL_TRIAL:-}"
  test -z "$cyberchef_candidate"
  test -z "$production_remap_candidate"
  test -z "$whoami_candidate"
  test -z "$remap_candidate"
  test -z "$readonly_candidate"
  test -z "$provider_candidate"
  test -z "$public_candidate"
  test -z "$stateful_candidate"
  test "${RUNNER_ENVIRONMENT:-}" = github-hosted
  test "${GITHUB_EVENT_NAME:-}" = workflow_dispatch
fi
if [[ -n "$cyberchef_candidate" ]]; then
  test "$cyberchef_candidate" = cyberchef-readonly
  test -z "$production_remap_candidate"
  test -z "$whoami_candidate"
  test -z "$remap_candidate"
  test -z "$readonly_candidate"
  test -z "$provider_candidate"
  test -z "$public_candidate"
  test -z "$stateful_candidate"
  test "${RUNNER_ENVIRONMENT:-}" = github-hosted
  test "${GITHUB_EVENT_NAME:-}" = workflow_dispatch
fi

if [[ -n "$production_remap_candidate" ]]; then
  test "$production_remap_candidate" = production-v1
  test -z "$whoami_candidate"
  test -z "$remap_candidate"
  test -z "$readonly_candidate"
  test -z "$provider_candidate"
  test -z "$public_candidate"
  test -z "$stateful_candidate"
  test "${RUNNER_ENVIRONMENT:-}" = github-hosted
  test "${GITHUB_EVENT_NAME:-}" = workflow_dispatch
fi

if [[ -n "$whoami_candidate" ]]; then
  test "$whoami_candidate" = whoami-readonly
  test -z "$remap_candidate"
  test -z "$readonly_candidate"
  test -z "$provider_candidate"
  test -z "$public_candidate"
  test -z "$stateful_candidate"
  test "${RUNNER_ENVIRONMENT:-}" = github-hosted
  test "${GITHUB_EVENT_NAME:-}" = workflow_dispatch
fi

if [[ -n "$remap_candidate" ]]; then
  test "$remap_candidate" = fixture-v1
  test -z "$readonly_candidate"
  test -z "$provider_candidate"
  test -z "$public_candidate"
  test -z "$stateful_candidate"
  test "${RUNNER_ENVIRONMENT:-}" = github-hosted
  test "${GITHUB_EVENT_NAME:-}" = workflow_dispatch
fi
if [[ -n "$readonly_candidate" ]]; then
  test "$readonly_candidate" = nginx-readonly
  test -z "$provider_candidate"
  test -z "$public_candidate"
  test -z "$stateful_candidate"
  test "${RUNNER_ENVIRONMENT:-}" = github-hosted
  test "${GITHUB_EVENT_NAME:-}" = workflow_dispatch
fi
if [[ -n "$provider_candidate" ]]; then
  test "$provider_candidate" = nginx-dual
  test -z "$public_candidate"
  test -z "$stateful_candidate"
  test "${RUNNER_ENVIRONMENT:-}" = github-hosted
  test "${GITHUB_EVENT_NAME:-}" = workflow_dispatch
  test -x /usr/bin/python3
fi
if [[ -n "$public_candidate" ]]; then
  test "$public_candidate" = http-echo
  test -z "$stateful_candidate"
  test "${RUNNER_ENVIRONMENT:-}" = github-hosted
  test "${GITHUB_EVENT_NAME:-}" = workflow_dispatch
  test -x /usr/bin/python3
fi
if [[ -n "$stateful_candidate" ]]; then
  test "$stateful_candidate" = uptime-kuma
  test "${RUNNER_ENVIRONMENT:-}" = github-hosted
  test "${GITHUB_EVENT_NAME:-}" = workflow_dispatch
  test "${IRONCELL_KVM_CANDIDATE_PYTHON:-}" != ""
  [[ "$IRONCELL_KVM_CANDIDATE_PYTHON" = /*/ironcell-kuma-venv/bin/python ]]
  test -x "$IRONCELL_KVM_CANDIDATE_PYTHON"
  test "${IRONCELL_KVM_CANDIDATE_BROWSER:-}" = /usr/bin/google-chrome
  test -x "$IRONCELL_KVM_CANDIDATE_BROWSER"
fi
# Timing is optional for manual test reproduction, but the workflow always
# supplies the artifact path and exact CI identity. Publish only after every
# existing real workload and cleanup assertion has passed.
benchmark_log=""
volume_fixture_dir=""
candidate_home=""
backup_dir=""
snapshot_incoming_owned=0
daemon=""
# Delete only the two known private fixture files, never recurse into
# ambiguous staging content, symlink paths or the live/recovery directory.
remove_fixture_backup_pair() {
  local pair=$1 file mode parent
  if [[ "$pair" = /var/lib/ironcell/snapshot-incoming/iso-db/data-test ]]; then
    [[ "$snapshot_incoming_owned" = 1 ]] || return 1
    test -d /var/lib/ironcell && test ! -L /var/lib/ironcell || return 1
    test "$(stat -c '%u' -- /var/lib/ironcell)" = 0 || return 1
    for parent in /var/lib/ironcell/snapshot-incoming /var/lib/ironcell/snapshot-incoming/iso-db; do
      test -d "$parent" && test ! -L "$parent" || return 1
      test "$(stat -c '%u:%a' -- "$parent")" = 0:700 || return 1
    done
  elif [[ "$pair" = "$backup_dir/iso-db__data-test" && "$backup_dir" =~ ^/tmp/ironcell-exports\.[A-Za-z0-9]{6}$ ]]; then
    test -d "$backup_dir" && test ! -L "$backup_dir" || return 1
    test "$(stat -c '%u:%a' -- "$backup_dir")" = 0:700 || return 1
  else
    return 1
  fi
  test -d "$pair" && test ! -L "$pair" || return 1
  test "$(stat -c '%u:%a' -- "$pair")" = 0:700 || return 1
  for file in manifest.json rootfs.ext4; do
    test -f "$pair/$file" && test ! -L "$pair/$file" || return 1
    mode=$(stat -c '%u:%a:%h' -- "$pair/$file")
    test "$mode" = 0:600:1 || return 1
  done
  rm -- "$pair/manifest.json" "$pair/rootfs.ext4" && rmdir -- "$pair"
}
cleanup_snapshot_plaintext() {
  if [[ "$snapshot_incoming_owned" = 1 ]]; then
    local incoming=/var/lib/ironcell/snapshot-incoming
    if [[ -d "$incoming" && ! -L "$incoming" && -d "$incoming/iso-db" && ! -L "$incoming/iso-db" ]] &&
       [[ "$(stat -c '%u:%a' -- "$incoming")" = 0:700 && "$(stat -c '%u:%a' -- "$incoming/iso-db")" = 0:700 ]]; then
      remove_fixture_backup_pair "$incoming/iso-db/data-test" || true
      rmdir -- "$incoming/iso-db" "$incoming" 2>/dev/null || true
    fi
  fi
  if [[ "$backup_dir" =~ ^/tmp/ironcell-exports\.[A-Za-z0-9]{6}$ &&
        -d "$backup_dir" && ! -L "$backup_dir" && "$(stat -c '%u:%a' -- "$backup_dir")" = 0:700 ]]; then
    remove_fixture_backup_pair "$backup_dir/iso-db__data-test" || true
    rmdir -- "$backup_dir" 2>/dev/null || true
  fi
}
cleanup() {
  if [[ -n "$daemon" ]]; then
    kill "$daemon" 2>/dev/null || true
    # A timed-out Admin request may still be completing synchronous I/O.
    # Do not unlink its input until the owned daemon is actually gone.
    for _ in {1..20}; do
      kill -0 "$daemon" 2>/dev/null || break
      sleep 0.1
    done
  fi
  if [[ -z "$daemon" ]] || ! kill -0 "$daemon" 2>/dev/null; then
    cleanup_snapshot_plaintext
  fi
  if [[ -n "$benchmark_log" ]]; then rm -f -- "$benchmark_log"; fi
  if [[ -n "$volume_fixture_dir" ]]; then rm -rf -- "$volume_fixture_dir"; fi
  if [[ -n "$candidate_home" ]]; then rm -rf -- "$candidate_home"; fi
}
trap cleanup EXIT
if [[ -n "${IRONCELL_KVM_BENCHMARK_PATH:-}" ]]; then
  [[ "${IRONCELL_KVM_BENCHMARK_SOURCE_COMMIT:-}" =~ ^[0-9a-f]{40}$ ]]
  [[ "${IRONCELL_KVM_BENCHMARK_RUN_ID:-}" =~ ^[1-9][0-9]{0,19}$ ]]
  [[ "${IRONCELL_KVM_BENCHMARK_RUN_ATTEMPT:-}" =~ ^[1-9][0-9]{0,19}$ ]]
  benchmark_log=$(mktemp /tmp/ironcell-kvm-timings.XXXXXX)
fi
benchmark_now() {
  if [[ -n "$benchmark_log" ]]; then python3 -c 'import time; print(time.monotonic_ns())'; fi
}
benchmark_finish() {
  local label=$1 started=$2 ended
  if [[ -n "$benchmark_log" ]]; then
    ended=$(benchmark_now)
    printf '%s\t%s\t%s\n' "$label" "$started" "$ended" >>"$benchmark_log"
  fi
}
mkdir -p /etc/ironcell /var/log/ironcell /run/ironcell
sed -e "s|/usr/bin/cloud-hypervisor|$PWD/dist/bin/cloud-hypervisor|" \
    -e "s|/usr/bin/ch-remote|$PWD/dist/bin/ch-remote|" \
    -e "s|/usr/share/ironcell/guest|$PWD/dist/guest|g" \
    -e 's/0.0.0.0:9443/127.0.0.1:9443/;s/listen_tcp = false/listen_tcp = true/;s/^host_update_enabled = true$/host_update_enabled = false/' config/config.toml >/etc/ironcell/config.toml
grep -qx 'host_update_enabled = false' /etc/ironcell/config.toml
# Use an intentionally small snapshot count cap to test real admission.
sed -i 's/^max_snapshots_per_cell = 4$/max_snapshots_per_cell = 1/' /etc/ironcell/config.toml
grep -qx 'max_snapshots_per_cell = 1' /etc/ironcell/config.toml
# Reserve one spare CPU for the third, intentionally failing stack workload.
sed -i 's/^shared_vcpus = 2$/shared_vcpus = 3/' /etc/ironcell/config.toml
grep -qx 'shared_vcpus = 3' /etc/ironcell/config.toml
# Exercise prerouting from an isolated peer, without publishing any service externally.
ip netns add client
ip link add ic-host type veth peer name ic-peer netns client
ip addr add 192.0.2.1/30 dev ic-host
ip link set ic-host up
ip netns exec client ip addr add 192.0.2.2/30 dev ic-peer
ip netns exec client ip link set ic-peer up
sed -i 's/external_interface = ""/external_interface = "ic-host"/' /etc/ironcell/config.toml
iptables -I FORWARD -i irbr0 -j ACCEPT
iptables -I FORWARD -o irbr0 -j ACCEPT
target/debug/ironcelld >/tmp/ironcelld.log 2>&1 &
daemon=$!
ctl() { target/debug/ironcellctl --json "$@"; }
# Always obtain the actual actor-bound reviewed plan, never fall back to
# the unguarded batch route. Plan prediction itself must not persist state.
checked_plan() {
  local file=$1 action=$2 count=$3 output=$4 before
  before=$(sha256sum /var/lib/ironcell/state.json) || return 1
  ctl stack "$file" --plan > "$output" || return 1
  jq -e --arg action "$action" --argjson count "$count" '
    .mode == "live_registered_preview" and .live_guest_checked == false
    and .maintenance_enabled == false and .persistence_healthy == true
    and (.plan_digest | type == "string" and test("^[0-9a-f]{64}$"))
    and (.entries | length == $count and all(.action == $action))
  ' "$output" >/dev/null || return 1
  test "$(sha256sum /var/lib/ironcell/state.json)" = "$before" || return 1
  jq -er '.plan_digest' "$output"
}
assert_consumed_plan() {
  local file=$1 digest=$2 prefix=$3 before
  before=$(sha256sum /var/lib/ironcell/state.json)
  if ctl stack "$file" --apply-plan "$digest" >"$prefix.json" 2>"$prefix.err"; then
    echo "Consumed checked plan unexpectedly applied" >&2
    exit 1
  fi
  test ! -s "$prefix.json"
  grep -Fq 'checked plan is stale or not applicable; no entry attempted' "$prefix.err"
  test "$(sha256sum /var/lib/ironcell/state.json)" = "$before"
}
for i in {1..50}; do
  if test -S /run/ironcell/api.sock && test -s /var/lib/ironcell/state.json; then break; fi
  sleep .2
done
test -S /run/ironcell/api.sock && test -s /var/lib/ironcell/state.json
ctl status | jq -e '.cells_total == 0 and .containers_total == 0 and .port_forwards_total == 0'
export IRONCELL_TLS_PIN=$(jq -r .tls_fingerprint_sha256 /run/ironcell/api.info)
IRONCELL_TOKEN=$(cat /etc/ironcell/auth/bootstrap-token) ctl --api-url https://127.0.0.1:9443 status
# Publish both reviewed frontend workloads and the explicitly isolated data services.
sed '/name = "web-b"/a ports = [{host_port=8081, container_port=8080}]
     /name = "cache"/,/memory_mib/ {
       /name = "cache"/a ports = [{host_port=6379, container_port=6379}]
     }' config/stack.example.toml >/tmp/stack.toml
cat >>/tmp/stack.toml <<'TOML'
[[containers.ports]]
host_port = 5432
container_port = 5432
TOML
fresh_digest=$(checked_plan /tmp/stack.toml create 4 /tmp/ironcell-stack-fresh-plan.json)
stack_fresh_started=$(benchmark_now)
ctl stack /tmp/stack.toml --apply-plan "$fresh_digest" >/tmp/ironcell-stack-fresh-apply.json || failed=1
cat /tmp/ironcell-stack-fresh-apply.json
jq -e '.mode == "checked_registered_apply" and .complete and .live_guest_checked == false
  and (.entries | length == 4 and all(.action == "created" and .reason == "registered_deployment_created" and .registered_state == "running"))' \
  /tmp/ironcell-stack-fresh-apply.json || failed=1
benchmark_finish stack_fresh_apply "$stack_fresh_started"
ctl cell list
ctl ports
sleep 3
while read -r name ip; do
  token=$(jq -r --arg name "$name" '.guest_tokens[$name]' /var/lib/ironcell/state.json)
  curl -fsS --max-time 5 -H "Authorization: Bearer $token" "http://$ip:9444/guest/v1/containers" | jq -e 'length > 0 and all(.status == "running")' || failed=1
done < <(ctl cell list | jq -r '.[] | select(.state == "running") | [.name,.ip_address] | @tsv')
curl -fsS --max-time 5 http://10.77.0.10:8080/ | grep -i nginx || true
for name in web-a web-b cache db; do ctl container logs "$name" || true; done
test "${failed:-0}" = 0
ctl container list | jq -e 'length == 4 and all(.state == "running")'
ctl cell list | jq -e 'length == 3 and all(.state == "running")
  and any(.[]; .name == "stack-frontend" and .kind == "stack" and .container_count == 2 and .volume_owner == null)
  and any(.[]; .name == "iso-cache" and .kind == "isolated" and .volume_owner == "cache")
  and any(.[]; .name == "iso-db" and .kind == "isolated" and .volume_owner == "db")'
jq -e '.schema_version == 5' /var/lib/ironcell/state.json
ctl container list | jq -e 'any(.[]; .name == "cache" and .volumes == ["data:/data"])
  and any(.[]; .name == "db" and .volumes == ["data:/var/lib/postgresql/data"])
  and all(.[]; if (.name == "web-a" or .name == "web-b") then .cell_name == "stack-frontend" else true end)'
ctl ports | jq -e 'length == 4 and all(.active)'
for port in 8080 8081; do
  ip netns exec client curl --retry 5 --retry-connrefused --max-time 10 -fsS "http://192.0.2.1:$port/" | grep -i nginx
done
# An actual VM's published port is reachable from the host and via DNAT,
# but an external peer must not bypass publication by routing to the guest.
web_ip=$(ctl cell list | jq -er '.[] | select(.name == "stack-frontend") | .ip_address')
curl --retry 5 --retry-connrefused --max-time 10 -fsS "http://$web_ip:8080/" | grep -i nginx
ip netns exec client ip route add "$web_ip/32" via 192.0.2.1
ip netns exec client ip route get "$web_ip"
if ip netns exec client curl --max-time 3 -fsS "http://$web_ip:8080/"; then
  echo "External peer bypassed DNAT to reach a guest directly" >&2
  exit 1
fi
echo "External direct guest ingress denied"
ip netns exec client python3 - <<'PY'
import socket
with socket.create_connection(("192.0.2.1", 6379), timeout=5) as conn:
    conn.sendall(b"PING\r\n")
    assert conn.makefile("rb").readline() == b"+PONG\r\n"
    print("Redis PONG")
PY
for i in {1..20}; do
  ip netns exec client pg_isready -h 192.0.2.1 -p 5432 && break
  sleep 1
done
ip netns exec client pg_isready -h 192.0.2.1 -p 5432
ip netns exec client env PGPASSWORD=change-me-in-lab psql -h 192.0.2.1 -U postgres -Atc "SELECT 42" | grep -x 42
benchmark_finish stack_fresh_verified "$stack_fresh_started"
# Independent mandatory host VMM process observation, outside timing windows.
# Viewer bearer is private, ephemeral and passed through stdin, not argv or logs.
assert_cell_vmm_metrics() (
  set +x
  local expected=$1 issued viewer_secret viewer_id before response anonymous
  issued=$(ctl token issue --label kvm-vmm-metrics --role viewer --ttl-seconds 120)
  viewer_secret=$(jq -er '.token | select(type == "string" and test("^ic_[0-9a-f]{64}$"))' <<<"$issued" 2>/dev/null)
  viewer_id=$(jq -er '.credential.id' <<<"$issued" 2>/dev/null)
  unset issued
  trap 'ctl token revoke "$viewer_id" >/dev/null 2>&1 || true' EXIT
  before=$(sha256sum /var/lib/ironcell/state.json)
  anonymous=$(curl -q --noproxy '*' --unix-socket /run/ironcell/api.sock \
    --max-time 10 --max-filesize 65536 --silent --show-error \
    -o /dev/null -w '%{http_code}' http://localhost/v1/cell-metrics)
  test "$anonymous" = 401
  response=$(printf 'Authorization: Bearer %s\n' "$viewer_secret" |
    curl -q --noproxy '*' --header @- --unix-socket /run/ironcell/api.sock \
      --max-time 10 --max-filesize 65536 -fsS http://localhost/v1/cell-metrics)
  unset viewer_secret
  jq -e --arg expected "$expected" '
    type == "array" and length == 3
    and (map(.name) | sort) == ["iso-cache","iso-db","stack-frontend"]
    and all(.[]; (keys == ["name","vmm"]) and
      (if .name == "iso-db" and $expected == "stopped" then .vmm == null
       else (.vmm | type == "object" and keys == ["cpu_time_ms","rss_bytes"]
         and (.rss_bytes | type == "number" and . > 0 and floor == .)
         and (.cpu_time_ms | type == "number" and . >= 0 and floor == .))
       end))
  ' <<<"$response" >/dev/null 2>&1
  unset response
  test "$(sha256sum /var/lib/ironcell/state.json)" = "$before"
  ctl token revoke "$viewer_id" >/dev/null
  trap - EXIT
)
assert_cell_vmm_metrics running
echo "Verified authenticated VMM RSS and cumulative CPU time on real running cells"
if [[ -n "${IRONCELL_KVM_KERNEL_TRIAL:-}" ]]; then
  python3 -B scripts/kvm-kernel-live-evidence.py record --mode "$IRONCELL_KVM_KERNEL_TRIAL" --stage ordinary
fi
assert_consumed_plan /tmp/stack.toml "$fresh_digest" /tmp/ironcell-fresh-consumed
# Replay must preserve database contents and avoid multiplying DNAT rules.
db_query() {
  ip netns exec client env PGPASSWORD=change-me-in-lab PGCONNECT_TIMEOUT=3 psql -X -v ON_ERROR_STOP=1 -h 192.0.2.1 -U postgres -Atc "$1"
}
db_query 'CREATE TABLE recovery_test AS SELECT 42 AS value'
ctl cell stop iso-db
assert_cell_vmm_metrics stopped
echo "Verified stopped VMM observation is unknown, not zero"
# The local offline snapshot must preserve the stopped VM's disk and workload identity.
ctl snapshot create iso-db data-test | jq -e '.snapshot_id == "data-test" and (.sha256 | length == 64)'
ctl snapshot list iso-db | jq -e 'length == 1 and .[0].snapshot_id == "data-test"'
if ctl snapshot create iso-db quota-test >/tmp/ironcell-snapshot-limit.json 2>/tmp/ironcell-snapshot-limit.err; then
  echo "Snapshot count cap was not enforced" >&2
  exit 1
fi
grep -q '409' /tmp/ironcell-snapshot-limit.err
ctl snapshot list iso-db | jq -e 'length == 1 and .[0].snapshot_id == "data-test"'
# Explicit local, offline export; no daemon path write or network transfer.
set +x
backup_dir=$(mktemp -d /tmp/ironcell-exports.XXXXXX)
test "$EUID" = 0
test "$(stat -c '%u:%a' -- "$backup_dir")" = 0:700
[[ "$backup_dir" =~ ^/tmp/ironcell-exports\.[A-Za-z0-9]{6}$ ]]
snapshot_digest=$(ctl snapshot list iso-db | jq -er '.[0].sha256 | select(test("^[a-f0-9]{64}$"))')
fixture_file_digest() {
  local path=$1 value
  test -f "$path" && test ! -L "$path" || return 1
  value=$(timeout --foreground 180 sha256sum -- "$path" 2>/dev/null) || return 1
  value=${value%% *}
  [[ "$value" =~ ^[a-f0-9]{64}$ ]] || return 1
  printf '%s' "$value"
}
# The two trusted digests are recorded from the original named snapshot
# BEFORE exporting; not derived from the incoming backup itself.
snapshot_manifest_digest=$(fixture_file_digest /var/lib/ironcell/snapshots/iso-db/data-test/manifest.json)
ctl snapshot export iso-db data-test --destination "$backup_dir" --confirm |
  jq -e --arg digest "$snapshot_digest" '.verified and .exported and .snapshot_id == "data-test" and .sha256 == $digest'
test "$(fixture_file_digest "$backup_dir/iso-db__data-test/manifest.json")" = "$snapshot_manifest_digest"
test "$(fixture_file_digest "$backup_dir/iso-db__data-test/rootfs.ext4")" = "$snapshot_digest"
db_existing_started=$(benchmark_now)
ctl cell start iso-db
benchmark_finish db_existing_disk_start "$db_existing_started"
for i in {1..30}; do
  ip netns exec client pg_isready -h 192.0.2.1 -p 5432 && break
  sleep 1
done
db_query 'SELECT value FROM recovery_test' | grep -x 42
benchmark_finish db_existing_disk_verified "$db_existing_started"
db_query 'UPDATE recovery_test SET value = 43'
db_query 'SELECT value FROM recovery_test' | grep -x 43
ctl cell stop iso-db
# Real local-root CLI + daemon round-trip of the exact exported backup.
# All additional copy/hash work is OUTSIDE the existing restore timing.
current_db_digest=$(fixture_file_digest /var/lib/ironcell/vms/iso-db/rootfs.ext4)
test "$current_db_digest" != "$snapshot_digest"
ctl snapshot delete iso-db data-test --confirm | jq -e '.deleted == true' >/dev/null
ctl snapshot list iso-db | jq -e 'length == 0' >/dev/null
ctl snapshot verify "$backup_dir/iso-db__data-test" --expected-sha256 "$snapshot_digest" |
  jq -e --arg digest "$snapshot_digest" '.verified and (.exported | not) and .snapshot_id == "data-test" and .sha256 == $digest' >/dev/null
test ! -e /var/lib/ironcell/snapshot-incoming
test ! -L /var/lib/ironcell/snapshot-incoming
snapshot_incoming_owned=1
# One bounded attempt per operation. Do not retry an uncertain stage or
# daemon publication; the disposable test exits on any failure.
reimport_ctl() {
  timeout --foreground --kill-after=5 240 target/debug/ironcellctl --json "$@" 2>/dev/null
}
reimport_ctl snapshot stage-import "$backup_dir/iso-db__data-test" \
  --expected-sha256 "$snapshot_digest" --expected-manifest-sha256 "$snapshot_manifest_digest" --confirm |
  jq -e --arg disk "$snapshot_digest" --arg manifest "$snapshot_manifest_digest" '
    .staged == true and .restore_authorized == false and .cell_name == "iso-db" and .snapshot_id == "data-test"
    and .sha256 == $disk and .manifest_sha256 == $manifest and (.disk_bytes | type == "number" and . > 0)' >/dev/null
reimport_ctl snapshot import iso-db data-test --expected-sha256 "$snapshot_digest" \
  --expected-manifest-sha256 "$snapshot_manifest_digest" --confirm |
  jq -e --arg digest "$snapshot_digest" '.schema_version == 1 and .cell_name == "iso-db" and .snapshot_id == "data-test" and .sha256 == $digest' >/dev/null
ctl snapshot list iso-db | jq -e --arg digest "$snapshot_digest" 'length == 1 and .[0].snapshot_id == "data-test" and .[0].sha256 == $digest' >/dev/null
test "$(fixture_file_digest /var/lib/ironcell/snapshots/iso-db/data-test/manifest.json)" = "$snapshot_manifest_digest"
test "$(fixture_file_digest /var/lib/ironcell/snapshot-incoming/iso-db/data-test/manifest.json)" = "$snapshot_manifest_digest"
test "$(fixture_file_digest /var/lib/ironcell/vms/iso-db/rootfs.ext4)" = "$current_db_digest"
# Existing restore begins here, exactly as before; the imported named
# snapshot is indistinguishable from an original verified snapshot.
snapshot_restore_started=$(benchmark_now)
snapshot_restore_receipt=$(ctl snapshot restore iso-db data-test --confirm)
jq -e --arg digest "$snapshot_digest" '.snapshot_id == "data-test" and .restored_sha256 == $digest' <<<"$snapshot_restore_receipt" >/dev/null
benchmark_finish snapshot_restore "$snapshot_restore_started"
snapshot_recovery_id=$(jq -er '.recovery_id | select(test("^recovery-[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$"))' <<<"$snapshot_restore_receipt")
unset snapshot_restore_receipt
test "$(fixture_file_digest "/var/lib/ironcell/vms/iso-db/$snapshot_recovery_id/rootfs.ext4")" = "$current_db_digest"
db_restored_started=$(benchmark_now)
ctl cell start iso-db
benchmark_finish db_restored_disk_start "$db_restored_started"
for i in {1..30}; do
  ip netns exec client pg_isready -h 192.0.2.1 -p 5432 && break
  sleep 1
done
db_query 'SELECT value FROM recovery_test' | grep -x 42
benchmark_finish db_restored_disk_verified "$db_restored_started"
echo "Offline snapshot and restore recovered PostgreSQL data"
# Removing the named snapshot must not affect the restored disk or its
# retained recovery copy. Verify the running database before proceeding.
ctl snapshot delete iso-db data-test --confirm | jq -e '.deleted == true'
ctl snapshot list iso-db | jq -e 'length == 0'
# The independently staged offline copy still verifies after original deletion.
ctl snapshot verify "$backup_dir/iso-db__data-test" --expected-sha256 "$snapshot_digest" |
  jq -e --arg digest "$snapshot_digest" '.verified and (.exported | not) and .snapshot_id == "data-test" and .sha256 == $digest'
test "$(fixture_file_digest "$backup_dir/iso-db__data-test/manifest.json")" = "$snapshot_manifest_digest"
remove_fixture_backup_pair /var/lib/ironcell/snapshot-incoming/iso-db/data-test
rmdir -- /var/lib/ironcell/snapshot-incoming/iso-db /var/lib/ironcell/snapshot-incoming
snapshot_incoming_owned=0
remove_fixture_backup_pair "$backup_dir/iso-db__data-test"
rmdir -- "$backup_dir"
backup_dir=""
test -f "/var/lib/ironcell/vms/iso-db/$snapshot_recovery_id/rootfs.ext4"
db_query 'SELECT value FROM recovery_test' | grep -x 42
echo "Verified same-incarnation exported PostgreSQL snapshot re-import and explicit restore"
ctl metrics | jq -e '.allocation.cells.used == 3 and .cells.running == 3 and .containers.running == 4 and .ports.active == 4'
ctl diagnostics | jq -e '(.ready_for_workloads | type == "boolean") and (.checks | length > 0)'
replay_digest=$(checked_plan /tmp/stack.toml match 4 /tmp/ironcell-stack-replay-plan.json)
replay_before=$(sha256sum /var/lib/ironcell/state.json)
stack_replay_started=$(benchmark_now)
ctl stack /tmp/stack.toml --apply-plan "$replay_digest" |
  jq -e '.mode == "checked_registered_apply" and .complete and .live_guest_checked == false
    and (.entries | length == 4 and all(.action == "matched" and .reason == "registered_spec_matches_noop" and .registered_state == "running"))'
benchmark_finish stack_live_replay_apply "$stack_replay_started"
test "$(sha256sum /var/lib/ironcell/state.json)" = "$replay_before"
ctl ports | jq -e 'length == 4 and all(.active)'
ctl container list | jq -e 'length == 4 and all(.state == "running")'
db_query 'SELECT value FROM recovery_test' | grep -x 42
benchmark_finish stack_live_replay_verified "$stack_replay_started"
# Even a fully matched no-op consumes the opaque plan without mutating state.
assert_consumed_plan /tmp/stack.toml "$replay_digest" /tmp/ironcell-replay-consumed
# Podman may report a container ID before its entrypoint exits. Verify the
# API rejects an immediate exit and leaves both inventory and DNAT unchanged.
cat >/tmp/exit.toml <<'TOML'
[[containers]]
name = "exit-test"
image = "docker.io/nginx/nginx-unprivileged@sha256:eacb615ec4fa54e6b5d0781606f43b015fcee40016a309be63f22b41464d0ec8"
stack = "frontend"
user = "101:101"
command = ["/bin/sh", "-c", "exit 42"]
ports = [{host_port=8082, container_port=8080}]
TOML
exit_digest=$(checked_plan /tmp/exit.toml create 1 /tmp/ironcell-exit-plan.json)
if ctl stack /tmp/exit.toml --apply-plan "$exit_digest" >/tmp/exit.json; then
  echo "Immediate exit reported as a successful deployment" >&2
  exit 1
fi
# Checked receipts intentionally do not reflect raw guest startup errors.
# Assert the equivalent failed deployment/502 and absent registration.
jq -e '.mode == "checked_registered_apply" and .complete == false and .live_guest_checked == false
  and (.entries | length == 1) and .entries[0].name == "exit-test"
  and .entries[0].action == "failed" and .entries[0].reason == "deployment_failed_or_uncertain"
  and .entries[0].failure_status == 502 and .entries[0].registered_state == null' /tmp/exit.json
ctl container list | jq -e 'length == 4 and all(.name != "exit-test")'
ctl ports | jq -e 'all(.host_port != 8082)'
# Explicitly reconcile the failed startup's durable pending reservation.
ctl container delete exit-test
ctl cell list | jq -e 'all((.pending_deployments // []) | length == 0)'
ctl container stop web-a
# Checked match is a register-only no-op, not the legacy resume operation.
# Prove a matching stopped workload stays stopped and its port stays inactive.
stopped_digest=$(checked_plan /tmp/stack.toml match 4 /tmp/ironcell-stack-stopped-plan.json)
stopped_before=$(sha256sum /var/lib/ironcell/state.json)
ctl stack /tmp/stack.toml --apply-plan "$stopped_digest" |
  jq -e '.complete and (.entries | length == 4 and all(.action == "matched"))
    and any(.entries[]; .name == "web-a" and .registered_state == "stopped")'
test "$(sha256sum /var/lib/ironcell/state.json)" = "$stopped_before"
ctl container list | jq -e 'any(.[]; .name == "web-a" and .state == "stopped")'
ctl ports | jq -e 'all(.[]; .host_port != 8080 or .active == false)'
ctl container delete web-a
ctl ports | jq -e 'all(.host_port != 8080)'
if nft list chain inet ironcell prerouting | grep -q 'dport 8080 '; then exit 1; fi
ip netns exec client curl -fsS --max-time 5 http://192.0.2.1:8081/ | grep -i nginx
# The already-run Redis image is demonstrably in this exact disposable
# guest's local store. An unmatched declared VOLUME must fail here without
# creating a workload, independent of host registry admission.
cache_ip=$(ctl cell list | jq -er '.[] | select(.name == "iso-cache") | .ip_address')
cache_token=$(jq -er '.guest_tokens["iso-cache"]' /var/lib/ironcell/state.json)
cache_guest_request='{"name":"unclaimed-cache","image":"docker.io/library/redis:7-alpine","user":"1000:1000"}'
cache_state_before=$(sha256sum /var/lib/ironcell/state.json)
# The compatibility exception also cannot be added to an occupied guest.
# No pull/run may follow this guard; the existing Redis service stays intact.
cache_compat_request=$(jq -c 'del(.user) + {identity_policy:"image_user_acknowledged"}' <<<"$cache_guest_request")
cache_compat_status=$(curl --silent --show-error --max-time 30 --max-filesize 4096 \
  -o /tmp/ironcell-cache-compatibility.json -w '%{http_code}' \
  -H "Authorization: Bearer $cache_token" -H 'Content-Type: application/json' \
  --request POST --data-binary "$cache_compat_request" "http://$cache_ip:9444/guest/v1/containers")
test "$cache_compat_status" = 409
jq -e '.error | contains("empty guest inventory")' /tmp/ironcell-cache-compatibility.json
cache_guest_status=$(curl --silent --show-error --max-time 120 --max-filesize 4096 \
  -o /tmp/ironcell-cache-unclaimed.json -w '%{http_code}' \
  -H "Authorization: Bearer $cache_token" -H 'Content-Type: application/json' \
  --request POST --data-binary "$cache_guest_request" "http://$cache_ip:9444/guest/v1/containers")
test "$cache_guest_status" = 502
jq -e '.error | contains("image selection or declared volume policy not verified; no workload created")' \
  /tmp/ironcell-cache-unclaimed.json
curl -fsS --max-time 10 -H "Authorization: Bearer $cache_token" \
  "http://$cache_ip:9444/guest/v1/containers" | jq -e 'length == 1 and .[0].name == "cache" and .[0].status == "running"'
unset cache_token
test "$(sha256sum /var/lib/ironcell/state.json)" = "$cache_state_before"
for cell in stack-frontend iso-cache iso-db; do ctl cell delete "$cell"; done
ctl status | jq -e '.cells_total == 0 and .containers_total == 0 and .port_forwards_total == 0'

# Mandatory catalog runtime acceptance on this disposable runner. This is
# the exact NGINX store preset (isolated, 1 vCPU, 128 MiB, no added caps),
# with an explicitly chosen published host port. Use the same typed payload
# for a read-only plan and actual actor-bound checked application; no pre-pull or
# registry fallback that could hide a failed preset.
store_request='{"name":"store-nginx","image":"docker.io/nginx/nginx-unprivileged:stable-alpine","placement":"isolated","identity_policy":"image_user_acknowledged","vcpus":1,"memory_mib":128,"ports":[{"host_port":18080,"container_port":8080,"protocol":"tcp"}],"cap_add":[]}'
store_api() {
  local path=$1 body=$2 deadline=$3
  curl --unix-socket /run/ironcell/api.sock --max-time "$deadline" -fsS \
    -H "Authorization: Bearer $(cat /etc/ironcell/auth/bootstrap-token)" \
    -H 'Content-Type: application/json' --request POST --data-binary "$body" \
    "http://localhost$path"
}
store_state_before=$(sha256sum /var/lib/ironcell/state.json)
store_plan=$(jq -cn --argjson workload "$store_request" '{containers:[$workload]}')
store_plan_started=$(benchmark_now)
store_plan_response=$(store_api /v1/containers/plan "$store_plan" 30)
jq -e '.mode == "live_registered_preview" and .live_guest_checked == false
  and .maintenance_enabled == false and .persistence_healthy == true
  and (.plan_digest | type == "string" and test("^[0-9a-f]{64}$"))
  and (.entries | length == 1) and .entries[0].entry == 1 and .entries[0].name == "store-nginx"
  and .entries[0].action == "create" and .entries[0].creates_cell == true
  and .entries[0].registered_cell == null and .entries[0].registered_state == null
  and .entries[0].pending_cell == null and .entries[0].proposed_cell == "iso-store-nginx"' <<<"$store_plan_response"
store_digest=$(jq -er '.plan_digest' <<<"$store_plan_response")
test "$(sha256sum /var/lib/ironcell/state.json)" = "$store_state_before"
ctl status | jq -e '.cells_total == 0 and .containers_total == 0 and .port_forwards_total == 0'
benchmark_finish store_empty_plan_verified "$store_plan_started"

store_fresh_started=$(benchmark_now)
store_checked_request=$(jq -c --arg digest "$store_digest" '. + {plan_digest:$digest}' <<<"$store_plan")
store_api /v1/containers/apply "$store_checked_request" 300 |
  jq -e '.mode == "checked_registered_apply" and .complete == true and .live_guest_checked == false
    and (.entries | length == 1) and .entries[0].entry == 1 and .entries[0].name == "store-nginx"
    and .entries[0].action == "created" and .entries[0].reason == "registered_deployment_created"
    and .entries[0].registered_cell == "iso-store-nginx" and .entries[0].registered_state == "running"
    and .entries[0].pending_cell == null and .entries[0].failure_status == null'
benchmark_finish store_fresh_apply "$store_fresh_started"
ctl container list | jq -e 'length == 1 and (.[0] | .name == "store-nginx"
  and .image == "docker.io/nginx/nginx-unprivileged:stable-alpine"
  and .cell_name == "iso-store-nginx" and .state == "running" and .last_error == null
  and .vcpus == 1 and .memory_mib == 128 and .placement.cell_kind == "isolated"
  and .ports == [{"host_port":18080,"container_port":8080,"protocol":"tcp"}])'
ctl ports | jq -e 'length == 1 and .[0].container_name == "store-nginx"
  and .[0].cell_name == "iso-store-nginx" and .[0].host_port == 18080 and .[0].container_port == 8080
  and .[0].protocol == "tcp" and .[0].active'
# Check the actual default page through the same isolated peer DNAT used
# above, not through a mock guest or direct container process.
ip netns exec client curl --retry 5 --retry-connrefused --max-time 10 -fsS \
  http://192.0.2.1:18080/ | grep -i 'Welcome to nginx'
benchmark_finish store_fresh_verified "$store_fresh_started"
store_cleanup_started=$(benchmark_now)
ctl container delete store-nginx
ctl cell delete iso-store-nginx
ctl status | jq -e '.cells_total == 0 and .containers_total == 0 and .port_forwards_total == 0'
if nft list chain inet ironcell prerouting | grep -q 'dport 18080 '; then
  echo "Store template left a stale DNAT rule" >&2
  exit 1
fi
benchmark_finish store_cleanup_verified "$store_cleanup_started"
echo "NGINX unprivileged store checked application, real microVM HTTP publication and cleanup verified"

# Mandatory real named-volume acceptance. This exact linux/amd64 BusyBox
# manifest was resolved from the official 1.36.1 repository and its raw
# bytes independently SHA-256 checked. This is digest pinning, not signer
# or vulnerability verification. All actual data lives on the guest's
# managed volume; no host-path mount or arbitrary guest exec is requested.
volume_image='docker.io/library/busybox@sha256:b7f3d86d6e84fc17718c48bcde1450807faa2d56704205c697b4bd5df7b9e29f'
volume_fixture_dir=$(mktemp -d /tmp/ironcell-kvm-volume.XXXXXX)
volume_marker="ironcell-volume-$(python3 -c 'import secrets; print(secrets.token_hex(16))')"
printf '%s\n' "$volume_marker" > "$volume_fixture_dir/expected"
volume_writer=$(python3 - "$volume_image" "$volume_marker" <<'PYVOL'
import json,sys
print(json.dumps({
    "name": "volume-data", "image": sys.argv[1], "placement": "isolated",
    "identity_policy": "image_user_acknowledged",
    "vcpus": 1, "memory_mib": 128, "volumes": ["data:/data"],
    "ports": [{"host_port": 18081, "container_port": 8080, "protocol": "tcp"}],
    "command": ["/bin/sh", "-ec",
                r'test ! -e /data/index.html; printf "%s\n" "$1" > /data/index.html; sync; exec /bin/busybox httpd -f -p 8080 -h /data',
                "ironcell-volume-writer", sys.argv[2]],
}))
PYVOL
)
# The reader does not receive the marker or any write command. It must
# fail rather than initialize an empty/recreated volume; HTTP bytes are
# compared exactly against the independently retained fixture marker.
volume_reader=$(jq -c '.command = ["/bin/sh","-ec","test -s /data/index.html; exec /bin/busybox httpd -f -p 8080 -h /data"]' <<<"$volume_writer")
volume_probe() {
  ip netns exec client curl --noproxy '*' --retry 8 --retry-connrefused --max-time 10 \
    --max-filesize 1024 -fsS -o "$volume_fixture_dir/observed" http://192.0.2.1:18081/
  cmp "$volume_fixture_dir/expected" "$volume_fixture_dir/observed"
}
# The disposable daemon does not trust Unix peer identity by default.
# Pipe the generated bootstrap bearer to curl, never argv or environment.
# Disable xtrace in the header-producing subshell and curl's config file.
volume_observation_get() {
  (
    set +x
    local token
    token=$(< /etc/ironcell/auth/bootstrap-token)
    [[ "$token" =~ ^ic_[0-9a-f]{64}$ ]] || exit 1
    printf 'Authorization: Bearer %s\n' "$token"
  ) | curl -q --noproxy '*' --header @- --unix-socket /run/ironcell/api.sock \
    --max-time 20 --max-filesize 4096 "$@" http://localhost/v1/containers/volume-data/volumes
}
# Read-only metadata observation must neither invent a missing volume nor
# reveal physical storage IDs, guest paths, addresses, labels or credentials.
# Exact JSON equality checks the complete response, not just status fields.
volume_observe() {
  local expected=$1 reason=$2 before
  before=$(sha256sum /var/lib/ironcell/state.json)
  volume_observation_get -fsS |
    jq -e --arg status "$expected" --arg reason "$reason" \
      '. == {"name":"volume-data","declared_claims":["data"],"status":$status,"reason":$reason}'
  test "$(sha256sum /var/lib/ironcell/state.json)" = "$before"
}
volume_observation_missing() {
  local code before
  before=$(sha256sum /var/lib/ironcell/state.json)
  code=$(volume_observation_get --silent --show-error \
    -o "$volume_fixture_dir/observation-missing.json" -w '%{http_code}')
  test "$code" = 404
  jq -e '.error == "container not found" and (keys | sort == ["error","request_id"])' \
    "$volume_fixture_dir/observation-missing.json"
  test "$(sha256sum /var/lib/ironcell/state.json)" = "$before"
}
volume_unreachable() {
  local rc
  if ip netns exec client curl --noproxy '*' --connect-timeout 2 --max-time 3 \
    --silent --show-error --output /dev/null http://192.0.2.1:18081/; then
    echo "Stopped/removed volume service remained reachable" >&2
    exit 1
  else
    rc=$?
    [[ "$rc" == 7 || "$rc" == 28 ]]
  fi
}
volume_denial() {
  local request=$1 expected=$2 result
  result=$(curl --unix-socket /run/ironcell/api.sock --max-time 30 --silent --show-error \
    -o "$volume_fixture_dir/denial.json" -w '%{http_code}' \
    -H "Authorization: Bearer $(cat /etc/ironcell/auth/bootstrap-token)" \
    -H 'Content-Type: application/json' --request POST --data-binary "$request" \
    http://localhost/v1/containers)
  test "$result" = "$expected"
}

store_api /v1/containers "$volume_writer" 300 |
  jq -e --arg image "$volume_image" '.name == "volume-data" and .image == $image
    and .cell_name == "iso-volume-data" and .state == "running" and .last_error == null
    and .volumes == ["data:/data"] and .placement.cell_kind == "isolated"'
ctl cell list | jq -e 'length == 1 and .[0].name == "iso-volume-data" and .[0].state == "running"
  and .[0].volume_owner == "volume-data" and .[0].container_count == 1'
volume_identity=$(ctl cell list | jq -ce '.[0] | {created_at,pid,process_identity}')
volume_probe
volume_observe verified_metadata metadata_matches
ctl container delete volume-data
volume_observation_missing
ctl container list | jq -e 'length == 0'
ctl ports | jq -e 'length == 0'
ctl cell list | jq -e 'length == 1 and .[0].name == "iso-volume-data"
  and .[0].volume_owner == "volume-data" and .[0].container_count == 0'
test "$(ctl cell list | jq -ce '.[0] | {created_at,pid,process_identity}')" = "$volume_identity"
test -f /var/lib/ironcell/vms/iso-volume-data/rootfs.ext4
jq -e '.cells["iso-volume-data"].volume_owner == "volume-data" and (.containers | length == 0)' /var/lib/ironcell/state.json
volume_unreachable

# Target the retained volume cell with a different workload and no claims:
# this must be the durable owner-pin conflict, not a generic mount error.
volume_before=$(sha256sum /var/lib/ironcell/state.json)
intruder=$(jq -cn --arg image "$volume_image" '{name:"volume-intruder",image:$image,user:"1000:1000",placement:{named:"iso-volume-data"}}')
store_api /v1/containers/plan "$(jq -cn --argjson workload "$intruder" '{containers:[$workload]}')" 30 |
  jq -e '(.entries | length == 1) and .entries[0].action == "conflict"
    and (.entries[0].reason | contains("retains named-volume data"))'
volume_denial "$intruder" 409
jq -e '.error | contains("retains named-volume data for a different or uncertain workload owner")' "$volume_fixture_dir/denial.json"
# Explicit named and shared placement may not request a named volume.
volume_denial "$(jq -c '.placement = {named:"iso-volume-data"}' <<<"$volume_reader")" 400
volume_denial "$(jq -c '.placement = "shared"' <<<"$volume_reader")" 400
test "$(sha256sum /var/lib/ironcell/state.json)" = "$volume_before"
ctl container list | jq -e 'length == 0'
ctl ports | jq -e 'length == 0'

store_api /v1/containers "$volume_reader" 300 |
  jq -e '.name == "volume-data" and .cell_name == "iso-volume-data" and .state == "running"
    and .last_error == null and .volumes == ["data:/data"]'
test "$(ctl cell list | jq -ce '.[0] | {created_at,pid,process_identity}')" = "$volume_identity"
volume_probe
volume_observe verified_metadata metadata_matches
# The reader is deliberately read-only with respect to the marker. Prove
# existing disk/volume data survives a real cell stop/start as well.
ctl cell stop iso-volume-data | jq -e '.state == "stopped" and .volume_owner == "volume-data"'
volume_observe unknown workload_not_running
ctl ports | jq -e 'length == 1 and .[0].host_port == 18081 and .[0].active == false'
volume_unreachable
ctl cell start iso-volume-data | jq -e '.state == "running" and .volume_owner == "volume-data"'
ctl container list | jq -e 'length == 1 and .[0].name == "volume-data" and .[0].state == "running" and .[0].volumes == ["data:/data"]'
ctl ports | jq -e 'length == 1 and .[0].container_name == "volume-data" and .[0].host_port == 18081 and .[0].active'
volume_probe
volume_observe verified_metadata metadata_matches
ctl container delete volume-data
volume_observation_missing
ctl cell delete iso-volume-data
ctl status | jq -e '.cells_total == 0 and .containers_total == 0 and .port_forwards_total == 0'
test ! -e /var/lib/ironcell/vms/iso-volume-data
test ! -e /run/ironcell/vms/iso-volume-data.sock
if nft list chain inet ironcell prerouting | grep -q 'dport 18081 '; then
  echo "Named-volume acceptance left a stale DNAT rule" >&2
  exit 1
fi
volume_unreachable
echo "Named volume exact bytes retained after workload recreation and cell restart; owner pin, placement denial, redacted metadata observation, and teardown verified on real KVM"

# Mandatory privilege regression, deliberately outside all 13 timing
# windows. Use the same already-reviewed pinned BusyBox image, no new app
# template or privileged/host setting. A successful HTTP response is emitted
# only after actual in-workload /proc/self/status, UID, cgroup v2 pids.max,
# exact readonly mount flags and fixed masked proc object checks pass.
# No fork bomb, syscall probe, proc write or host configuration mutation.
cap_awk=$(<scripts/kvm-capability-status.awk)
cap_mount_awk=$(<scripts/kvm-mountinfo-profile.awk)
cap_script=$(<scripts/kvm-pids-limit-check.sh)
cap_script+=$'\n'
cap_script+=$(<scripts/kvm-proc-profile-check.sh)
cap_script+=$'\n'
if [[ -n "${IRONCELL_KVM_KERNEL_TRIAL:-}" ]]; then
  # The same bounded read is executed only in both kernel comparison lanes,
  # inside the existing disposable BusyBox workload; no random bytes exported.
  case "$IRONCELL_KVM_KERNEL_TRIAL" in
    stock) cap_script+='case "$(uname -r)" in 7.2.8|7.2.8[-+._]*) ;; *) exit 1 ;; esac; ' ;;
    hardened)
      cap_script+='test "$(uname -r)" = 7.3.11-ironcell-hardened-min-v1; '
      # The builder verified the embedded config. Independently compare
      # the running kernel's bounded decompression and exact config hash.
      cap_script+=$'actual_config=$(timeout 8 sh -c \'zcat /proc/config.gz | head -c 2097153 | sha256sum\'); actual_config=${actual_config%% *}; '
      cap_script+="test \"\$actual_config\" = '$IRONCELL_KVM_KERNEL_CONFIG_SHA256'; "
      ;;
    *) exit 1 ;;
  esac
  cap_script+=$'test "$(timeout 5 sh -c \'head -c 32 /dev/random | wc -c\')" -eq 32; '
  # Linux 7.3.11 builds proc_sysctl.o with CONFIG_SYSCTL, not the
  # removed PROC_SYSCTL symbol. Verify a fixed harmless read in both lanes.
  cap_script+='test "$(timeout 5 head -c 16 /proc/sys/kernel/ostype)" = Linux; '
fi
cap_script+='test "$(id -u)" = "$1"; awk -v expected="$2" "$3" /proc/self/status; check_pids_limit /proc/self/cgroup /sys/fs/cgroup; check_mountinfo_profile /proc/self/mountinfo "$5"; check_masked_proc /proc /dev/null; mkdir -p /tmp/ironcell-cap-test; printf "ironcell-capability-profile-verified\n" >/tmp/ironcell-cap-test/index.html; exec /bin/busybox httpd -f -p "$4" -h /tmp/ironcell-cap-test'
cap_probe() {
  local host_port=$1
  ip netns exec client curl --noproxy '*' --retry 5 --retry-connrefused --max-time 10 \
    --max-filesize 128 -fsS "http://192.0.2.1:$host_port/" | grep -Fxq 'ironcell-capability-profile-verified'
}
# Direct host-to-guest mapped listener as well as existing peer DNAT.
# Both ports/cell names are fixed by the reviewed BusyBox fixtures.
cap_direct_probe() {
  local name=$1 host_port=$2 ip
  case "$name:$host_port" in iso-cap-zero:18100|iso-cap-bind:18101) ;; *) return 1 ;; esac
  ip=$(ctl cell list | jq -er --arg name "$name" '.[]|select(.name==$name and .state=="running")|.ip_address')
  [[ "$ip" =~ ^10\.77\.0\.([1-9][0-9]{0,2})$ ]] || return 1
  (( BASH_REMATCH[1] >= 2 && BASH_REMATCH[1] <= 254 )) || return 1
  curl -q --noproxy '*' --retry 5 --retry-connrefused --connect-timeout 2 --max-time 10 \
    --max-filesize 128 -fsS "http://$ip:$host_port/" | grep -Fxq 'ironcell-capability-profile-verified'
}
cap_zero=$(jq -cn --arg image "$volume_image" --arg script "$cap_script" --arg check "$cap_awk" --arg mount_check "$cap_mount_awk" '
  {name:"cap-zero",image:$image,stack:"frontend",vcpus:1,memory_mib:128,
   user:"1000:1000",ports:[{host_port:18100,container_port:8080,protocol:"tcp"}],
   command:["/bin/sh","-ec",$script,"ironcell-cap-test","1000","0000000000000000",$check,"8080",$mount_check]}')
# Omit both placement and cap_add: direct Auto with stack metadata must
# still isolate, and the actual capability default must be zero. The fixture proves
# a non-root process identity, not that the whole Podman engine is rootless.
store_api /v1/containers "$cap_zero" 300 |
  jq -e --arg image "$volume_image" '.name == "cap-zero" and .image == $image
    and .cell_name == "iso-cap-zero" and .state == "running" and .last_error == null'
cap_probe 18100
# The fixed command execs foreground BusyBox httpd as the selected init,
# not a background child; actual HTTP is the fixture readiness gate.
# The separate Viewer route observes the live selected process; it does
# not certify the image policy, descendant processes or a rootless engine.
cap_direct_probe iso-cap-zero 18100
python3 -B scripts/kvm-init-security-observation.py zero
cap_zero_identity=$(ctl cell list | jq -ce '.[]|select(.name=="iso-cap-zero" and .state=="running" and .process_identity!=null)|{created_at,process_identity}')
ctl cell stop iso-cap-zero | jq -e --argjson old "$cap_zero_identity" '
  .state=="stopped" and .created_at==$old.created_at and .pid==null and .process_identity==null' >/dev/null
python3 -B scripts/kvm-init-security-observation.py zero-stopped
ctl cell start iso-cap-zero | jq -e --argjson old "$cap_zero_identity" '
  .state=="running" and .created_at==$old.created_at and .process_identity!=null and .process_identity!=$old.process_identity' >/dev/null
cap_probe 18100
cap_direct_probe iso-cap-zero 18100
python3 -B scripts/kvm-init-security-observation.py zero-restarted
cap_probe 18100
cap_direct_probe iso-cap-zero 18100
ctl container delete cap-zero
python3 -B scripts/kvm-init-security-observation.py zero-missing

# A separate dedicated cell, with UID 0 only for this fixed
# low-port test. Linux CAP_NET_BIND_SERVICE is bit 10 (0x400); no other
# effective, permitted or bounding capability is accepted. Do not infer
# missing-cap denial of port 80 from a guest's unprivileged-port sysctl.
cap_bind=$(jq -cn --arg image "$volume_image" --arg script "$cap_script" --arg check "$cap_awk" --arg mount_check "$cap_mount_awk" '
  {name:"cap-bind",image:$image,placement:"isolated",vcpus:1,memory_mib:128,
   user:"0:0",identity_policy:"explicit_user_acknowledged",cap_add:["NET_BIND_SERVICE"],ports:[{host_port:18101,container_port:80,protocol:"tcp"}],
   command:["/bin/sh","-ec",$script,"ironcell-cap-test","0","0000000000000400",$check,"80",$mount_check]}')
# Named placement cannot sneak a capability-bearing workload into any
# pre-existing cell, even the empty dedicated zero-cap fixture cell.
cap_before=$(sha256sum /var/lib/ironcell/state.json)
cap_named=$(jq -c '.placement={named:"iso-cap-zero"} | .user="1000:1000" | del(.identity_policy)' <<<"$cap_bind")
cap_denied=$(curl --unix-socket /run/ironcell/api.sock --max-time 20 --silent --show-error \
  -o /tmp/ironcell-cap-denied.json -w '%{http_code}' \
  -H "Authorization: Bearer $(cat /etc/ironcell/auth/bootstrap-token)" \
  -H 'Content-Type: application/json' --request POST --data-binary "$cap_named" http://localhost/v1/containers)
test "$cap_denied" = 400
test "$(sha256sum /var/lib/ironcell/state.json)" = "$cap_before"
ctl ports | jq -e 'length == 0'
store_api /v1/containers "$cap_bind" 300 |
  jq -e --arg image "$volume_image" '.name == "cap-bind" and .image == $image
    and .cell_name == "iso-cap-bind" and .state == "running" and .last_error == null'
cap_probe 18101
cap_direct_probe iso-cap-bind 18101
# Existing root/NET_BIND_SERVICE fixture is a negative zero-cap observation,
# not a permission exception or a new privileged workload.
python3 -B scripts/kvm-init-security-observation.py bind
cap_probe 18101
cap_direct_probe iso-cap-bind 18101
ctl container delete cap-bind
ctl cell delete iso-cap-bind
ctl cell delete iso-cap-zero
ctl status | jq -e '.cells_total == 0 and .containers_total == 0 and .port_forwards_total == 0'
test ! -e /var/lib/ironcell/vms/iso-cap-zero
test ! -e /run/ironcell/vms/iso-cap-zero.sock
test ! -e /var/lib/ironcell/vms/iso-cap-bind
test ! -e /run/ironcell/vms/iso-cap-bind.sock
if nft list chain inet ironcell prerouting | grep -Eq 'dport (18100|18101) '; then
  echo "Capability fixture left a stale DNAT rule" >&2
  exit 1
fi
echo "Guest zero-cap non-root high-port and explicit NET_BIND_SERVICE low-port profiles verified with NoNewPrivs, Seccomp mode 2, pids.max=512, readonly mount and masked-proc checks, and real HTTP"
echo "Authenticated selected-init security observation verified for existing ordinary numeric workloads and same-cell restart; stopped/missing fail closed, no rootless or descendant claim"

# Universal image VOLUME policy on a real ordinary deployment, even for
# an existing supported image: no implicit anonymous volume or workload.
# Redis was exercised with an explicit managed /data claim above. The
# unclaimed request must fail before Podman run, and the host must leave
# only its own recoverable pending reservation (no inventory or DNAT).
unclaimed='{"name":"volume-unclaimed","image":"docker.io/library/redis:7-alpine","placement":"isolated","identity_policy":"image_user_acknowledged","vcpus":1,"memory_mib":128,"ports":[{"host_port":18102,"container_port":6379}]}'
unclaimed_status=$(curl --unix-socket /run/ironcell/api.sock --max-time 300 --silent --show-error \
  --max-filesize 4096 -o /tmp/ironcell-unclaimed-denial.json -w '%{http_code}' \
  -H "Authorization: Bearer $(cat /etc/ironcell/auth/bootstrap-token)" \
  -H 'Content-Type: application/json' --request POST --data-binary "$unclaimed" http://localhost/v1/containers)
test "$unclaimed_status" = 502
ctl container list | jq -e 'length == 0'
ctl ports | jq -e 'length == 0'
ctl cell list | jq -e 'length == 1 and .[0].name == "iso-volume-unclaimed"
  and .[0].container_count == 0 and .[0].volume_owner == null'
unclaimed_ip=$(ctl cell list | jq -er '.[0].ip_address')
unclaimed_token=$(jq -er '.guest_tokens["iso-volume-unclaimed"]' /var/lib/ironcell/state.json)
# The authenticated guest inventory is independent of host registration.
curl -fsS --max-time 10 -H "Authorization: Bearer $unclaimed_token" \
  "http://$unclaimed_ip:9444/guest/v1/containers" | jq -e 'length == 0'
unset unclaimed_token
# An empty original guest is not enough to clear an ambiguous POST. The
# durable reservation must survive the first DELETE; only a verified new
# VM incarnation may prove the original guest request cannot still finish.
unclaimed_state=/var/lib/ironcell/state.json
unclaimed_before=$(sha256sum "$unclaimed_state")
unclaimed_pending=$(jq -ce '.pending_deployments["volume-unclaimed"]
  | select(.cell_name == "iso-volume-unclaimed" and .vmm_identity != null)' "$unclaimed_state")
unclaimed_identity=$(jq -ce '.vmm_identity' <<<"$unclaimed_pending")
unclaimed_created=$(ctl cell list | jq -er '.[0].created_at')
unclaimed_disk_identity=$(stat -c '%d:%i' /var/lib/ironcell/vms/iso-volume-unclaimed/rootfs.ext4)
jq -e --argjson identity "$unclaimed_identity" '.cells["iso-volume-unclaimed"].process_identity == $identity
  and (.pending_deployments | length == 1)' "$unclaimed_state" >/dev/null
if ctl container delete volume-unclaimed >/tmp/ironcell-unclaimed-delete.json 2>/tmp/ironcell-unclaimed-delete.err; then
  echo "Original empty guest unexpectedly cleared its pending reservation" >&2
  exit 1
fi
test ! -s /tmp/ironcell-unclaimed-delete.json
grep -Fq '409' /tmp/ironcell-unclaimed-delete.err
grep -Fq 'pending workload absent but original guest may still have an unfinished request; stop/start the cell then retry cleanup' \
  /tmp/ironcell-unclaimed-delete.err
test "$(sha256sum "$unclaimed_state")" = "$unclaimed_before"
unclaimed_no_forward() {
  ctl container list | jq -e 'length == 0' >/dev/null
  ctl ports | jq -e 'length == 0' >/dev/null
  if nft list chain inet ironcell prerouting | grep -Eq 'dport 18102 '; then
    echo "Unclaimed image volume fixture left a stale DNAT rule" >&2
    return 1
  fi
}
unclaimed_no_forward
ctl cell stop iso-volume-unclaimed |
  jq -e --arg created "$unclaimed_created" '.state == "stopped" and .created_at == $created
    and .pid == null and .process_identity == null and .volume_owner == null'
test ! -e /run/ironcell/vms/iso-volume-unclaimed.sock
test "$(jq -ce '.pending_deployments["volume-unclaimed"]' "$unclaimed_state")" = "$unclaimed_pending"
unclaimed_no_forward
ctl cell start iso-volume-unclaimed |
  jq -e --arg created "$unclaimed_created" --argjson old "$unclaimed_identity" '
    .state == "running" and .created_at == $created and .pid != null
    and .process_identity != null and .process_identity != $old and .volume_owner == null'
test "$(stat -c '%d:%i' /var/lib/ironcell/vms/iso-volume-unclaimed/rootfs.ext4)" = "$unclaimed_disk_identity"
test "$(jq -ce '.pending_deployments["volume-unclaimed"]' "$unclaimed_state")" = "$unclaimed_pending"
unclaimed_ip=$(ctl cell list | jq -er '.[0].ip_address')
unclaimed_token=$(jq -er '.guest_tokens["iso-volume-unclaimed"]' "$unclaimed_state")
curl -fsS --max-time 10 -H "Authorization: Bearer $unclaimed_token" \
  "http://$unclaimed_ip:9444/guest/v1/containers" | jq -e 'length == 0'
unset unclaimed_token
unclaimed_no_forward
# The CLI's delete action prints a human confirmation even with --json.
# Inspect the actual authenticated DELETE receipt for this exact pending
# recovery instead, without weakening the durable registry checks below.
unclaimed_delete_status=$(
  printf 'Authorization: Bearer %s\n' "$(cat /etc/ironcell/auth/bootstrap-token)" |
    curl -q --noproxy '*' --header @- --unix-socket /run/ironcell/api.sock \
      --max-time 60 --max-filesize 4096 --silent --show-error \
      --request DELETE -o /tmp/ironcell-unclaimed-delete-receipt.json -w '%{http_code}' \
      http://localhost/v1/containers/volume-unclaimed
)
test "$unclaimed_delete_status" = 200
jq -e '. == {"status":"deleted","name":"volume-unclaimed","pending":true}' \
  /tmp/ironcell-unclaimed-delete-receipt.json >/dev/null
jq -e '(.pending_deployments | length == 0) and (.containers | length == 0)
  and (.port_forwards | length == 0)' "$unclaimed_state" >/dev/null
unclaimed_no_forward
ctl cell delete iso-volume-unclaimed
ctl status | jq -e '.cells_total == 0 and .containers_total == 0 and .port_forwards_total == 0'
test ! -e /var/lib/ironcell/vms/iso-volume-unclaimed
test ! -e /run/ironcell/vms/iso-volume-unclaimed.sock
if nft list chain inet ironcell prerouting | grep -Eq 'dport 18102 '; then
  echo "Unclaimed image volume fixture left a stale DNAT rule" >&2
  exit 1
fi
echo "Ordinary Redis declared volume denied without a matched owner-scoped claim; original guest cleanup refused, new same-cell VMM inventory empty and pending cleanup verified"

if [[ -n "$benchmark_log" ]]; then
  python3 -B scripts/kvm-benchmark.py write --acceptance-passed \
    --source-commit "$IRONCELL_KVM_BENCHMARK_SOURCE_COMMIT" \
    --run-id "$IRONCELL_KVM_BENCHMARK_RUN_ID" \
    --run-attempt "$IRONCELL_KVM_BENCHMARK_RUN_ATTEMPT" \
    --guest-dir dist/guest --containerfile Containerfile \
    --timings "$benchmark_log" --report "$IRONCELL_KVM_BENCHMARK_PATH"
fi

# The optional stateful app runs only after the normal KVM timing artifact
# is complete. Its failure is a required workflow failure, but it does not
# overwrite or invalidate that independent normal KVM observation.
if [[ "$stateful_candidate" == uptime-kuma ]]; then
  ctl status | jq -e '.cells_total == 0 and .containers_total == 0 and .port_forwards_total == 0' >/dev/null
  grep -qx 'trust_unix_socket = false' /etc/ironcell/config.toml
  candidate_home=$(mktemp -d /tmp/ironcell-kuma-browser.XXXXXX)
  # API authenticates with the fixture daemon bootstrap bearer over its
  # protected Unix socket. Chrome runs only in the isolated peer namespace, with no
  # inherited proxies/debug settings or browser downloads. No raw browser
  # exceptions, app logs, response data or generated credentials escape.
  if ! (
    ulimit -c 0
    python3 -B scripts/kvm-candidate-output.py kuma -- timeout 900 ip netns exec client env -i \
      PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME="$candidate_home" TMPDIR="$candidate_home" \
      LANG=C.UTF-8 LC_ALL=C.UTF-8 GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted \
      GITHUB_EVENT_NAME=workflow_dispatch IRONCELL_KVM_STATEFUL_ACCEPTANCE=uptime-kuma \
      IRONCELL_KVM_CANDIDATE_BROWSER="$IRONCELL_KVM_CANDIDATE_BROWSER" \
      PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1 \
      "$IRONCELL_KVM_CANDIDATE_PYTHON" -B scripts/kvm-uptime-kuma-candidate.py
  ) 2>/dev/null; then
    echo "HOLD: dedicated Uptime Kuma fixture failed (raw diagnostics withheld)" >&2
    exit 1
  fi
  ctl status 2>/dev/null | jq -e '.cells_total == 0 and .containers_total == 0 and .port_forwards_total == 0' >/dev/null 2>&1
  test ! -e /var/lib/ironcell/vms/iso-uptime-kuma
  test ! -e /run/ironcell/vms/iso-uptime-kuma.sock
  test ! -e /var/lib/ironcell/snapshots/iso-uptime-kuma/kuma-before
  if nft list chain inet ironcell prerouting | grep -q 'dport 23001 '; then
    echo "HOLD: Uptime Kuma left a stale DNAT rule" >&2
    exit 1
  fi
fi

# Independent optional public image resolution + install acceptance, never
# executed on ordinary KVM runs and never included in the timing artifact.
if [[ "$public_candidate" == http-echo ]]; then
  ctl status | jq -e '.cells_total == 0 and .containers_total == 0 and .port_forwards_total == 0' >/dev/null
  grep -qx 'trust_unix_socket = false' /etc/ironcell/config.toml
  if ! (
    ulimit -c 0
    python3 -B scripts/kvm-candidate-output.py public-catalog -- timeout 600 ip netns exec client env -i \
      PATH=/usr/sbin:/usr/bin:/sbin:/bin LANG=C.UTF-8 LC_ALL=C.UTF-8 \
      GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted GITHUB_EVENT_NAME=workflow_dispatch \
      IRONCELL_KVM_PUBLIC_ACCEPTANCE=http-echo /usr/bin/python3 -B scripts/kvm-public-catalog-candidate.py
  ) 2>/dev/null; then
    echo "Dedicated public catalog fixture failed (raw diagnostics withheld)" >&2
    exit 1
  fi
  ctl status 2>/dev/null | jq -e '.cells_total == 0 and .containers_total == 0 and .port_forwards_total == 0' >/dev/null 2>&1
  test ! -e /var/lib/ironcell/vms/iso-public-http-echo
  test ! -e /run/ironcell/vms/iso-public-http-echo.sock
  if nft list chain inet ironcell prerouting | grep -q 'dport 23002 '; then
    echo "Public catalog fixture left a stale DNAT rule" >&2
    exit 1
  fi
fi

# Separate dual-provider candidate; normal timing already completed.
if [[ "$provider_candidate" == nginx-dual ]]; then
  ctl status | jq -e '.cells_total == 0 and .containers_total == 0 and .port_forwards_total == 0' >/dev/null
  grep -qx 'trust_unix_socket = false' /etc/ironcell/config.toml
  if ! (
    ulimit -c 0
    python3 -B scripts/kvm-candidate-output.py provider-catalog -- timeout 900 ip netns exec client env -i \
      PATH=/usr/sbin:/usr/bin:/sbin:/bin LANG=C.UTF-8 LC_ALL=C.UTF-8 \
      GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted GITHUB_EVENT_NAME=workflow_dispatch \
      IRONCELL_KVM_PROVIDER_ACCEPTANCE=nginx-dual /usr/bin/python3 -B scripts/kvm-provider-catalog-candidate.py
  ) 2>/dev/null; then
    echo "Dedicated provider catalog fixture failed (raw diagnostics withheld)" >&2
    exit 1
  fi
  ctl status 2>/dev/null | jq -e '.cells_total == 0 and .containers_total == 0 and .port_forwards_total == 0' >/dev/null 2>&1
  for provider in quay ghcr; do
    test ! -e "/var/lib/ironcell/vms/iso-public-$provider-nginx"
    test ! -e "/run/ironcell/vms/iso-public-$provider-nginx.sock"
    test ! -e "/var/lib/ironcell/snapshots/iso-public-$provider-nginx"
  done
  if nft list chain inet ironcell prerouting | grep -Eq 'dport (23003|23004) '; then
    echo "Provider catalog fixture left a stale DNAT rule" >&2
    exit 1
  fi
fi

# The dedicated read-only observer runs in a later workflow step, using a
# separate instrumented guest build and the preserved empty schema-5 state.
# Finish the normal daemon shutdown before that opt-in step can start.
if [[ "$memos_phase2_candidate" == memos-phase2-v1 || "$memos_phase1_candidate" == memos-phase1-v1 || "$guest_only_candidate" == guest-only-v1 || "$interrupted_candidate" == fixture-v1 || "$egress_candidate" == internet-only-v1 || "$readonly_candidate" == nginx-readonly || "$remap_candidate" == fixture-v1 || "$whoami_candidate" == whoami-readonly || "$production_remap_candidate" == production-v1 || "$cyberchef_candidate" == cyberchef-readonly || "$vikunja_candidate" == vikunja-private-v1 ]]; then
  ctl status | jq -e '.cells_total==0 and .containers_total==0 and .port_forwards_total==0' >/dev/null
  kill "$daemon"
  wait "$daemon" || true
  daemon=""
fi
