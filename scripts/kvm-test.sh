#!/usr/bin/env bash
# Run only on a fresh disposable amd64 runner.
set -euo pipefail
test "${GITHUB_ACTIONS:-}" = true
test ! -e /var/lib/ironcell
# Timing is optional for manual test reproduction, but the workflow always
# supplies the artifact path and exact CI identity. Publish only after every
# existing real workload and cleanup assertion has passed.
benchmark_log=""
daemon=""
cleanup() {
  if [[ -n "$daemon" ]]; then kill "$daemon" 2>/dev/null || true; fi
  if [[ -n "$benchmark_log" ]]; then rm -f -- "$benchmark_log"; fi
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
    -e 's/0.0.0.0:9443/127.0.0.1:9443/;s/listen_tcp = false/listen_tcp = true/' config/config.toml >/etc/ironcell/config.toml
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
for i in {1..50}; do test -S /run/ironcell/api.sock && break; sleep .2; done
ctl status | jq -e '.cells_total == 0 and .containers_total == 0 and .port_forwards_total == 0'
export IRONCELL_TLS_PIN=$(jq -r .tls_fingerprint_sha256 /run/ironcell/api.info)
IRONCELL_TOKEN=$(cat /etc/ironcell/auth/bootstrap-token) ctl --api-url https://127.0.0.1:9443 status
# Exposing Redis raises its risk score: auto placement must isolate it.
sed '/name = "web-b"/a ports = [{host_port=8081, container_port=80}]
     /name = "cache"/,/memory_mib/ {
       /name = "cache"/a ports = [{host_port=6379, container_port=6379}]
     }' config/stack.example.toml >/tmp/stack.toml
cat >>/tmp/stack.toml <<'TOML'
[[containers.ports]]
host_port = 5432
container_port = 5432
TOML
stack_fresh_started=$(benchmark_now)
ctl stack /tmp/stack.toml || failed=1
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
ctl cell list | jq -e 'length == 3 and all(.state == "running")'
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
# Replay must preserve database contents and avoid multiplying DNAT rules.
db_query() {
  ip netns exec client env PGPASSWORD=change-me-in-lab PGCONNECT_TIMEOUT=3 psql -X -v ON_ERROR_STOP=1 -h 192.0.2.1 -U postgres -Atc "$1"
}
db_query 'CREATE TABLE recovery_test AS SELECT 42 AS value'
ctl cell stop iso-db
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
backup_dir=$(mktemp -d /tmp/ironcell-exports.XXXXXX)
snapshot_digest=$(ctl snapshot list iso-db | jq -er '.[0].sha256')
ctl snapshot export iso-db data-test --destination "$backup_dir" --confirm |
  jq -e --arg digest "$snapshot_digest" '.verified and .exported and .snapshot_id == "data-test" and .sha256 == $digest'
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
snapshot_restore_started=$(benchmark_now)
ctl snapshot restore iso-db data-test --confirm | jq -e '.snapshot_id == "data-test" and (.restored_sha256 | length == 64)'
benchmark_finish snapshot_restore "$snapshot_restore_started"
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
rm -r -- "$backup_dir"
test -f /var/lib/ironcell/vms/iso-db/recovery-*/rootfs.ext4
db_query 'SELECT value FROM recovery_test' | grep -x 42
ctl metrics | jq -e '.allocation.cells.used == 3 and .cells.running == 3 and .containers.running == 4 and .ports.active == 4'
ctl diagnostics | jq -e '(.ready_for_workloads | type == "boolean") and (.checks | length > 0)'
stack_replay_started=$(benchmark_now)
ctl stack /tmp/stack.toml
benchmark_finish stack_live_replay_apply "$stack_replay_started"
ctl ports | jq -e 'length == 4 and all(.active)'
ctl container list | jq -e 'length == 4 and all(.state == "running")'
db_query 'SELECT value FROM recovery_test' | grep -x 42
benchmark_finish stack_live_replay_verified "$stack_replay_started"
# Podman may report a container ID before its entrypoint exits. Verify the
# API rejects an immediate exit and leaves both inventory and DNAT unchanged.
cat >/tmp/exit.toml <<'TOML'
[[containers]]
name = "exit-test"
image = "docker.io/library/nginx:alpine"
stack = "frontend"
command = ["/bin/sh", "-c", "exit 42"]
ports = [{host_port=8082, container_port=80}]
TOML
if ctl stack /tmp/exit.toml >/tmp/exit.json; then
  echo "Immediate exit reported as a successful deployment" >&2
  exit 1
fi
jq -e '.deployed == [] and (.errors[0].error | contains("failed startup"))' /tmp/exit.json
ctl container list | jq -e 'length == 4 and all(.name != "exit-test")'
ctl ports | jq -e 'all(.host_port != 8082)'
# Explicitly reconcile the failed startup's durable pending reservation.
ctl container delete exit-test
ctl cell list | jq -e 'all((.pending_deployments // []) | length == 0)'
ctl container stop web-a
ctl container delete web-a
ctl ports | jq -e 'all(.host_port != 8080)'
if nft list chain inet ironcell prerouting | grep -q 'dport 8080 '; then exit 1; fi
ip netns exec client curl -fsS --max-time 5 http://192.0.2.1:8081/ | grep -i nginx
for cell in stack-frontend iso-cache iso-db; do ctl cell delete "$cell"; done
ctl status | jq -e '.cells_total == 0 and .containers_total == 0 and .port_forwards_total == 0'

# Mandatory catalog runtime acceptance on this disposable runner. This is
# the exact NGINX store preset (isolated, 1 vCPU, 128 MiB, no added caps),
# with an explicitly chosen published host port. Use the same typed payload
# for a read-only plan and actual authenticated deployment; no pre-pull or
# registry fallback that could hide a failed preset.
store_request='{"name":"store-nginx","image":"docker.io/nginx/nginx-unprivileged:stable-alpine","placement":"isolated","vcpus":1,"memory_mib":128,"ports":[{"host_port":18080,"container_port":8080,"protocol":"tcp"}],"cap_add":[]}'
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
store_api /v1/containers/plan "$store_plan" 30 |
  jq -e '.mode == "live_registered_preview" and .live_guest_checked == false
    and .maintenance_enabled == false and .persistence_healthy == true
    and (.entries | length == 1) and .entries[0].name == "store-nginx"
    and .entries[0].action == "create" and .entries[0].creates_cell == true
    and .entries[0].proposed_cell == "iso-store-nginx"'
test "$(sha256sum /var/lib/ironcell/state.json)" = "$store_state_before"
ctl status | jq -e '.cells_total == 0 and .containers_total == 0 and .port_forwards_total == 0'
benchmark_finish store_empty_plan_verified "$store_plan_started"

store_fresh_started=$(benchmark_now)
store_api /v1/containers "$store_request" 300 |
  jq -e '.name == "store-nginx" and .image == "docker.io/nginx/nginx-unprivileged:stable-alpine"
    and .cell_name == "iso-store-nginx" and .state == "running" and .last_error == null
    and .vcpus == 1 and .memory_mib == 128 and .placement.cell_kind == "isolated"
    and .ports == [{"host_port":18080,"container_port":8080,"protocol":"tcp"}]'
benchmark_finish store_fresh_apply "$store_fresh_started"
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
echo "NGINX unprivileged store plan, real microVM HTTP publication and cleanup verified"
if [[ -n "$benchmark_log" ]]; then
  python3 -B scripts/kvm-benchmark.py write --acceptance-passed \
    --source-commit "$IRONCELL_KVM_BENCHMARK_SOURCE_COMMIT" \
    --run-id "$IRONCELL_KVM_BENCHMARK_RUN_ID" \
    --run-attempt "$IRONCELL_KVM_BENCHMARK_RUN_ATTEMPT" \
    --guest-dir dist/guest --containerfile Containerfile \
    --timings "$benchmark_log" --report "$IRONCELL_KVM_BENCHMARK_PATH"
fi
