#!/usr/bin/env bash
# Run only on a fresh disposable amd64 runner.
set -euo pipefail
test "${GITHUB_ACTIONS:-}" = true || test -f /etc/runner-image
test ! -e /var/lib/ironcell
mkdir -p /etc/ironcell /var/log/ironcell /run/ironcell
sed -e "s|/usr/bin/cloud-hypervisor|$PWD/dist/bin/cloud-hypervisor|" \
    -e "s|/usr/bin/ch-remote|$PWD/dist/bin/ch-remote|" \
    -e "s|/usr/share/ironcell/guest|$PWD/dist/guest|g" \
    -e 's/0.0.0.0:9443/127.0.0.1:9443/' config/config.toml >/etc/ironcell/config.toml
# Exercise prerouting from an isolated peer, without publishing any service externally.
ip netns add client
ip link add ic-host type veth peer name ic-peer netns client
ip addr add 192.0.2.1/30 dev ic-host
ip link set ic-host up
ip netns exec client ip addr add 192.0.2.2/30 dev ic-peer
ip netns exec client ip link set ic-peer up
sed -i 's/external_interface = ""/external_interface = "ic-host"/' /etc/ironcell/config.toml
iptables -P FORWARD ACCEPT
target/debug/ironcelld >/tmp/ironcelld.log 2>&1 &
daemon=$!
trap 'kill "$daemon" 2>/dev/null || true' EXIT
ctl() { target/debug/ironcellctl --json "$@"; }
for i in {1..50}; do test -S /run/ironcell/api.sock && break; sleep .2; done
ctl status
ctl cell create --help
ctl stack config/stack.example.toml || failed=1
ctl cell list
ctl ports
for name in web-a web-b cache db; do ctl container logs "$name" || true; done
test "${failed:-0}" = 0
ctl container list | jq -e 'length == 4 and all(.state == "running")'
ctl cell list | jq -e 'length == 3 and all(.state == "running")'
ip netns exec client curl --retry 8 --retry-connrefused --max-time 10 -fsS http://192.0.2.1:8080/ | grep -i nginx
ip netns exec client pg_isready -h 192.0.2.1 -p 5432
ctl container stop web-a
ctl container delete web-a
ctl ports | jq -e 'all(.host_port != 8080)'
