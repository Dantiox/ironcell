#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-only
# Run only INSIDE a disposable, unprivileged, network-denied build sandbox.
set -euo pipefail
umask 077
fail() { printf '%s\n' 'NOT VERIFIED: compile isolation, input or parser failure'; exit 2; }
[[ "$(id -u)" != 0 && -n "${IRONCELL_PARENT_NETNS:-}" ]] || fail
current_netns="$(readlink /proc/self/ns/net)" || fail
[[ "$current_netns" =~ ^net:\[[0-9]+\]$ && "$IRONCELL_PARENT_NETNS" =~ ^net:\[[0-9]+\]$ && "$current_netns" != "$IRONCELL_PARENT_NETNS" ]] || fail
[[ ! -e /dev/kvm && ! -S /run/docker.sock && ! -S /var/run/docker.sock ]] || fail
for key in CapInh CapPrm CapEff CapBnd CapAmb; do
  grep -Eq "^$key:[[:space:]]+0+$" /proc/self/status || fail
done
grep -Eq '^NoNewPrivs:[[:space:]]+1$' /proc/self/status || fail
python3 -B - <<'PY' || exit 2
import json,os,subprocess
for fd in os.listdir("/proc/self/fd"):
    try:
        assert not os.readlink("/proc/self/fd/"+fd).startswith("socket:")
    except FileNotFoundError:
        pass
links=json.loads(subprocess.check_output(["ip","-j","link","show"]))
assert [link["ifname"] for link in links]==["lo"]
assert json.loads(subprocess.check_output(["ip","-j","route","show"]))==[]
assert json.loads(subprocess.check_output(["ip","-j","-6","route","show"]))==[]
PY
# Input is read-only pinned verified archive/source. Installer runs in the
# sandbox, after isolation verification, with a private local prefix.
mkdir -m 700 /work/install /work/toolchain
for component in rust-1.89.0-x86_64-unknown-linux-gnu rust-std-1.89.0-x86_64-unknown-linux-musl; do
  cp -a "/inputs/$component.tar.xz.extracted/$component" /work/install/ || fail
  (
    cd "/work/install/$component" || exit 2
    ./install.sh --prefix=/work/toolchain --disable-ldconfig > /work/install.log 2>&1
  ) || fail
done
python3 -B /work/scripts/ch-v55-config-oracle.py \
  --source-repo /inputs/ch.git \
  --vendor-dir /inputs/archive/cloud-hypervisor-v55.0/vendor \
  --vendor-config /inputs/archive/cloud-hypervisor-v55.0/.cargo/config.toml \
  --cargo /work/toolchain/bin/cargo \
  --rustc /work/toolchain/bin/rustc \
  --rustdoc /work/toolchain/bin/rustdoc \
  --linker /usr/bin/musl-gcc || fail
printf '%s\n' IRONCELL_CH_V55_OFFLINE_COMPILE_VERIFIED_V1
