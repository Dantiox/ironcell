#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Held exact CPU128-only full Secureblue candidate; never run on an installed IronCell or user workstation.
set -euo pipefail
test "$#" = 0
test "${GITHUB_ACTIONS:-}" = true
test "${RUNNER_ENVIRONMENT:-}" = github-hosted
test "${GITHUB_EVENT_NAME:-}" = workflow_dispatch
test "$(id -u)" = 0
test "$(uname -m)" = x86_64
[[ "${IRONCELL_BUILD_COMMIT:-}" =~ ^[0-9a-f]{40}$ ]]
cd "$(dirname -- "$0")/.."
test "$(git rev-parse HEAD)" = "$IRONCELL_BUILD_COMMIT"
test -f scripts/guest-kernel/ironcell.fragment
test -f scripts/guest-kernel/verify-config.py
test -f scripts/guest-kernel/secureblue-full.fragment
test -f scripts/guest-kernel/verify-secureblue-config.py
test -f scripts/guest-kernel/secureblue-cpu128.fragment
test -f scripts/guest-kernel/verify-secureblue-cpu128-config.py
test -f scripts/guest-kernel/verify-secureblue-cpu128-diff.py
# Do not leave a stale apparently successful output after failure or reuse.
out="$PWD/dist/guest-kernel-secureblue-cpu128"
test ! -e "$out"; test ! -L "$out"
mkdir -p "$PWD/dist"
work=$(mktemp -d "$PWD/dist/.kernel-work.XXXXXXXX")
tag="localhost/ironcell-secureblue-cpu128-kernel-builder:${work##*.}"
cleanup() {
  local result=$?
  podman image rm "$tag" >/dev/null 2>&1 || true
  rm -rf -- "$work"
  if [[ "$result" != 0 ]]; then echo "Held CPU128-only Secureblue kernel build did not complete" >&2; fi
}
trap cleanup EXIT
pin() { python3 -c 'import json,sys; print(json.load(open("scripts/guest-kernel/source-pins.json"))[sys.argv[1]])' "$1"; }
base="docker.io/library/fedora@$(pin builder_amd64_digest)"
curl --proto '=https' --connect-timeout 20 --max-time 300 --max-filesize 180000000 -fsSLo "$work/kernel.src.rpm" \
  https://kojipkgs.fedoraproject.org/packages/kernel/7.3.11/300.fc45/data/signed/f577861e/src/kernel-7.3.11-300.fc45.src.rpm
curl --proto '=https' --connect-timeout 20 --max-time 60 --max-filesize 16384 -fsSLo "$work/fedora45.asc" \
  https://src.fedoraproject.org/rpms/fedora-repos/raw/f45/f/RPM-GPG-KEY-fedora-45-primary
test "$(stat -c '%s' "$work/kernel.src.rpm")" = "$(pin source_srpm_size_bytes)"
printf '%s  %s\n' "$(pin source_srpm_sha256)" "$work/kernel.src.rpm" | sha256sum -c -
printf '%s  %s\n' "$(pin fedora_key_sha256)" "$work/fedora45.asc" | sha256sum -c -
# Exact five-patch full flavor: fetch immutable reference files and verify
# every digest. The separate inner builder applies all in fixed spec order.
mkdir "$work/secureblue"
python3 -c 'import json; print(chr(10).join(f"{k} {v}" for k,v in sorted(json.load(open("scripts/guest-kernel/secureblue-reference-patches.json")).items())))' > "$work/secureblue-reference.txt"
while read -r name digest; do
  curl --proto '=https' --connect-timeout 20 --max-time 60 --max-filesize 1048576 -fsSLo "$work/secureblue/$name" \
    "https://raw.githubusercontent.com/secureblue/kernel/$(pin secureblue_reference_commit)/kernel-patches/$name"
  printf '%s  %s\n' "$digest" "$work/secureblue/$name" | sha256sum -c -
done < "$work/secureblue-reference.txt"
# Fixed builder platform/immutable OCI child pin. Tool versions are live
# Fedora signed RPMs, recorded; no claim of byte-for-byte reproducibility.
timeout 300 podman pull --arch amd64 --os linux "$base" >/dev/null
mkdir "$work/container"
cat > "$work/container/Containerfile" <<CONTAINER
FROM $base
RUN dnf -y --setopt=gpgcheck=1 --setopt=install_weak_deps=False install \
    rpm rpm-build rpm-sign gnupg2 cpio tar xz gzip git make gcc gcc-plugin-devel \
    bc bison flex openssl-devel elfutils-libelf-devel perl python3 diffutils \
    findutils binutils dwarves util-linux coreutils clang llvm lld \
    && dnf clean all
CONTAINER
timeout 900 podman build --pull=never --arch amd64 --os linux -t "$tag" "$work/container"
# Only fixture-owned work and read-only policy mounted, no network,
# no privileged/capability access and no installed host paths.
timeout 7800 podman run --rm --pull=never --network none --cap-drop=ALL \
  --security-opt=no-new-privileges --env "IRONCELL_BUILD_COMMIT=$IRONCELL_BUILD_COMMIT" \
  -v "$work:/work" -v "$PWD/scripts/guest-kernel:/policy:ro" \
  "$tag" bash /policy/build-secureblue-cpu128-inside.sh
test -d "$work/output"
# Publish only the already verified output within this isolated workspace.
mv -- "$work/output" "$out"
if ! python3 -B scripts/verify-secureblue-cpu128-kernel.py verify --source-commit "$IRONCELL_BUILD_COMMIT"; then
  rm -rf -- "$out"
  exit 1
fi
printf 'Held CPU128-only Secureblue guest kernel build verified\n'
