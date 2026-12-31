#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-only
# Manual GitHub-hosted CI only. No user-controlled URLs, no KVM.
set -Eeuo pipefail
umask 077
source "$(dirname "$0")/ch-v55-oracle-stage.sh"
trap 'fail' ERR
stage=hosted_context
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted && "${GITHUB_EVENT_NAME:-}" == workflow_dispatch ]] || fail
[[ "${GITHUB_JOB:-}" == ch-v55-config-oracle &&
   "${GITHUB_WORKFLOW_REF:-}" == */.github/workflows/kvm.yml@* &&
   "${IRONCELL_CH_V55_CONFIG_ORACLE:-}" == parser-v1 &&
   -v OTHER_CANDIDATE && -z "$OTHER_CANDIDATE" ]] || fail
stage=hosted_identity
[[ "$(id -u)" != 0 && -n "${RUNNER_TEMP:-}" && -d "$RUNNER_TEMP" ]] || fail
stage=scratch
root="$(mktemp -d "$RUNNER_TEMP/ch-v55-oracle.XXXXXXXX")"
trap 'rm -rf -- "$root"' EXIT
# Keep subprocess diagnostics private; only fixed stage names leave scratch.
exec 2>"$root/private-error.log"
stage=sources
repo="$(cd "$(dirname "$0")/.." && pwd -P)"
# Trust the hosted runner's already installed Ubuntu archive key; do not
# install keys or change its trust store. Dedicated signed source list only.
cat > "$root/sources.list" <<'LIST'
deb [signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg] https://archive.ubuntu.com/ubuntu noble main universe
deb [signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg] https://archive.ubuntu.com/ubuntu noble-updates main universe
deb [signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg] https://security.ubuntu.com/ubuntu noble-security main universe
LIST
apt_options=(-o "Dir::Etc::sourcelist=$root/sources.list" -o Dir::Etc::sourceparts=- -o Acquire::AllowInsecureRepositories=false -o Acquire::AllowDowngradeToInsecureRepositories=false -o APT::Get::AllowUnauthenticated=false -o Acquire::Check-Valid-Until=true)
# Exact musl component pins, with existing signed Ubuntu host GCC/binutils.
# The build sandbox (not the host) sees only read-only /usr and minimal dev.
stage=apt_update
timeout 180 sudo /usr/bin/prlimit --fsize=536870912:536870912 -- apt-get "${apt_options[@]}" update > "$root/apt.log" 2>&1 || fail
stage=apt_install
timeout 180 sudo /usr/bin/prlimit --fsize=536870912:536870912 -- apt-get "${apt_options[@]}" install -y --no-install-recommends \
  musl=1.2.4-2 musl-dev=1.2.4-2 musl-tools=1.2.4-2 bubblewrap > "$root/apt.log" 2>&1 || fail
stage=musl_version
for p in musl musl-dev musl-tools; do
  [[ "$(dpkg-query -W -f='${Version}' "$p")" == 1.2.4-2 ]] || fail
done
# Record the exact signed package metadata and installed versions; no
# unsigned direct package fetch, no third-party source or toolchain.
stage=tool_owner
packages_to_check=(musl musl-dev musl-tools bubblewrap gcc-x86-64-linux-gnu)
for tool in /usr/bin/musl-gcc /usr/bin/gcc /usr/bin/ld /usr/bin/as /usr/bin/ar; do
  binary="$(readlink -f "$tool")" || fail
  owner="$(dpkg-query -S "$binary" | awk -F ': ' 'NF==2{print $1}')" || fail
  [[ "$owner" =~ ^[a-z0-9+.-]+(:amd64)?$ ]] || fail
  packages_to_check+=("${owner%:amd64}")
done
mapfile -t unique_packages < <(printf '%s\n' "${packages_to_check[@]}" | sort -u)
for p in "${unique_packages[@]}"; do
  case "$p" in
    bubblewrap) package_group=sandbox ;;
    musl|musl-dev|musl-tools) package_group=musl ;;
    *) package_group=compiler ;;
  esac
  stage=package_metadata
  version="$(dpkg-query -W -f='${Version}' "$p")" || fail
  hash="$(apt-cache "${apt_options[@]}" show "$p=$version" | awk '/^SHA256: /{print $2}' | sort -u)" || fail
  [[ "$hash" =~ ^[0-9a-f]{64}$ ]] || fail
  size="$(apt-cache "${apt_options[@]}" show "$p=$version" | awk '/^Size: /{print $2}' | sort -u)" || fail
  [[ "$size" =~ ^[1-9][0-9]{0,8}$ ]] && ((size <= 536870912)) || fail
  stage=package_download
  mkdir -m700 "$root/deb-$p"
  (
    cd "$root/deb-$p" || exit 2
    timeout 120 /usr/bin/prlimit --fsize="$size:$size" -- apt-get "${apt_options[@]}" download "$p=$version" > "$root/apt-download.log" 2>&1 || exit 2
    shopt -s nullglob
    packages=(*.deb)
    [[ "${#packages[@]}" == 1 && -f "${packages[0]}" && ! -L "${packages[0]}" ]] || exit 2
    [[ "$(stat -c %s "${packages[0]}")" == "$size" ]] || exit 2
    [[ "$(sha256sum "${packages[0]}" | cut -d' ' -f1)" == "$hash" ]]
  ) || fail
  printf 'verified-package %s %s %s\n' "$p" "$version" "$hash"
done
package_group=none
stage=linker_presence
test -x /usr/bin/musl-gcc || fail
stage=provision
python3 -B "$repo/scripts/ch-v55-oracle-provision.py" --work "$root/inputs" || fail
stage=sandbox_prepare
mkdir -m700 "$root/work" "$root/work/scripts" "$root/work/scripts/fixtures"
cp "$repo/scripts/ch-v55-config-oracle.py" "$repo/scripts/ch-v55-oracle-compile.sh" "$root/work/scripts/"
cp "$repo/scripts/fixtures/ch-v55-config-oracle.rs" "$root/work/scripts/fixtures/"
parent_netns="$(readlink /proc/self/ns/net)"
# No root fallback. If user/net namespace isolation is unavailable on the
# hosted runner, give a truthful failed gate. No global firewall/sysctl edits.
# Minimal private filesystem, no host /run/home/agent sockets or /dev/kvm.
stage=isolation_compile
bwrap --unshare-all --die-with-parent --new-session --cap-drop ALL --clearenv \
  --ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/sbin /sbin \
  --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
  --dir /etc --ro-bind /etc/ld.so.cache /etc/ld.so.cache \
  --proc /proc --dev /dev --tmpfs /tmp --tmpfs /run --dir /home \
  --ro-bind "$root/inputs" /inputs --bind "$root/work" /work --chdir /work \
  --setenv PATH /usr/bin:/usr/sbin:/bin --setenv HOME /work --setenv TMPDIR /tmp \
  --setenv LC_ALL C --setenv IRONCELL_PARENT_NETNS "$parent_netns" \
  /bin/bash /work/scripts/ch-v55-oracle-compile.sh </dev/null || fail
