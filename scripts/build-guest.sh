#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Builds the guest microVM kernel (`vmlinux`) and `rootfs.ext4` (with podman + ironcell-guestd)
# for Cloud Hypervisor. Strictly QEMU-free.
set -euo pipefail

OUT_DIR="${1:-dist/guest}"
GUESTD_BIN="${2:-dist/bin/ironcell-guestd}"
ROOTFS_SIZE_MB="${ROOTFS_SIZE_MB:-768}"
PRODUCTION_VARIANT="${3:-standard}"
case "$PRODUCTION_VARIANT" in standard|workload_root_remap_v1|disjoint_numeric_v1|disjoint_numeric_echo_release_v1|disjoint_numeric_echo_sealed_v1) ;; *) echo "ERROR: unsupported guest variant" >&2; exit 1;; esac
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
GUEST_BASE_REPO="quay.io/fedora/fedora-minimal"
GUEST_BASE_TAG="45"
SOURCE_REVISION="${IRONCELL_BUILD_COMMIT:-unknown}"
if [[ "$SOURCE_REVISION" != unknown && ! "$SOURCE_REVISION" =~ ^[0-9a-f]{40}$ ]]; then
  echo "ERROR: invalid source revision" >&2
  exit 1
fi

KERNEL_TAG="ch-release-v7.2.8-20261223"
KERNEL_NAME="bzImage-x86_64"
KERNEL_SHA256="e9ddc7a90e57e9b193b8b00c9ab2d4df979f161277db9a912104f2e4c6330cdf"

if [[ ! -f "$GUESTD_BIN" ]]; then
  echo "ERROR: guest agent binary not found at $GUESTD_BIN" >&2
  exit 1
fi

# Memos object binding is debug-only and may only be injected separately
# into an owned private clone, never passed to any guest bundle builder.
if grep -aqF 'memos_object_binding_fixture_v1' "$GUESTD_BIN" || grep -aqF '/guest/v1/kvm/memos-object-binding' "$GUESTD_BIN" || grep -aqF 'Memos object binding fixture unavailable: hosted guard not connected' "$GUESTD_BIN"; then
  echo "ERROR: Memos object binding fixture binary forbidden in guest bundle" >&2; exit 1
fi

# Prefetch is injected only into a private disposable preparation clone,
# never into a regular guest bundle. Refuse even a caller-selected seed agent.
if grep -aqF '/guest/v1/kvm/app-prefetch' "$GUESTD_BIN" || grep -aqF 'paired_app_prefetch_v1' "$GUESTD_BIN" || grep -aqF 'paired_app_prefetch_halt_v1' "$GUESTD_BIN"; then
  echo "ERROR: seed-only prefetch binary forbidden in guest bundle" >&2; exit 1
fi

# The production remap bundle is a distinct release-only artifact. Never
# widen the ordinary guest or reuse either debug observer binary.
if [[ "$PRODUCTION_VARIANT" = disjoint_numeric_echo_sealed_v1 ]]; then
  test "$OUT_DIR" = dist/guest-remap-numeric-echo-sealed-v1
  test "$SOURCE_REVISION" != unknown
  test "$SOURCE_REVISION" != 0000000000000000000000000000000000000000
  [[ "$ROOTFS_SIZE_MB" =~ ^[1-9][0-9]{0,3}$ ]]
  test "$ROOTFS_SIZE_MB" -le 8192
  test -z "${IRONCELL_KVM_REMAP_BUILD:-}${IRONCELL_KVM_WHOAMI_READONLY_BUILD:-}${IRONCELL_KVM_CYBERCHEF_READONLY_BUILD:-}"
  test -f "$GUESTD_BIN" && test ! -L "$GUESTD_BIN"
  test "$(stat -c %s -- "$GUESTD_BIN")" -le 134217728
  test ! -L dist
  test ! -L "$OUT_DIR"
  test ! -e "$OUT_DIR"
  for marker in disjoint_numeric_echo_sealed_v1 numeric_echo_sealed_profile http_echo_numeric_sealed_v1 /guest/v1/health /guest/v1/numeric-echo/acquire '/guest/v1/numeric-echo/{name}/cache-proof' '/guest/v1/numeric-echo/{name}/run' /guest/v1/quiesce; do
    grep -aqF "$marker" "$GUESTD_BIN"
  done
  if grep -aqE 'disjoint_numeric_echo_release_v1|numeric_echo_profile|/guest/v1/numeric-echo/admit|workload_root_remap_v1|disjoint_numeric_v1|/guest/v1/containers|/guest/v1/kvm/|/guest/v1/debug/|io\.ironcell\.kvm\.|numeric_echo_proof_fixture_v1|/var/lib/ironcell-fixture|http-echo-dir|/usr/bin/skopeo|offline_content_verified|numeric-echo-proof\.attempted|containers-storage:\[vfs@' "$GUESTD_BIN"; then
    echo "ERROR: incompatible variant or offline fixture marker in sealed numeric Echo guest" >&2; exit 1
  else
    test "$?" = 1
  fi
elif grep -aqE 'disjoint_numeric_echo_sealed_v1|numeric_echo_sealed_profile|http_echo_numeric_sealed_v1|/guest/v1/numeric-echo/acquire|/guest/v1/numeric-echo/\{name\}/(cache-proof|run)' "$GUESTD_BIN" || [[ "$(basename -- "$(realpath -m -- "$OUT_DIR")")" = guest-remap-numeric-echo-sealed-v1 ]]; then
  echo "ERROR: sealed numeric Echo bundle requires its exact variant" >&2; exit 1
elif [[ "$PRODUCTION_VARIANT" = disjoint_numeric_echo_release_v1 ]]; then
  test "$OUT_DIR" = dist/guest-remap-numeric-echo-v1
  test "$SOURCE_REVISION" != unknown
  test -z "${IRONCELL_KVM_REMAP_BUILD:-}${IRONCELL_KVM_WHOAMI_READONLY_BUILD:-}${IRONCELL_KVM_CYBERCHEF_READONLY_BUILD:-}"
  test ! -L dist
  test ! -L "$OUT_DIR"
  if [[ -e "$OUT_DIR" ]]; then
    test -d "$OUT_DIR"
    for artifact in vmlinux rootfs.ext4 GUEST-BUILD.txt GUEST-RPMS.txt SHA256SUMS.txt; do
      path="$OUT_DIR/$artifact"
      test ! -L "$path"
      if [[ -e "$path" ]]; then
        test -f "$path"
        test "$(stat -c %h -- "$path")" = 1
      fi
    done
  fi
  for marker in disjoint_numeric_echo_release_v1 numeric_echo_profile /guest/v1/numeric-echo/admit /guest/v1/quiesce; do
    grep -aqF "$marker" "$GUESTD_BIN"
  done
  if grep -aqE 'workload_root_remap_v1|disjoint_numeric_v1|/guest/v1/containers|/guest/v1/kvm/|/guest/v1/debug/|io\.ironcell\.kvm\.|numeric_echo_proof_fixture_v1|/var/lib/ironcell-fixture|http-echo-dir|/usr/bin/skopeo|offline_content_verified|numeric-echo-proof\.attempted|containers-storage:\[vfs@' "$GUESTD_BIN"; then
    echo "ERROR: incompatible variant or offline fixture marker in numeric Echo release guest" >&2; exit 1
  else
    test "$?" = 1
  fi
elif grep -aqE 'disjoint_numeric_echo_release_v1|numeric_echo_profile|/guest/v1/numeric-echo/admit|numeric_echo_proof_fixture_v1|/guest/v1/kvm/numeric-echo-proof' "$GUESTD_BIN" || [[ "$(basename -- "$(realpath -m -- "$OUT_DIR")")" = guest-remap-numeric-echo-v1 ]]; then
  echo "ERROR: numeric Echo release bundle requires its exact variant and forbids fixture binaries" >&2; exit 1
elif [[ "$PRODUCTION_VARIANT" = disjoint_numeric_v1 ]]; then
  test "$OUT_DIR" = dist/guest-remap-numeric-v1
  test "$SOURCE_REVISION" != unknown
  test -z "${IRONCELL_KVM_REMAP_BUILD:-}${IRONCELL_KVM_WHOAMI_READONLY_BUILD:-}${IRONCELL_KVM_CYBERCHEF_READONLY_BUILD:-}"
  # The prospective asset is not an alias for an ordinary/remap bundle.
  test ! -L dist
  test ! -L "$OUT_DIR"
  if [[ -e "$OUT_DIR" ]]; then
    test -d "$OUT_DIR"
    for artifact in vmlinux rootfs.ext4 GUEST-BUILD.txt GUEST-RPMS.txt SHA256SUMS.txt; do
      path="$OUT_DIR/$artifact"
      test ! -L "$path"
      if [[ -e "$path" ]]; then
        test -f "$path"
        test "$(stat -c %h -- "$path")" = 1
      fi
    done
  fi
  grep -aqF 'disjoint_numeric_v1' "$GUESTD_BIN"
  if grep -aqE 'workload_root_remap_v1|/guest/v1/kvm/|/guest/v1/debug/|io\.ironcell\.kvm\.' "$GUESTD_BIN"; then
    echo "ERROR: incompatible variant or observer marker in numeric remap guest" >&2; exit 1
  fi
elif grep -aqF 'disjoint_numeric_v1' "$GUESTD_BIN" || [[ "$(basename -- "$(realpath -m -- "$OUT_DIR")")" = guest-remap-numeric-v1 ]]; then
  echo "ERROR: numeric remap bundle requires its exact release variant" >&2; exit 1
elif [[ "$PRODUCTION_VARIANT" = workload_root_remap_v1 ]]; then
  test "$OUT_DIR" = dist/guest-remap-v1
  test "$SOURCE_REVISION" != unknown
  test -z "${IRONCELL_KVM_REMAP_BUILD:-}"
  grep -aq 'workload_root_remap_v1' "$GUESTD_BIN"
  if grep -aqE '/guest/v1/kvm/(remap|readonly)-observe' "$GUESTD_BIN"; then
    echo "ERROR: observer binary forbidden in production remap guest" >&2; exit 1
  fi
elif grep -aq 'workload_root_remap_v1' "$GUESTD_BIN"; then
  echo "ERROR: remap release binary requires the distinct production bundle" >&2; exit 1
fi

# CyberChef observer is only allowed in its distinct disposable fixture.
if [[ -n "${IRONCELL_KVM_CYBERCHEF_READONLY_BUILD:-}" ]]; then
  test "$IRONCELL_KVM_CYBERCHEF_READONLY_BUILD" = fixture-v1
  test "$PRODUCTION_VARIANT" = standard
  test -z "${IRONCELL_KVM_WHOAMI_READONLY_BUILD:-}"
  test -z "${IRONCELL_KVM_REMAP_BUILD:-}"
  test "${GITHUB_ACTIONS:-}" = true
  test "${RUNNER_ENVIRONMENT:-}" = github-hosted
  test "${GITHUB_EVENT_NAME:-}" = workflow_dispatch
  test "$OUT_DIR" = dist/guest-cyberchef-readonly-fixture
  grep -aq '/guest/v1/debug/cyberchef-readonly' "$GUESTD_BIN"
  grep -aq 'io.ironcell.kvm.cyberchef-readonly' "$GUESTD_BIN"
  if grep -aqE '/guest/v1/kvm/(remap|readonly)-observe|/guest/v1/debug/whoami-readonly|io.ironcell.kvm.whoami-readonly' "$GUESTD_BIN"; then exit 1; fi
elif grep -aqE '/guest/v1/debug/cyberchef-readonly|io.ironcell.kvm.cyberchef-readonly' "$GUESTD_BIN"; then
  echo "ERROR: CyberChef observer binary requires the isolated CI fixture build" >&2
  exit 1
fi

# Dedicated Whoami observer is never part of ordinary or remap production.
if [[ -n "${IRONCELL_KVM_WHOAMI_READONLY_BUILD:-}" ]]; then
  test "$IRONCELL_KVM_WHOAMI_READONLY_BUILD" = fixture-v1
  test "$PRODUCTION_VARIANT" = standard
  test -z "${IRONCELL_KVM_REMAP_BUILD:-}"
  test "${GITHUB_ACTIONS:-}" = true
  test "${RUNNER_ENVIRONMENT:-}" = github-hosted
  test "${GITHUB_EVENT_NAME:-}" = workflow_dispatch
  test "$OUT_DIR" = dist/guest-whoami-readonly-fixture
  grep -aq '/guest/v1/debug/whoami-readonly' "$GUESTD_BIN"
  grep -aq 'io.ironcell.kvm.whoami-readonly' "$GUESTD_BIN"
  if grep -aqE '/guest/v1/kvm/(remap|readonly)-observe' "$GUESTD_BIN"; then exit 1; fi
elif grep -aqE '/guest/v1/debug/whoami-readonly|io.ironcell.kvm.whoami-readonly' "$GUESTD_BIN"; then
  echo "ERROR: Whoami observer binary requires the isolated CI fixture build" >&2
  exit 1
fi

# Reject invalid remap invocations before creating assets or pulling anything.
if [[ -n "${IRONCELL_KVM_REMAP_BUILD:-}" ]]; then
  test "$IRONCELL_KVM_REMAP_BUILD" = fixture-v1
  test "${GITHUB_ACTIONS:-}" = true
  test "${RUNNER_ENVIRONMENT:-}" = github-hosted
  test "${GITHUB_EVENT_NAME:-}" = workflow_dispatch
  test "$OUT_DIR" = dist/guest-remap-fixture
  grep -aq '/guest/v1/kvm/remap-observe' "$GUESTD_BIN"
else
  if grep -aq '/guest/v1/kvm/remap-observe' "$GUESTD_BIN"; then
    echo "ERROR: remap observer binary requires the isolated CI fixture build" >&2
    exit 1
  fi
fi

mkdir -p "$OUT_DIR"
# An interrupted rebuild must not retain an apparently valid old manifest.
rm -f -- "$OUT_DIR/SHA256SUMS.txt"
TMPDIR="$(mktemp -d)"
CONTAINER_ID=""
cleanup() {
  if [[ -n "$CONTAINER_ID" ]]; then
    podman rm "$CONTAINER_ID" >/dev/null 2>&1 || true
  fi
  if mountpoint -q "$TMPDIR/mnt" 2>/dev/null; then
    umount "$TMPDIR/mnt" || true
  fi
  rm -rf "$TMPDIR"
}
trap cleanup EXIT

echo "==> Fetching Cloud Hypervisor kernel ${KERNEL_TAG}/${KERNEL_NAME}"
curl -fsSL -o "${OUT_DIR}/vmlinux" \
  "https://github.com/cloud-hypervisor/linux/releases/download/${KERNEL_TAG}/${KERNEL_NAME}"
echo "${KERNEL_SHA256}  ${OUT_DIR}/vmlinux" | sha256sum -c -

echo "==> Resolve Fedora guest base for this build"
# Freeze the manifest observed for this build, not a guessed static digest.
# RPM repositories are still live; recording the resulting package set is build evidence.
podman pull --arch amd64 --os linux "$GUEST_BASE_REPO:$GUEST_BASE_TAG"
GUEST_BASE_DIGEST="$(podman image inspect --format '{{.Digest}}' "$GUEST_BASE_REPO:$GUEST_BASE_TAG")"
if [[ ! "$GUEST_BASE_DIGEST" =~ ^sha256:[0-9a-f]{64}$ ]]; then
  echo "ERROR: missing valid Fedora guest base digest" >&2
  exit 1
fi
GUEST_BASE="$GUEST_BASE_REPO@$GUEST_BASE_DIGEST"
echo "==> Building guest rootfs container using $GUEST_BASE"
cat > "${TMPDIR}/Containerfile.guest" <<'EOF'
ARG GUEST_BASE
FROM ${GUEST_BASE}
RUN microdnf install -y --setopt=install_weak_deps=0 \
      podman crun conmon passt fuse-overlayfs \
      iproute ca-certificates shadow-utils procps-ng \
      util-linux coreutils findutils bash \
    && microdnf clean all \
    && mkdir -p /run/ironcell-guest /var/lib/containers /etc/containers \
    && if rpm -qa | grep -iq '^qemu'; then echo "QEMU forbidden in guest!"; exit 1; fi
EOF

GUEST_IMG="localhost/ironcell-guest-builder:beta"
podman build --platform linux/amd64 --build-arg "GUEST_BASE=$GUEST_BASE" \
  -t "$GUEST_IMG" -f "${TMPDIR}/Containerfile.guest" "$TMPDIR"

# Record exactly which installed RPMs are included. Run the package query
# before exporting the image and fail if either query or QEMU gate fails.
podman run --rm --entrypoint rpm "$GUEST_IMG" -qa \
  --qf '%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}.%{ARCH}\n' \
  | LC_ALL=C sort > "$OUT_DIR/GUEST-RPMS.txt"
test -s "$OUT_DIR/GUEST-RPMS.txt"
if grep -iqE '^(qemu|libvirt-daemon-driver-qemu)' "$OUT_DIR/GUEST-RPMS.txt"; then
  echo "ERROR: forbidden QEMU RPM in guest package evidence" >&2
  exit 1
fi

mkdir -p "$TMPDIR/rootfs" "$TMPDIR/mnt"
CONTAINER_ID="$(podman create "$GUEST_IMG")"
podman export "$CONTAINER_ID" | tar -x -C "$TMPDIR/rootfs"
podman rm "$CONTAINER_ID" >/dev/null
CONTAINER_ID=""

install -m 0755 "$GUESTD_BIN" "$TMPDIR/rootfs/usr/local/bin/ironcell-guestd"

# Lightweight /sbin/init script: mounts virtual filesystems, parses ironcell.* kernel params,
# configures eth0, and execs ironcell-guestd.
cat > "$TMPDIR/rootfs/sbin/init" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail

export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

mount -t proc proc /proc || true
mount -t sysfs sysfs /sys || true
mount -t devtmpfs devtmpfs /dev || true
mkdir -p /dev/pts /dev/shm /run/ironcell-guest /tmp /var/tmp
mount -t devpts devpts /dev/pts || true
mount -t tmpfs tmpfs /dev/shm || true
mount -t tmpfs tmpfs /run || true
mkdir -p /run/ironcell-guest /sys/fs/cgroup /dev/net
export HOME=/root
mount -t cgroup2 none /sys/fs/cgroup
# Keep PID 1 outside the root cgroup before delegating resource controllers.
mkdir -p /sys/fs/cgroup/init
echo $$ > /sys/fs/cgroup/init/cgroup.procs
for controller in $(cat /sys/fs/cgroup/cgroup.controllers); do
  echo "+$controller" > /sys/fs/cgroup/cgroup.subtree_control
done

ip link set lo up || true

IP_CIDR=""
GW_IP=""
TOKEN_HASH=""
AGENT_PORT=9444
for arg in $(cat /proc/cmdline); do
  case "$arg" in
    ironcell.ip=*) IP_CIDR="${arg#ironcell.ip=}" ;;
    ironcell.port=*) AGENT_PORT="${arg#ironcell.port=}" ;;
    ironcell.gw=*) GW_IP="${arg#ironcell.gw=}" ;;
    ironcell.token_hash=*) TOKEN_HASH="${arg#ironcell.token_hash=}" ;;
  esac
done

if [[ -n "$TOKEN_HASH" ]]; then
  printf '%s\n' "$TOKEN_HASH" > /run/ironcell-guest/token.sha256
  chmod 0600 /run/ironcell-guest/token.sha256
fi

if [[ -n "$IP_CIDR" ]]; then
  ip addr add "$IP_CIDR" dev eth0 || true
  ip link set eth0 up || true
fi
if [[ -n "$GW_IP" ]]; then
  ip route add default via "$GW_IP" dev eth0 || true
fi

if ! grep -Eq "^nameserver[[:space:]]+[^ ]+" /etc/resolv.conf; then
  rm -f /etc/resolv.conf
  printf 'nameserver 1.1.1.1\nnameserver 8.8.8.8\n' > /etc/resolv.conf
fi

# Minimal container runtime defaults for microVM environment.
mkdir -p /etc/containers
cat > /etc/containers/containers.conf <<'CONF'
[engine]
cgroup_manager = "cgroupfs"
runtime = "crun"
events_logger = "file"
CONF

export STORAGE_DRIVER=vfs
exec unshare --user --map-users=0:0:65536 --map-groups=0:0:65536 --mount --propagation private /usr/local/bin/ironcell-guestd \
  --listen "0.0.0.0:$AGENT_PORT" \
  --token-hash-file /run/ironcell-guest/token.sha256
EOF
# The preflight above permits the wider mapping only for the separate fixture or explicitly selected release variant.
if [[ -n "${IRONCELL_KVM_REMAP_BUILD:-}" || "$PRODUCTION_VARIANT" = workload_root_remap_v1 || "$PRODUCTION_VARIANT" = disjoint_numeric_v1 || "$PRODUCTION_VARIANT" = disjoint_numeric_echo_release_v1 || "$PRODUCTION_VARIANT" = disjoint_numeric_echo_sealed_v1 ]]; then
  sed -i 's/--map-users=0:0:65536 --map-groups=0:0:65536/--map-users=0:0:131072 --map-groups=0:0:131072/' "$TMPDIR/rootfs/sbin/init"
  grep -q -- '--map-users=0:0:131072 --map-groups=0:0:131072' "$TMPDIR/rootfs/sbin/init"
fi
chmod 0755 "$TMPDIR/rootfs/sbin/init"

echo "==> Creating ext4 image (${ROOTFS_SIZE_MB} MiB)"
truncate -s "${ROOTFS_SIZE_MB}M" "${OUT_DIR}/rootfs.ext4"
mkfs.ext4 -F -L ironcell-guest -d "$TMPDIR/rootfs" "${OUT_DIR}/rootfs.ext4"

# Verify filesystem consistency and retain build evidence with the artifacts.
e2fsck -fn "${OUT_DIR}/rootfs.ext4"
GUESTD_SHA256="$(sha256sum "$TMPDIR/rootfs/usr/local/bin/ironcell-guestd" | cut -d' ' -f1)"
SCHEMA=1
if [[ "$PRODUCTION_VARIANT" = workload_root_remap_v1 ]]; then SCHEMA=2; fi
if [[ "$PRODUCTION_VARIANT" = disjoint_numeric_v1 ]]; then SCHEMA=3; fi
if [[ "$PRODUCTION_VARIANT" = disjoint_numeric_echo_release_v1 ]]; then SCHEMA=4; fi
if [[ "$PRODUCTION_VARIANT" = disjoint_numeric_echo_sealed_v1 ]]; then SCHEMA=5; fi
cat > "$OUT_DIR/GUEST-BUILD.txt" <<EOF
schema=$SCHEMA
source_commit=$SOURCE_REVISION
guest_base=$GUEST_BASE
guest_base_original_tag=$GUEST_BASE_REPO:$GUEST_BASE_TAG
guest_arch=amd64
kernel_release=$KERNEL_TAG
kernel_sha256=$KERNEL_SHA256
guestd_sha256=$GUESTD_SHA256
rootfs_size_mib=$ROOTFS_SIZE_MB
EOF
if [[ "$PRODUCTION_VARIANT" != standard ]]; then
  cat >> "$OUT_DIR/GUEST-BUILD.txt" <<EOF
guest_variant=$PRODUCTION_VARIANT
outer_uid_count=131072
outer_gid_count=131072
init_sha256=$(sha256sum "$TMPDIR/rootfs/sbin/init" | cut -d' ' -f1)
EOF
fi
if [[ "$PRODUCTION_VARIANT" = disjoint_numeric_v1 || "$PRODUCTION_VARIANT" = disjoint_numeric_echo_release_v1 || "$PRODUCTION_VARIANT" = disjoint_numeric_echo_sealed_v1 ]]; then
  python3 "$SCRIPT_DIR/verify-guest-assets.py" "$OUT_DIR" --write --production-variant "$PRODUCTION_VARIANT" --expected-source "$SOURCE_REVISION"
else
  python3 "$SCRIPT_DIR/verify-guest-assets.py" "$OUT_DIR" --write
  if [[ "$PRODUCTION_VARIANT" = workload_root_remap_v1 ]]; then
    python3 "$SCRIPT_DIR/verify-guest-assets.py" "$OUT_DIR" --production-variant workload_root_remap_v1 --expected-source "$SOURCE_REVISION"
  fi
fi

echo "==> Guest artifacts ready:"
ls -lh "${OUT_DIR}/vmlinux" "${OUT_DIR}/rootfs.ext4" \
  "${OUT_DIR}/SHA256SUMS.txt" "${OUT_DIR}/GUEST-BUILD.txt" "${OUT_DIR}/GUEST-RPMS.txt"
