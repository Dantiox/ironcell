#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Builds the guest microVM kernel (`vmlinux`) and `rootfs.ext4` (with podman + ironcell-guestd)
# for Cloud Hypervisor. Strictly QEMU-free.
set -euo pipefail

OUT_DIR="${1:-dist/guest}"
GUESTD_BIN="${2:-dist/bin/ironcell-guestd}"
ROOTFS_SIZE_MB="${ROOTFS_SIZE_MB:-768}"

KERNEL_TAG="ch-release-v7.2.8-20261223"
KERNEL_NAME="bzImage-x86_64"
KERNEL_SHA256="e9ddc7a90e57e9b193b8b00c9ab2d4df979f161277db9a912104f2e4c6330cdf"

if [[ ! -f "$GUESTD_BIN" ]]; then
  echo "ERROR: guest agent binary not found at $GUESTD_BIN" >&2
  exit 1
fi

mkdir -p "$OUT_DIR"
TMPDIR="$(mktemp -d)"
cleanup() {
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

echo "==> Building guest rootfs container with podman + ironcell-guestd"
cat > "${TMPDIR}/Containerfile.guest" <<'EOF'
FROM quay.io/fedora/fedora-minimal:45
RUN microdnf install -y --setopt=install_weak_deps=0 \
      podman crun conmon passt fuse-overlayfs \
      iproute ca-certificates shadow-utils procps-ng \
      util-linux coreutils findutils bash \
    && microdnf clean all \
    && mkdir -p /run/ironcell-guest /var/lib/containers /etc/containers \
    && if rpm -qa | grep -iq '^qemu'; then echo "QEMU forbidden in guest!"; exit 1; fi
EOF

GUEST_IMG="localhost/ironcell-guest-builder:beta"
podman build -t "$GUEST_IMG" -f "${TMPDIR}/Containerfile.guest" "$TMPDIR"

mkdir -p "$TMPDIR/rootfs" "$TMPDIR/mnt"
CONTAINER_ID="$(podman create "$GUEST_IMG")"
podman export "$CONTAINER_ID" | tar -x -C "$TMPDIR/rootfs"
podman rm "$CONTAINER_ID" >/dev/null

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
chmod 0755 "$TMPDIR/rootfs/sbin/init"

echo "==> Creating ext4 image (${ROOTFS_SIZE_MB} MiB)"
truncate -s "${ROOTFS_SIZE_MB}M" "${OUT_DIR}/rootfs.ext4"
mkfs.ext4 -F -L ironcell-guest -d "$TMPDIR/rootfs" "${OUT_DIR}/rootfs.ext4"

echo "==> Guest artifacts ready:"
ls -lh "${OUT_DIR}/vmlinux" "${OUT_DIR}/rootfs.ext4"
