# syntax=docker/dockerfile:1
# SPDX-License-Identifier: AGPL-3.0-only
# IronCell OS (beta) — hardened QEMU-free hypervisor built on secureblue IoT.

ARG BASE_IMAGE=ghcr.io/secureblue/iot-main-hardened:latest
FROM ${BASE_IMAGE}

ARG CH_VERSION=v55.0
ARG CH_SHA256=ce7133bf535ed5a4e2a63ea1f26025445a5b1241f73ddfb81ff2fbcb2e803a59
ARG CH_REMOTE_SHA256=2a77651c6a628a5a0edf9ec07b79a2996104577662489ec670ae65511f17ba69
ARG HVF_VERSION=0.5.0
ARG HVF_SHA256=4a0a1e977368f6b15d2198a216bdedf9a350bf5e5ae07e29e695373ec16ad958
ARG EDK2_TAG=ch-97eeb7b09
ARG EDK2_SHA256=dc2fc8f0e43b96712d9fccc52a3a590769606412b3e1bc911d217addd3bef624

# Install only minimal host networking and diagnostics tooling (strictly no QEMU).
RUN set -euo pipefail \
    && dnf install -y --setopt=install_weak_deps=False \
        python3 \
        nftables \
        iproute \
        tmux \
        curl \
        ca-certificates \
        e2fsprogs \
    && dnf clean all

# Inspect and strip any inherited QEMU packages/binaries from the upstream base image.
RUN set -euo pipefail \
    && echo "==> Checking upstream base image for QEMU artifacts..." \
    && rpm -qa | grep -iE 'qemu|libvirt' || true \
    && for b in qemu-system-x86_64 qemu-system-aarch64 qemu-kvm qemu-img; do \
         if p="$(command -v "$b" 2>/dev/null)"; then \
           echo "Found $b at $p (owner: $(rpm -qf "$p" 2>/dev/null || echo 'unowned'))"; \
         fi; \
       done \
    && QEMU_PKGS="$(rpm -qa | grep -iE '^(qemu-system|qemu-kvm|qemu-img|qemu-common|qemu-ui|qemu-audio|qemu-block|qemu-device|qemu-char|libvirt-daemon-driver-qemu)' || true)" \
    && if [ -n "$QEMU_PKGS" ]; then \
         echo "==> Removing QEMU packages: $QEMU_PKGS"; \
         dnf remove -y $QEMU_PKGS || rpm -e --nodeps $QEMU_PKGS; \
         dnf clean all; \
       fi \
    && for b in qemu-system-x86_64 qemu-system-aarch64 qemu-kvm qemu-img; do \
         if p="$(command -v "$b" 2>/dev/null)"; then \
           echo "==> Removing residual binary $p"; \
           rm -f "$p"; \
         fi; \
       done \
    && echo "==> Re-running strict QEMU-free gate..." \
    && if rpm -qa | grep -iqE '^(qemu-system|qemu-kvm|qemu-img|libvirt-daemon-driver-qemu)'; then \
         echo "ERROR: Forbidden QEMU package still present!" >&2; \
         rpm -qa | grep -iE '^(qemu-system|qemu-kvm|qemu-img|libvirt-daemon-driver-qemu)' >&2; \
         exit 1; \
       fi \
    && for b in qemu-system-x86_64 qemu-system-aarch64 qemu-kvm qemu-img; do \
         if command -v "$b" >/dev/null 2>&1; then \
           echo "ERROR: Forbidden binary $b still found!" >&2; \
           exit 1; \
         fi; \
       done

# Fetch and SHA256-verify Cloud Hypervisor static binaries and Rust VMM firmware.
RUN set -euo pipefail \
    && mkdir -p /usr/bin /usr/share/ironcell/firmware /usr/share/ironcell/guest /usr/share/doc/ironcell \
    && curl -fsSL -o /usr/bin/cloud-hypervisor \
         "https://github.com/cloud-hypervisor/cloud-hypervisor/releases/download/${CH_VERSION}/cloud-hypervisor-static" \
    && echo "${CH_SHA256}  /usr/bin/cloud-hypervisor" | sha256sum -c - \
    && chmod 0755 /usr/bin/cloud-hypervisor \
    && curl -fsSL -o /usr/bin/ch-remote \
         "https://github.com/cloud-hypervisor/cloud-hypervisor/releases/download/${CH_VERSION}/ch-remote-static" \
    && echo "${CH_REMOTE_SHA256}  /usr/bin/ch-remote" | sha256sum -c - \
    && chmod 0755 /usr/bin/ch-remote \
    && curl -fsSL -o /usr/share/ironcell/firmware/hypervisor-fw \
         "https://github.com/cloud-hypervisor/rust-hypervisor-firmware/releases/download/${HVF_VERSION}/hypervisor-fw" \
    && echo "${HVF_SHA256}  /usr/share/ironcell/firmware/hypervisor-fw" | sha256sum -c - \
    && curl -fsSL -o /usr/share/ironcell/firmware/CLOUDHV.fd \
         "https://github.com/cloud-hypervisor/edk2/releases/download/${EDK2_TAG}/CLOUDHV.fd" \
    && echo "${EDK2_SHA256}  /usr/share/ironcell/firmware/CLOUDHV.fd" | sha256sum -c -

# Install IronCell binaries compiled in CI (x86_64-unknown-linux-gnu).
COPY dist/bin/ironcelld /usr/bin/ironcelld
COPY dist/bin/ironcellctl /usr/bin/ironcellctl
COPY dist/bin/ironcell-tui /usr/bin/ironcell-tui
COPY dist/bin/ironcell-setup /usr/bin/ironcell-setup
RUN chmod 0755 /usr/bin/ironcelld /usr/bin/ironcellctl /usr/bin/ironcell-tui /usr/bin/ironcell-setup

# Install guest microVM kernel & rootfs (containing podman + ironcell-guestd).
COPY dist/guest/vmlinux /usr/share/ironcell/guest/vmlinux
COPY dist/guest/rootfs.ext4 /usr/share/ironcell/guest/rootfs.ext4
COPY dist/guest/SHA256SUMS.txt dist/guest/GUEST-BUILD.txt dist/guest/GUEST-RPMS.txt /usr/share/ironcell/guest/
COPY dist/guest-remap-v1/vmlinux dist/guest-remap-v1/rootfs.ext4 /usr/share/ironcell/guest-remap-v1/
COPY dist/guest-remap-v1/SHA256SUMS.txt dist/guest-remap-v1/GUEST-BUILD.txt dist/guest-remap-v1/GUEST-RPMS.txt /usr/share/ironcell/guest-remap-v1/
COPY scripts/verify-guest-assets.py /tmp/verify-guest-assets.py
RUN python3 /tmp/verify-guest-assets.py /usr/share/ironcell/guest --production-variant standard \
    && python3 /tmp/verify-guest-assets.py /usr/share/ironcell/guest-remap-v1 --production-variant workload_root_remap_v1 \
    && rm -f /tmp/verify-guest-assets.py

# Add one signed repository without replacing secureblue's default policy.
COPY rootfs/usr/share/pki/containers/ironcell-home.pub /usr/share/pki/containers/
COPY rootfs/usr/share/containers/registries.d/ironcell.yaml /usr/share/containers/registries.d/
COPY scripts/update-policy.py /tmp/ironcell-policy.py
RUN python3 /tmp/ironcell-policy.py /usr/share/containers/policy.json > /tmp/ironcell-policy.json \
    && install -m 0644 /tmp/ironcell-policy.json /usr/share/containers/policy.json \
    && unlink /tmp/ironcell-policy.py && unlink /tmp/ironcell-policy.json

# Install default configs, examples, docs, and MOTD.
COPY config/config.toml /etc/ironcell/config.toml
COPY config/ironcell.example.toml /usr/share/doc/ironcell/ironcell.example.toml
COPY config/stack.example.toml /usr/share/doc/ironcell/stack.example.toml
COPY docs/ /usr/share/doc/ironcell/
COPY rootfs/etc/motd /etc/motd
COPY --chmod=0644 rootfs/etc/profile.d/90-ironcell-login-prompt.sh /etc/profile.d/90-ironcell-login-prompt.sh
COPY rootfs/etc/sysctl.d/90-ironcell-kvm.conf /etc/sysctl.d/90-ironcell-kvm.conf
COPY rootfs/etc/modules-load.d/ironcell-kvm.conf /etc/modules-load.d/ironcell-kvm.conf

# Install systemd units, helper scripts, and tmpfiles rules.
COPY scripts/ironcell-network-up.sh /usr/libexec/ironcell-network-up
RUN chmod 0755 /usr/libexec/ironcell-network-up
COPY systemd/ironcelld.service /usr/lib/systemd/system/ironcelld.service
COPY systemd/ironcell-network.service /usr/lib/systemd/system/ironcell-network.service
# Root-only socket activation isolates actual bootc operations from the
# existing restricted ironcelld service; never relax its sandbox.
COPY --chmod=0644 scripts/ironcell-host-update.py /usr/libexec/ironcell-host-update.py
COPY --chmod=0644 systemd/ironcell-host-updater.socket /usr/lib/systemd/system/
COPY --chmod=0644 systemd/ironcell-host-updater@.service /usr/lib/systemd/system/
COPY rootfs/usr/lib/tmpfiles.d/ironcell.conf /usr/lib/tmpfiles.d/ironcell.conf

# Enable IronCell services and open API port 9443/tcp in firewalld if configured.
# Mask only known competing automatic OS update units in NEW images;
# managed staging requires an explicit later reboot by the operator.
RUN set -euo pipefail \
    && chmod 0600 /etc/ironcell/config.toml \
    && systemctl enable ironcell-network.service ironcelld.service ironcell-host-updater.socket \
    && systemctl mask bootc-fetch-apply-updates.timer bootc-fetch-apply-updates.service bootc-upgrade.timer bootc-upgrade.service rpm-ostreed-automatic.timer rpm-ostreed-automatic.service upgrade-on-boot.service \
    && if [ -d /usr/lib/firewalld/zones ]; then \
         mkdir -p /etc/firewalld/services; \
       fi \
    && mkdir -p /etc/ironcell/auth /etc/ironcell/tls /var/lib/ironcell/vms /var/log/ironcell /run/ironcell/vms \
    && chmod 0700 /etc/ironcell/auth /etc/ironcell/tls \
    && grep -vE '^(NAME|ID|ID_LIKE|PRETTY_NAME|HOME_URL|VARIANT|VARIANT_ID)=' /usr/lib/os-release > /tmp/os-release.new \
    && printf 'NAME="IronCell OS"\nID=fedora\nID_LIKE="secureblue fedora"\nVARIANT="IronCell OS"\nVARIANT_ID=ironcell\nPRETTY_NAME="IronCell OS 0.1.0-beta.1 (secureblue IoT + Cloud Hypervisor)"\nHOME_URL="https://github.com/Dantiox/ironcell"\n' >> /tmp/os-release.new \
    && mv /tmp/os-release.new /usr/lib/os-release \
    && cat /etc/os-release

LABEL org.opencontainers.image.title="IronCell OS" \
      org.opencontainers.image.description="Hardened QEMU-free hypervisor OS on secureblue IoT with Cloud Hypervisor" \
      org.opencontainers.image.source="https://github.com/Dantiox/ironcell" \
      org.opencontainers.image.licenses="AGPL-3.0-only" \
      containers.bootc="1"
