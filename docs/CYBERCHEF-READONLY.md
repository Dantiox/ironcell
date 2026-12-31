# CyberChef read-only runtime profile (held candidate)

`cyberchef_readonly_v1` is a closed profile, not a generic read-only
flag or a change to the existing mutable CyberChef template. It admits
only the exact Linux/amd64 child image:

- `ghcr.io/gchq/cyberchef@sha256:5b13e8c8bd766da40d9905987a6dc84059975535aa1f313bc82fe668ce3b9947`
- OCI config digest
  `sha256:c21d0616c2f70dbfc4298ed914ad945528a7b3b6d9ad9b5116a80b09f520226a`
- Explicit UID:GID `101:101`, `non_root_numeric`; no root retry.
- Stock pinned entrypoint and command; caller-supplied argv is forbidden.
- Fresh isolated standard guest, 1 workload vCPU and 128 MiB memory.
- Optional single TCP publication to container port 8080. No automatic
  extra port, volume, environment, capability, host-network or device.
- Fixed read-only filesystem with constrained /tmp tmpfs (16 MiB,
  mode 1777, nosuid,nodev,noexec), not a user-configurable mount profile.
- Exact independently advertised guest health capability
  `cyberchef_readonly_profile:1` before the durable workload reservation
  and guest run. No fallback to NGINX/Whoami or mutable profile.

State schema 8 is written before the first profile admission and remains
sticky after cleanup. Older readers cannot safely read this format; the
existing updater compatibility fence remains applicable. Existing schemas
1–7 and remapped workloads retain their earlier semantics. Offline snapshot
configuration identity explicitly includes the typed CyberChef descriptor,
including its exact image and config digest; it cannot be substituted for
a different profile's snapshot.

Direct repeated deployment is not an implicit restart of an existing
typed workload. Cell stop/start preserves desired workload intent;
explicit container stop clears it. The separate held checked-start
operation can start a registered stopped workload in an already running
verified cell, but older unlabeled standard profile objects may be
refused. See [checked start](TYPED-START.md).

This independently tested code remains held until its dedicated real
KVM acceptance observes expected kernel/mount/UID/security constraints,
actual HTTP output and restart, exact cleanup and mixed-profile state.
Do not activate a curated store card based on local parser/mock tests.
