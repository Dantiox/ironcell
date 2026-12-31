# Held CyberChef read-only runtime profile (v1)

This is a candidate-specific acceptance gate, not a shipping Store default.
The existing mutable CyberChef template and previous accepted profiles
remain unchanged. The exact public GHCR Linux/amd64 candidate is:

* manifest `ghcr.io/gchq/cyberchef@sha256:5b13e8c8bd766da40d9905987a6dc84059975535aa1f313bc82fe668ce3b9947`
* config SHA-256 `c21d0616c2f70dbfc4298ed914ad945528a7b3b6d9ad9b5116a80b09f520226a`
* observed registry index SHA-256 `a9a35401a497fa2319d920e06b9e9bfeecb19b99fc9331ce21a5eefc61256c87`.

Anonymous metadata retrieval verified the index, child and config hashes
and sizes without pulling image layers. The image config reports UID 101,
no declared VOLUME, TCP 8080, stock NGINX entrypoint and command, and
NGINX 1.30.7. Its source revision label points to
[CyberChef 2380912](https://github.com/gchq/CyberChef/tree/2380912b8dc8bff57db7bee5826f03ce1ea9cbba).
The [Dockerfile](https://github.com/gchq/CyberChef/blob/2380912b8dc8bff57db7bee5826f03ce1ea9cbba/Dockerfile)
inherits pinned unprivileged NGINX and copies the production static app.
The [HTML template](https://github.com/gchq/CyberChef/blob/2380912b8dc8bff57db7bee5826f03ce1ea9cbba/src/web/html/index.html)
declares the CyberChef title and
[webpack configuration](https://github.com/gchq/CyberChef/blob/2380912b8dc8bff57db7bee5826f03ce1ea9cbba/webpack.config.js)
uses a relative public path. These metadata and source observations do not
authenticate the publisher or prove app compatibility.

The held exact typed profile forces UID/GID 101:101, explicit
`non_root_numeric` identity, no arbitrary command overrides (stock
entrypoint/cmd), one new dedicated isolated cell (1 vCPU /128 MiB),
no additional capabilities, environment, volumes or host mounts.
Its fixed readonly rootfs/private temporary-write contract is:

```
--read-only --read-only-tmpfs=false
--tmpfs=/tmp:rw,nosuid,nodev,noexec,size=16m,mode=1777,notmpcopyup
--image-volume=ignore
```

See [Podman 6.2.1 run](https://docs.podman.io/en/v6.2.1/markdown/podman-run.1.html).
Ignoring image volumes is limited to this reviewed immutable, volume-free
profile, not an arbitrary image default.

## Dedicated disposable acceptance gate

Manually dispatch only `cyberchef_readonly_candidate=true` on a GitHub-hosted
runner. The full ordinary workload suite and independent timing artifact
must pass first. A separate debug-instrumented guest with the
`kvm-cyberchef-readonly-observer` feature is built only then, at the fixed
fixture path. Both production guest variants reject its route/label markers
during packaging. No general guest exec or caller-controlled path is used.

The candidate preserves the actual empty sticky schema-5 registry,
previews an unpublished workload without effects, then applies the exact
reviewed descriptor with isolated peer port 23011 mapped to TCP 8080.
The HTTP test does not execute a browser or external app requests:
it reads a bounded page over the fixed local peer, verifies the CyberChef
title and selects a referenced canonical same-origin static JavaScript
path from the HTML. It accepts no redirect, external URL, traversal,
encoding escape, query, proxy or fragment. The JS response must have a
JavaScript content type and a meaningful bounded body (up to 32 MiB).
No raw page or script body enters CI output.

The fixed authenticated guest observer checks actual readonly image root,
private 16 MiB /tmp tmpfs flags/mode, absence of unapproved writable mounts,
exact UID/GID 101, zero capabilities, NoNewPrivs, Seccomp, readonly cgroup
and PID limit 512. The same cell incarnation restarts, serves the page and
referenced asset again, and repeats observation. Runtime pseudo-mounts,
generated files and masked devices are not a claim that every mount is
readonly. The same strict observer validates the six crun 1.32 standard
device binds by exact type, flags, character-device number and identical
guest device/inode, not by accepting arbitrary devices.
The held debug observer reports the same bounded fixed rejection categories
as NGINX; no process/mount data or raw exception leaves the fixture.
No actual write/EROFS probe is performed.

The mixed stage keeps CyberChef running while the previously accepted
Whoami readonly profile and a legacy managed named-volume workload are
admitted to separate cells. Exact registered identities/active forwarding,
verified named-volume metadata and sticky schema8 are checked. Final cleanup
removes workloads, cells, disks, sockets and candidate DNAT without lowering
schema8 or resetting the registry. Ordinary timings remain independently
published. All eight optional candidates are mutually exclusive, no
candidate diagnostic artifacts or raw logs are exposed, and fixed failure
summaries never assert success.

Actual KVM acceptance is required before activating this candidate in the
Store. Static HTTP asset serving is not a full CyberChef browser/operation,
publisher-signature, installed-OS, universal application or data-durability
claim.
