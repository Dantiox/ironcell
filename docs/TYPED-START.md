# Explicit checked start of an existing typed workload

`POST /v1/containers/{name}/start` accepts an empty body or `{}`.
Operators and administrators can request this operation; maintenance freeze
and unavailable durable state deny it. It is not generic stack replay,
container creation, image pull, automatic restart or a VM boot request.

Only explicitly stopped/exited (desired=false) registered NGINX, Whoami,
CyberChef and HTTP Echo remap typed profiles are eligible, with an existing verified **running**
dedicated cell, exact known workload identity and no pending deployment.
Already-running, generic/legacy, volume-bearing, ambiguous and stopped-cell
requests are rejected. Start a stopped cell separately if appropriate;
this endpoint does not boot any cell or start siblings.

For the standard read-only profiles the guest must advertise the exact
checked-start capability and the stored Podman object must carry the
profile marker added when a new typed instance is created. Historical
read-only containers created before this marker may be rejected (guest
verification failure returns HTTP 502 at the host); no marker is
retroactively added or guest start retried. The stopped workload remains
non-desired, and an ambiguous failure retains its reconciliation marker.
Existing cell-level recovery remains unchanged.
The guest checks the exact pinned image/config, fixed profile and
publication descriptor, and verifies the same inspected Podman object
before and after its explicit start. This is not a historical proof of the
original object since first deployment and is not new kernel runtime
measurement. The remap profile instead retains and compares its private
durable container identity and rechecks the full authenticated remap proof.

Before the guest mutation, the host writes an unknown-state marker,
desired=false and inactive exact registered publication intents, and
withdraws any stale managed forwarding. After proof, a second incomplete
marker and desired=false are persisted before publication. Only complete
publication and the final durable commit make the workload running and
desired=true. A successful remap start also restores the intent of its exact
exclusive cell; standard cell recovery intent is unchanged. The incomplete
markers suppress automatic retry, including
after daemon restart or canceled client requests. Cancellation cleanup
rechecks the same registered incarnation and withdraws its known rule
identities under the mutation lock.

Any timeout, invalid receipt, changed VMM identity, proof mismatch or
publication failure is an error, not success. The workload may have
started inside its cell before the failure; managed publication is
withdrawn and its owner, disk and identity are retained for reconciliation.
If withdrawal is uncertain, mutations are disabled until operator
recovery. A subsequent checked start is denied until an explicit live
authenticated stop is confirmed and the exact forwarding identities have
been withdrawn, or the workload and cell are deleted. No auto retry.

The dedicated hosted KVM gate
[53055499925](https://github.com/Dantiox/ironcell/actions/runs/53055499925)
on exact [948f33c](https://github.com/Dantiox/ironcell/commit/948f33cadfd4f5a46a3cedc10b0466149f0825ff)
passed with one exact success marker and no failure marker, including
the four fresh typed profiles, specialized remap proof and explicit
stop/start lifecycle. The companion production-remap gate
[53055488095](https://github.com/Dantiox/ironcell/actions/runs/53055488095)
passed for the rebuilt pinned variant. The host tests separately use
authenticated synthetic guest responses and counted network operations
without changing the laptop's firewall.

These disposable fixture results are not an installed-host test,
generic start support, proof of historical standard object identity,
universal rootless Podman, or migration of an existing remap cell to a
new bundle pin. See [REMAP-PROFILE.md](REMAP-PROFILE.md) for the exact
old-pin refusal and operator recovery boundary.
