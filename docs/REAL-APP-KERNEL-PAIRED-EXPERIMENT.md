# Held paired stock/min real application experiment: stage gate only

Base 1443ca3c612bda49cd2140969463b178948b60ea. This is a deliberately
unwired experiment. `scripts/kvm-paired-app-evidence.py` validates an
independent preflight record plus a complete timed report; it never
starts a VM, fetches an image, modifies a host or emits synthetic results.
Its pure synthetic unit test is executable offline. This is **no new
real-app performance measurement**. Source verification, physical
execution and measured observations must be proved by a separately
reviewed hosted executor. No current workflow input, KVM harness, kernel
pin, daemon, guestd, OCI image, stock ISO, main or beta behavior changes.

## Fixed candidate and applications

Compare only the current stock custom Cloud Hypervisor guest kernel
(7.2.8 family, e9ddc7a90e57e9b193b8b00c9ab2d4df979f161277db9a912104f2e4c6330cdf)
against 7.3.11-ironcell-hardened-min-v1 from its independently verified
same-run build evidence. Fedora SRPM signature/source verification is
not itself a signature on the compiled candidate. Full Secureblue is a
separate experimental kernel with a different required runtime policy
and must not be substituted into this comparison or mislabeled as min.

The held reference app pins were retrieved using anonymous registry
metadata only; raw child manifest/config SHA-256 and exact sizes were
verified, without fetching layers. Both are Linux/amd64.

| Application | Immutable child | Config digest | Image metadata |
|---|---|---|---|
| NGINX unprivileged | docker.io/nginx/nginx-unprivileged@sha256:eacb615ec4fa54e6b5d0781606f43b015fcee40016a309be63f22b41464d0ec8 (2614 bytes) | 005e8888e201134b2cc14026d226638eb1ff8e3f011360b3cdd707c4c66cf4f1 (14026 bytes) | 1.30.9, USER 101, TCP8080, no declared volume |
| PostgreSQL | docker.io/library/postgres@sha256:a14efa697bb582f59212a4f2005ba9429e8d5d1211c0473420c5355b81413006 (2680 bytes) | 14ade0acda6af2a51c3d6710bc2b8a16f12e58eb147907ec754ae7c332cb8178 (8523 bytes) | 17.12 Alpine, USER omitted, TCP5432, declared /var/lib/postgresql/data |

PostgreSQL index sha256:84962f84a57fd2e6333de040999ad81cb6497e10bbf428579955fec06c5db325
(10301 bytes) was observed for 17-alpine, but only the exact child above
is allowed in the trial. The [official image source](https://github.com/docker-library/postgres/blob/5f4fd2610c1a678ef1bc7ec2962e39f32d895387/17/alpine3.25/Dockerfile)
creates postgres with UID/GID 70; this is a numeric launch hypothesis,
not observed ownership. Request 70:70 explicitly, not the image root
default; no CHOWN, SETUID, SETGID, FOWNER or root fallback. If the named
volume cannot initialize under that identity and production policy, fail
the experiment and do not silently substitute another image or user.
NGINX retains the tested numeric 101:101.

Use ordinary mutable container isolation, never the typed readonly/remap
variants. The fixed requests have no added caps, no arbitrary command,
runtime privilege or mount options. NGINX 1 workload vCPU/128 MiB,
PostgreSQL 1 workload vCPU/512 MiB and exactly `data:/var/lib/postgresql/data`,
sensitive isolated. DB gets a disposable generated password through the
existing secure env-file request; never place it in an artifact, output,
CLI argv, logs or benchmark JSON. Each app has its own new 2-vCPU,
1024 MiB, 8-GiB VM, same VMM binary and two host logical CPU affinity.
Only fixed HTTP/SQL TCP publications reachable from the private peer;
no global/network changes outside the isolated hosted runner. No
credentials, raw addresses, raw Podman output or SQL rows in evidence.

## Required hosted executor architecture (future review)

Do not run the existing `kvm-test.sh` repeatedly: it uses global runner
paths, mutable PostgreSQL/Redis tags and actual image pulls. It also
measures mixed cell creation and sleep/probe windows. The following
independent preparation and measurement paths are required.

1. **Verify artifacts.** Hosted manual Ubuntu amd64 KVM only, exact
   detached source/ref, same-run attempt/min archive validated by existing
   verifier and existing stock asset verifier. Verify VMM binary pins,
   guestd, init, guest RPM inventory and vendor seccomp digest. Build
   ordinary stock/min detached daemon binaries only by replacing the
   existing compile-time exact kernel pins if necessary, with an explicit
   audited source diff; no generic runtime kernel selector. Both modes
   use identical ordinary Fedora rootfs bytes and guestd/init/policy.
   Min runtime mitigation defaults remain intact (no boot argument,
   sysctl, capability or seccomp relaxation). A separately changed
   alternate-kernel init/policy is outside this comparison.
2. **Prepare the image store once, outside measurements.** Stock
   preparation VM uses the *same guest namespace and Podman vfs graphroot*
   as normal guestd. Do not copy a host Podman graphroot, import unknown
   images into production, or deploy/delete a PostgreSQL seed container:
   the latter leaves a retained owner volume. Implement a disposable
   compile-time **prefetch-only** fixture against exact two digest refs;
   authenticated, fixed no arguments, no arbitrary pull/exec or production
   endpoint, both images pulled with existing local on-disk ID and
   RepoDigest verification, exact config ID and declared VOLUME match.
   It creates no containers or volumes. Prefer a separate seed-only
   guestd binary/build or fixed local command path in the disposable
   preparation VM, not a feature enabled in measured/release guestd.
   Confirm actual UID mapping/storage path and driver vfs, image inventory
   exactly two, no mounted image, no containers, no named volumes.
   No host/account credential or Podman auth file; anonymous pulls only.
   Clean quiesce/shutdown and reap, ext4 read-only consistency check,
   verify preparation disk includes normal guestd/init bytes and expected
   RPM/policy. If a separate seed-only binary is necessary, replace it
   offline with verified exact release guestd **before** computing the
   protected seed hash; independently re-read file bytes/mode and prove
   no seed command/fixture or auth material remains. Guest startup token
   belongs in volatile /run only; check no captured token or temporary
   environment secrets persist. Retarget the ordinary guest bundle build
   evidence/manifest to that same seed rootfs for both detached trials,
   preserving full existing verification; no verification bypass or
   self-certified unknown artifact.
3. **Prove cache and egress.** From a throwaway clone, confirm both
   refs actually resolve to pinned local IDs with ordinary guestd
   `podman pull --policy=missing` (it is always invoked, even for
   local cache). Measure only after the prepared clone has passed this
   independent preflight. Deny **all outgoing traffic except the fixed
   private peer/guest health/HTTP/SQL paths** in the dedicated test
   namespace throughout timed trials. Count external/blocked egress
   attempts on that namespace/TAP; independently test the counting and
   blocking instrumentation with a separate disposable probe before
   measurement, reset counters outside measurements. Require zero packets
   to registry and zero attempted external egress in every valid trial;
   if cache miss causes blocked pull even when Podman eventually succeeds,
   abort, not discard pair. No actual DNS/network download in timers.
   No route to host management/control-plane or public peer. Verify the
   NGINX default 200 body once from the exact selected image using a
   separately reviewed fixed read-only reference extraction or throwaway
   preflight clone and fixed bounded HTTP response, record expected SHA
   and bytes (1–64 KiB); this is outside warmups. No benchmark-specific
   change to ordinary policy/OCI rootfs or response generation.
4. **Clone and run.** Hash the immutable seed after preflight. For each
   mode in each paired trial make two independent fresh sparse/reflink
   byte clones, verify complete SHA before boot, same size and backing
   filesystem. Never reuse the first app's disk for the second. No
   concurrent VM, no clone time in measured intervals. Use exact matched
   VMM, affinity, resources, guest/TAP path, host runner and API settings.
   A narrowly scoped test-only observer can project fixed guest PID1
   kernel release, container numeric UID/GID, zero caps, NNP, vendor
   seccomp and pids=512 plus definitive mount and volume ownership;
   compile it only for the test if necessary, never release route,
   generic shell/exec, arbitrary paths or raw environments. Existing
   authenticated health capability alone is not actual container security
   evidence. Match actual app image ID/digest and expected mounts from
   guest observations. Each selected mode must show actual live kernel
   release on each boot (serial scanner or authenticated fixed projection),
   not simply selected build filename.
5. **DB state and cleanup.** PostgreSQL starts only in the second fresh
   clone, prove empty managed inventory before deploy, correct owner
   volume local/writable and exact container identity/security.
   Use actual private peer SQL with bounded outputs: transaction creates
   fixed synthetic table of integers 1..256, verifies count=256 and
   sum=32896, and capture only hash of synthetic cluster system identifier
   (no raw ID), before stop. The explicit test password is new disposable
   input, not a field in the report. Clean cell stop, no VM/open disk
   process. Hash the stopped data disk outside timing, verify unchanged
   exact retained disk immediately before restart. Do not delete/recreate
   container/volume or download image. Boot same retained cell using
   ordinary lifecycle and re-observe image/owner/mount/security plus
   exact cluster hash and existing SQL data (no insert on restart).
   Every fresh cluster hash across both warmups and six pairs must be
   unique. Clean stop/delete NGINX and DB (including retained disk),
   verify no leftover process/socket/TAP/private routes/rules/publications/
   inventory, seed unchanged. If owned VMM cannot be reaped, preserve
   private work dir on the disposable runner, abort and upload only fixed
   machine-readable failure category; no raw diagnostic logs or secrets.

## Fixed measured windows

The driver records durations from host monotonic clock only, excludes
all cloning/preflight/shutdown and hashing except where explicitly a
readiness/start interval includes the natural work. No artificial
sleeps inside any timer except bounded readiness polling. Probe sequential
on the private peer, identical timeout/poll cadence in both modes.
NGINX and DB boot separately, both include VMM spawn→authenticated guest
ready. Start application creation only after that guest is healthy;
time ordinary checked deployment through API running result, then first
successful bounded response/SQL from same create start through successful
verification. Capture:

- `nginx_boot_ready_ns`, `nginx_create_running_ns`,
  `nginx_create_first_http_ns`, then `nginx_http_128_ns` (128 sequential
  fresh connections and exact status/body bytes, no concurrency)
- `db_boot_ready_ns`, `db_create_running_ns`,
  `db_create_verified_sql_ns` (initialization plus fixed committed
  synthetic table and verification)
- `db_retained_start_ready_ns`, `db_retained_start_verified_sql_ns`
  (same start instant, existing data verification; no restore/rebuild)
- Maximum observed host VMM VmHWM separately for each of the three
  boots: before teardown, after application workload, not guest
  application RSS. Do not equate it with measured cgroup memory.

Each trial uses an explicit same-host two CPU affinity, one VM at a time,
one-second fixed rest between completed mode trials; one excluded warmup
stock then min and six AB/BA alternating paired blocks
(stock,min),(min,stock) repeated three times. No host cache flush,
sysctl, CPU-frequency or clock changes. No retries/replacing failed pairs.
A failed warmup, interrupted trial, unexpected identity or teardown,
network egress, result, missing gate or bound invalidates the run.
No cold-cache certainty, SLO, concurrency/capacity or installed image
claim. Compare only min vs stock on this host. Summary must be
independently recomputed from all six raw pairs, excluding both warmups:
median, pairwise percentage effect, median absolute deviation and
direction count, same preregistered material/noise thresholds as existing
microbenchmark (over 10%, at least five consistent pairs, median minus
MAD beyond threshold). HTTP throughput can be derived only for fixed
128 requests. Positive duration/RSS percent is worse.

## Evidence contract and tests (implemented)

The verifier takes an independently produced bounded preflight JSON and
complete report JSON plus exact hosted source SHA/run/attempt; it validates
fixed image IDs, stock/min kernel provenance fingerprints, exact shared
guest/rootfs inputs, same host, all stage gates, per-boot release,
pre/post seed hash, retained disk and synthetic cluster/data, egress zero,
all security/cleanup gates, six balanced pairs, warmup completeness,
bounds, and recomputed summary. No raw text, runtime identity secrets,
paths, addresses, tokens or user workload content in the schema. Unknown
fields, duplicate keys, symlink/oversize input, bad metrics and false
gates reject. A JSON assertion alone is not independent evidence: its
preflight and observations must come from the physical executor and
immutable artifacts above. Do not wire CI or publish a report until
that executor is implemented/reviewed and actual accepted app trial
passes; synthetic unit tests do not establish any kernel performance.

Run the pure contract tests:

    python3 -B scripts/test-kvm-paired-app-evidence.py

Future invocation against actual separately gathered artifacts:

    python3 -B scripts/kvm-paired-app-evidence.py preflight.json report.json \
      --source-commit COMMIT --run-id RUN --run-attempt ATTEMPT

This is validation only. It never writes a report and cannot start
a real workload on a user's machine.

### Held hosted sequencing skeleton

`scripts/kvm-paired-app-sequence.py` now enforces the exact 14-call
one-at-a-time sequence (two excluded warmups and six balanced pairs),
one-second rest, immediate per-trial validation, unique fresh cluster,
final teardown gate and exclusive output only after success. No retry
or partial success. On any failure driver abort is required, and no
complete marker is written. Future workflow artifact upload must
require the successful process exit and complete marker, then run the
independent verifier; never upload private runtime workdir or raw output.

This skeleton has **no provided physical driver**. It refuses to run
without hosted manual CI, exact source/run/attempt, clean matching source
workspace, root/KVM, absent production state, unused output target and
the single source-fixed tracked `scripts/kvm-paired-app-host-driver.py`.
That file does not exist in this commit. No arbitrary executable, image,
argument, path or registry input; the only supported source-fixed
driver API is `prepare(ci)`, `trial(mode,pair)`, `finish()`, `abort()`.
The driver must implement the physical, safe preparation and measurement
above; the skeleton does not certify claimed evidence or grant authority
to arbitrary callback implementation. No active workflow or local
execution path is added.

An important runner design blocker left explicit: production
`vmm::start_microvm` combines rootfs copy/resize with spawn and
authenticated readiness, so timing public cell-create alone cannot claim
VMM spawn→ready or independently verify the clone immediately before
spawn. Either introduce a separately reviewed compile-time hosted-only
observation seam at clone/spawn boundaries without changing production
behavior, or explicitly scope a direct Cloud Hypervisor/ordinary guestd
experiment to guest runtime rather than pretend it measures full host
admission. Do not circumvent the owner-pin/guarded deploy path or alter
compiled production kernel trust. The fixture-only prefetch design is
being independently reviewed; no seed, driver or real timing has been
created here.

Pure synthetic sequencing tests:

    python3 -B scripts/test-kvm-paired-app-sequence.py

## Held physical direct guest-runner single-pair feasibility probe

The separate source-fixed `scripts/kvm-direct-app-paired-probe.py` is an
actual direct Cloud Hypervisor/ordinary guestd/Podman/HTTP/PostgreSQL
driver, not a timer mock. It is intentionally unwired and cannot run
until a separate real seed handoff is available. It uses neither the
production host daemon nor global KVM acceptance script. It does **not**
satisfy the full host-owner/checked-plan/actual kernel runtime observation
contract above. Its distinct report kind
`ironcell_direct_guest_paired_probe_v1` is only a single matched
stock/min direct runtime feasibility pair, no warmups or statistical
effect/verdict, not a six-pair acceptance or installed recommendation.
Ordinary guestd health, numeric requested identity, internal immutable
image/mount verification, actual guest API status and named-volume
metadata are tested; the raw actual UID/GID/cap/NNP/pids observation and
host-side owner pin/DNAT/checked-plan behavior remain separate tests.

Fixed hosted-only invocation, **future reviewed workflow only**:

    sudo --preserve-env=GITHUB_ACTIONS,RUNNER_ENVIRONMENT,GITHUB_EVENT_NAME,GITHUB_SHA,GITHUB_RUN_ID,GITHUB_RUN_ATTEMPT,GITHUB_WORKSPACE,RUNNER_TEMP,IRONCELL_KVM_DIRECT_APP_PROBE \
      unshare --net -- python3 -B scripts/kvm-direct-app-paired-probe.py

Requires GitHub-hosted manual CI, `IRONCELL_KVM_DIRECT_APP_PROBE=v1`,
exact clean tracked source, root/KVM, absent installed state and unused
output, a namespace distinct from PID1 containing only loopback, no
default route, no pre-existing nft tables. No local execution path,
external registry credentials, alternate kernel/image/port arguments,
host network settings, user files, or host admission bypass used as
a production feature. Direct VMM uses ordinary kernel cmdline/guest
init, fixed isolated TAP and host/guest test-network /30 addresses,
no physical/uplink interface. The temporary netdev ingress chain allows
only the exact private peer IPv4/ARP path from fixed guest MAC, denies
other IPv4/global IPv6 with a named counter, and discards link-local IPv6
control traffic. Before trials a disposable veth pair inside the already
disconnected namespace sends one synthetic TEST-NET frame and verifies
counter increments exactly once; both interfaces and rules are removed.
Actual trial begins with zero counter and requires zero denied external
attempts before teardown. Network blocking relies on both absence of an
uplink and the ingress counter; no registry timed, no host bridge or
iptables changes.

### Seed handoff prerequisite

The guest seed-only build `kvm-app-prefetch` is a separately held source
commit 63d55f2e45a4ac34b2638194f2e8a1396223d3b7. Its actual hosted preparation
driver (registry access only during seed, no host/management reachability,
exact VMM reaped) is not supplied. In the future same CI run/attempt,
it must produce fixed root-owned 0700 directory
`$RUNNER_TEMP/ironcell-app-seed` containing:

- `prepared.ext4`: root-owned mode 0400 exactly 8 GiB, private stock
  rootfs copy enlarged before preparation, seed-only fixture's exact
  prefetch performed, no containers/volumes/mounted images, synced and
  VMM shut down/reaped. Restore exact ordinary guestd binary/mode offline;
  image provenance and no auth material required.
- `prefetch-guestd`: exact debug fixture binary, same-run compilation
  from verified tracked feature source, with both fixed fixture markers.
  This is a private handoff, never part of a candidate/ISO/release or
  public artifact.
- `seed.json`: strict keys as `compare_seed_evidence`: schema=1,
  kind=ironcell_app_seed_handoff_v1, exact ci dictionary, stock rootfs
  SHA, prepared SHA and size, ordinary restored guestd/init/seccomp hashes,
  seed binary SHA, exact fixed guest prefetch receipt and confirmed
  clean_shutdown/empty_seed/auth_files_absent booleans. This is generated
  only after real preparation, not by the measurement driver.

Measurement verifies existing fixed stock/min provenance and VMM SHA
from current artifact verifiers, exact seed SHA/size, read-only ext4
consistency, extracts and compares original/seed ordinary guestd,
init and vendor seccomp bytes/mode through read-only debugfs, checks
absence of known persistent auth/token file paths and verifies exact
seed fixture binary hash/markers. If prep is unavailable, mismatch
occurs or filesystem is not consistent, reject; no seed fabrication,
host graphroot import, root retry, filesystem repair, fixture fallback
or network pull during measurement. Same seed hash before/after every
fresh clone/trial. Actual prefetch execution provenance must separately
come from the controlled seed executor, not its asserted JSON alone.

A mode boots NGINX in its own verified fresh clone then PostgreSQL in a
second independent fresh clone, no concurrent VMs. It observes actual
serial kernel release and authenticated ordinary health (including
vendor seccomp/pids capabilities), rejects unauthenticated health,
requests only exact numeric least-privilege app specs, and uses the
real guest POST/GET/stop/delete/quiesce routes. It measures API create
through running inventory, NGINX first valid 200 default page plus
128 exact repeated responses, PostgreSQL fresh create through committed
fixed synthetic row set with count/sum/SHA, then stops/quiesces and
reboots the exact retained disk. It explicitly starts the existing
guest container via the normal start endpoint (ordinary guestd alone
does not run host recovery), verifies the same cluster ID hash and
same entire 256-row data SHA without reinserting, re-observes declared
volume metadata and records host VMM VmHWM on each of the three boots.
The retained timing includes direct VMM spawn/guest readiness, explicit
guest start and retained SQL check. All disk clones/hashes/cleanup are
outside timing. Same matched HTTP body across both modes, fresh cluster
different across modes; no metric comparison claim from one pair.

Absolute HTTP/subprocess bounds limit outputs; fixed psql synthetic
password is private per-trial environment only, while guest create uses
the existing secure environment transfer. Only fixed durations, hashes,
small counts and evidence flags are reported. No raw serial, command,
network address, logs, password, tokens or user workload data. Every
successful trial deletes containers/disks, reaps own VMM, removes TAP
and nft guard, checks no residual interface/uplink, and rehashes seed.
Failed or unverified operations abort (no automatic workload/pair
retry); unreaped child preserves the private work directory, never
delete a live disk. Only after both modes and final teardown does it
write an exclusive bounded report to
`$RUNNER_TEMP/ironcell-direct-app-pair/report.json`.

No real seed/probe has been executed by this implementation. Pure
mocked contract tests:

    python3 -B scripts/test-kvm-direct-app-paired-probe.py

Review the physical seed and one actual accepted probe before any
six-repetition expansion or CI activation. If the measured ordinary
guest lacks a resource/policy prerequisite, fail closed without
changing mitigations or security defaults.

### Held integration at 15f802a (not executed)

The separate direct-guest iteration now wires a **single exclusive**
`guest_kernel_direct_app_probe` flag into the existing KVM workflow.
This is not the six-pair evidence/sequencer activation; it is one
physical feasibility pair only. Normal push KVM and all previous
application/kernel opt-ins remain separate; this job rejects every other
flag before checkout or preparation. The default is false.

The same job builds the ordinary release guestd/rootfs and distinct
debug-only seed fixture, verifies actual build artifacts and exact
Cloud Hypervisor binaries, downloads only the previously verified fixed
historical min archive (artifact 18335965769, run 52977484571 attempt 1,
source 3fcbea98b5cb5c94f53e7832c081f2b8223795e8, ZIP SHA
07e9fc2dbf23945b9cf82496840d5e92babf723bd9545b6fc0b3154229e6d5ab),
then executes the separately integrated seed orchestrator described in
[KVM-APP-SEED-HANDOFF.md](KVM-APP-SEED-HANDOFF.md). It verifies
historical ancestry and exact source-specific configuration using the
existing fixed-reuse verifier; it never rebuilds min or silently chooses
another artifact. Inside a second disconnected network namespace the
direct probe independently re-verifies the archive, stock artifacts,
the actual private seed/rootfs and exact seed-egress sidecar before
the two actual app modes. The GITHUB_TOKEN is confined to the fixed
historical artifact download step; it is never passed to seed or
measurement. There is no upload of the private seed disk, prefetch
binary, raw serial or diagnostics. On successful complete execution,
a separate verifier checks the fixed report, historical pin, exact VMM
pin, current CI identity, same-seed handoff/egress digests and complete
stock/min pair before only three sanitized JSON artifacts are copied
out. No partial/failure artifacts from this path.

This integration is held pending actual hosted private seed and
single-pair acceptance. No image layers, KVM or physical performance
test was executed locally. Unit tests, guard matrix and package marker
exclusion do not establish an accepted runtime or material statistic.
