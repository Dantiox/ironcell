# Held full Secureblue five-patch guest candidate

The companion audit documents exact Fedora source, upstream Secureblue
commit b58f957aae3bf8e70ddd8c7e1204b242914c1e11, official artifact hashes,
and the independently successful full ordered dry-run. This separate
conditional candidate is justified by the measured minimized Kconfig
regression; it is not the stock CH or min build and is not production
selection.

The distinct builder uses the same signed Fedora 45 source RPM and
immutable builder base, applies exactly all five pinned Secureblue
patches in spec glob order, and merges the unchanged minimized Kconfig
floor plus the eight required full-flavor symbols. No patch may be
omitted or rebased and no existing hardening symbol, driver restriction,
capability drop or namespace policy may be relaxed to obtain a pass.
Full patch application, actual embedded config and exact source/patch
hashes are required; a partial applicability report cannot satisfy the
full artifact verifier.

Release 7.3.11-ironcell-secureblue-full-v1 is distinct from the min
candidate. The hosted builder emits dist/guest-kernel-secureblue;
the independent verifier requires the full applied report and exact
base and overlay config digests. Native authorized build-only evidence
is explicitly separate from hosted OCI builder evidence and is not used
as a benchmark artifact or runtime pin.

OpenPaX compile support includes SOFTMODE support but default runtime
softmode=0, W^X MPROTECT, per-executable user.pax.flags xattrs and
trampoline emulation. Unlike Secureblue OS's default softmode=1,
this guest trial must not enable blanket JIT opt-out. Per-executable
xattrs mean compilation alone is not blanket W^X proof; fixed workload
runtime and compatibility require independent test. Secureblue's actual
restricted-userns patch defaults 0 and must be explicitly activated
only in this disposable candidate guest before its outer namespace,
with readback=1 and default perf_event_paranoid=3 and softmode=0
verified. Root-owned namespace chains are explicitly exempt in that
patch; do not claim restrictive behavior applies to those chains.
Actual ordinary/remap ownership, mounts, network and workload behavior
remain separate acceptance gates. Existing stock/min guest packages
and host trust/runtime configuration remain untouched.

No alternate kernel is selected for production without real KVM
security/functionality and measured comparison. Source compilation alone
does not establish Secureblue distribution parity, loaded SELinux policy,
installed ISO acceptance or a faster kernel.
