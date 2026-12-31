#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Separate exact CPU128-only Secureblue patch candidate; never modifies the stock or full builder.
set -euo pipefail
umask 022
test "$(uname -m)" = x86_64
[[ "${IRONCELL_BUILD_COMMIT:-}" =~ ^[0-9a-f]{40}$ ]]
cd /work
test ! -e payload
test ! -e source
pin() { python3 -c 'import json,sys; print(json.load(open("/policy/source-pins.json"))[sys.argv[1]])' "$1"; }
check256() { printf '%s  %s\n' "$(pin "$1")" "$2" | sha256sum -c -; }
check512() { printf '%s  %s\n' "$(pin "$1")" "$2" | sha512sum -c -; }
test "$(stat -c '%s' kernel.src.rpm)" = "$(pin source_srpm_size_bytes)"
check256 source_srpm_sha256 kernel.src.rpm
check256 fedora_key_sha256 fedora45.asc
mkdir -m 700 gnupg rpmdb payload source
export GNUPGHOME=/work/gnupg
test "$(gpg --batch --show-keys --with-colons fedora45.asc | awk -F: '$1=="fpr"{print $10}')" = "$(pin fedora_key_fingerprint)"
rpmkeys --dbpath /work/rpmdb --import fedora45.asc
LC_ALL=C rpmkeys --dbpath /work/rpmdb --checksig --verbose kernel.src.rpm >signature.txt
grep -Fq "key fingerprint: $(pin fedora_key_fingerprint | tr '[:upper:]' '[:lower:]'): OK" signature.txt
grep -Fxq '    Header SHA256 digest: OK' signature.txt
grep -Fxq '    Payload SHA256 digest: OK' signature.txt
test "$(rpm --dbpath /work/rpmdb -qp --qf '%{NAME}-%{VERSION}-%{RELEASE} %{SOURCEPACKAGE}' kernel.src.rpm)" = "$(pin source_nvr) 1"
(
  cd payload
  rpm2cpio ../kernel.src.rpm | cpio --extract --make-directories --no-absolute-filenames --no-preserve-owner --quiet
)
check256 fedora_spec_sha256 payload/kernel.spec
check256 fedora_patch_sha256 payload/patch-7.3-redhat.patch
check256 fedora_makefile_rhelver_sha256 payload/Makefile.rhelver
check256 base_config_sha256 payload/kernel-x86_64-fedora.config
check512 source_tar_sha512 payload/linux-7.3.11.tar.xz
# Fedora spec's optional test patch is only applied if >9 lines. This exact
# signed SRPM is expected to contain an empty/placeholder test patch; reject
# any nonempty configured patch rather than silently ignoring it.
test -f payload/linux-kernel-test.patch
test "$(wc -l < payload/linux-kernel-test.patch)" -le 9
tar --no-same-owner -xJf payload/linux-7.3.11.tar.xz -C source
cd source/linux-7.3.11
cp /work/payload/Makefile.rhelver .
# Match Fedora spec's patch application, without invoking unrelated RPM
# packaging/host kABI signing or creating an installable RPM.
git apply --check /work/payload/patch-7.3-redhat.patch
git apply /work/payload/patch-7.3-redhat.patch
# The Secureblue spec applies the files in lexicographic glob order.
# Require the complete pinned series, with no omission/rebase/fallback.
python3 - <<'APPLY'
import hashlib,json,subprocess
from pathlib import Path
pins=json.loads(Path("/policy/secureblue-reference-patches.json").read_text())
order=("correct-spectre-flag-behavior.patch","openpax.patch","perf-events-restrict.patch",
       "sysctl-modes.patch","userns-restricted.patch")
if set(pins)!=set(order):
    raise SystemExit("unexpected Secureblue full patch set")
paths=[]
for name in order:
    patch=Path("/work/secureblue")/name
    if hashlib.sha256(patch.read_bytes()).hexdigest()!=pins[name]:
        raise SystemExit("Secureblue full patch digest mismatch")
    paths.append(patch)
# Complete check first, then sequential application with an exact check
# at each step. Fail closed even if an individual patch would apply alone.
subprocess.run(["git","apply","--check","-"],input=b"".join(p.read_bytes()+b"\n" for p in paths),check=True,timeout=60)
for patch in paths:
    subprocess.run(["git","apply","--check",str(patch)],check=True,timeout=30)
    subprocess.run(["git","apply",str(patch)],check=True,timeout=30)
with open("/work/SECUREBLUE-PATCH-CHECK.txt","w",encoding="ascii") as output:
    for name in order:
        output.write(f"{name} {pins[name]} applied"+chr(10))
APPLY
# Fedora's modular base must not be interpreted with MODULES=n directly:
# Kconfig would promote thousands of previously modular drivers to builtin.
python3 /policy/verify-config.py /work/payload/kernel-x86_64-fedora.config --normalize-signed-base .config
scripts/kconfig/merge_config.sh -m .config /policy/ironcell.fragment /policy/secureblue-full.fragment
export ARCH=x86_64 LOCALVERSION=-ironcell-secureblue-full-v1
export SOURCE_DATE_EPOCH="$(pin source_date_epoch)"
export KBUILD_BUILD_TIMESTAMP="$(date --utc --date="@$SOURCE_DATE_EPOCH" '+%a %b %d %T UTC %Y')"
export KBUILD_BUILD_USER=ironcell KBUILD_BUILD_HOST=hosted-ci KBUILD_BUILD_VERSION=1
make olddefconfig
python3 /policy/verify-secureblue-config.py .config
test "$(make -s kernelrelease)" = "7.3.11-ironcell-secureblue-full-v1"
# Resolve and preserve the full baseline under this exact same signed
# source, patch order and builder before changing the two CPU requests.
cp .config /work/FULL-BASELINE-CONFIG.txt
scripts/kconfig/merge_config.sh -m .config /policy/secureblue-cpu128.fragment
export LOCALVERSION=-ironcell-secureblue-cpu128-v1
make olddefconfig
python3 -B /policy/verify-secureblue-cpu128-diff.py /work/FULL-BASELINE-CONFIG.txt .config > /work/CPU128-CONFIG-DIFF.txt
test "$(make -s kernelrelease)" = "7.3.11-ironcell-secureblue-cpu128-v1"
jobs=$(nproc)
if [[ "$jobs" -gt 6 ]]; then jobs=6; fi
timeout 7200 make -j"$jobs" bzImage
test "$(make -s kernelrelease)" = "7.3.11-ironcell-secureblue-cpu128-v1"
test -s arch/x86/boot/bzImage
scripts/extract-ikconfig arch/x86/boot/bzImage > /work/embedded.config
cmp -s .config /work/embedded.config
python3 -B /policy/verify-secureblue-cpu128-diff.py /work/FULL-BASELINE-CONFIG.txt /work/embedded.config > /work/embedded-diff.txt
cmp -s /work/CPU128-CONFIG-DIFF.txt /work/embedded-diff.txt
mkdir /work/output
install -m 0644 arch/x86/boot/bzImage /work/output/bzImage
install -m 0644 .config /work/output/KERNEL-CONFIG.txt
install -m 0644 /work/SECUREBLUE-PATCH-CHECK.txt /work/output/SECUREBLUE-PATCH-CHECK.txt
install -m 0644 /work/FULL-BASELINE-CONFIG.txt /work/output/FULL-BASELINE-CONFIG.txt
install -m 0644 /work/CPU128-CONFIG-DIFF.txt /work/output/CPU128-CONFIG-DIFF.txt
rpm -qa --qf '%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}.%{ARCH}\n' | LC_ALL=C sort > /work/output/KERNEL-BUILDER-RPMS.txt
python3 - <<'PY'
from pathlib import Path
import hashlib,json,os
root=Path("/work/output")
pins=json.loads(Path("/policy/source-pins.json").read_text())
pins.update(patch_policy="fedora-srpm-plus-secureblue-full-pinned-cpu128-only",kernel_release="7.3.11-ironcell-secureblue-cpu128-v1")
def sha(p):
    return hashlib.file_digest(p.open("rb"),"sha256").hexdigest()
pins.update(schema="1",ironcell_source_commit=os.environ["IRONCELL_BUILD_COMMIT"],
            fragment_sha256=sha(Path("/policy/ironcell.fragment")),
            secureblue_fragment_sha256=sha(Path("/policy/secureblue-full.fragment")),
            cpu128_fragment_sha256=sha(Path("/policy/secureblue-cpu128.fragment")),
            full_baseline_config_sha256=sha(root/"FULL-BASELINE-CONFIG.txt"),
            cpu128_config_diff_sha256=sha(root/"CPU128-CONFIG-DIFF.txt"),
            final_config_sha256=sha(root/"KERNEL-CONFIG.txt"),
            kernel_sha256=sha(root/"bzImage"),
            builder_rpms_sha256=sha(root/"KERNEL-BUILDER-RPMS.txt"),
            secureblue_patch_check_sha256=sha(root/"SECUREBLUE-PATCH-CHECK.txt"),
            kernel_size_bytes=str((root/"bzImage").stat().st_size))
(root/"KERNEL-BUILD.txt").write_text("".join(f"{key}={value}\n" for key,value in sorted(pins.items())),encoding="ascii")
PY
(cd /work/output && sha256sum bzImage KERNEL-BUILD.txt KERNEL-CONFIG.txt KERNEL-BUILDER-RPMS.txt SECUREBLUE-PATCH-CHECK.txt FULL-BASELINE-CONFIG.txt CPU128-CONFIG-DIFF.txt > SHA256SUMS.txt)
