#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Held, hosted-only preparation for the distinct no-uplink Echo fixture.
# Never installs an RPM on the runner or modifies the verified guest bundle.
set -euo pipefail
umask 077
stage=preflight
refuse() { printf 'Numeric Echo seed preparation refused at %s\n' "$stage" >&2; exit 1; }
trap refuse ERR
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted &&
   "${GITHUB_EVENT_NAME:-}" == workflow_dispatch && "${GITHUB_REPOSITORY:-}" == Dantiox/ironcell &&
   "${GITHUB_REF:-}" == refs/heads/feat/ironcell-roadmap && "${GITHUB_REF_TYPE:-}" == branch &&
   "${NUMERIC_ECHO_PROOF_ONLY:-}" == true && "${EXPECTED_NUMERIC_SOURCE:-}" =~ ^[0-9a-f]{40}$ &&
   "${GITHUB_SHA:-}" == "$EXPECTED_NUMERIC_SOURCE" ]] || refuse
[[ "$(uname -m)" == x86_64 && "$(git rev-parse HEAD)" == "$GITHUB_SHA" ]] || refuse
test -z "$(git status --porcelain --untracked-files=no)" || refuse
test "$(pwd -P)" = "$(realpath -e -- "$GITHUB_WORKSPACE")" || refuse
test "$RUNNER_TEMP" = "$(realpath -e -- "$RUNNER_TEMP")" || refuse
work="$RUNNER_TEMP/ironcell-numeric-echo-seed"
test ! -e "$work" || refuse
test ! -L "$work" || refuse
mkdir -m 700 "$work"
# All potentially verbose commands are isolated from public diagnostics.
exec 3>&1 4>&2
exec >"$work/private.log" 2>&1
trap 'printf "Numeric Echo seed preparation refused at %s\n" "$stage" >&4; exit 1' ERR

bundle=dist/guest-remap-numeric-v1
stage=verified-bundle
python3 -B scripts/verify-guest-assets.py "$bundle" --production-variant disjoint_numeric_v1 --expected-source "$GITHUB_SHA"
stage=builder-identity
builder="$(sudo -n podman image inspect --format '{{.Id}}' localhost/ironcell-guest-builder:beta)"
[[ "$builder" =~ ^[0-9a-f]{64}$|^sha256:[0-9a-f]{64}$ ]]
builder="sha256:${builder#sha256:}"
sudo -n podman run --rm --network=none --pull=never --read-only --entrypoint rpm "$builder" -qa \
  --qf '%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}.%{ARCH}\n' | LC_ALL=C sort >"$work/builder-rpms"
cmp "$work/builder-rpms" "$bundle/GUEST-RPMS.txt"
# These are the declared dependencies of the fixed Skopeo build. No new
# dependency is allowed; the executable will be tested in this exact image.
for dep in containers-common glibc glibc-common gpgme sqlite-libs shadow-utils-subid; do
  test "$(grep -c "^$dep"$'\t' "$work/builder-rpms")" = 1
done
if grep -q '^skopeo'$'\t' "$work/builder-rpms"; then false; fi

stage=fedora-key-read
# Fedora45 fedora-gpg-keys 45-1 installs the RPM keys under /usr/share,
# leaving /etc/pki/rpm-gpg as a directory; use only the packaged key.
sudo -n podman run --rm --network=none --pull=never --read-only --entrypoint /bin/cat "$builder" \
  /usr/share/pki/rpm-gpg/RPM-GPG-KEY-fedora-45-primary >"$work/fedora45.asc"
stage=fedora-key-identity
test "$(stat -c %s "$work/fedora45.asc")" = 1672
printf '%s  %s\n' 846912c73a910dab32da8ef0c0d68cb89d11ff514f598d2d1dd96d04d58b2425 "$work/fedora45.asc" | sha256sum -c -
mkdir -m700 "$work/gnupg"
key=4F50A6114CD5C6976A7F1179655A4B02F577861E
test "$(GNUPGHOME="$work/gnupg" gpg --batch --show-keys --with-colons "$work/fedora45.asc" | awk -F: '$1=="fpr"{print $10}')" = "$key"

stage=signed-package
rpm_url=https://download.fedoraproject.org/pub/fedora/linux/updates/45/Everything/x86_64/Packages/s/skopeo-1.25.1-2.fc45.x86_64.rpm
# Exact stable package URL only; HTTPS redirects to Fedora mirrors are
# permitted solely because the RPM must verify against the exact Fedora key.
timeout 90 curl -fsSL --proto '=https' --proto-redir '=https' --max-time 80 --max-filesize 33554432 \
  -o "$work/skopeo.rpm" "$rpm_url"
test "$(stat -c %s "$work/skopeo.rpm")" = 8955739
printf '%s  %s\n' d3ed4f5d207fd107a870d74ebe79eec8a2288a30fb4d1e266da678ece885c3fb "$work/skopeo.rpm" | sha256sum -c -
# Fedora-compatible rpmkeys inside the identical builder, private temp RPM
# database containing solely the exact verified public key. No host rpmdb.
sudo -n podman run --rm --network=none --pull=never --read-only -v "$work:/fixture:ro" \
  --entrypoint /bin/bash "$builder" -ceu '
    export LC_ALL=C
    mkdir -m700 /tmp/fixture-rpmdb
    rpmkeys --dbpath /tmp/fixture-rpmdb --import /fixture/fedora45.asc
    rpmkeys --dbpath /tmp/fixture-rpmdb --checksig --verbose /fixture/skopeo.rpm > /tmp/fixture-signature
    grep -Fq "key fingerprint: 4f50a6114cd5c6976a7f1179655a4b02f577861e: OK" /tmp/fixture-signature
    grep -Fxq "    Header SHA256 digest: OK" /tmp/fixture-signature
    grep -Fxq "    Payload SHA256 digest: OK" /tmp/fixture-signature
    test "$(rpm --dbpath /tmp/fixture-rpmdb -qp --qf "%{NAME} %{EPOCHNUM}:%{VERSION}-%{RELEASE}.%{ARCH}" /fixture/skopeo.rpm)" = "skopeo 1:1.25.1-2.fc45.x86_64"
    rpm --dbpath /tmp/fixture-rpmdb -qp --qf "[%{FILENAMES}\t%{FILEMODES:perms}\t%{FILEDIGESTS}\n]" /fixture/skopeo.rpm
  ' >"$work/rpm-files"
test "$(grep -c '^/usr/bin/skopeo'$'\t' "$work/rpm-files")" = 1
IFS=$'\t' read -r filename mode executable_sha < <(grep '^/usr/bin/skopeo'$'\t' "$work/rpm-files")
test "$filename" = /usr/bin/skopeo
test "$mode" = '-rwxr-xr-x'
[[ "$executable_sha" =~ ^[0-9a-f]{64}$ ]]

stage=fixture-executable-extract
# Extract only the fixed signed RPM member to stdout. Never install RPM or
# unpack other files onto the host/guest; the signed payload hash must match.
rpm2cpio "$work/skopeo.rpm" | cpio --extract --to-stdout --quiet './usr/bin/skopeo' >"$work/skopeo"
stage=fixture-executable-identity
test "$(stat -c %s "$work/skopeo")" = 28201048
test "$executable_sha" = 0e6ca9bfd1fb368914e1a02f39f9c2a698c5c0d8b2dc37a7953113d27ef633f0
printf '%s  %s\n' "$executable_sha" "$work/skopeo" | sha256sum -c -
chmod 700 "$work/skopeo"
stage=fixture-executable-deps
sudo -n podman run --rm --network=none --pull=never --read-only -v "$work:/fixture:ro" \
  --entrypoint /bin/bash "$builder" -ceu '
    ldd /fixture/skopeo > /tmp/fixture-ldd
    if grep -Fq "not found" /tmp/fixture-ldd; then exit 1; fi
    grep -Fq "libsubid.so.6 =>" /tmp/fixture-ldd
  '
stage=fixture-executable-version
sudo -n podman run --rm --network=none --pull=never --read-only -v "$work:/fixture:ro" \
  --entrypoint /bin/bash "$builder" -ceu '
    test "$(/fixture/skopeo --version)" = "skopeo version 1.25.1 commit: 849f8f0f9443e56435f4302f81ccadcf6a56da21"
  '
stage=immutable-source
# No ambient registry credentials, no local/guest network fallback.
mkdir -m700 "$work/registry-home" "$work/http-echo-dir"
printf '{"auths":{}}\n' >"$work/registry-auth.json"
timeout 120 env -i PATH=/usr/bin:/bin LC_ALL=C HOME="$work/registry-home" XDG_RUNTIME_DIR="$work/registry-home" \
  skopeo --override-os linux --override-arch amd64 copy --preserve-digests --retry-times 0 --src-tls-verify=true \
  --src-authfile "$work/registry-auth.json" \
  docker://docker.io/hashicorp/http-echo@sha256:2c213d6c05a0f68adfe9c7fe1a78a314e5c4fee783e2ee8592d49f10d0c4513f \
  "dir:$work/http-echo-dir"
stage=seed-evidence
python3 -B scripts/numeric-echo-seed-evidence.py "$work/http-echo-dir" >"$work/IMAGE-SEED.json"
python3 -B - "$work" "$builder" "$key" "$GITHUB_SHA" "$GITHUB_RUN_ID" "$GITHUB_RUN_ATTEMPT" <<'PY'
import hashlib,json,sys
from pathlib import Path
w=Path(sys.argv[1])
def sha(name):return hashlib.sha256((w/name).read_bytes()).hexdigest()
raw={"schema":1,"source_commit":sys.argv[4],"run_id":sys.argv[5],"run_attempt":sys.argv[6],
     "builder_image_id":sys.argv[2],"fedora_key_fingerprint":sys.argv[3],
     "skopeo_nevra":"1:1.25.1-2.fc45.x86_64","rpm_size":8955739,"rpm_sha256":sha("skopeo.rpm"),
     "skopeo_sha256":sha("skopeo"),"skopeo_size":28201048,
     "skopeo_version":"skopeo version 1.25.1 commit: 849f8f0f9443e56435f4302f81ccadcf6a56da21",
     "builder_rpms_sha256":sha("builder-rpms"),
     "image_seed_evidence_sha256":sha("IMAGE-SEED.json")}
with (w/"SEED-PROVENANCE.json").open("x") as f:json.dump(raw,f,sort_keys=True,separators=(",",":"));f.write("\n")
PY
# No raw stdout, credentials, package, image blobs or private log uploaded.
printf 'Verified fixed numeric Echo seed and signed fixture Skopeo provenance\n' >&3
