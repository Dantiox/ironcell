#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Held, future hosted-only signed package staging. No host RPM install.
set -euo pipefail
umask 077
stage=preflight
refuse() { printf 'Memos signed Skopeo staging refused at %s\n' "$stage" >&2; exit 1; }
trap refuse ERR
python3 -B scripts/memos-skopeo-staging.py preflight
work="$RUNNER_TEMP/ironcell-memos-skopeo-work"
mkdir -m 700 "$work"
# Private logs are never uploaded.
exec 3>&1 4>&2
exec >"$work/private.log" 2>&1
trap 'printf "Memos signed Skopeo staging refused at %s\n" "$stage" >&4; exit 1' ERR

bundle=dist/guest
stage=verified-bundle
python3 -B scripts/verify-guest-assets.py "$bundle" --production-variant standard --expected-source "$GITHUB_SHA"
stage=builder-identity
builder="$(timeout 30 sudo -n env -i PATH=/usr/bin:/bin LC_ALL=C podman image inspect --format '{{.Id}}' localhost/ironcell-guest-builder:beta)"
[[ "$builder" =~ ^[0-9a-f]{64}$|^sha256:[0-9a-f]{64}$ ]]
builder="sha256:${builder#sha256:}"
[[ "$builder" == "${MEMOS_EXPECTED_BUILDER_ID:-}" ]]
timeout 120 sudo -n env -i PATH=/usr/bin:/bin LC_ALL=C podman run --rm --network=none --pull=never --read-only --entrypoint rpm "$builder" -qa \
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
timeout 120 sudo -n env -i PATH=/usr/bin:/bin LC_ALL=C podman run --rm --network=none --pull=never --read-only --entrypoint /bin/cat "$builder" \
  /usr/share/pki/rpm-gpg/RPM-GPG-KEY-fedora-45-primary >"$work/fedora45.asc"
stage=fedora-key-identity
test "$(stat -c %s "$work/fedora45.asc")" = 1672
printf '%s  %s\n' 846912c73a910dab32da8ef0c0d68cb89d11ff514f598d2d1dd96d04d58b2425 "$work/fedora45.asc" | sha256sum -c -
mkdir -m700 "$work/gnupg"
key=4F50A6114CD5C6976A7F1179655A4B02F577861E
test "$(GNUPGHOME="$work/gnupg" timeout 30 gpg --batch --show-keys --with-colons "$work/fedora45.asc" | awk -F: '$1=="fpr"{print $10}')" = "$key"

stage=signed-package
python3 -B scripts/memos-skopeo-staging.py download
test "$(stat -c %s "$work/skopeo.rpm")" = 8955739
printf '%s  %s\n' d3ed4f5d207fd107a870d74ebe79eec8a2288a30fb4d1e266da678ece885c3fb "$work/skopeo.rpm" | sha256sum -c -
# Fedora-compatible rpmkeys inside the identical builder, private temp RPM
# database containing solely the exact verified public key. No host rpmdb.
timeout 120 sudo -n env -i PATH=/usr/bin:/bin LC_ALL=C podman run --rm --network=none --pull=never --read-only -v "$work:/fixture:ro" \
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
timeout 60 rpm2cpio "$work/skopeo.rpm" | timeout 60 cpio --extract --to-stdout --quiet './usr/bin/skopeo' >"$work/skopeo"
stage=fixture-executable-identity
test "$(stat -c %s "$work/skopeo")" = 28201048
test "$executable_sha" = 0e6ca9bfd1fb368914e1a02f39f9c2a698c5c0d8b2dc37a7953113d27ef633f0
printf '%s  %s\n' "$executable_sha" "$work/skopeo" | sha256sum -c -
chmod 700 "$work/skopeo"
stage=fixture-executable-deps
timeout 120 sudo -n env -i PATH=/usr/bin:/bin LC_ALL=C podman run --rm --network=none --pull=never --read-only -v "$work:/fixture:ro" \
  --entrypoint /bin/bash "$builder" -ceu '
    ldd /fixture/skopeo > /tmp/fixture-ldd
    if grep -Fq "not found" /tmp/fixture-ldd; then exit 1; fi
    grep -Fq "libsubid.so.6 =>" /tmp/fixture-ldd
  '
stage=fixture-executable-version
timeout 120 sudo -n env -i PATH=/usr/bin:/bin LC_ALL=C podman run --rm --network=none --pull=never --read-only -v "$work:/fixture:ro" \
  --entrypoint /bin/bash "$builder" -ceu '
    test "$(/fixture/skopeo --version)" = "skopeo version 1.25.1 commit: 849f8f0f9443e56435f4302f81ccadcf6a56da21"
  '
stage=publish-receipt
# Only after signed RPM, exact binary identity, dependency and exact
# executable version succeeded. Separate image-seed verification remains.
receipt_sha="$(python3 -B scripts/memos-skopeo-staging.py publish "$builder")"
[[ "$receipt_sha" =~ ^[0-9a-f]{64}$ ]]
# The exact Python hosted preflight permits either mutually exclusive
# prerequisite stage, both require the independently selected digest.
printf 'skopeo_receipt_sha=%s\n' "$receipt_sha" >>"$GITHUB_OUTPUT"
printf 'Verified fixed Memos signed fixture Skopeo provenance\n' >&3
