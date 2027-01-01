#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Stage only the exact debug fixture; Cargo can hard-link its public output.
# No runtime, network or host changes beyond this private workspace copy.
set -euo pipefail
umask 077
test "$#" = 0
base=target/numeric-echo-proof-fixture
source="$base/debug/ironcell-guestd"
stage="$base/staged"
destination="$stage/ironcell-guestd"
for parent in target "$base" "$base/debug"; do
  test -d "$parent"
  test ! -L "$parent"
  test "$(stat -c %u -- "$parent")" = "$(id -u)"
done
test -f "$source"
test ! -L "$source"
test "$(stat -c %u -- "$source")" = "$(id -u)"
size="$(stat -c %s -- "$source")"
[[ "$size" =~ ^[1-9][0-9]{0,8}$ ]]
test "$size" -le 134217728
before="$(sha256sum -- "$source" | cut -d ' ' -f1)"
[[ "$before" =~ ^[0-9a-f]{64}$ ]]
test ! -e "$stage"
test ! -L "$stage"
mkdir -m 700 -- "$stage"
test "$(stat -c '%u:%g:%a' -- "$stage")" = "$(id -u):$(id -g):700"
test ! -e "$destination"
test ! -L "$destination"
install -m 700 -- "$source" "$destination"
test -f "$destination"
test ! -L "$destination"
test "$(stat -c '%u:%g:%a:%h:%s' -- "$destination")" = "$(id -u):$(id -g):700:1:$size"
cmp -s -- "$source" "$destination"
test "$(sha256sum -- "$source" | cut -d ' ' -f1)" = "$before"
test "$(sha256sum -- "$destination" | cut -d ' ' -f1)" = "$before"
echo "Verified independent private numeric Echo debug fixture copy"
