#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Real packet tests without changing the enclosing host's networking.
set -euo pipefail
cd "$(dirname "$0")/.."
outer="$(readlink /proc/self/ns/net)"
exec unshare -Urn env IRONCELL_OUTER_NETNS="$outer" cargo test -p ironcelld --locked real_network_namespace_policy -- --ignored --nocapture
