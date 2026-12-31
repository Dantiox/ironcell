#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Real packet tests without changing the enclosing host's networking.
set -euo pipefail
cd "$(dirname "$0")/.."
outer="$(readlink /proc/self/ns/net)"
[[ -n "$outer" && "$(id -u)" != 0 ]]
# Build as the invoking user, never as root. The exact test executable
# alone enters a new namespace after the build completes.
binary="$(cargo test -p ironcelld --locked --no-run --message-format=json | python3 -c '
import json,sys
matches=[]
for line in sys.stdin:
    row=json.loads(line)
    if row.get("reason")=="compiler-artifact" and row.get("target",{}).get("name")=="ironcelld" and row.get("profile",{}).get("test") is True and row.get("executable"):
        matches.append(row["executable"])
assert len(matches)==1
print(matches[0])')"
[[ "$binary" = /* && -x "$binary" && ! -L "$binary" ]]
for fixture in real_network_namespace_policy real_network_namespace_internet_only real_network_namespace_bridge_mac; do
  [[ "$("$binary" --list --exact "network::tests::$fixture" | grep -Fxc "network::tests::$fixture: test")" = 1 ]]
  if [[ "${GITHUB_ACTIONS:-}" = true && "${RUNNER_ENVIRONMENT:-}" = github-hosted ]]; then
    # Hosted Ubuntu can prohibit unprivileged user namespaces. Only the
    # disposable network namespace runs with root; no privileged build.
    sudo unshare -n env IRONCELL_OUTER_NETNS="$outer" timeout 150 "$binary" --ignored --nocapture --exact "network::tests::$fixture"
  else
    unshare -Urn env IRONCELL_OUTER_NETNS="$outer" timeout 150 "$binary" --ignored --nocapture --exact "network::tests::$fixture"
  fi
done
