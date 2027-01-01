#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Held isolated hosted packet gate. Never invoke on the user's host.
set -euo pipefail
stage=preflight
trap 'printf "%s\n" "Registry acquisition packet fixture failed at preflight"; exit 1' ERR
cd "$(dirname "$0")/.."
if ! [[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted &&
        "${GITHUB_EVENT_NAME:-}" == workflow_dispatch && "${GITHUB_REPOSITORY:-}" == Dantiox/ironcell &&
        "${GITHUB_REF:-}" == refs/heads/feat/ironcell-roadmap && "${GITHUB_REF_TYPE:-}" == branch &&
        "${IRONCELL_REGISTRY_PACKET_FIXTURE:-}" == fixture-v1 &&
        "${GITHUB_SHA:-}" =~ ^[0-9a-f]{40}$ && "$(git rev-parse HEAD)" == "$GITHUB_SHA" &&
        "$(id -u)" != 0 && -z "$(git status --porcelain --untracked-files=no)" ]]; then
  printf '%s\n' "Registry acquisition packet fixture failed at preflight"
  exit 1
fi
outer="$(readlink /proc/self/ns/net)"
[[ "$outer" =~ ^net:\[[0-9]+\]$ ]]
export CARGO_TARGET_DIR="$PWD/target"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
# Build test executable as the invoking user. Only that exact executable
# is later called by the fixed Python driver in the disposable namespace.
if ! cargo test -p ironcelld --locked --no-run --message-format=json >"$work/build.json" 2>"$work/build.log"; then
  printf '%s\n' "Registry acquisition packet fixture failed at preflight"
  exit 1
fi
binary="$(python3 -B - "$work/build.json" <<'PY'
import json,sys
matches=[]
with open(sys.argv[1]) as f:
 for line in f:
  row=json.loads(line)
  if row.get("reason")=="compiler-artifact" and row.get("target",{}).get("name")=="ironcelld" and row.get("profile",{}).get("test") is True and row.get("executable"):
   matches.append(row["executable"])
assert len(matches)==1
print(matches[0])
PY
)"
[[ "$binary" = /* && -x "$binary" && ! -L "$binary" ]]
binary="$(realpath -e -- "$binary")"
test_name=network::registry_acquisition::tests::real_registry_acquisition_packet_planner
[[ "$("$binary" --list --exact "$test_name" | grep -Fxc "$test_name: test")" = 1 ]]
# Revoke and expiry are separate fresh kernel namespaces/epochs; never
# re-open the same mark/conntrack state. All tool output stays private.
for phase in revoke expiry; do
  if ! sudo -n unshare -n env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C LANG=C \
      GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted GITHUB_EVENT_NAME=workflow_dispatch \
      IRONCELL_REGISTRY_PACKET_FIXTURE=fixture-v1 IRONCELL_REGISTRY_PACKET_OUTER_NETNS="$outer" \
      timeout --foreground --kill-after=15 150 python3 -B scripts/registry-acquisition-packet-fixture.py "$binary" "$phase" \
      >"$work/$phase.log" 2>/dev/null; then
    # Only a single exact closed failure marker is public, never raw logs.
    grep -Ex 'Registry acquisition packet fixture failed at (preflight|topology|renderer|renderer-invoke|renderer-output|render-base|render-identities|render-closed|render-physical|network-setup|witness|service-ready|closed|open|tuple-mark-dnat|physical-spoof|physical-ipv6|established|revoke|expiry|same-name-index|sibling|cleanup)' "$work/$phase.log" >"$work/failure" || true
    if [[ "$(wc -l < "$work/failure")" = 1 ]]; then cat "$work/failure"; else printf '%s\n' 'Registry acquisition packet fixture failed at preflight'; fi
    exit 1
  fi
  if [[ "$(wc -l < "$work/$phase.log")" != 1 ]] || ! grep -Fxq 'Registry acquisition packet fixture completed' "$work/$phase.log"; then
    printf '%s\n' "Registry acquisition packet fixture failed at $phase"
    exit 1
  fi
done
printf '%s\n' 'Registry acquisition packet fixture completed'
