#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Only a read-only source/dispatch check. No local or hosted mutation here.
set -euo pipefail

refuse() {
  echo "Numeric Echo release runtime-only dispatch/source refused" >&2
  exit 1
}
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted &&
   "${GITHUB_EVENT_NAME:-}" == workflow_dispatch &&
   "${GITHUB_REPOSITORY:-}" == Dantiox/ironcell &&
   "${GITHUB_REF:-}" == refs/heads/feat/ironcell-roadmap &&
   "${GITHUB_REF_TYPE:-}" == branch &&
   "${NUMERIC_BUILD_ONLY:-}" == false &&
   "${NUMERIC_HEALTH_ONLY:-}" == false &&
   "${NUMERIC_ECHO_PROOF_ONLY:-}" == false &&
   "${NUMERIC_ECHO_RELEASE_BUILD_ONLY:-}" == false &&
   "${NUMERIC_ECHO_RELEASE_ONLY:-}" == true &&
   "${EXPECTED_NUMERIC_SOURCE:-}" =~ ^[0-9a-f]{40}$ &&
   "${GITHUB_SHA:-}" == "$EXPECTED_NUMERIC_SOURCE" ]] || refuse
[[ "$(uname -m)" == x86_64 ]] || refuse
[[ "$(git rev-parse HEAD)" == "$EXPECTED_NUMERIC_SOURCE" ]] || refuse
git show "$EXPECTED_NUMERIC_SOURCE:Cargo.lock" | cmp -s Cargo.lock || refuse
test -z "$(git status --porcelain --untracked-files=no)" || refuse
printf '%s\n' "Exact feature numeric Echo release runtime-only source verified"
