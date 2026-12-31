#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-only
# Only closed literal diagnostics; never show runtime strings, paths or stdout/stderr.
stage=internal
package_group=none
fail() {
  trap - ERR
  case "${stage:-}" in
    hosted_context|hosted_identity|scratch|sources|apt_update|apt_install|musl_version|tool_owner|package_metadata|package_download|linker_presence|provision|sandbox_prepare|isolation_compile) ;;
    *) stage=internal ;;
  esac
  case "$stage:${package_group:-}" in
    package_metadata:sandbox|package_metadata:musl|package_metadata:compiler|package_download:sandbox|package_download:musl|package_download:compiler) ;;
    *) package_group=none ;;
  esac
  printf 'NOT VERIFIED: hosted oracle stage=%s package_group=%s\n' "$stage" "$package_group"
  exit 2
}
