# SPDX-License-Identifier: AGPL-3.0-only
# Read the actual process cgroup v2 limit, not a Podman inspect setting.
# Paths are fixed by the KVM caller; tests supply disposable file fixtures.
check_pids_limit() {
  local line group limit
  line=$(head -c 4097 "$1") || return 1
  test "${#line}" -le 4096 || return 1
  case "$line" in
    0::/*) group=${line#0::} ;;
    *) return 1 ;;
  esac
  case "$group" in
    *[!A-Za-z0-9_./-]*|*//*|*/./*|*/../*|*/.|*/..) return 1 ;;
  esac
  # The private cgroup namespace normally reports "/". If it reports a
  # subpath, require that exact path rather than accepting an ancestor limit.
  limit=$(head -c 16 "$2${group%/}/pids.max" && printf X) || return 1
  test "$limit" = '512
X'
}
