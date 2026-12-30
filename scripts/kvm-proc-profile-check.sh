# SPDX-License-Identifier: AGPL-3.0-only
check_mountinfo_profile() {
  local data bytes
  # Preserve newlines with a final sentinel and count actual bytes, so a
  # truncated tail cannot hide an extra/writable nested mount.
  data=$(head -c 65537 "$1" && printf X) || return 1
  bytes=$(printf '%s' "$data" | wc -c) || return 1
  test "$bytes" -le 65537 || return 1
  case "$data" in
    *'
X') ;;
    *) return 1 ;;
  esac
  printf '%s' "${data%X}" | awk "$2"
}

same_null_device() {
  # Linux null is major 1, minor 3. Other character devices are not null.
  test "$1" = 1:3 && test "$2" = "$1"
}

check_masked_entry() {
  local device
  test ! -L "$1" && test -c "$1" || return 1
  # stat is metadata only; never open /proc/kcore or /proc/keys.
  device=$(stat -c '%t:%T' "$1") || return 1
  same_null_device "$2" "$device"
}

check_masked_proc() {
  local null_device name found
  test ! -L "$2" && test -c "$2" || return 1
  null_device=$(stat -c '%t:%T' "$2") || return 1
  same_null_device "$null_device" "$null_device" || return 1
  found=0
  for name in kcore keys; do
    test ! -L "$1/$name" || return 1
    if test -e "$1/$name"; then
      check_masked_entry "$1/$name" "$null_device" || return 1
      found=1
    fi
  done
  if test "$found" -ne 1; then
    echo "Known masked proc objects absent; cannot verify mask" >&2
    return 1
  fi
}
