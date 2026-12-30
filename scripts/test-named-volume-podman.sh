#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Isolated offline Podman compatibility fixture. Requires Linux x86_64,
# Podman and cc/assembler; no external image, network or live state.
# Rootful execution is allowed only on the fresh GitHub-hosted CI runner
# (which can restrict unprivileged user namespaces).
set -euo pipefail
if (( EUID == 0 )); then
  test "${GITHUB_ACTIONS:-}" = true && test "${RUNNER_ENVIRONMENT:-}" = github-hosted || {
    echo "Rootful fixture requires a disposable GitHub-hosted runner" >&2
    exit 1
  }
fi
tmp=$(mktemp -d)
mkdir -p "$tmp/root" "$tmp/run" "$tmp/rootfs/data"
pp() { podman --root "$tmp/root" --runroot "$tmp/run" --storage-driver vfs "$@"; }
cleanup() {
  # Only the isolated fixture store and exact fixture names are used.
  pp rm -f writer reader >/dev/null 2>&1 || true
  pp volume rm -f collision fixture-volume >/dev/null 2>&1 || true
  if (( EUID == 0 )); then rm -rf -- "$tmp"; else podman unshare rm -rf -- "$tmp"; fi
}
trap cleanup EXIT
cat > "$tmp/fixture.S" <<'ASM'
.global _start
.section .text
_start:
mov 16(%rsp),%rax
cmpb $'w',(%rax)
jne read_mode
mov $257,%rax
mov $-100,%rdi
lea filename(%rip),%rsi
mov $577,%rdx
mov $384,%r10
syscall
test %rax,%rax
js bad
mov %rax,%rdi
mov $1,%rax
lea payload(%rip),%rsi
mov $7,%rdx
syscall
cmp $7,%rax
jne bad
jmp good
read_mode:
mov $257,%rax
mov $-100,%rdi
lea filename(%rip),%rsi
xor %rdx,%rdx
syscall
test %rax,%rax
js bad
mov %rax,%rdi
xor %rax,%rax
lea buffer(%rip),%rsi
mov $8,%rdx
syscall
cmp $7,%rax
jne bad
lea payload(%rip),%rsi
lea buffer(%rip),%rdi
mov $7,%rcx
repe cmpsb
jne bad
good:
xor %rdi,%rdi
jmp exit
bad:
mov $1,%rdi
exit:
mov $60,%rax
syscall
.section .rodata
filename: .asciz "/data/result"
payload: .ascii "persist"
.section .bss
buffer: .skip 8
ASM
cc -nostdlib -static -o "$tmp/rootfs/fixture" "$tmp/fixture.S"
# Prove --ignore cannot silently relabel a colliding unmanaged volume.
pp volume create --label unrelated=yes collision
pp volume create --ignore --driver local --label io.ironcell.volume.owner=fixture collision
pp volume inspect collision | python3 -c 'import json,sys; v,=json.load(sys.stdin); assert v["Labels"]=={"unrelated":"yes"}'
pp volume create --ignore --driver local --label io.ironcell.volume.owner=fixture --label io.ironcell.volume.claim=data --label io.ironcell.volume.schema=1 fixture-volume
pp volume inspect fixture-volume | python3 -c 'import json,sys; v,=json.load(sys.stdin); assert v["Name"]=="fixture-volume" and v["Driver"]=="local" and not v["Options"]; assert v["Labels"]=={"io.ironcell.volume.owner":"fixture","io.ironcell.volume.claim":"data","io.ironcell.volume.schema":"1"}'
pp create --name writer --network none --security-opt label=disable --volume fixture-volume:/data:nocopy --rootfs "$tmp/rootfs" /fixture write
pp container inspect --format '{{json .Mounts}}' writer | python3 -c 'import json,sys; m,=json.load(sys.stdin); assert (m["Type"],m["Name"],m["Destination"],m["RW"])==("volume","fixture-volume","/data",True)'
pp start -a writer
pp rm -f writer
pp create --name reader --network none --security-opt label=disable --volume fixture-volume:/data:nocopy --rootfs "$tmp/rootfs" /fixture read
pp start -a reader
pp rm -f reader
echo "PASS: named volume bytes persisted after container removal/replacement"
