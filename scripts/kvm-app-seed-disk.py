#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Seed-only private unmounted ext4 clone, exact fixture injection/restoration."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("seed_direct",ROOT/"scripts/kvm-direct-app-paired-probe.py")
direct=importlib.util.module_from_spec(spec);spec.loader.exec_module(direct)
require=direct.require
run=direct.run
digest=direct.digest
INIT="/sbin/init"
AGENT=direct.GUESTD
SECCOMP="/usr/share/containers/seccomp.json"
HALT_MARKER="/run/ironcell-guest/app-prefetch-halt.ready"
HALT_SERIAL=b"IRONCELL_APP_SEED_ROOTFS_RO_V1"
FIXTURE_MARKERS=(b"/guest/v1/kvm/app-prefetch",b"paired_app_prefetch_v1",
                 b"/guest/v1/kvm/app-prefetch-halt",b"paired_app_prefetch_halt_v1")
AUTH_ABSENT=("/root/.docker/config.json","/root/.dockercfg","/root/.config/containers/auth.json",
             "/run/containers/0/auth.json","/run/user/0/containers/auth.json",
             "/run/ironcell-guest/app-prefetch-v1",HALT_MARKER,
             "/run/ironcell-guest/token.sha256","/var/lib/containers/storage/auth.json")
INIT_TAIL=b'''exec unshare --user --map-users=0:0:65536 --map-groups=0:0:65536 --mount --propagation private /usr/local/bin/ironcell-guestd \\
  --listen "0.0.0.0:$AGENT_PORT" \\
  --token-hash-file /run/ironcell-guest/token.sha256
'''
SEED_TAIL=INIT_TAIL.removeprefix(b"exec ").rstrip(b"\n")+b''' &
seed_child=$!
seed_marker=/run/ironcell-guest/app-prefetch-halt.ready
seed_deadline=$((SECONDS+480))
while [[ ! -e "$seed_marker" && ! -L "$seed_marker" ]]; do
  kill -0 "$seed_child"
  [[ "$SECONDS" -lt "$seed_deadline" ]]
  sleep 0.2
done
# This is the initial guest PID 1, outside the agent's user/mount namespace.
[[ "$(stat -f -c %T /run)" == tmpfs ]]
[[ -f "$seed_marker" && ! -L "$seed_marker" ]]
[[ "$(stat -c '%u:%g:%a:%s' "$seed_marker")" == 0:0:600:28 ]]
[[ "$(< "$seed_marker")" == paired_app_prefetch_halt_v1 ]]
# The authenticated fixed halt reply must be sent before the owned child stops.
sleep 1
kill -TERM "$seed_child"
if wait "$seed_child"; then :; else
  seed_exit=$?
  [[ "$seed_exit" == 143 ]]
fi
rm -- "$seed_marker"
sync
mount -o remount,ro /
seed_root_count=0
while read -r seed_device seed_target seed_fs seed_options seed_rest; do
  if [[ "$seed_target" == / ]]; then
    [[ "$seed_fs" == ext4 && ",$seed_options," == *,ro,* && ",$seed_options," != *,rw,* ]]
    ((++seed_root_count))
  fi
done < /proc/mounts
[[ "$seed_root_count" == 1 ]]
sync
printf 'IRONCELL_APP_SEED_ROOTFS_RO_V1\\n' > /dev/ttyS0
# Host waits for the read-only marker and shuts down its own VMM.
while :; do sleep 60; done
'''
LIMITS={INIT:65536,AGENT:128<<20,SECCOMP:1<<20}
STORE="/var/lib/containers/storage"

def transform_init(data):
    require(data.startswith(b"#!/usr/bin/env bash\nset -euo pipefail\n") and
            len(data)<=LIMITS[INIT] and b"\0" not in data and b"\r" not in data and
            data.endswith(INIT_TAIL) and data.count(INIT_TAIL)==1 and
            b"app-prefetch-halt" not in data,"stock-init-tail")
    return data[:-len(INIT_TAIL)]+SEED_TAIL

def debug(image,command,write=False,limit=8192,merged=False):
    args=["debugfs"]
    if write:args.append("-w")
    args+=["-R",command,str(image)]
    return run(args,timeout=30,limit=limit,merge_stderr=merged,env=dict(os.environ,LC_ALL="C"))

def safe(path):
    require(re.fullmatch(r"/[A-Za-z0-9_./-]+",str(path)) is not None,"debugfs-path")
    return str(path)

def file_info(image,path,limit):
    raw=debug(image,"stat "+path)
    mode=re.search(rb"Type:\s+regular\s+Mode:\s+([0-7]{4})\b",raw)
    owner=re.search(rb"User:\s+(\d+)\s+Group:\s+(\d+)\s+Project:\s+(\d+)\s+Size:\s+(\d+)\b",raw)
    links=re.search(rb"Links:\s+(\d+)\b",raw)
    require(mode and owner and links and links[1]==b"1" and 0<=int(owner[4])<=limit,"seed-file-metadata")
    return (int(mode[1],8),int(owner[1]),int(owner[2]),int(owner[3]),int(owner[4]))

def absent(image,path):
    raw=debug(image,"stat "+path,merged=True)
    require(b"File not found by ext2_lookup" in raw and b"Inode:" not in raw,"seed-path-not-absent")

def exists(image,path):
    raw=debug(image,"stat "+path,merged=True)
    if b"Inode:" in raw and b"File not found by ext2_lookup" not in raw:return True
    require(b"File not found by ext2_lookup" in raw and b"Inode:" not in raw,"seed-path-unknown")
    return False

def extract(image,path,target,limit):
    info=file_info(image,path,limit)
    debug(image,f"dump {path} {safe(target)}")
    s=target.lstat()
    require(stat.S_ISREG(s.st_mode) and s.st_size==info[4],"seed-dump-metadata")
    return info

def attrs(image,path,target):
    raw=debug(image,"ea_list "+path)
    lines=[line.strip() for line in raw.splitlines() if line.strip()]
    if not lines or lines==[b"Extended attributes:"]:return None
    require(len(lines)==2 and lines[0]==b"Extended attributes:" and
            re.fullmatch(rb"security\.selinux \(\d+\) = .+",lines[1]),"seed-unknown-xattr")
    debug(image,f"ea_get -f {safe(target)} {path} security.selinux")
    s=target.lstat()
    require(stat.S_ISREG(s.st_mode) and 0<s.st_size<=4096,"seed-xattr-size")
    return target.read_bytes()

def capture(image,path,work,name):
    target=work/name
    info=extract(image,path,target,LIMITS[path])
    require(info[:4]==(0o755,0,0,0) and info[4]>0,"seed-root-owned-executable")
    label_path=work/(name+".selinux")
    label=attrs(image,path,label_path)
    return dict(file=target,mode=info[0],uid=info[1],gid=info[2],project=info[3],
                sha=digest(target,LIMITS[path])[0],label=label,label_path=label_path)

def inode_kind(image,path):
    raw=debug(image,"stat "+path)
    rows=re.findall(rb"(?m)^Inode:\s+([1-9][0-9]*)\s+Type:\s+(regular|directory|symlink)\s+Mode:",raw)
    require(len(rows)==1,"seed-mutation-type")
    return int(rows[0][0]),rows[0][1],raw

def require_fixed_link(kind,raw,target):
    require(kind==b"symlink" and
            re.findall(rb'(?m)^Fast link dest: "([^"\r\n]+)"$',raw)==[target] and
            re.findall(rb"(?m)^Links:\s+(\d+)\b",raw)==[b"1"],"seed-mutation-link")

def mutation_path(image,path):
    # debugfs stat follows intermediate symlinks, but its rm/write use
    # a different parent lookup. On Fedora's usrmerge layout, rm /sbin/init
    # can even clear the link count before failing to remove the directory
    # entry. Never mutate through that alias. Resolve only the fixed distro
    # layout, reject any other link, and prove that both names identify
    # the same regular inode.
    require(path in (INIT,AGENT),"seed-replace-path")
    if path==INIT:
        _,kind,raw=inode_kind(image,"/sbin")
        if kind==b"directory":
            target=INIT
        else:
            require_fixed_link(kind,raw,b"usr/sbin")
            require(inode_kind(image,"/usr")[1]==b"directory","seed-mutation-parent")
            _,second_kind,second_raw=inode_kind(image,"/usr/sbin")
            if second_kind==b"directory":
                target="/usr/sbin/init"
            else:
                # Fedora's Unify_bin_and_sbin transition added precisely
                # this second relative short link, not arbitrary resolution.
                require_fixed_link(second_kind,second_raw,b"bin")
                require(inode_kind(image,"/usr/bin")[1]==b"directory","seed-mutation-parent")
                target="/usr/bin/init"
    else:
        for parent in ("/usr","/usr/local","/usr/local/bin"):
            require(inode_kind(image,parent)[1]==b"directory","seed-mutation-parent")
        target=AGENT
    alias=inode_kind(image,path)
    canonical=inode_kind(image,target)
    require(alias[1]==canonical[1]==b"regular" and alias[0]==canonical[0],"seed-mutation-alias")
    if target=="/usr/bin/init":
        middle=inode_kind(image,"/usr/sbin/init")
        require(middle[:2]==canonical[:2],"seed-mutation-alias")
    return target

def replace_file(image,path,source,meta,verify_dir,name):
    # Only the private clone is supplied; fixed paths, byte-identical
    # root-owned executable metadata and known SELinux label restored.
    target=mutation_path(image,path)
    debug(image,"rm "+target,write=True)
    # debugfs may return zero despite a command failure. Independently
    # require the old directory entry gone before writing; no fallback.
    absent(image,target)
    if target!=path:absent(image,path)
    if target=="/usr/bin/init":absent(image,"/usr/sbin/init")
    debug(image,f"write {safe(source)} {target}",write=True)
    require(mutation_path(image,path)==target,"seed-mutation-alias")
    for command in (f"sif {target} mode 0100755",f"sif {target} uid 0",f"sif {target} gid 0"):
        debug(image,command,write=True)
    if meta["label"] is not None:
        debug(image,f"ea_set -f {safe(meta['label_path'])} {target} security.selinux",write=True)
    require(mutation_path(image,path)==target,"seed-mutation-alias")
    current=capture(image,path,verify_dir,name)
    require(current["sha"]==digest(source,LIMITS[path])[0] and current["label"]==meta["label"],
            "seed-replace-verification")
    return current

def fixture_identity(path):
    sha,size=digest(path,128<<20)
    with path.open("rb") as f:raw=f.read(size+1)
    require(len(raw)==size and raw[:6]==b"\x7fELF\x02\x01" and raw[18:20]==b"\x3e\x00"
            and all(marker in raw for marker in FIXTURE_MARKERS),"seed-fixture-identity")
    return sha

def fsck(image):
    run(["e2fsck","-fn",str(image)],timeout=120,limit=32768,merge_stderr=True)

def prepare(stock,fixture,work,expected_root,progress=lambda _:None):
    disk=work/"prepared.ext4"
    require(not disk.exists() and digest(stock)==expected_root,"seed-stock-identity")
    fixture_sha=fixture_identity(fixture)
    originals=work/"originals";originals.mkdir(mode=0o700)
    progress("outer-disk-init")
    original_init=capture(stock,INIT,originals,"init")
    progress("outer-disk-agent")
    original_agent=capture(stock,AGENT,originals,"guestd")
    require(original_agent["sha"]!=fixture_sha,"seed-fixture-not-distinct")
    with original_agent["file"].open("rb") as f:
        raw=f.read(LIMITS[AGENT]+1)
    require(len(raw)<=LIMITS[AGENT] and not any(marker in raw for marker in FIXTURE_MARKERS),"stock-fixture-marker")
    progress("outer-disk-auth")
    for path in AUTH_ABSENT:absent(stock,path)
    progress("outer-disk-seccomp")
    sec=originals/"seccomp.json";extract(stock,SECCOMP,sec,LIMITS[SECCOMP])
    sec_sha=digest(sec,LIMITS[SECCOMP])[0]
    progress("outer-disk-clone")
    run(["cp","--reflink=auto","--sparse=always","--",str(stock),str(disk)],120)
    os.chmod(disk,0o600)
    require(not os.path.samefile(stock,disk) and digest(disk)==expected_root,"seed-private-clone")
    # Grow only this detached clone; no host filesystem mount or loop device.
    require(expected_root[1]<=direct.DISK_BYTES,"seed-stock-size")
    if expected_root[1]<direct.DISK_BYTES:
        os.truncate(disk,direct.DISK_BYTES)
        run(["resize2fs",str(disk)],timeout=120,merge_stderr=True)
    fsck(disk)
    progress("outer-disk-inject")
    wrapper=work/"seed-init";wrapper.write_bytes(transform_init(original_init["file"].read_bytes()))
    wrapper.chmod(0o755)
    verify=work/"injected";verify.mkdir(mode=0o700)
    progress("outer-disk-inject-init")
    replace_file(disk,INIT,wrapper,original_init,verify,"init")
    progress("outer-disk-inject-agent")
    replace_file(disk,AGENT,fixture,original_agent,verify,"guestd")
    progress("outer-disk-inject")
    fsck(disk)
    require(digest(stock)==expected_root,"seed-stock-mutated")
    return disk,original_init,original_agent,sec_sha,fixture_sha

def directory_entries(image,path):
    if not exists(image,path):return set()
    raw=debug(image,"ls -p "+path,limit=32768)
    names=set()
    for line in raw.splitlines():
        if not line:continue
        row=line.split(b"/")
        require(len(row)==8 and row[0]==b"" and row[-1]==b"" and row[1].isdigit()
                and re.fullmatch(rb"[0-7]+",row[2]) and row[3].isdigit() and row[4].isdigit(),
                "seed-store-directory")
        name=row[5].decode("ascii")
        if name in (".",".."):continue
        require(re.fullmatch(r"[A-Za-z0-9_.-]+",name) and name not in names,"seed-store-entry")
        names.add(name)
    return names

def read_store_json(image,path,work,name):
    target=work/name
    extract(image,path,target,1<<20)
    return json.loads(target.read_bytes(),object_pairs_hook=direct.ev.unique_pairs,
                      parse_constant=lambda _:require(False,"seed-store-nonfinite"))

def verify_storage(image,work):
    # Live seed receipt is authoritative for external containers and mounts;
    # after clean RO halt, independently inspect fixed persistent vfs store
    # metadata. Do not mount, execute Podman or read arbitrary layer files.
    containers=directory_entries(image,STORE+"/vfs-containers")
    require(containers.issubset({"containers.json","containers.lock"}),"seed-container-store-nonempty")
    if "containers.json" in containers:
        require(read_store_json(image,STORE+"/vfs-containers/containers.json",work,"containers.json") in ([],None),
                "seed-container-records")
    require(not directory_entries(image,STORE+"/volumes"),"seed-volume-store-nonempty")
    images=read_store_json(image,STORE+"/vfs-images/images.json",work,"images.json")
    expected={item["config_sha256"]: "sha256:"+item["manifest_sha256"] for item in direct.ev.IMAGES.values()}
    require(isinstance(images,list) and len(images)==2,"seed-image-store-count")
    ids=set()
    for item in images:
        require(isinstance(item,dict) and item.get("id") in expected and item["id"] not in ids,
                "seed-image-store-identity")
        ids.add(item["id"])
        # Some storage versions omit the cached primary digest. Exact live
        # receipt binds manifest; if persisted, it must agree independently.
        require(item.get("digest",expected[item["id"]])==expected[item["id"]],"seed-image-store-digest")
    require(ids==set(expected),"seed-image-store-identity")
    for path in AUTH_ABSENT:absent(image,path)

def restore(stock,disk,work,original_init,original_agent,sec_sha,fixture_sha,expected_root):
    # Called only after owned VMM exit, confirmed guest root read-only and
    # a successful detached read-only fsck. Never repair a failed image.
    fsck(disk)
    offline=work/"offline";offline.mkdir(mode=0o700)
    verify_storage(disk,offline)
    current_agent=capture(disk,AGENT,offline,"seed-guestd")
    current_init=capture(disk,INIT,offline,"seed-init")
    require(current_agent["sha"]==fixture_sha and current_init["file"].read_bytes()==transform_init(original_init["file"].read_bytes()),
            "seed-fixture-drift")
    restored=work/"restored";restored.mkdir(mode=0o700)
    init=replace_file(disk,INIT,original_init["file"],original_init,restored,"init")
    agent=replace_file(disk,AGENT,original_agent["file"],original_agent,restored,"guestd")
    require(init["sha"]==original_init["sha"] and agent["sha"]==original_agent["sha"],"seed-release-restore")
    with agent["file"].open("rb") as f:raw=f.read(LIMITS[AGENT]+1)
    require(len(raw)<=LIMITS[AGENT] and not any(marker in raw for marker in FIXTURE_MARKERS),"seed-fixture-remains")
    sec=restored/"seccomp.json";extract(disk,SECCOMP,sec,LIMITS[SECCOMP])
    require(digest(sec,LIMITS[SECCOMP])[0]==sec_sha,"seed-seccomp-drift")
    for path in AUTH_ABSENT:absent(disk,path)
    fsck(disk)
    require(digest(stock)==expected_root and disk.stat().st_size==direct.DISK_BYTES,"seed-final-stock-or-size")
    return {AGENT:agent["sha"],INIT:init["sha"],SECCOMP:sec_sha}
