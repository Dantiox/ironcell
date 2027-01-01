#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Pure/offline preparation of an owned ext4 clone for a disposable fixture.

No network, VM, mount, loop device, credential or guest executable change.
The caller independently obtains current checked DNS receipts, verifies
same mapping after boot and binds the exact mapping to the TLS-only lease.
"""
import hashlib
import importlib.util
import ipaddress
import os
from pathlib import Path
import re
import stat

ROOT=Path(__file__).resolve().parent
def load(name,file):
    spec=importlib.util.spec_from_file_location(name,ROOT/file)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module
seed=load("sealed_hosts_seed_helpers","kvm-app-seed-disk.py")
prior=load("sealed_hosts_prior_helpers","kvm-numeric-echo-release.py")
require=seed.require
HOSTS="/etc/hosts"
NSS="/etc/nsswitch.conf"
MAX_HOSTS=8192
MAX_NSS=32768
MAX_DISK=8<<30
LOCAL_NAMES=frozenset(("localhost","localhost.localdomain","localhost4","localhost4.localdomain4",
                      "localhost6","localhost6.localdomain6","ip6-localhost","ip6-loopback"))
BASE_LOCAL=b"127.0.0.1 localhost localhost.localdomain\n::1 localhost localhost.localdomain\n"


def canonical_map(addresses):
    checked=prior.checked_addresses(addresses)
    return {name:sorted(checked[name],key=ipaddress.IPv4Address) for name in prior.HOSTS}


def checked_nss(raw):
    require(type(raw) is bytes and 0<len(raw)<=MAX_NSS and b"\0" not in raw and b"\r" not in raw,
            "unsupported NSS config")
    text=raw.decode("ascii")
    rows=[]
    for line in text.splitlines():
        content=line.split("#",1)[0].strip()
        if re.match(r"^hosts\s*:",content):
            rows.append(content.split(":",1)[1].split())
    require(len(rows)==1 and rows[0] and rows[0][0]=="files","unsupported hosts NSS order")
    # Default NSS files SUCCESS returns; no override may follow files.
    # Later known modules/actions are irrelevant for these exact names,
    # but unfamiliar syntax/config is deliberately refused.
    allowed={"dns","resolve","myhostname","mdns4_minimal","mdns_minimal","mdns4","mdns"}
    actions={"[NOTFOUND=return]","[!UNAVAIL=return]","[UNAVAIL=continue]"}
    previous=False
    for token in rows[0][1:]:
        if token in allowed:
            previous=True
        elif token in actions and previous:
            previous=False
        else:
            raise ValueError("unsupported hosts NSS service")
    return True


def mapping_bytes(original,addresses):
    checked=canonical_map(addresses)
    if original is None:
        original=BASE_LOCAL
    require(type(original) is bytes and 0<len(original)<=MAX_HOSTS and b"\0" not in original and b"\r" not in original,
            "unsupported original hosts")
    text=original.decode("ascii")
    local=[]
    seen=set()
    for line in text.splitlines():
        content=line.split("#",1)[0].split()
        if not content:continue
        require(len(content)>=2 and content[0] in ("127.0.0.1","::1")
                and all(name in LOCAL_NAMES for name in content[1:]),"unsupported original hosts entries")
        for name in content[1:]:
            require((content[0],name) not in seen,"duplicate original hosts entry")
            seen.add((content[0],name))
        local.append(" ".join(content))
    require(("127.0.0.1","localhost") in seen,"missing local hosts record")
    rows=local+[f"{ip} {name}" for name in prior.HOSTS for ip in checked[name]]
    data=("\n".join(rows)+"\n").encode("ascii")
    require(len(data)<=MAX_HOSTS,"hosts mapping bound")
    return data


def _private_work(work):
    require(type(work) is Path or isinstance(work,Path),"private work path")
    require(work.is_absolute() and work.resolve()==work and seed.safe(work)==str(work),"private work path")
    metadata=work.lstat()
    require(stat.S_ISDIR(metadata.st_mode) and metadata.st_uid==os.geteuid()
            and stat.S_IMODE(metadata.st_mode)==0o700,"private work directory")


def _etc(image):
    _,kind,raw=seed.inode_kind(image,"/etc")
    require(kind==b"directory" and re.findall(rb"Type:\s+directory\s+Mode:\s+([0-7]{4})\b",raw)==[b"0755"]
            and re.findall(rb"User:\s+(\d+)\s+Group:\s+(\d+)\s+Project:\s+(\d+)\b",raw)==[(b"0",b"0",b"0")],
            "unsafe etc directory")


def _config(image,path,target,limit):
    info=seed.extract(image,path,target,limit)
    require(info[:4]==(0o644,0,0,0) and info[4]>0,"unsafe config metadata")
    raw=target.read_bytes()
    require(len(raw)==info[4],"config changed")
    return raw


def _exec_snapshot(image,work):
    # Read-only exact fixed artifacts; retain bytes/metadata/SELinux labels
    # hashes, not any app data or secrets.
    return tuple((item["sha"],item["mode"],item["uid"],item["gid"],item["project"],item["label"])
              for item in (seed.capture(image,seed.INIT,work,"init"),seed.capture(image,seed.AGENT,work,"guestd")))


def prepare_hosts_clone(stock,work,expected_root,addresses):
    """Create work/rootfs.ext4 only from verified stock; never modify stock.

    Caller owns and discards private work on any failure. The resulting
    clone is a DNS-config fixture, not evidence that default production
    resolver behavior or image acquisition succeeds.
    """
    _private_work(work)
    require(isinstance(stock,Path) and stock.is_absolute() and stock.resolve()==stock
            and seed.safe(stock)==str(stock),"stock path")
    require(type(expected_root) is tuple and len(expected_root)==2
            and type(expected_root[0]) is str and re.fullmatch(r"[a-f0-9]{64}",expected_root[0])
            and expected_root[0]!="0"*64 and type(expected_root[1]) is int and 0<expected_root[1]<=MAX_DISK,
            "stock identity")
    checked=canonical_map(addresses)
    source_stat=stock.lstat()
    require(stat.S_ISREG(source_stat.st_mode) and source_stat.st_nlink==1
            and seed.digest(stock,MAX_DISK)==expected_root,"stock identity mismatch")
    disk=work/"rootfs.ext4"
    require(not disk.exists() and not disk.is_symlink(),"existing clone")
    pre=work/"hosts-before";pre.mkdir(mode=0o700)
    post=work/"hosts-after";post.mkdir(mode=0o700)
    seed.run(["cp","--reflink=auto","--sparse=always","--",str(stock),str(disk)],120)
    os.chmod(disk,0o600)
    ds=disk.lstat()
    require(stat.S_ISREG(ds.st_mode) and ds.st_uid==os.geteuid() and ds.st_nlink==1
            and stat.S_IMODE(ds.st_mode)==0o600 and not os.path.samefile(stock,disk)
            and seed.digest(disk,MAX_DISK)==expected_root,"clone mismatch")
    seed.fsck(disk)
    _etc(disk)
    before=_exec_snapshot(disk,pre)
    nss=_config(disk,NSS,pre/"nsswitch",MAX_NSS);checked_nss(nss)
    original=None
    label=None
    if seed.exists(disk,HOSTS):
        original=_config(disk,HOSTS,pre/"hosts",MAX_HOSTS)
        label=seed.attrs(disk,HOSTS,pre/"hosts.selinux")
    data=mapping_bytes(original,checked)
    target=work/"fixed-hosts"
    with target.open("xb") as stream:stream.write(data)
    target.chmod(0o600)
    require(target.lstat().st_nlink==1,"mapping file link")
    if original is not None:
        seed.debug(disk,"rm "+HOSTS,write=True)
    seed.absent(disk,HOSTS)
    seed.debug(disk,f"write {seed.safe(target)} {HOSTS}",write=True)
    for command in (f"sif {HOSTS} mode 0100644",f"sif {HOSTS} uid 0",f"sif {HOSTS} gid 0"):
        seed.debug(disk,command,write=True)
    if label is not None:
        seed.debug(disk,f"ea_set -f {seed.safe(pre/'hosts.selinux')} {HOSTS} security.selinux",write=True)
    _etc(disk)
    require(_config(disk,HOSTS,post/"hosts",MAX_HOSTS)==data
            and seed.attrs(disk,HOSTS,post/"hosts.selinux")==label
            and _config(disk,NSS,post/"nsswitch",MAX_NSS)==nss
            and _exec_snapshot(disk,post)==before,"clone config or executable mismatch")
    seed.fsck(disk)
    final_stat=stock.lstat()
    require((final_stat.st_dev,final_stat.st_ino,final_stat.st_nlink,final_stat.st_size)
            ==(source_stat.st_dev,source_stat.st_ino,1,source_stat.st_size)
            and seed.digest(stock,MAX_DISK)==expected_root and not os.path.samefile(stock,disk),
            "stock changed")
    return disk,hashlib.sha256(data).hexdigest()
