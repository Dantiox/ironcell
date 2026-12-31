#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Fixed CI-only NGINX observer receipt; never display response data."""
import json
import re
import sys

LIMIT=4096
SUCCESS={"verified":True,"root_readonly":True,"tmpfs_rw_nosuid_nodev_noexec":True,
         "tmpfs_bytes":16777216,"tmpfs_mode":"1777","no_unapproved_writable_mounts":True,
         "uid101":True,"write_probe_performed":False}
CATEGORIES=frozenset(("inspect_first","process_stat_before","process_uid","process_mountinfo",
                      "mount_contract","tmpfs_contract","generated_file_identity","masked_device_identity",
                      "process_stability","inspect_second","identity_stability","timeout",
                      "mountinfo_malformed","mount_target_ambiguous","mount_access_ambiguous","mount_root_writable",
                      "mount_tmpfs_flags","mount_proc_sys","mount_cgroup","mount_unexpected_writable","mount_unexpected_writable_kernel",
                      "mount_root_missing","mount_tmp_missing","mount_proc_sys_missing","mount_cgroup_missing",
                      "mount_standard_device_contract"))

def unique(pairs):
    out={}
    for key,value in pairs:
        if key in out:raise ValueError("duplicate receipt key")
        out[key]=value
    return out

def reject_constant(_):
    raise ValueError("invalid receipt number")

def receipt(status,raw):
    if not re.fullmatch(r"[0-9]{3}",status) or not 0<len(raw)<=LIMIT:
        return False,None
    try:
        value=json.loads(raw,object_pairs_hook=unique,parse_constant=reject_constant)
    except (ValueError,TypeError,UnicodeError,RecursionError):
        return False,None
    if type(value) is not dict:
        return False,None
    if status=="200":
        return (value.keys()==SUCCESS.keys() and all(
            type(value[k]) is type(v) and value[k]==v for k,v in SUCCESS.items())),None
    if status=="503" and value.keys()=={"error","category"}:
        category=value["category"]
        if value["error"]=="readonly fixture observation not verified" and type(category) is str and category in CATEGORIES:
            return False,category
    return False,None

def main():
    if len(sys.argv)!=2:return 1
    ok,category=receipt(sys.argv[1],sys.stdin.buffer.read(LIMIT+1))
    if category is not None:print("Readonly fixture observer rejected at "+category)
    return 0 if ok else 1

if __name__=="__main__":
    raise SystemExit(main())
