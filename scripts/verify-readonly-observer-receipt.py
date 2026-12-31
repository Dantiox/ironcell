#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Fixed CI-only read-only profile observer receipts; never display response data."""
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

PROFILE_SUCCESS={
    "nginx":SUCCESS,
    "whoami":{"verified":True,"root_readonly":True,"no_writable_application_mounts":True,
              "tmp_run_var_tmp_readonly_or_absent":True,"uid_gid_65534":True,"zero_capabilities":True,
              "no_new_privileges":True,"seccomp_filter":True,"cgroup_readonly":True,"write_probe_performed":False},
    "cyberchef":{"verified":True,"root_readonly":True,"tmpfs_rw_nosuid_nodev_noexec":True,"tmpfs_bytes":16777216,
                 "tmpfs_mode":"1777","no_unapproved_writable_mounts":True,"uid_gid_101":True,"zero_capabilities":True,
                 "no_new_privileges":True,"seccomp_filter":True,"cgroup_readonly":True,"pids_limit":512,"write_probe_performed":False},
}
PROFILE_CATEGORIES={"nginx":CATEGORIES,"cyberchef":CATEGORIES,
                    "whoami":frozenset(("mount_standard_device_contract","observation_contract","timeout"))}
PROFILE_PREFIX={"nginx":"Readonly fixture observer rejected at ",
                "whoami":"Whoami readonly fixture observer rejected at ",
                "cyberchef":"CyberChef readonly fixture observer rejected at "}

def unique(pairs):
    out={}
    for key,value in pairs:
        if key in out:raise ValueError("duplicate receipt key")
        out[key]=value
    return out

def reject_constant(_):
    raise ValueError("invalid receipt number")

def receipt(status,raw,profile="nginx"):
    if profile not in PROFILE_SUCCESS:return False,None
    expected=PROFILE_SUCCESS[profile]
    if not re.fullmatch(r"[0-9]{3}",status) or not 0<len(raw)<=LIMIT:
        return False,None
    try:
        value=json.loads(raw,object_pairs_hook=unique,parse_constant=reject_constant)
    except (ValueError,TypeError,UnicodeError,RecursionError):
        return False,None
    if type(value) is not dict:
        return False,None
    if status=="200":
        return (value.keys()==expected.keys() and all(
            type(value[k]) is type(v) and value[k]==v for k,v in expected.items())),None
    if status=="503" and value.keys()=={"error","category"}:
        category=value["category"]
        if value["error"]=="readonly fixture observation not verified" and type(category) is str and category in PROFILE_CATEGORIES[profile]:
            return False,category
    return False,None

def main():
    if len(sys.argv) not in (2,3):return 1
    profile=sys.argv[2] if len(sys.argv)==3 else "nginx"
    ok,category=receipt(sys.argv[1],sys.stdin.buffer.read(LIMIT+1),profile)
    if category is not None:print(PROFILE_PREFIX[profile]+category)
    return 0 if ok else 1

if __name__=="__main__":
    raise SystemExit(main())
