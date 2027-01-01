#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Internal helpers for the held signed Memos Skopeo staging script.

Only the shell producer verifies the signed header/payload and executable.
No package install, no registry seed, no independent signature claim here.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import re
import stat
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("preboot",ROOT/"scripts/kvm-memos-preboot.py")
preboot = importlib.util.module_from_spec(spec); spec.loader.exec_module(preboot)
spent = preboot.spent
require = spent.require
WORK = "ironcell-memos-skopeo-work"
OUTPUT = "ironcell-memos-skopeo"
URL = "https://dl.fedoraproject.org/pub/fedora/linux/updates/45/Everything/x86_64/Packages/s/skopeo-1.25.1-2.fc45.x86_64.rpm"
KEY = "4F50A6114CD5C6976A7F1179655A4B02F577861E"


def hosted():
    spent.prerequisite_scope(os.environ)
    source,run_id = spent.hosted_identity(os.environ)
    require(os.geteuid() == os.getuid() != 0 and platform.machine() == "x86_64")
    require(spent.canonical(os.environ.get("GITHUB_WORKSPACE","")) == ROOT and Path.cwd() == ROOT)
    def git(*args):
        return subprocess.check_output(["git",*args],cwd=ROOT,stdin=subprocess.DEVNULL,
                                       stderr=subprocess.DEVNULL,timeout=10)
    require(git("rev-parse","HEAD") == source.encode()+b"\n" and not git("status","--porcelain","--untracked-files=no"))
    temp = spent.canonical(os.environ.get("RUNNER_TEMP",""))
    fd = spent.open_dir(temp)
    try:
        spent.require_dir(fd,False)
        require(os.fstat(fd).st_uid == os.geteuid())
    finally:
        os.close(fd)
    return source,run_id,temp


def preflight(temp):
    fd = spent.open_dir(temp)
    try:
        spent.require_absent(fd,WORK)
        spent.require_absent(fd,OUTPUT)
    finally:
        os.close(fd)


def download(temp, run=subprocess.run):
    work=temp/WORK
    fd=spent.open_dir(work)
    try:
        spent.require_dir(fd,True)
        spent.require_absent(fd,"skopeo.rpm")
        # No -L, credentials, proxy, curlrc or insecure TLS. Bound total
        # response/time and accept only direct HTTP 200 of the exact size.
        args=["curl","--disable","--fail","--silent","--show-error","--proto","=https",
              "--connect-timeout","10","--max-time","80","--max-filesize",str(preboot.RPM_SIZE),
              "--output",str(work/"skopeo.rpm"),"--write-out","%{http_code}","--url",URL]
        result=run(args,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                   env={"PATH":"/usr/bin:/bin","LC_ALL":"C","HOME":str(work)},timeout=90,check=True)
        require(result.stdout == b"200")
        require(preboot.checked_input(work/"skopeo.rpm",32<<20) == (preboot.RPM,preboot.RPM_SIZE))
    finally:
        os.close(fd)


def publish(temp, source, run_id, builder):
    require(re.fullmatch(r"sha256:[a-f0-9]{64}",builder) and builder != "sha256:"+"0"*64)
    work=temp/WORK
    parent=spent.open_dir(temp)
    work_fd=spent.open_dir(work)
    try:
        spent.require_dir(work_fd,True)
        spent.entry_matches(parent,WORK,work_fd)
        pins={"skopeo.rpm":(preboot.RPM,preboot.RPM_SIZE,32<<20),
              "skopeo":(preboot.SKOPEO,preboot.SKOPEO_SIZE,64<<20)}
        rpms, size=preboot.checked_input(work/"builder-rpms",2<<20)
        bundle_rpms, bundle_size=preboot.checked_input(ROOT/"dist/guest/GUEST-RPMS.txt",2<<20)
        require((rpms,size) == (bundle_rpms,bundle_size))
        pins["builder-rpms"]=(rpms,size,2<<20)
        for name,(expected,count,cap) in pins.items():
            require(preboot.checked_input(work/name,cap) == (expected,count))
        out_fd=preboot.mkdir_private(parent,OUTPUT)
        try:
            for name,(expected,count,cap) in sorted(pins.items()):
                preboot.copy_fixed(work/name,temp/OUTPUT/name,expected,cap,size=count)
            receipt={"schema":1,"source_commit":source,"run_id":run_id,"run_attempt":"1",
                     "builder_image_id":builder,"fedora_key_fingerprint":KEY,
                     "skopeo_nevra":"1:1.25.1-2.fc45.x86_64","rpm_size":preboot.RPM_SIZE,
                     "rpm_sha256":preboot.RPM,"skopeo_sha256":preboot.SKOPEO,"skopeo_size":preboot.SKOPEO_SIZE,
                     "skopeo_version":"skopeo version 1.25.1 commit: 849f8f0f9443e56435f4302f81ccadcf6a56da21",
                     "builder_rpms_sha256":rpms}
            raw=preboot.canonical_json(receipt)
            preboot.stage_record(out_fd,"SEED-PROVENANCE.json",raw)
            require(preboot.read_small(temp/OUTPUT/"SEED-PROVENANCE.json",4096) == raw)
            require(set(os.listdir(out_fd)) == {*pins,"SEED-PROVENANCE.json"})
            spent.entry_matches(parent,OUTPUT,out_fd)
            os.fsync(out_fd);os.fsync(parent)
            return hashlib.sha256(raw).hexdigest()
        finally:
            os.close(out_fd)
    finally:
        os.close(work_fd);os.close(parent)


def main():
    source,run_id,temp=hosted()
    args=sys.argv[1:]
    if args == ["preflight"]:
        preflight(temp)
    elif args == ["download"]:
        download(temp)
    elif len(args)==2 and args[0]=="publish":
        print(publish(temp,source,run_id,args[1]))
    else:
        require(False)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        sys.exit("fixed Memos Skopeo staging helper refused")
