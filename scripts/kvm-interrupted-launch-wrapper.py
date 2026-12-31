#!/usr/bin/python3 -I
# SPDX-License-Identifier: AGPL-3.0-only
"""Hosted fixture-only exec barrier; never installed or invoked by default."""
import hashlib
import re
import os
import pathlib
import socket
import stat
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
NAMES = ("iso-crash-fence", "iso-crash-sibling")

def permitted(argv):
    if len(argv) != 18 or len(set(argv[::2])) != 9:
        raise ValueError("unexpected launcher grammar")
    values = dict(zip(argv[::2], argv[1::2]))
    if set(values) != {"--api-socket","--kernel","--cmdline","--disk","--cpus","--memory","--net","--serial","--console"}:
        # Exact argument count is checked independently below.
        raise ValueError("unexpected launcher flags")
    name = next((n for n in NAMES if values["--api-socket"] == f"/run/ironcell/vms/{n}.sock"), None)
    if name is None or values["--disk"] != f"path=/var/lib/ironcell/vms/{name}/rootfs.ext4,image_type=raw" or values["--serial"] != f"file=/var/lib/ironcell/vms/{name}/serial.log":
        raise ValueError("unexpected launcher target")
    digest=hashlib.sha256(name.encode()).hexdigest()
    tap="irtap-"+digest[:8]
    mac="02:49:43:"+":".join(digest[k:k+2] for k in (0,2,4))
    if (values["--kernel"]!=str(ROOT/"dist/guest/vmlinux") or values["--cpus"]!="boot=2" or
        values["--memory"]!="size=1024M" or values["--console"]!="off" or values["--net"]!=f"tap={tap},mac={mac}" or
        re.fullmatch(r"console=ttyS0 root=/dev/vda rw panic=1 rootwait ironcell.port=9444 ironcell.ip=10\.77\.0\.(?:[1-9][0-9]{0,2})/24 ironcell.gw=10\.77\.0\.1 ironcell.token_hash=[0-9a-f]{64}",values["--cmdline"]) is None):
        raise ValueError("unexpected launcher configuration")
    return name

def main():
    if (os.geteuid()!=0 or os.getenv("GITHUB_ACTIONS")!="true" or os.getenv("RUNNER_ENVIRONMENT")!="github-hosted" or
        os.getenv("GITHUB_EVENT_NAME")!="workflow_dispatch" or os.getenv("IRONCELL_KVM_INTERRUPTED_LAUNCH_ACCEPTANCE")!="fixture-v1"):
        return 1
    name=permitted(sys.argv[1:])
    gate=pathlib.Path(os.environ["IRONCELL_CRASH_GATE"])
    directory=gate.parent
    meta=directory.lstat()
    if directory.parent!=pathlib.Path("/tmp") or not directory.name.startswith("ironcell-crash-") or gate.name!="gate.sock" or meta.st_uid!=0 or stat.S_IMODE(meta.st_mode)!=0o700 or not stat.S_ISDIR(meta.st_mode):
        return 1
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as conn:
        conn.settimeout(120)
        conn.connect(str(gate))
        conn.sendall(name.encode("ascii")+b"\n")
        if conn.recv(2)!=b"G":
            return 1
    binary=ROOT/"dist/bin/cloud-hypervisor"
    os.execv(binary,[str(binary),*sys.argv[1:]])
    return 1

if __name__=="__main__":
    try: sys.exit(main())
    except Exception: sys.exit(1)
