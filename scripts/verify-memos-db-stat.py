#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Fixed read-only debugfs metadata receipt; never display file details."""
import re
import sys
LIMIT=4096

def verified(raw):
    if not 0<len(raw)<=LIMIT:
        return False
    try: text=raw.decode("ascii")
    except UnicodeError: return False
    inode=re.findall(r"^Inode:[ \t]+([1-9][0-9]*)[ \t]+Type:[ \t]+(\w+)\b",text,re.M)
    owners=re.findall(r"^User:[ \t]+([0-9]+)[ \t]+Group:[ \t]+([0-9]+)(?:[ \t]+Project:[ \t]+[0-9]+)?[ \t]+Size:[ \t]+([0-9]+)[ \t]*$",text,re.M)
    return (len(inode)==1 and inode[0][1]=="regular" and len(owners)==1
            and owners[0][:2]==("10001","10001") and int(owners[0][2])>0)

if __name__=="__main__":
    sys.exit(0 if verified(sys.stdin.buffer.read(LIMIT+1)) else 1)
