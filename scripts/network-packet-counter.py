#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Project only fixed boolean observations from disposable UDP trace counters."""
import json
import sys

LIMIT=64*1024
NAMES=("query-before","query-after","reply-before","reply-after","reply-established","reply-dnat")

def observations(raw):
    if not 0<len(raw)<=LIMIT:
        raise ValueError("invalid bounded counter input")
    doc=json.loads(raw)
    if type(doc) is not dict or type(doc.get("nftables")) is not list:
        raise ValueError("invalid counter input")
    seen={}
    for item in doc["nftables"]:
        rule=item.get("rule",{}) if type(item) is dict else {}
        name=rule.get("comment","") if type(rule) is dict else ""
        if name not in {"fixture-udp-"+part for part in NAMES}:
            continue
        if name in seen:
            raise ValueError("duplicate fixed counter")
        counters=[x["counter"] for x in rule["expr"] if type(x) is dict and "counter" in x]
        if len(counters)!=1 or type(counters[0].get("packets")) is not int or counters[0]["packets"]<0:
            raise ValueError("invalid fixed counter")
        seen[name]=counters[0]["packets"]>0
    if set(seen)!={"fixture-udp-"+part for part in NAMES}:
        raise ValueError("missing fixed counter")
    return {name:seen["fixture-udp-"+name] for name in NAMES}

def main():
    try:
        result=observations(sys.stdin.buffer.read(LIMIT+1))
    except (ValueError,TypeError,KeyError,AttributeError,RecursionError):
        print("Fixed UDP counter observation failed",file=sys.stderr)
        return 1
    print("UDP packet counters "+" ".join(f"{key}={str(value).lower()}" for key,value in result.items()))
    if sys.argv[1:]==["--require-exchange"]:
        return 0 if all(result[name] for name in NAMES[:4]) else 1
    return 0 if len(sys.argv)==1 else 1

if __name__=="__main__":raise SystemExit(main())
