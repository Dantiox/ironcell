#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Validate only sanitized direct single-pair evidence; never a VM action."""
import argparse
import importlib.util
from pathlib import Path
import sys
spec=importlib.util.spec_from_file_location("direct_probe",Path(__file__).with_name("kvm-direct-app-paired-probe.py"))
probe=importlib.util.module_from_spec(spec);spec.loader.exec_module(probe)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report",type=Path)
    parser.add_argument("seed",type=Path)
    parser.add_argument("seed_egress",type=Path)
    parser.add_argument("--source-commit",required=True)
    parser.add_argument("--run-id",required=True)
    parser.add_argument("--run-attempt",required=True)
    args=parser.parse_args()
    ci={"source_commit":args.source_commit,"run_id":args.run_id,"run_attempt":args.run_attempt}
    try:
        probe.verify_report(probe.ev.read_json(args.report),probe.ev.read_json(args.seed),
                            probe.ev.read_json(args.seed_egress),ci)
    except (OSError,ValueError,TypeError,KeyError,UnicodeError,RecursionError,OverflowError):
        print("direct pair evidence: rejected",file=sys.stderr)
        return 1
    print("Validated fixed single guest-runtime pair and seed egress evidence; no material-regression verdict")
    return 0
if __name__=="__main__":raise SystemExit(main())
