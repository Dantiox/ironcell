#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Verify the held same-source Secureblue CPU128 scalability experiment."""
from __future__ import annotations

import argparse
import importlib.util
import pathlib
import sys

ROOT = pathlib.Path(__file__).parent
SPEC = importlib.util.spec_from_file_location("secureblue_config", ROOT / "verify-secureblue-config.py")
full = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(full)
OVERLAY = ROOT / "secureblue-cpu128.fragment"
EXACT = {"CONFIG_MAXSMP": "n", "CONFIG_NR_CPUS": "128"}


def verify(data: bytes) -> tuple[str, int, int]:
    extra = full.base.parse(full.base.read_bounded(OVERLAY), generated=False)
    if extra != EXACT or full.policy().keys() & extra.keys():
        raise full.base.InvalidConfig("invalid exact CPU128 experiment policy")
    # Keep every base and Secureblue policy gate; the generic base verifier
    # accepts boolean requirements only, so check the integer independently.
    digest, enabled, disabled = full.verify(data)
    values = full.base.parse(data, generated=True)
    if values.get("CONFIG_MAXSMP", "n") != "n" or values.get("CONFIG_NR_CPUS") != "128":
        raise full.base.InvalidConfig("required CPU128 policy not satisfied")
    return digest, enabled, disabled + 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("config", type=pathlib.Path)
    args = parser.parse_args()
    try:
        digest, enabled, disabled = verify(full.base.read_bounded(args.config))
    except (OSError, UnicodeError, full.base.InvalidConfig) as exc:
        detail = str(exc) if isinstance(exc, full.base.InvalidConfig) else "cannot read bounded config"
        print(f"Secureblue CPU128 config refused: {detail}", file=sys.stderr)
        return 2
    print(f"Secureblue CPU128 config verified: sha256={digest} builtins={enabled} disabled={disabled} nr_cpus=128")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
