#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Verify the resolved applied-Secureblue guest candidate, preserving the minimized policy."""
from __future__ import annotations

import argparse
import importlib.util
import pathlib
import sys

ROOT = pathlib.Path(__file__).parent
SPEC = importlib.util.spec_from_file_location("minimized_guest_config", ROOT / "verify-config.py")
base = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(base)
OVERLAY = ROOT / "secureblue-full.fragment"
# Independent fixed expectation: a missing, renamed, disabled or extra
# overlay rule cannot silently change what this verifier requires.
REQUIRED = {
    symbol: "y" for symbol in (
        "CONFIG_OPENPAX",
        "CONFIG_OPENPAX_SOFTMODE",
        "CONFIG_OPENPAX_XATTR_PAX_FLAGS",
        "CONFIG_OPENPAX_MPROTECT",
        "CONFIG_OPENPAX_EMUTRAMP",
        "CONFIG_OPENPAX_EMUTRAMP_DEFAULT",
        "CONFIG_PERF_EVENTS",
        "CONFIG_SECURITY_PERF_EVENTS_RESTRICT",
    )
}


def policy() -> dict[str, str]:
    minimal = base.parse(base.read_bounded(base.FRAGMENT), generated=False)
    extra = base.parse(base.read_bounded(OVERLAY), generated=False)
    if not minimal or extra != REQUIRED or minimal.keys() & extra.keys():
        raise base.InvalidConfig("invalid exact Secureblue overlay policy")
    return minimal | extra


def verify(data: bytes) -> tuple[str, int, int]:
    return base.verify(data, policy())


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("config", type=pathlib.Path)
    args = parser.parse_args()
    try:
        digest, enabled, disabled = verify(base.read_bounded(args.config))
    except (OSError, UnicodeError, base.InvalidConfig) as exc:
        # Never output external paths or values.
        detail = str(exc) if isinstance(exc, base.InvalidConfig) else "cannot read bounded config"
        print(f"Secureblue guest kernel config refused: {detail}", file=sys.stderr)
        return 2
    print(f"Secureblue guest kernel config verified: sha256={digest} builtins={enabled} disabled={disabled}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
