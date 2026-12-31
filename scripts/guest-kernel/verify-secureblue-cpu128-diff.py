#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Verify the exact resolved same-source Secureblue CPU128-only diff."""
from __future__ import annotations

import argparse
import importlib.util
import pathlib
import sys

ROOT = pathlib.Path(__file__).parent
SPEC = importlib.util.spec_from_file_location("cpu128_config", ROOT / "verify-secureblue-cpu128-config.py")
cpu = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(cpu)

# Actual Kconfig resolution on the exact signed Fedora 7.3.11 source
# plus all five pinned Secureblue patches. No extra diff is acceptable.
# The two direct requests alter only guest compile-time CPU topology.
# MAXSMP selects CPUMASK_OFFSTACK and forces all three numeric limits.
# x86 selects ARCH_SUPPORTS_KMAP_LOCAL_FORCE_MAP when NR_CPUS<=4096;
# this exposes the optional DEBUG_KMAP_LOCAL_FORCE_MAP, which stays off.
EXACT = {
    "CONFIG_ARCH_SUPPORTS_KMAP_LOCAL_FORCE_MAP": (None, "y"),
    "CONFIG_CPUMASK_OFFSTACK": ("y", None),
    "CONFIG_DEBUG_KMAP_LOCAL_FORCE_MAP": (None, "n"),
    "CONFIG_MAXSMP": ("y", "n"),
    "CONFIG_NR_CPUS": ("8192", "128"),
    "CONFIG_NR_CPUS_DEFAULT": ("8192", "64"),
    "CONFIG_NR_CPUS_RANGE_BEGIN": ("8192", "2"),
    "CONFIG_NR_CPUS_RANGE_END": ("8192", "512"),
}


def verify(full_data: bytes, cpu128_data: bytes) -> dict[str, tuple[str | None, str | None]]:
    cpu.full.verify(full_data)
    cpu.verify(cpu128_data)
    before = cpu.full.base.parse(full_data, generated=True)
    after = cpu.full.base.parse(cpu128_data, generated=True)
    actual = {key: (before.get(key), after.get(key))
              for key in before.keys() | after.keys()
              if before.get(key) != after.get(key)}
    if actual != EXACT:
        # Never disclose arbitrary config values in a failure.
        raise cpu.full.base.InvalidConfig("resolved CPU128 experiment differs from exact reviewed eight-symbol topology transition")
    return dict(sorted(actual.items()))


def render(changes: dict[str, tuple[str | None, str | None]]) -> bytes:
    if changes != EXACT:
        raise cpu.full.base.InvalidConfig("cannot render unverified CPU128 config diff")
    return "".join(f"{key} {old if old is not None else '<absent>'} {new if new is not None else '<absent>'}\n"
                   for key, (old, new) in sorted(changes.items())).encode("ascii")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("full", type=pathlib.Path)
    parser.add_argument("cpu128", type=pathlib.Path)
    args = parser.parse_args()
    try:
        data = render(verify(cpu.full.base.read_bounded(args.full),
                             cpu.full.base.read_bounded(args.cpu128)))
    except (OSError, UnicodeError, cpu.full.base.InvalidConfig) as exc:
        detail = str(exc) if isinstance(exc, cpu.full.base.InvalidConfig) else "cannot read bounded configs"
        print(f"Secureblue CPU128 config diff refused: {detail}", file=sys.stderr)
        return 2
    sys.stdout.buffer.write(data)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
