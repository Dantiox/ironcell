#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Read only selected installed Linux UEFI/TPM observation metadata.

No event-log contents, PCRs, TPM device commands, keys, or device identifiers
are collected. This is not boot-chain verification or attestation.
"""
import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path, PurePosixPath
import posixpath
import stat
import sys

GLOBAL_VARIABLE = "8be4df61-93ca-11d2-aa0d-00e098032b8c"
UEFI_ATTRIBUTES = b"\x06\x00\x00\x00"  # BOOTSERVICE_ACCESS | RUNTIME_ACCESS (little endian)
TPM_SCAN_BOUND = 32
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK


class Malformed(ValueError):
    """Fixed reason used for unexpectedly shaped kernel observation metadata."""


def status(state, reason):
    return {"state": state, "reason": reason}


@contextmanager
def directory(root_fd, components):
    """Open fixed directories without following ancestor symlinks."""
    fd = os.dup(root_fd)
    try:
        for component in components:
            if component in ("", ".", "..") or "/" in component:
                raise Malformed()
            child = os.open(component, DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def read_small(parent_fd, name, max_bytes):
    # Sysfs/efivarfs may report an artificial size. Read only the bounded
    # value, and never follow a final-component symlink or open a special file.
    metadata = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
    if not stat.S_ISREG(metadata.st_mode):
        raise Malformed()
    fd = os.open(name, FILE_FLAGS, dir_fd=parent_fd)
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise Malformed()
        data = stream.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise Malformed()
    return data


def efivar_flag(efivars_fd, name):
    data = read_small(efivars_fd, name + "-" + GLOBAL_VARIABLE, 5)
    if len(data) != 5 or data[:4] != UEFI_ATTRIBUTES or data[4] not in (0, 1):
        raise Malformed()
    return data[4]


def observe_firmware(root_fd):
    try:
        with directory(root_fd, ("firmware", "efi")) as efi:
            uefi = status("observed", "kernel_efi_directory_present")
            try:
                with directory(efi, ("efivars",)) as variables:
                    secure = efivar_flag(variables, "SecureBoot")
                    setup = efivar_flag(variables, "SetupMode")
            except FileNotFoundError:
                return uefi, status("unknown", "required_efivar_not_observed")
            except OSError:
                return uefi, status("unknown", "required_efivar_unreadable")
            except Malformed:
                return uefi, status("unknown", "required_efivar_malformed")
    except FileNotFoundError:
        return (status("not_observed", "kernel_efi_directory_not_observed"),
                status("unknown", "efi_observation_required"))
    except (OSError, Malformed):
        return (status("unknown", "kernel_efi_directory_unavailable"),
                status("unknown", "efi_observation_required"))
    if secure == 1 and setup == 0:
        return uefi, status("firmware_enabled", "secure_boot_flag_set_setup_mode_clear")
    if secure == 0 and setup == 0:
        return uefi, status("firmware_disabled", "secure_boot_flag_clear_setup_mode_clear")
    if secure == 0 and setup == 1:
        return uefi, status("setup_mode", "secure_boot_flag_clear_setup_mode_set")
    return uefi, status("unknown", "inconsistent_secure_boot_and_setup_mode")


def tpm_link_target(link):
    """Translate a kernel-owned TPM class symlink only within sysfs devices.

    Real sysfs class links are normally relative. An absolute /sys/devices
    target is accepted as a logical path relative to our opened sysfs root,
    never followed as an arbitrary absolute filesystem path.
    """
    if len(link) > 4096:
        raise Malformed()
    if link.startswith("/"):
        path = posixpath.normpath(link)
        if not path.startswith("/sys/devices/"):
            raise Malformed()
        path = path.removeprefix("/sys")
    else:
        path = posixpath.normpath("/class/tpm/" + link)
        if not path.startswith("/devices/"):
            raise Malformed()
    components = PurePosixPath(path).parts[1:]
    if not 2 <= len(components) <= 32 or any(len(item) > 255 for item in components):
        raise Malformed()
    return components


@contextmanager
def tpm_directory(root_fd, class_fd, name, mode):
    if stat.S_ISDIR(mode):
        with directory(class_fd, (name,)) as chip:
            yield chip
    elif stat.S_ISLNK(mode):
        components = tpm_link_target(os.readlink(name, dir_fd=class_fd))
        with directory(root_fd, components) as chip:
            yield chip
    else:
        raise Malformed()


def observe_tpm2(root_fd):
    observed = []
    uncertain = False
    try:
        with directory(root_fd, ("class", "tpm")) as devices:
            # Never enumerate arbitrary device names or expose a TPM ordinal.
            # Inspect only the bounded range of kernel TPM class instances.
            for index in range(TPM_SCAN_BOUND):
                name = "tpm" + str(index)
                try:
                    metadata = os.stat(name, dir_fd=devices, follow_symlinks=False)
                except FileNotFoundError:
                    continue
                except OSError:
                    uncertain = True
                    continue
                try:
                    with tpm_directory(root_fd, devices, name, metadata.st_mode) as chip:
                        major = read_small(chip, "tpm_version_major", 2)
                    if major == b"2\n":
                        observed.append(index)
                    elif major != b"1\n":
                        uncertain = True
                except (OSError, Malformed):
                    uncertain = True
    except (OSError, Malformed):
        return status("unknown", "tpm_class_unavailable"), []
    if uncertain:
        return status("unknown", "tpm_class_metadata_incomplete"), observed
    if observed:
        return status("kernel_reported_tpm2", "major_version_two_observed"), observed
    return status("not_observed", "no_tpm2_major_version_in_scan_bound"), []


def event_log_metadata(root_fd, tpm_indices):
    if not tpm_indices:
        return status("unknown", "observed_tpm2_required")
    observed = 0
    missing = 0
    try:
        with directory(root_fd, ("kernel", "security")) as security:
            for index in tpm_indices:
                try:
                    # Metadata only: do not open, read, parse, hash, or export
                    # the event log, or inspect a PCR/TPM device.
                    with directory(security, ("tpm" + str(index),)) as chip:
                        metadata = os.stat("binary_bios_measurements", dir_fd=chip,
                                           follow_symlinks=False)
                    if not stat.S_ISREG(metadata.st_mode):
                        return status("unknown", "unexpected_event_log_metadata")
                    observed += 1
                except FileNotFoundError:
                    missing += 1
                except (OSError, Malformed):
                    return status("unknown", "event_log_metadata_unavailable")
    except (OSError, Malformed):
        return status("unknown", "securityfs_directory_unavailable")
    if missing and observed:
        return status("unknown", "not_all_observed_tpm2_logs_present")
    if missing:
        return status("not_observed", "matching_event_log_entry_not_observed")
    return status("metadata_observed", "matching_event_log_entry_exists")


def observe(sysfs=Path("/sys")):
    # Production CLI always uses /sys. The injectable root is for fixture
    # tests only, not a way to claim readiness from a synthetic CLI input.
    try:
        fd = os.open(sysfs, DIR_FLAGS)
    except OSError:
        uefi = secure_boot = tpm2 = event = status("unknown", "sysfs_unavailable")
    else:
        try:
            uefi, secure_boot = observe_firmware(fd)
            tpm2, indices = observe_tpm2(fd)
            event = event_log_metadata(fd, indices)
        finally:
            os.close(fd)
    ready = (
        uefi["state"] == "observed"
        and secure_boot["state"] == "firmware_enabled"
        and tpm2["state"] == "kernel_reported_tpm2"
        and event["state"] == "metadata_observed"
    )
    return {
        "schema": 1,
        "kind": "local-installed-boot-observation",
        "uefi": uefi,
        "firmware_secure_boot": secure_boot,
        "tpm2": tpm2,
        "tpm2_event_log": event,
        "observation_gate": "observations_present" if ready else "incomplete",
        # Missing independently verified controls are never implied by the
        # observation gate, even on a nominally ready hardware target.
        "boot_chain_verified": False,
        "measurements_verified": False,
        "remote_attestation": False,
        "state_encryption_verified": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args()
    report = observe()
    print(json.dumps(report, sort_keys=True))
    return 0 if report["observation_gate"] == "observations_present" else 2


if __name__ == "__main__":
    sys.exit(main())
