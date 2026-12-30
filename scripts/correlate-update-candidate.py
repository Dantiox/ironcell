#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Cross-check immutable OCI registry manifest and two independent build reports.

This offline consistency gate is NOT a source/provenance attestation. Obtain the
expected commit/digest and both reports from their appropriate trusted runs.
"""
import argparse
import importlib.util
import json
from pathlib import Path
import re
import sys


def load_script(name):
    path = Path(__file__).with_name(name)
    spec = importlib.util.spec_from_file_location(name.removesuffix(".py"), path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


signed = load_script("verify-signed-update.py")
host = load_script("host-build-evidence.py")
COMMIT = re.compile(r"[0-9a-f]{40}")
REPORT_FIELDS = {
    "schema", "repository", "manifest_digest", "config_digest",
    "public_key_file_sha256", "platform", "verification",
}


def correlate(commit, expected, manifest_path, signed_report_path, host_directory):
    if not COMMIT.fullmatch(commit):
        raise ValueError("expected exact lowercase 40-hex source commit")
    if not signed.DIGEST.fullmatch(expected):
        raise ValueError("expected immutable sha256 registry manifest digest")

    manifest = signed.read_regular(manifest_path, signed.MIB)
    config, _, _, _ = signed.validated_manifest(manifest, expected)
    signed_bytes = signed.read_regular(signed_report_path, 16 * 1024)
    report = signed.strict_json(signed_bytes)
    if set(report) != REPORT_FIELDS or type(report["schema"]) is not int or report["schema"] != 1:
        raise ValueError("unexpected signed-verifier evidence schema")
    required = {
        "repository": signed.REPOSITORY, "manifest_digest": expected,
        "config_digest": config, "platform": "linux/amd64",
        "public_key_file_sha256": signed.sha256(signed.read_regular(signed.KEY, 16 * 1024)),
        "verification": "containers-image-sigstore-signed-copy",
    }
    for field, value in required.items():
        if report[field] != value:
            raise ValueError("signed-verifier evidence mismatch: " + field)

    # Reuse the current strict host evidence verifier, including exact files,
    # inventory, canonical schema, SHA-256 manifest, and source commit pin.
    build = host.verify(host_directory, commit)
    if build["image_id"] != config:
        raise ValueError(
            "registry config digest differs from observed local build image ID; "
            "do not promote without a reviewed identity mapping"
        )

    # Re-check the verified directory before hashing the evidence manifest,
    # and compare the prior observed metadata to reject inconsistent files.
    host_manifest = signed.read_regular(host_directory / host.MANIFEST, 4096)
    if host.verify(host_directory, commit) != build:
        raise ValueError("host build observation changed while being correlated")
    if signed.read_regular(host_directory / host.MANIFEST, 4096) != host_manifest:
        raise ValueError("host evidence checksum manifest changed while being correlated")
    return {
        "schema": 1,
        "kind": "unsigned-build-candidate-correlation",
        "source_commit": commit,
        "repository": signed.REPOSITORY,
        "registry_manifest_digest": expected,
        "local_image_id": build["image_id"],
        "registry_config_digest": config,
        "base_manifest_digest": build["base_digest"],
        "host_evidence_manifest_sha256": signed.sha256(host_manifest),
        "signed_verification_report_sha256": signed.sha256(signed_bytes),
        "public_key_file_sha256": report["public_key_file_sha256"],
        "platform": "linux/amd64",
        "provenance_attestation": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--commit", required=True, help="independently selected source commit")
    parser.add_argument("--digest", required=True, help="independently selected registry manifest digest")
    parser.add_argument("--manifest", type=Path, required=True, help="exact raw OCI registry manifest")
    parser.add_argument("--signature-report", type=Path, required=True,
                        help="report from the signed candidate verifier")
    parser.add_argument("--host-evidence", type=Path, required=True,
                        help="host-build-evidence artifact directory")
    args = parser.parse_args()
    try:
        evidence = correlate(args.commit, args.digest, args.manifest,
                             args.signature_report, args.host_evidence)
    except (OSError, ValueError, UnicodeError, signed.VerificationError) as error:
        parser.exit(1, "candidate evidence correlation failed: " + str(error) + "\n")
    print(json.dumps(evidence, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
