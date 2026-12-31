#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Fixed TCP session fixtures, invoked only inside disposable packet test namespaces."""
import os
from pathlib import Path
import socket
import sys
import time

PRIVATE = "192.168.10.2"
GUEST = "10.77.0.10"
HOST = "192.0.2.1"
ORIGINAL_PORT = 18085
PUBLISHED_PORT = 18080


def mark(directory, name):
    (directory / name).touch(mode=0o600, exist_ok=False)


def wait_marker(directory, name, seconds=30):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        path = directory / name
        if path.is_file() and not path.is_symlink():
            return
        time.sleep(0.02)
    raise RuntimeError("fixed packet fixture marker timed out")


def read_byte(connection, expected):
    if connection.recv(1) != expected:
        raise RuntimeError("fixed packet fixture initial exchange failed")


def prove_no_byte(connection):
    # EOF, reset, or any byte is not accepted as a positive drop proof:
    # the peer remains open and has independently attempted the send.
    connection.settimeout(3)
    try:
        connection.recv(1)
    except TimeoutError:
        return
    raise RuntimeError("fixed packet fixture expected a silent dropped byte")


def listener(address, port, work, marker):
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.settimeout(10)
    listener.bind((address, port))
    listener.listen(1)
    mark(work, marker)
    return listener


def original_server(work):
    with listener(PRIVATE, ORIGINAL_PORT, work, "original-listen") as server:
        connection, peer = server.accept()
        with connection:
            # Egress masquerade uses the outer link, never raw guest IP.
            if peer[0] != HOST:
                raise RuntimeError("fixed fixture source NAT missing")
            connection.settimeout(5)
            read_byte(connection, b"A")
            connection.sendall(b"B")
            wait_marker(work, "original-attempted")
            prove_no_byte(connection)
            mark(work, "original-drop")


def original_client(work):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as connection:
        connection.settimeout(5)
        connection.bind((GUEST, 0))
        connection.connect((PRIVATE, ORIGINAL_PORT))
        connection.sendall(b"A")
        read_byte(connection, b"B")
        mark(work, "original-ready")
        wait_marker(work, "original-removed")
        connection.sendall(b"C")
        mark(work, "original-attempted")
        wait_marker(work, "original-drop")


def publication_server(work, signal):
    with listener(GUEST, PUBLISHED_PORT, work, "publication-listen") as server:
        connection, peer = server.accept()
        with connection:
            if peer[0] != PRIVATE:
                raise RuntimeError("fixed fixture expected private inbound client")
            connection.settimeout(5)
            connection.sendall(b"A")
            wait_marker(signal, "removed")
            connection.sendall(b"B")
            mark(work, "publication-attempted")
            wait_marker(work, "publication-drop")
            # Keep the listening socket open so the subsequent new-flow
            # denial is not a false positive caused by closing the service.
            wait_marker(work, "publication-new-probed")


def publication_client(work, signal):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as connection:
        connection.settimeout(5)
        connection.bind((PRIVATE, 0))
        connection.connect((HOST, PUBLISHED_PORT))
        read_byte(connection, b"A")
        mark(signal, "ready")
        wait_marker(work, "publication-attempted")
        prove_no_byte(connection)
        mark(work, "publication-drop")


def main():
    outer = os.environ.get("IRONCELL_OUTER_NETNS", "")
    if not outer or os.readlink("/proc/self/ns/net") == outer or os.geteuid() != 0:
        raise RuntimeError("requires explicit disposable test namespace")
    modes = {"original-server": original_server, "original-client": original_client,
             "publication-server": publication_server, "publication-client": publication_client}
    if len(sys.argv) not in (3, 4) or sys.argv[1] not in modes:
        raise RuntimeError("invalid fixed packet session fixture mode")
    mode = sys.argv[1]
    expected_args = 4 if mode.startswith("publication-") else 3
    if len(sys.argv) != expected_args:
        raise RuntimeError("invalid fixed packet fixture argument count")
    # These directories are private fixture state, never caller-selected
    # network endpoints. Every socket address/port is a fixed synthetic value.
    paths = [Path(p) for p in sys.argv[2:]]
    if any(not p.is_dir() or p.is_symlink() for p in paths):
        raise RuntimeError("invalid packet fixture directory")
    modes[mode](*paths)


if __name__ == "__main__":
    main()
