#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Held Memos preboot preparation. No executable entry point or VM/network call."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat

ROOT = Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


spent = load("kvm-memos-spent")
disk = load("kvm-app-seed-disk")
assets = load("verify-guest-assets")
require = spent.require
CAPS = {"rootfs.ext4": spent.MAX_DISK, "vmlinux": 128 << 20, "SHA256SUMS.txt": 4096,
        "GUEST-BUILD.txt": 16384, "GUEST-RPMS.txt": 2 << 20}
MARKER = b"memos_object_binding_fixture_v1"
ROUTE = b"/guest/v1/kvm/memos-object-binding"
FIXTURE_PATH = "/var/lib/ironcell-fixture"
LAUNCH = FIXTURE_PATH + "/launch"
SEED = FIXTURE_PATH + "/memos-dir"
MANIFEST = "sha256:5466b9cc0b652b7f93bba3a3e5f4d77fd8552420c6e98ea07508a04d4bcef86a"
CONFIG = "sha256:a950c1e80f4f9df9baf7f65a21590b076bab594045b588e2b92aea8e155a3eb3"
DESCRIPTOR = "1211fb8f5734e8160edb7f6ec25ce5a68e40cf0e58ff01afa9fc8b83a7d4b281"
SKOPEO = "0e6ca9bfd1fb368914e1a02f39f9c2a698c5c0d8b2dc37a7953113d27ef633f0"
SKOPEO_SIZE = 28201048
RPM = "d3ed4f5d207fd107a870d74ebe79eec8a2288a30fb4d1e266da678ece885c3fb"
RPM_SIZE = 8955739
AGENT_REL = "target/memos-object-binding-fixture/staged/ironcell-guestd"
TOOL_DIR = "ironcell-memos-skopeo"
SEED_DIR = "ironcell-memos-seed/memos-dir"
FORBIDDEN_FIXTURE = assets.OBSERVERS + assets.ECHO_FIXTURE_MARKERS + (
    assets.MARKER, assets.NUMERIC_MARKER, assets.ECHO_MARKER, assets.SEALED_MARKER,
    b"/guest/v1/containers", b"/guest/v1/debug/", b"http-echo-dir",
    b"/guest/v1/numeric-echo/", b"/guest/v1/quiesce",
)


def canonical_json(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode("ascii")


def checked_input(path, cap):
    parent, fd = spent.open_regular(path, False)
    try:
        info = spent.regular(fd, False, cap)
        h = hashlib.sha256()
        size = 0
        while chunk := os.read(fd, 1 << 20):
            size += len(chunk)
            require(size <= info.st_size)
            h.update(chunk)
        require(size == info.st_size)
        require(spent.file_stamp(info) == spent.file_stamp(spent.regular(fd, False, cap)))
        spent.entry_matches(parent, path.name, fd)
        return h.hexdigest(), size
    finally:
        os.close(fd); os.close(parent)


def read_small(path, cap):
    parent, fd = spent.open_regular(path, False)
    try:
        info = spent.regular(fd, False, cap)
        raw = bytearray()
        while chunk := os.read(fd, min(1 << 20, cap + 1 - len(raw))):
            raw.extend(chunk)
            require(len(raw) <= cap)
        raw = bytes(raw)
        require(len(raw) == info.st_size and spent.file_stamp(info) == spent.file_stamp(spent.regular(fd, False, cap)))
        spent.entry_matches(parent, path.name, fd)
        return raw
    finally:
        os.close(fd); os.close(parent)


def stock_evidence(root, source, expected):
    bundle = root / "dist/guest"
    require(set(expected) == set(CAPS) and all(spent.sha(v) for v in expected.values()))
    require(expected["vmlinux"] == assets.KERNEL)
    parent = spent.open_dir(bundle)
    try:
        spent.require_dir(parent, False)
        require(set(os.listdir(parent)) == set(CAPS))
        for name, cap in CAPS.items():
            require(checked_input(bundle / name, cap)[0] == expected[name])
        # Exact closed standard schema, independent source identity and
        # actual ext4 init/agent verification (read-only existing helper).
        assets.verify(bundle)
        assets.production_evidence(bundle, "standard", source)
        for name, cap in CAPS.items():
            require(checked_input(bundle / name, cap)[0] == expected[name])
        check = spent.open_dir(bundle)
        try:
            require(spent.identity(os.fstat(check)) == spent.identity(os.fstat(parent)))
        finally:
            os.close(check)
        fields = dict(line.split("=", 1) for line in read_small(bundle/"GUEST-BUILD.txt",16384).decode("ascii").splitlines())
        require(fields["schema"] == "1" and fields["source_commit"] == source)
        return fields["guestd_sha256"]
    finally:
        os.close(parent)


def mkdir_private(parent, name):
    require(re.fullmatch(r"[a-z0-9._-]+", name) and name not in (".",".."))
    os.mkdir(name, 0o700, dir_fd=parent)
    fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
    try:
        spent.require_dir(fd, True)
        spent.entry_matches(parent, name, fd)
        os.fsync(parent)
        return fd
    except BaseException:
        os.close(fd)
        raise


def copy_fixed(source, destination, expected_sha, cap, sparse=False):
    """Exclusive private copy from a verified open source, with readback."""
    require(spent.sha(expected_sha))
    src_parent, src = spent.open_regular(source, False)
    try:
        dst_parent = spent.open_dir(destination.parent)
    except BaseException:
        os.close(src); os.close(src_parent)
        raise
    try:
        spent.require_dir(dst_parent, True)
        before = spent.regular(src, False, cap)
        fd = os.open(destination.name, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                     0o600, dir_fd=dst_parent)
        try:
            h = hashlib.sha256()
            count = 0
            while chunk := os.read(src, 1 << 20):
                count += len(chunk)
                require(count <= before.st_size)
                h.update(chunk)
                if sparse and chunk == bytes(len(chunk)):
                    os.lseek(fd, len(chunk), os.SEEK_CUR)
                else:
                    view = memoryview(chunk)
                    while view:
                        written = os.write(fd, view)
                        require(written > 0)
                        view = view[written:]
            require(count == before.st_size and h.hexdigest() == expected_sha)
            os.ftruncate(fd, count)
            os.fsync(fd)
            os.fsync(dst_parent)
            require(spent.file_stamp(before) == spent.file_stamp(spent.regular(src, False, cap)))
            spent.entry_matches(src_parent, source.name, src)
            spent.entry_matches(dst_parent, destination.name, fd)
            require(spent.identity(os.fstat(src)) != spent.identity(os.fstat(fd)))
            require(spent.hash_file(fd, True)[0] == expected_sha)
            return spent.identity(os.fstat(fd))
        finally:
            os.close(fd)
    finally:
        os.close(dst_parent); os.close(src); os.close(src_parent)


def generation_record(guard, generation, descriptor_sha, token_sha):
    require(re.fullmatch(rb"[a-f0-9]{64}", generation) and generation != b"0"*64)
    require(descriptor_sha == DESCRIPTOR and spent.sha(token_sha) and token_sha != "0"*64)
    require(hashlib.sha256(generation).hexdigest() == guard.generation_sha256)
    require(re.fullmatch(r"run-[1-9][0-9]{0,19}-attempt-1.spent", guard.marker))
    run_id = guard.marker.removeprefix("run-").removesuffix("-attempt-1.spent")
    return canonical_json({"schema_version":1,"fixture":MARKER.decode(),"source_commit":guard.source,
        "run_id":run_id,"run_attempt":"1","generation":generation.decode("ascii"),
        "generation_sha256":guard.generation_sha256,"descriptor_sha256":descriptor_sha,
        "manifest_digest":MANIFEST,"config_digest":CONFIG,"token_sha256":token_sha})


def stage_record(parent, name, raw):
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=parent)
    try:
        view = memoryview(raw)
        while view:
            written = os.write(fd, view)
            require(written > 0)
            view = view[written:]
        os.fsync(fd)
        os.fsync(parent)
    finally:
        os.close(fd)


def guest_dir(target,path,private=False):
    _,kind,raw = disk.inode_kind(target,path)
    mode = re.search(rb"Type:\s+directory\s+Mode:\s+([0-7]{4})\b",raw)
    owner = re.search(rb"User:\s+0\s+Group:\s+0\s+Project:\s+0\b",raw)
    require(kind == b"directory" and mode and owner and not int(mode[1],8) & 0o022)
    if private:
        require(int(mode[1],8) == 0o700)


def mk_guest_dir(target, path):
    disk.absent(target, path)
    disk.debug(target, "mkdir " + path, write=True)
    require(disk.inode_kind(target,path)[1] == b"directory")
    for attr in ("mode 040700", "uid 0", "gid 0"):
        disk.debug(target, f"sif {path} {attr}", write=True)
    guest_dir(target,path,True)
    require(disk.directory_entries(target,path) == set())


def inject(target, guest_path, source, mode, cap, expected, verify):
    require(checked_input(source,cap)[0] == expected)
    disk.absent(target,guest_path)
    disk.debug(target,f"write {disk.safe(source)} {guest_path}",write=True)
    for attr in (f"mode 0{(stat.S_IFREG|mode):o}","uid 0","gid 0"):
        disk.debug(target,f"sif {guest_path} {attr}",write=True)
    require(disk.extract(target,guest_path,verify,cap)[:4] == (mode,0,0,0))
    require(checked_input(verify,cap)[0] == expected and checked_input(source,cap)[0] == expected)
    require(disk.attrs(target,guest_path,verify.with_suffix(".selinux")) is None)


def check_fixture_binary(path, expected):
    raw = read_small(path,128<<20)
    require(hashlib.sha256(raw).hexdigest() == expected)
    require(raw[:6] == b"\x7fELF\x02\x01" and raw[18:20] == b"\x3e\x00")
    require(MARKER in raw and ROUTE in raw and b"/guest/v1/health" in raw and not any(x in raw for x in FORBIDDEN_FIXTURE))


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result)
        result[key] = value
    return result


def verify_skopeo(guard, expected_receipt_sha, expected_rpms_sha):
    # The independent hosted staging job must actually verify the signed
    # RPM and exact builder. We only bind that selected receipt and bytes.
    source = guard.temp / TOOL_DIR
    raw = read_small(source/"SEED-PROVENANCE.json",4096)
    require(spent.sha(expected_receipt_sha) and hashlib.sha256(raw).hexdigest() == expected_receipt_sha)
    receipt = json.loads(raw.decode("ascii"),object_pairs_hook=unique)
    run_id = guard.marker.removeprefix("run-").removesuffix("-attempt-1.spent")
    fixed = {"schema":1,"source_commit":guard.source,"run_id":run_id,"run_attempt":"1",
             "fedora_key_fingerprint":"4F50A6114CD5C6976A7F1179655A4B02F577861E",
             "skopeo_nevra":"1:1.25.1-2.fc45.x86_64","rpm_size":RPM_SIZE,"rpm_sha256":RPM,
             "skopeo_sha256":SKOPEO,"skopeo_size":SKOPEO_SIZE,
             "skopeo_version":"skopeo version 1.25.1 commit: 849f8f0f9443e56435f4302f81ccadcf6a56da21",
             "builder_rpms_sha256":expected_rpms_sha}
    builder = receipt.get("builder_image_id","")
    require(isinstance(builder,str) and re.fullmatch(r"sha256:[a-f0-9]{64}",builder))
    require(canonical_json(receipt) == canonical_json({**fixed,"builder_image_id":builder}))
    require(checked_input(source/"skopeo.rpm",32<<20) == (RPM,RPM_SIZE))
    require(checked_input(source/"skopeo",64<<20) == (SKOPEO,SKOPEO_SIZE))
    require(checked_input(source/"builder-rpms",2<<20)[0] == expected_rpms_sha)
    return source/"skopeo"


def prepare(guard, expected_assets, fixture_sha, seed_receipt_sha, skopeo_receipt_sha,
            descriptor_sha, token_sha):
    """For future exclusive hosted driver only. No CLI/boot or retry here.

    Expected inputs are independently selected same-run hashes, never taken
    from live guest results. Any failure closes the guard, leaves spent
    marker and clone for caller's explicit preboot discard.
    """
    require(type(guard) is spent.Spent and not guard._failed and guard.root == ROOT)
    try:
        # Burn the generation before any clone or staged file creation.
        generation = guard.take_generation()
        ready = generation_record(guard,generation,descriptor_sha,token_sha)
        del generation
        original_agent = stock_evidence(guard.root,guard.source,expected_assets)
        agent = guard.root / AGENT_REL
        require(spent.sha(fixture_sha) and fixture_sha != original_agent)
        check_fixture_binary(agent,fixture_sha)
        tool = verify_skopeo(guard,skopeo_receipt_sha,expected_assets["GUEST-RPMS.txt"])
        seed_module = load("memos-seed-evidence")
        source_seed = guard.temp / SEED_DIR
        seed_evidence = seed_module.verify(source_seed)
        require(spent.sha(seed_receipt_sha) and hashlib.sha256(canonical_json(seed_evidence)).hexdigest() == seed_receipt_sha)
        require(seed_evidence["manifest_digest"] == MANIFEST and seed_evidence["config_digest"] == CONFIG
                and seed_evidence["layer_count"] == 5 and seed_evidence["declared_volumes"] == ["/var/opt/memos"])
        files = seed_evidence["files"]
        require(type(files) is dict and len(files) == 8 and files["manifest.json"] == MANIFEST
                and files[CONFIG[7:]] == CONFIG and "version" in files
                and all(re.fullmatch(r"(?:[a-f0-9]{64}|manifest\.json|version)",name)
                        and isinstance(sha,str) and re.fullmatch(r"sha256:[a-f0-9]{64}",sha)
                        for name,sha in files.items()))
        work_fd = mkdir_private(guard._temp,guard.work.name)
        try:
            for name in ("original","staged","verify"):
                fd = mkdir_private(work_fd,name); os.close(fd)
            original = guard.work/"original"
            staged = guard.work/"staged"
            verify = guard.work/"verify"
            staged_fd = spent.open_dir(staged)
            try:
                # Private independent byte copies prevent seed path drift;
                # the source verifier is not authority for mutable paths.
                copy_fixed(agent,staged/"agent",fixture_sha,128<<20)
                copy_fixed(tool,staged/"skopeo",SKOPEO,64<<20)
                for name,sha in sorted(files.items()):
                    copy_fixed(source_seed/name,staged/name,sha[7:],32<<20)
                stage_record(staged_fd,"ready",ready)
                require(checked_input(staged/"ready",4096)[0] == hashlib.sha256(ready).hexdigest())
                identity = copy_fixed(guard.bundle,guard.clone,expected_assets["rootfs.ext4"],
                                      spent.MAX_DISK,sparse=True)
                def current_clone():
                    guard._check_marker()
                    spent.entry_matches(guard._temp,guard.work.name,work_fd)
                    fd = os.open("rootfs.ext4",os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=work_fd)
                    try:
                        require(spent.identity(spent.regular(fd,True,spent.MAX_DISK)) == identity)
                    finally:
                        os.close(fd)
                current_clone()
                # Exact source init/agent and proof that debug paths never
                # existed in the stock release. No stock mutation.
                before_init = disk.capture(guard.bundle,disk.INIT,original,"init")
                before_agent = disk.capture(guard.bundle,disk.AGENT,original,"agent")
                require(before_agent["sha"] == original_agent and
                        before_init["file"].read_bytes().endswith(disk.INIT_TAIL))
                raw_agent = read_small(before_agent["file"],128<<20)
                require(MARKER not in raw_agent and ROUTE not in raw_agent)
                for path in (*disk.AUTH_ABSENT,FIXTURE_PATH,"/usr/bin/skopeo"):
                    disk.absent(guard.bundle,path)
                current_clone()
                fd = os.open("rootfs.ext4",os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=work_fd)
                try:
                    require(spent.identity(spent.regular(fd,True,spent.MAX_DISK)) == identity)
                    if os.fstat(fd).st_size < spent.MAX_DISK:
                        os.ftruncate(fd,spent.MAX_DISK)
                        os.fsync(fd)
                        current_clone()
                        disk.run(["resize2fs",str(guard.clone)],timeout=120,limit=32768,merge_stderr=True)
                finally:
                    os.close(fd)
                current_clone()
                disk.fsck(guard.clone)
                for path in ("/","/usr","/usr/bin","/usr/local","/usr/local/bin","/var","/var/lib"):
                    guest_dir(guard.clone,path)
                current_clone()
                require(disk.replace_file(guard.clone,disk.AGENT,staged/"agent",before_agent,verify,"agent")["sha"] == fixture_sha)
                current_clone()
                inject(guard.clone,"/usr/bin/skopeo",staged/"skopeo",0o755,64<<20,SKOPEO,verify/"skopeo")
                current_clone()
                for path in (FIXTURE_PATH,LAUNCH,SEED):
                    mk_guest_dir(guard.clone,path)
                    current_clone()
                inject(guard.clone,LAUNCH+"/ready",staged/"ready",0o600,4096,
                       hashlib.sha256(ready).hexdigest(),verify/"ready")
                current_clone()
                disk.absent(guard.clone,LAUNCH+"/used")
                require(disk.directory_entries(guard.clone,LAUNCH) == {"ready"})
                for index,(name,sha) in enumerate(sorted(files.items())):
                    inject(guard.clone,SEED+"/"+name,staged/name,0o400,32<<20,sha[7:],verify/f"blob{index}")
                    current_clone()
                require(disk.directory_entries(guard.clone,SEED) == set(files))
                require(disk.directory_entries(guard.clone,FIXTURE_PATH) == {"launch","memos-dir"})
                after_init = disk.capture(guard.clone,disk.INIT,verify,"init")
                require(after_init["sha"] == before_init["sha"] and after_init["label"] == before_init["label"])
                require(read_small(verify/"ready",4096) == ready)
                verify_fd = spent.open_dir(verify)
                try:
                    # Only these two private copies contain generation bytes.
                    os.unlink("ready",dir_fd=staged_fd)
                    os.unlink("ready",dir_fd=verify_fd)
                    os.fsync(staged_fd); os.fsync(verify_fd)
                finally:
                    os.close(verify_fd)
                del ready
                current_clone()
                disk.fsck(guard.clone)
                current_clone()
                fd = os.open("rootfs.ext4",os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=work_fd)
                try:
                    require(spent.identity(spent.regular(fd,True,spent.MAX_DISK)) == identity)
                    os.fsync(fd)
                    clone_sha = spent.hash_file(fd,True)[0]
                finally:
                    os.close(fd)
                os.fsync(work_fd); os.fsync(guard._temp)
                for name,cap in CAPS.items():
                    require(checked_input(guard.bundle.parent/name,cap)[0] == expected_assets[name])
                guard.bind_clone(expected_assets["rootfs.ext4"],clone_sha)
                return {"generation_sha256":guard.generation_sha256,"descriptor_sha256":descriptor_sha,
                        "clone_sha256":clone_sha,"fixture_sha256":fixture_sha,"kernel_sha256":expected_assets["vmlinux"]}
            finally:
                os.close(staged_fd)
        finally:
            os.close(work_fd)
    except BaseException:
        guard.close()
        raise
