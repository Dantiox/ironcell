#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Hosted-only direct KVM health probe of the exact schema3 numeric guest.

No IronCell host admission, workload run, registry pulls, external network,
or production host mutation. Positive health proves agent's own checked
outer identity, not any inner workload mapping or independent attestation.
"""
import hashlib
import http.client
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import signal
import stat
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
BUNDLE = ROOT / "dist/guest-remap-numeric-v1"
BIN_DIR = ROOT / "dist/bin"
OUTPUT = "NUMERIC-HEALTH-CI.json"
HEALTH = {"status": "ok", "agent": "ironcell-guestd", "guest_variant": "disjoint_numeric_v1"}
HEALTH_PATH = "/guest/v1/health"
ROUTES = (
    ("GET", "/guest/v1/containers"), ("POST", "/guest/v1/containers"),
    ("POST", "/guest/v1/containers/name/start"),
    ("POST", "/guest/v1/containers/name/stop"),
    ("POST", "/guest/v1/containers/name/start-checked"),
    ("DELETE", "/guest/v1/containers/name"),
    ("GET", "/guest/v1/containers/name/remap-proof"),
    ("GET", "/guest/v1/containers/name/logs"),
    ("GET", "/guest/v1/containers/name/security/observe"),
    ("POST", "/guest/v1/containers/name/volumes/observe"),
    ("POST", "/guest/v1/containers/name/exec"), ("POST", "/guest/v1/quiesce"),
    ("GET", "/guest/v1/kvm/readonly-observe"),
    ("GET", "/guest/v1/kvm/remap-observe"),
    ("GET", "/guest/v1/debug/whoami-readonly"),
    ("GET", "/guest/v1/debug/cyberchef-readonly"),
    ("POST", "/guest/v1/kvm/app-prefetch"),
    ("POST", "/guest/v1/kvm/app-prefetch-halt"),
)
STAGES = ("preflight", "bundle", "vmm-pins", "disk-clone", "network-guard",
          "boot", "authenticated-health", "authentication-denial", "route-denial",
          "shutdown", "cleanup", "receipt")
STAGE = STAGES[0]
MAX_DISK = 8 << 30
MAX_HTTP = 4096
MAX_RECEIPT = 4096
CHILD_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "LANG": "C"}


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / file)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def require(ok, message):
    if not ok:
        raise ValueError(message)


def stage(name):
    global STAGE
    require(name in STAGES, "invalid fixed stage")
    STAGE = name


def unique_pairs(items):
    result = {}
    for key, value in items:
        require(key not in result, "duplicate JSON field")
        result[key] = value
    return result


def invalid_constant(_value):
    raise ValueError("invalid JSON value")


def decode(raw):
    require(0 < len(raw) <= MAX_RECEIPT, "invalid JSON bound")
    return json.loads(raw.decode("ascii"), object_pairs_hook=unique_pairs,
                      parse_constant=invalid_constant)


def canonical_equal(a, b):
    # JSON encoding avoids Python bool == 1 equivalence in typed receipts.
    return json.dumps(a, sort_keys=True, separators=(",", ":"), allow_nan=False) == json.dumps(
        b, sort_keys=True, separators=(",", ":"), allow_nan=False)


def checked_regular(path, max_bytes):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and 0 < info.st_size <= max_bytes,
            "invalid fixed artifact")
    return info


def digest(path, cap):
    info = checked_regular(path, cap)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        opened = os.fstat(stream.fileno())
        require((opened.st_dev, opened.st_ino, opened.st_size, opened.st_nlink) ==
                (info.st_dev, info.st_ino, info.st_size, 1), "artifact replaced")
        h = hashlib.sha256()
        size = 0
        while chunk := stream.read(1024 * 1024):
            size += len(chunk)
            require(size <= info.st_size, "artifact grew")
            h.update(chunk)
        require(size == info.st_size, "artifact changed")
        return h.hexdigest(), size


def bounded(path, cap):
    info = checked_regular(path, cap)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        opened = os.fstat(stream.fileno())
        require((opened.st_dev, opened.st_ino, opened.st_size) ==
                (info.st_dev, info.st_ino, info.st_size), "artifact replaced")
        raw = stream.read(cap + 1)
    require(len(raw) == info.st_size, "artifact changed")
    return raw


def private_dir(path):
    require(path.is_absolute() and path.is_dir() and not path.is_symlink()
            and path.resolve(strict=True) == path, "directory identity")


def hosted(env):
    require(all(env.get(k) == v for k, v in {
        "GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted",
        "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_REPOSITORY": "Dantiox/ironcell",
        "GITHUB_REF": "refs/heads/feat/ironcell-roadmap", "GITHUB_REF_TYPE": "branch",
        "NUMERIC_HEALTH_ONLY": "true",
    }.items()), "hosted isolated manual gate required")
    source = env.get("GITHUB_SHA", "")
    require(re.fullmatch(r"[0-9a-f]{40}", source) and env.get("EXPECTED_NUMERIC_SOURCE") == source,
            "exact source required")
    require(re.fullmatch(r"[1-9][0-9]{0,19}", env.get("GITHUB_RUN_ID", ""))
            and re.fullmatch(r"[1-9][0-9]{0,9}", env.get("GITHUB_RUN_ATTEMPT", "")), "invalid run identity")
    workspace = Path(env.get("GITHUB_WORKSPACE", ""))
    temp = Path(env.get("RUNNER_TEMP", ""))
    private_dir(workspace)
    private_dir(temp)
    require(workspace == ROOT and Path.cwd().resolve() == ROOT, "workspace identity")
    return source, temp


def git(*args):
    return subprocess.check_output(["git", "-c", "safe.directory=" + str(ROOT), *args],
        cwd=ROOT, stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10,
        env=CHILD_ENV).decode("ascii").strip()


def check_source(source):
    require(git("rev-parse","HEAD") == source and git("rev-parse","--show-toplevel") == str(ROOT)
            and not git("status","--porcelain","--untracked-files=no"), "source identity")


def build_receipt(env, source):
    private_dir(BUNDLE)
    capture = load("numeric_health_build_receipt", "numeric-guest-ci-evidence.py")
    expected = capture.capture(BUNDLE, source, env["GITHUB_REF"], env["GITHUB_RUN_ID"], env["GITHUB_RUN_ATTEMPT"])
    actual = decode(bounded(BUNDLE / "NUMERIC-BUILD-CI.json", MAX_RECEIPT))
    require(canonical_equal(actual, expected), "build receipt mismatch")
    return expected


def verify_bundle(build, source):
    for name in ("SHA256SUMS.txt", "GUEST-BUILD.txt", "GUEST-RPMS.txt", "vmlinux", "rootfs.ext4"):
        checked_regular(BUNDLE / name, {"vmlinux": 128 << 20, "rootfs.ext4": MAX_DISK,
            "GUEST-RPMS.txt": 8388608, "GUEST-BUILD.txt": 16384, "SHA256SUMS.txt": 4096}[name])
    # Existing schema3 verifier checks exact init/agent/kernel/marker and
    # manifest; keep its output private, no raw debugfs or file paths.
    checked([sys.executable, "-B", str(ROOT / "scripts/verify-guest-assets.py"), str(BUNDLE),
            "--production-variant", "disjoint_numeric_v1", "--expected-source", source], 120)
    require(digest(BUNDLE / "SHA256SUMS.txt", 4096)[0] == build["manifest_sha256"],
            "bundle manifest drift")


def vmm_pins():
    source = bounded(ROOT / "Containerfile", 128 << 10).decode("utf-8")
    fields = {}
    for key, pattern in (("CH_VERSION",r"v[0-9]+[.][0-9]+(?:[.][0-9]+)?"),
                         ("CH_SHA256",r"[0-9a-f]{64}"),("CH_REMOTE_SHA256",r"[0-9a-f]{64}")):
        found = re.findall(r"^ARG "+key+r"=("+pattern+r")$", source, flags=re.MULTILINE)
        require(len(found)==1, "ambiguous VMM pin")
        fields[key]=found[0]
    private_dir(BIN_DIR)
    for name,key in (("cloud-hypervisor","CH_SHA256"),("ch-remote","CH_REMOTE_SHA256")):
        require(digest(BIN_DIR / name, 128 << 20)[0] == fields[key]
                and os.access(BIN_DIR / name, os.X_OK), "VMM binary pin mismatch")
    return {"version":fields["CH_VERSION"],"sha256":fields["CH_SHA256"],"remote_sha256":fields["CH_REMOTE_SHA256"]}


def checked(args, timeout):
    completed = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, timeout=timeout, env=CHILD_ENV, check=False)
    require(completed.returncode == 0, "fixed command failed")


def exact_health(reply):
    status, cache, raw = reply
    require(status == 200 and cache == ["no-store"] and canonical_equal(decode(raw), HEALTH),
            "numeric health mismatch")


def probe_auth_and_routes(call, token):
    # Keep real credential and wrong independent bearer in process memory;
    # neither is in argv, files, inherited env, receipt, or output.
    for bad in (None, "0" * 64):
        status, cache, _ = call("GET", HEALTH_PATH, bad)
        require(status == 401 and cache == ["no-store"], "authentication denial mismatch")
    stage("route-denial")
    require(call("POST", HEALTH_PATH, token)[0] == 405, "health method unexpected")
    for method, path in ROUTES:
        for auth in (None, token):
            require(call(method, path, auth)[0] == 404, "prohibited route present")


def call_http(direct, method, path, token, timeout=3):
    require((method,path) in ROUTES or (method,path) in (("GET",HEALTH_PATH),("POST",HEALTH_PATH)),
            "fixed probe route required")
    require(token is None or re.fullmatch(r"[0-9a-f]{64}", token), "invalid private probe token")
    headers = {} if token is None else {"Authorization":"Bearer "+token}
    connection = http.client.HTTPConnection(direct.GUEST_IP, 9444, timeout=timeout)
    try:
        with direct.http_deadline(timeout):
            connection.request(method, path, headers=headers)
            response = connection.getresponse()
            raw = response.read(MAX_HTTP+1)
            require(len(raw)<=MAX_HTTP, "response bound")
            return response.status,response.headers.get_all("Cache-Control",[]),raw
    finally:
        connection.close()


def ready(process, call, token):
    deadline = time.monotonic()+60
    while time.monotonic()<deadline:
        require(process.poll() is None, "VMM exited before health")
        try:
            reply=call("GET",HEALTH_PATH,token)
        except (ConnectionRefusedError, TimeoutError, ConnectionResetError, http.client.RemoteDisconnected):
            time.sleep(.2)
            continue
        exact_health(reply)
        return
    raise TimeoutError("guest health deadline")


def signal_abort(_signum, _frame):
    raise InterruptedError("probe interrupted")


def actual_probe(env, source, temp, build, vmm):
    # Direct VM driver already has a reviewed, fixed tap/netdev guard and
    # exact owned child cleanup. No seed, registry proxy, ordinary daemon,
    # package install, or application workload code is called here.
    direct = load("numeric_health_direct_helpers", "kvm-direct-app-paired-probe.py")
    require(os.geteuid()==0 and Path("/dev/kvm").is_char_device()
            and not Path("/var/lib/ironcell").exists() and not Path("/var/lib/ironcell").is_symlink(),
            "disposable hosted runner required")
    require(os.stat("/proc/self/ns/net").st_ino != os.stat("/proc/1/ns/net").st_ino,
            "fresh isolated netns required")
    os.umask(0o077)
    work=Path(tempfile.mkdtemp(prefix="ironcell-numeric-health-",dir=temp))
    process=None
    disk=work/"rootfs.ext4"
    sock=work/"api.sock"
    try:
        stage("disk-clone")
        require(not disk.exists() and not sock.exists(), "stale fixture paths")
        checked(["cp","--reflink=auto","--sparse=always","--",str(BUNDLE/"rootfs.ext4"),str(disk)],120)
        os.chmod(disk,0o600)
        require(digest(disk,MAX_DISK)[0]==build["assets"]["rootfs.ext4"],"cloned disk differs")
        checked(["e2fsck","-fn",str(disk)],60)
        stage("network-guard")
        direct.no_uplink({"lo"})
        tables=direct.fixed_json(["nft","-j","list","tables"])
        require(type(tables.get("nftables")) is list and len(tables["nftables"])==1
                and "metainfo" in tables["nftables"][0], "fresh netns nft required")
        direct.run(["ip","link","set","lo","up"])
        direct.verify_guard_probe()
        token=secrets.token_hex(32)
        require(token != "0"*64,"private probe token invalid")
        token_hash=hashlib.sha256(token.encode("ascii")).hexdigest()
        # A hash is passed in the guest kernel command line, never the
        # bearer. No serial output file, no inherited application creds.
        cmdline=(f"console=ttyS0 root=/dev/vda rw panic=1 rootwait ironcell.port=9444 "
                 f"ironcell.ip={direct.GUEST_IP}/30 ironcell.gw={direct.HOST_IP} ironcell.token_hash={token_hash}")
        args=[str(BIN_DIR/"cloud-hypervisor"),"--api-socket",str(sock),
              "--kernel",str(BUNDLE/"vmlinux"),"--cmdline",cmdline,
              "--disk",f"path={disk},image_type=raw","--cpus","boot=1","--memory","size=512M",
              "--net",f"tap={direct.TAP},mac={direct.GUEST_MAC}","--serial","null","--console","off"]
        with direct.tap():
            try:
                stage("boot")
                # Revalidate exact kernel and both VMM pins immediately
                # before execution (private same-run source artifacts).
                require(digest(BUNDLE/"vmlinux",128<<20)[0]==build["assets"]["vmlinux"]
                        and canonical_equal(vmm_pins(),vmm),"execution pin drift")
                process=subprocess.Popen(args,cwd=work,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                                         stderr=subprocess.DEVNULL,env=CHILD_ENV)
                call=lambda method,path,auth: call_http(direct,method,path,auth)
                stage("authenticated-health")
                ready(process,call,token)
                stage("authentication-denial")
                probe_auth_and_routes(call,token)
                exact_health(call("GET",HEALTH_PATH,token))
                require(process.poll() is None and direct.denied_count()==0,"VMM or egress unexpected")
                stage("shutdown")
                info=sock.lstat()
                require(stat.S_ISSOCK(info.st_mode) and info.st_uid==0,"owned VMM socket required")
                checked([str(BIN_DIR/"ch-remote"),"--api-socket",str(sock),"shutdown-vmm"],10)
                require(process.wait(timeout=10)==0,"VMM shutdown failed")
            finally:
                # The exact Popen child only; never kill by name or PID
                # search. Reap before deleting TAP or private disk.
                if process is not None:
                    direct.paired.reap_owned(process)
            stage("cleanup")
        direct.no_uplink({"lo"})
        require(process is not None and process.poll() is not None,"owned VMM remains")
        require(digest(BUNDLE/"rootfs.ext4",MAX_DISK)[0]==build["assets"]["rootfs.ext4"],"source disk changed")
    finally:
        # Never erase a disk still owned by an unreaped process. A failure
        # leaves only private disposable runner files; no success receipt.
        if process is None or process.poll() is not None:
            for path in (sock,disk):
                path.unlink(missing_ok=True)
            work.rmdir()


def receipt(build,vmm):
    return {"schema":1,"kind":"ironcell_numeric_guest_health_only_kvm_v1",
            "build":build,"vmm":vmm,"checks":{"authenticated_health":HEALTH,
            "health_no_store":True,"anonymous_wrong_bearer_denied":True,
            "health_post_denied":True,"prohibited_route_pairs":len(ROUTES),
            "prohibited_route_denials":2*len(ROUTES),"no_uplink":True,
            "egress_guard_probe":True,"vmm_reaped":True,"source_disk_unchanged":True}}


def write_receipt(path,value):
    raw=(json.dumps(value,ensure_ascii=True,sort_keys=True,allow_nan=False)+"\n").encode("ascii")
    require(0<len(raw)<=MAX_RECEIPT,"receipt bounds")
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    with os.fdopen(fd,"wb") as stream:
        stream.write(raw);stream.flush();os.fsync(stream.fileno())
        # Nonsecret bounded receipt, readable by hosted artifact uploader.
        os.fchmod(stream.fileno(),0o644)


def main():
    try:
        verify_only=sys.argv[1:]==["--verify-receipt"]
        require(len(sys.argv)==1 or verify_only,"invalid probe invocation")
        source,temp=hosted(os.environ);check_source(source)
        stage("bundle")
        build=build_receipt(os.environ,source)
        stage("vmm-pins")
        vmm=vmm_pins()
        expected=receipt(build,vmm)
        if verify_only:
            stage("receipt")
            require(canonical_equal(decode(bounded(BUNDLE/OUTPUT,MAX_RECEIPT)),expected),"receipt mismatch")
            print("Verified bounded numeric guest health-only KVM CI receipt")
            return
        stage("preflight")
        require(os.geteuid()==0 and Path("/dev/kvm").is_char_device()
                and os.stat("/proc/self/ns/net").st_ino!=os.stat("/proc/1/ns/net").st_ino,
                "disposable runner required")
        require(not (BUNDLE/OUTPUT).exists() and not (BUNDLE/OUTPUT).is_symlink(),"stale receipt")
        for sig in (signal.SIGTERM,signal.SIGINT):
            signal.signal(sig,signal_abort)
        stage("bundle")
        verify_bundle(build,source)
        actual_probe(os.environ,source,temp,build,vmm)
        stage("receipt")
        write_receipt(BUNDLE/OUTPUT,expected)
    except (Exception,KeyboardInterrupt):
        # The central singleton gate consumes only stdout and suppresses raw stderr.
        print(f"Numeric guest health-only KVM acceptance failed at {STAGE}")
        raise SystemExit(1) from None
    print("Numeric guest health-only KVM acceptance completed")


if __name__=="__main__":
    main()
