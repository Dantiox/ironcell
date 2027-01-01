#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Held CI-only one-shot no-uplink selected-init Echo proof; no deployment."""
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import signal
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import importlib.util

ROOT=Path(__file__).resolve().parents[1]
def load(name,file):
    spec=importlib.util.spec_from_file_location(name,ROOT/"scripts"/file)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module

health=load("numeric_echo_health_helpers","kvm-numeric-guest-health.py")
seed=load("numeric_echo_seed","numeric-echo-seed-evidence.py")
disk_tools=load("numeric_echo_disk_helpers","kvm-app-seed-disk.py")
direct=load("numeric_echo_direct_helpers","kvm-direct-app-paired-probe.py")
require=health.require
PROFILE="numeric_echo_proof_fixture_v1"
ROUTE="/guest/v1/kvm/numeric-echo-proof"
HEALTH={"status":"ok","agent":"ironcell-guestd","guest_variant":PROFILE}
EXPECTED={"profile":PROFILE,"version":1,"manifest_digest":seed.MANIFEST,"config_digest":seed.CONFIG,
          "offline_content_verified":True,"outer_uid_count":131072,"outer_gid_count":131072,
          "child_uid_base":65536,"child_gid_base":65536,"child_uid_count":65536,"child_gid_count":65536,
          "guest_uid":66536,"guest_gid":66536,"distinct_user_namespace":True,"zero_capabilities":True,
          "no_new_privileges":True,"seccomp_filter":True,"pids_limit":512,"no_ports":True,
          "containers_empty_after":True,"volumes_empty_after":True}
OUTPUT="NUMERIC-ECHO-CI.json"
STAGES=("preflight","bundle","seed","fixture-binary","clone","inject","network","boot","health","route-denial",
        "selected-init-proof","replay-denial","shutdown","cleanup","receipt")
STAGE=STAGES[0]
MAX_DISK=2<<30

def stage(value):
    global STAGE
    require(value in STAGES,"fixed stage");STAGE=value

def hosted(env):
    for k,v in {"GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","GITHUB_EVENT_NAME":"workflow_dispatch",
                "GITHUB_REPOSITORY":"Dantiox/ironcell","GITHUB_REF":"refs/heads/feat/ironcell-roadmap",
                "GITHUB_REF_TYPE":"branch","NUMERIC_ECHO_PROOF_ONLY":"true"}.items():
        require(env.get(k)==v,"hosted fixture required")
    source=env.get("GITHUB_SHA","")
    require(re.fullmatch(r"[a-f0-9]{40}",source) and env.get("EXPECTED_NUMERIC_SOURCE")==source,"exact source")
    require(re.fullmatch(r"[1-9][0-9]{0,19}",env.get("GITHUB_RUN_ID","")) and
            re.fullmatch(r"[1-9][0-9]{0,9}",env.get("GITHUB_RUN_ATTEMPT","")),"run identity")
    work=Path(env.get("GITHUB_WORKSPACE",""));temp=Path(env.get("RUNNER_TEMP",""))
    health.private_dir(work);health.private_dir(temp)
    require(work==ROOT and Path.cwd().resolve()==ROOT,"workspace identity")
    return source,temp

def file_hash(path,cap):
    return health.digest(path,cap)[0]

def seed_receipt(env,temp,source,build):
    work=temp/"ironcell-numeric-echo-seed";health.private_dir(work)
    image=seed.verify(work/seed.DIR_NAME)
    raw=health.bounded(work/"IMAGE-SEED.json",4096)
    require(health.canonical_equal(health.decode(raw),image),"seed evidence drift")
    provenance=health.decode(health.bounded(work/"SEED-PROVENANCE.json",4096))
    builder=provenance.get("builder_image_id","")
    require(re.fullmatch(r"sha256:[a-f0-9]{64}",builder),"builder identity")
    expected={"schema":1,"source_commit":source,"run_id":env["GITHUB_RUN_ID"],"run_attempt":env["GITHUB_RUN_ATTEMPT"],
              "builder_image_id":builder,"fedora_key_fingerprint":"4F50A6114CD5C6976A7F1179655A4B02F577861E",
              "skopeo_nevra":"1:1.25.1-2.fc45.x86_64","rpm_size":8955739,
              "rpm_sha256":"d3ed4f5d207fd107a870d74ebe79eec8a2288a30fb4d1e266da678ece885c3fb",
              "skopeo_sha256":"0e6ca9bfd1fb368914e1a02f39f9c2a698c5c0d8b2dc37a7953113d27ef633f0",
              "skopeo_size":28201048,
              "skopeo_version":"skopeo version 1.25.1 commit: 849f8f0f9443e56435f4302f81ccadcf6a56da21",
              "builder_rpms_sha256":build["assets"]["GUEST-RPMS.txt"],
              "image_seed_evidence_sha256":hashlib.sha256(raw).hexdigest()}
    require((work/"skopeo.rpm").stat().st_size==8955739 and (work/"skopeo").stat().st_size==28201048 and
            file_hash(work/"skopeo.rpm",32<<20)==expected["rpm_sha256"] and
            file_hash(work/"skopeo",64<<20)==expected["skopeo_sha256"] and
            file_hash(work/"builder-rpms",8388608)==build["assets"]["GUEST-RPMS.txt"] and
            health.canonical_equal(provenance,expected),"seed provenance drift")
    return work,image,expected

def fixture_binary():
    agent=ROOT/"target/numeric-echo-proof-fixture/staged/ironcell-guestd"
    raw=health.bounded(agent,128<<20)
    require(raw[:6]==b"\x7fELF\x02\x01" and raw[18:20]==b"\x3e\x00" and
            PROFILE.encode() in raw and ROUTE.encode() in raw and
            not any(x in raw for x in (b"workload_root_remap_v1",b"disjoint_numeric_v1",
                b"/guest/v1/kvm/remap-observe",b"/guest/v1/kvm/readonly-observe",b"/guest/v1/debug/",
                b"/guest/v1/kvm/app-prefetch",b"paired_app_prefetch",b"/guest/v1/containers")),"fixture marker mismatch")
    return agent,hashlib.sha256(raw).hexdigest()

def mk_dir(disk,path):
    disk_tools.absent(disk,path)
    disk_tools.debug(disk,"mkdir "+path,write=True)
    _,kind,raw=disk_tools.inode_kind(disk,path)
    require(kind==b"directory","fixture dir")
    for command in ("mode 040700","uid 0","gid 0"):
        disk_tools.debug(disk,f"sif {path} {command}",write=True)
    _,kind,raw=disk_tools.inode_kind(disk,path)
    require(kind==b"directory" and re.search(rb"Type:\s+directory\s+Mode:\s+0700\b",raw) and
            re.search(rb"User:\s+0\s+Group:\s+0\s+Project:\s+0\b",raw),"fixture dir metadata")

def inject_file(disk,path,source,mode,cap,verify):
    disk_tools.absent(disk,path)
    disk_tools.debug(disk,f"write {disk_tools.safe(source)} {path}",write=True)
    for command in (f"mode 0{(stat.S_IFREG|mode):o}","uid 0","gid 0"):
        disk_tools.debug(disk,f"sif {path} {command}",write=True)
    require(disk_tools.extract(disk,path,verify,cap)[:4]==(mode,0,0,0) and
            file_hash(verify,cap)==file_hash(source,cap) and
            disk_tools.attrs(disk,path,verify.with_suffix(".selinux")) is None,"injected file mismatch")

def clone(work,stock,build,agent,agent_sha,source,image,skopeo_sha):
    stage("clone")
    original=build["assets"]["rootfs.ext4"]
    require(file_hash(stock,MAX_DISK)==original,"stock drift")
    target=work/"rootfs.ext4"
    health.checked(["cp","--reflink=auto","--sparse=always","--",str(stock),str(target)],120)
    os.chmod(target,0o600)
    require(not os.path.samefile(stock,target) and file_hash(target,MAX_DISK)==original,"clone identity")
    orig=work/"original";orig.mkdir(mode=0o700)
    verify=work/"verify";verify.mkdir(mode=0o700)
    before_init=disk_tools.capture(stock,disk_tools.INIT,orig,"init")
    before_agent=disk_tools.capture(stock,disk_tools.AGENT,orig,"agent")
    require(before_agent["sha"]!=agent_sha and b"--map-users=0:0:131072 --map-groups=0:0:131072" in
            before_init["file"].read_bytes(),"numeric source identity")
    for path in disk_tools.AUTH_ABSENT:disk_tools.absent(stock,path)
    if target.stat().st_size<MAX_DISK:
        os.truncate(target,MAX_DISK)
        health.checked(["resize2fs",str(target)],120)
    disk_tools.fsck(target)
    stage("inject")
    require(disk_tools.replace_file(target,disk_tools.AGENT,agent,before_agent,verify,"agent")["sha"]==agent_sha,"fixture agent drift")
    for path in ("/usr","/usr/bin","/var","/var/lib"):
        require(disk_tools.inode_kind(target,path)[1]==b"directory","fixture parent")
    require(file_hash(source/"skopeo",64<<20)==skopeo_sha,"fixture Skopeo drift")
    inject_file(target,"/usr/bin/skopeo",source/"skopeo",0o755,64<<20,verify/"skopeo")
    require(file_hash(verify/"skopeo",64<<20)==skopeo_sha,"injected Skopeo drift")
    mk_dir(target,"/var/lib/ironcell-fixture")
    dest="/var/lib/ironcell-fixture/http-echo-dir"
    mk_dir(target,dest)
    for i,name in enumerate(sorted(image["files"])):
        require(re.fullmatch(r"(?:[a-f0-9]{64}|manifest\.json|version)",name),"fixed seed filename")
        item=source/seed.DIR_NAME/name
        require("sha256:"+file_hash(item,seed.MAX_BLOB)==image["files"][name],"seed bytes changed")
        inject_file(target,dest+"/"+name,item,0o400,seed.MAX_BLOB,verify/f"blob{i}")
        require("sha256:"+file_hash(verify/f"blob{i}",seed.MAX_BLOB)==image["files"][name],"injected seed drift")
    require(disk_tools.directory_entries(target,dest)==set(image["files"]),"seed dir mismatch")
    after_init=disk_tools.capture(target,disk_tools.INIT,verify,"init")
    require(after_init["sha"]==before_init["sha"] and after_init["label"]==before_init["label"],"init changed")
    disk_tools.fsck(target)
    require(file_hash(stock,MAX_DISK)==original,"stock mutated")
    return target,file_hash(target,MAX_DISK)

def call(method,path,token,timeout=3):
    require((method,path) in health.ROUTES or (method,path) in
            (("GET",health.HEALTH_PATH),("POST",health.HEALTH_PATH),("GET",ROUTE),("POST",ROUTE)),"fixed route")
    c=http.client.HTTPConnection(direct.GUEST_IP,9444,timeout=timeout)
    try:
        with direct.http_deadline(timeout):
            c.request(method,path,headers={} if token is None else {"Authorization":"Bearer "+token})
            r=c.getresponse();raw=r.read(4097)
            require(len(raw)<=4096,"response bound")
            return r.status,r.headers.get_all("Cache-Control",[]),raw
    finally:c.close()

def exact_health(reply):
    status,cache,raw=reply
    require(status==200 and cache==["no-store"] and health.canonical_equal(health.decode(raw),HEALTH),"fixture health")

def exact_replay(reply):
    status,cache,raw=reply
    require(status==503 and cache==["no-store"] and health.canonical_equal(
        health.decode(raw),{"error":"numeric echo fixture proof unavailable"}),"fixture replay mismatch")

def actual(temp,build,vmm,agent,agent_sha,source,image,skopeo_sha):
    require(os.geteuid()==0 and Path("/dev/kvm").is_char_device() and
            os.stat("/proc/self/ns/net").st_ino!=os.stat("/proc/1/ns/net").st_ino and
            not Path("/var/lib/ironcell").exists() and not Path("/var/lib/ironcell").is_symlink(),"disposable runner")
    os.umask(0o077)
    work=Path(tempfile.mkdtemp(prefix="ironcell-numeric-echo-",dir=temp))
    process=None
    try:
        stock=health.BUNDLE/"rootfs.ext4";sock=work/"api.sock"
        disk,clone_sha=clone(work,stock,build,agent,agent_sha,source,image,skopeo_sha)
        stage("network")
        direct.no_uplink({"lo"})
        tables=direct.fixed_json(["nft","-j","list","tables"])
        require(type(tables.get("nftables")) is list and len(tables["nftables"])==1 and
                "metainfo" in tables["nftables"][0],"fresh namespace")
        direct.run(["ip","link","set","lo","up"]);direct.verify_guard_probe()
        token=secrets.token_hex(32);require(token!="0"*64,"token")
        cmdline=(f"console=ttyS0 root=/dev/vda rw panic=1 rootwait ironcell.port=9444 "
                 f"ironcell.ip={direct.GUEST_IP}/30 ironcell.gw={direct.HOST_IP} ironcell.token_hash="+
                 hashlib.sha256(token.encode("ascii")).hexdigest())
        args=[str(health.BIN_DIR/"cloud-hypervisor"),"--api-socket",str(sock),"--kernel",str(health.BUNDLE/"vmlinux"),
              "--cmdline",cmdline,"--disk",f"path={disk},image_type=raw","--cpus","boot=1","--memory","size=512M",
              "--net",f"tap={direct.TAP},mac={direct.GUEST_MAC}","--serial","null","--console","off"]
        with direct.tap():
            try:
                stage("boot")
                require(file_hash(health.BUNDLE/"vmlinux",128<<20)==build["assets"]["vmlinux"] and
                        health.canonical_equal(health.vmm_pins(),vmm),"execution pin")
                process=subprocess.Popen(args,cwd=work,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                                         stderr=subprocess.DEVNULL,env=health.CHILD_ENV)
                stage("health");deadline=time.monotonic()+60
                while time.monotonic()<deadline:
                    require(process.poll() is None,"VMM exited")
                    try:reply=call("GET",health.HEALTH_PATH,token)
                    except (ConnectionRefusedError,TimeoutError,ConnectionResetError,http.client.RemoteDisconnected):
                        time.sleep(.2);continue
                    exact_health(reply);break
                else:raise TimeoutError("health deadline")
                stage("route-denial")
                for bad in (None,"0"*64):
                    require(call("GET",health.HEALTH_PATH,bad)[0]==401 and call("POST",ROUTE,bad)[0]==401,"auth denial")
                for method,path in health.ROUTES:
                    for auth in (None,token):require(call(method,path,auth)[0]==404,"forbidden route")
                require(call("GET",ROUTE,token)[0]==405,"method denial")
                stage("selected-init-proof")
                status,cache,raw=call("POST",ROUTE,token,timeout=250)
                require(status==200 and cache==["no-store"] and health.canonical_equal(health.decode(raw),EXPECTED),"proof mismatch")
                # The guest's create_new attempt marker is already committed.
                # This second empty POST must refuse before any mutation.
                stage("replay-denial")
                exact_replay(call("POST",ROUTE,token,timeout=3))
                exact_health(call("GET",health.HEALTH_PATH,token))
                require(process.poll() is None and direct.denied_count()==0,"unexpected egress")
                stage("shutdown")
                info=sock.lstat();require(stat.S_ISSOCK(info.st_mode) and info.st_uid==0,"owned socket")
                health.checked([str(health.BIN_DIR/"ch-remote"),"--api-socket",str(sock),"shutdown-vmm"],10)
                require(process.wait(timeout=10)==0,"shutdown")
            finally:
                if process is not None:direct.paired.reap_owned(process)
            stage("cleanup")
        direct.no_uplink({"lo"})
        require(process is not None and process.poll() is not None and file_hash(stock,MAX_DISK)==build["assets"]["rootfs.ext4"],"source/cleanup")
        return clone_sha
    finally:
        # Never erase a disk owned by an unreaped VMM.
        if process is None or process.poll() is not None:
            shutil.rmtree(work)

def main():
    try:
        require(sys.argv[1:] in ([],["--verify-receipt"]),"invocation")
        verify_only=bool(sys.argv[1:])
        source,temp=hosted(os.environ);health.check_source(source)
        stage("bundle");build=health.build_receipt(os.environ,source);vmm=health.vmm_pins()
        stage("seed");work,image,provenance=seed_receipt(os.environ,temp,source,build)
        stage("fixture-binary");agent,agent_sha=fixture_binary()
        path=health.BUNDLE/OUTPUT
        expected={"schema":1,"kind":"ironcell_numeric_echo_selected_init_ci_v1","build":build,"vmm":vmm,
                  "image_seed":image,"seed_provenance":provenance,"fixture_agent_sha256":agent_sha,
                  "checks":{"guest":EXPECTED,"no_uplink":True,"egress_guard_probe":True,"vmm_reaped":True,
                            "source_disk_unchanged":True,"authenticated_replay_denied_no_store":True,"no_workload_http_claim":True}}
        if verify_only:
            stage("receipt");observed=json.loads(health.bounded(path,8192).decode("ascii"),
                object_pairs_hook=health.unique_pairs,parse_constant=health.invalid_constant)
            clone_sha=observed.get("clone_sha256","")
            require(re.fullmatch(r"[a-f0-9]{64}",clone_sha) and clone_sha!=build["assets"]["rootfs.ext4"],"clone identity")
            require(health.canonical_equal(observed,expected|{"clone_sha256":clone_sha}),"receipt mismatch")
            print("Verified bounded numeric Echo selected-init CI receipt");return
        require(not path.exists() and not path.is_symlink(),"stale receipt")
        for sig in (signal.SIGTERM,signal.SIGINT):signal.signal(sig,health.signal_abort)
        stage("bundle");health.verify_bundle(build,source)
        clone_sha=actual(temp,build,vmm,agent,agent_sha,work,image,provenance['skopeo_sha256'])
        stage("receipt")
        raw=(json.dumps(expected|{"clone_sha256":clone_sha},sort_keys=True,allow_nan=False)+"\n").encode("ascii")
        require(0<len(raw)<=8192,"receipt bound")
        fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
        with os.fdopen(fd,"wb") as stream:
            stream.write(raw);stream.flush();os.fsync(stream.fileno());os.fchmod(stream.fileno(),0o644)
    except (Exception,KeyboardInterrupt):
        print(f"Numeric Echo selected-init KVM acceptance failed at {STAGE}")
        raise SystemExit(1) from None
    print("Numeric Echo selected-init KVM acceptance completed")
if __name__=="__main__":main()
