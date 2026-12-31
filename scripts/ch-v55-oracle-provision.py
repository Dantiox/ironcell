#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Connected provisioning only for the manual hosted parser-oracle lane."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import tarfile
import time
import tempfile
import tomllib
import unittest
from unittest.mock import patch
import urllib.parse
import urllib.request

CH = "96bd3afd6d618102dcd4ca4782276468bb62f3ab"
TAG = "564250bc9e4844dee555c2d022c9cb81992a3c82"
SSH_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINORoj6oqDZnCdZoM6bQd6rFBhFXxO+ycsN1alSSIfCy"
SSH_FP = "SHA256:xqDAseHEg9bvYe9cjN7tzA7RiBU+aBU6hsy40yEXmg8"
MICRO = "7975fe0e59000e8c41cb1d58fbd39ffa102e5b27"
LOCK = "c1f4091f94fc2521efb0debce841fa754efb65a22e32bc9f9a5b8af304858edf"
RUST = "https://static.rust-lang.org/dist/2025-08-07/"
MANIFEST = "channel-rust-1.89.0.toml"
MANIFEST_SHA = "fbd1662e100e7b305908ece23b441cb7534eadfa6336c5f173ff08d1cec174a1"
RUST_KEY = "108F66205EAEB0AAA8DD5E1C85AB96E6FA1BE5FE"
VENDOR = "cloud-hypervisor-v55.0.tar.xz"
VENDOR_SHA = "20cdf2d0cc5ff73d35ee978dab352563ccac78f83d14c686e204c07497771208"
ARTIFACTS = {
    "rust-1.89.0-x86_64-unknown-linux-gnu.tar.xz": (201436760, "c4f2796b10ee886001f0799bc40caea38746403a33c379d77878c4f4683f9b51"),
    "rust-std-1.89.0-x86_64-unknown-linux-musl.tar.xz": (37965644, "b098c201e26a4810536efd13f1c265ae340463cd477ad8a073b89be98d3f1f9f"),
}
ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "GIT_CONFIG_NOSYSTEM": "1",
       "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_TERMINAL_PROMPT": "0", "GIT_NO_REPLACE_OBJECTS": "1"}


class Refused(Exception):
    pass


def need(ok, reason):
    if not ok:
        raise Refused(reason)


def command(args, stage, cwd=None, timeout=180, output=None):
    try:
        proc = subprocess.run(args, cwd=cwd, env=ENV, check=True, timeout=timeout,
                              stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              stdout=output if output is not None else subprocess.PIPE)
    except (OSError, subprocess.SubprocessError) as exc:
        raise Refused(stage) from exc
    return proc.stdout


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def checked_https(url, hosts):
    parsed=urllib.parse.urlsplit(url)
    need(parsed.scheme=="https" and parsed.hostname in hosts and parsed.port in (None,443)
         and parsed.username is None and parsed.password is None and not parsed.fragment,
         "untrusted artifact URL or redirect")
    return url


class FixedRedirect(urllib.request.HTTPRedirectHandler):
    max_redirections=5
    max_repeats=1
    def __init__(self,hosts):
        super().__init__()
        self.hosts=hosts

    def redirect_request(self,req,fp,code,msg,headers,newurl):
        checked_https(newurl,self.hosts)
        return super().redirect_request(req,fp,code,msg,headers,newurl)


def fetch(url, dest, limit, exact=None, expected=None):
    # All initial URLs are fixed by caller; redirects are limited to the
    # matching official origin/CDN domains, never arbitrary HTTPS hosts.
    origin=urllib.parse.urlsplit(url).hostname
    domains={"static.rust-lang.org":{"static.rust-lang.org"},
             "github.com":{"github.com","release-assets.githubusercontent.com","objects.githubusercontent.com"}}
    need(origin in domains,"untrusted artifact origin")
    hosts=domains[origin]
    checked_https(url,hosts)
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),FixedRedirect(hosts))
    request=urllib.request.Request(url,headers={"User-Agent":"IronCell-pinned-oracle/1","Accept-Encoding":"identity"})
    deadline=time.monotonic()+180
    total=0
    with opener.open(request,timeout=15) as response,dest.open("xb") as output:
        need(response.status==200,"artifact response status")
        checked_https(response.geturl(),hosts)
        length=response.headers.get("Content-Length")
        if length is not None:
            need(length.isascii() and length.isdecimal() and 0<int(length)<=limit
                 and (exact is None or int(length)==exact),"artifact declared length mismatch")
        while True:
            need(time.monotonic()<deadline,"artifact retrieval timed out")
            chunk=response.read(min(1024*1024,limit-total+1))
            if not chunk:break
            total+=len(chunk)
            need(total<=limit,"artifact transfer exceeds byte bound")
            output.write(chunk)
    need(0<total<=limit and dest.stat().st_size==total,"artifact size mismatch")
    if length is not None:need(total==int(length),"artifact truncated")
    if exact is not None:need(total==exact,"artifact exact length mismatch")
    if expected is not None:need(digest(dest)==expected,"artifact SHA mismatch")



def member_name(name, root):
    p = PurePosixPath(name)
    need(not p.is_absolute() and p.parts and p.parts[0] == root
         and ".." not in p.parts and len(name) <= 1024
         and not any(ord(ch) < 32 or ord(ch) == 127 for ch in name),
         "unsafe archive pathname")
    return p


def extract(archive, dest, root, max_bytes, max_entries):
    dest.mkdir(mode=0o700)
    seen, expanded = set(), 0
    with tarfile.open(archive, "r:xz") as tar:
        for member in tar:
            p = member_name(member.name, root)
            need(p not in seen and len(seen) < max_entries, "duplicate/excess archive entry")
            seen.add(p)
            need(member.isdir() or member.isfile(), "unsupported archive link/device")
            need(not member.mode & 0o7000, "unsafe archive mode")
            output = dest.joinpath(*p.parts)
            if member.isdir():
                output.mkdir(mode=0o700,parents=True,exist_ok=True)
                continue
            expanded += member.size
            need(0 <= member.size and expanded <= max_bytes, "expanded archive limit exceeded")
            output.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
            with tar.extractfile(member) as src, output.open("xb") as target:
                shutil.copyfileobj(src,target,1024*1024)
            need(output.stat().st_size == member.size, "archive entry length mismatch")
            output.chmod(0o700 if member.mode & 0o111 else 0o600)
    result = dest / root
    need(result.is_dir(), "archive root missing")
    return result


def git(repo, *args):
    return command(["/usr/bin/git", "-C", str(repo), "-c", "core.hooksPath=/dev/null", *args], "pinned Git source verification failed")


def repo_fetch(path, url, ref, expected):
    path.mkdir(mode=0o700)
    git(path,"init","--quiet")
    need(url in ("https://github.com/cloud-hypervisor/cloud-hypervisor.git",
                 "https://github.com/firecracker-microvm/micro-http.git"),"untrusted Git origin")
    # One shallow fixed ref; disable redirects, tags/submodules, and bound
    # file size of the single fetched pack plus subsequent object inventory.
    command(["/usr/bin/prlimit","--fsize="+str(128*1024**2)+":"+str(128*1024**2),"--",
             "/usr/bin/git","-C",str(path),"-c","protocol.file.allow=never",
             "-c","http.followRedirects=false","fetch","--quiet","--depth=1",
             "--no-tags","--no-recurse-submodules",url,ref],
            "pinned Git source fetch failed")
    need(sum(p.stat().st_size for p in (path/".git/objects").rglob("*") if p.is_file())<=128*1024**2,
         "pinned Git object inventory exceeds bound")
    need(git(path,"rev-parse","FETCH_HEAD^{commit}").strip().decode()==expected,
         "pinned Git commit mismatch")
    git(path,"checkout","--quiet","--detach",expected)
    return path


def verify_ch(work):
    repo = repo_fetch(work/"ch.git", "https://github.com/cloud-hypervisor/cloud-hypervisor.git",
                      "refs/tags/v55.0:refs/tags/v55.0", CH)
    need(git(repo,"rev-parse","refs/tags/v55.0").strip().decode()==TAG, "release tag mismatch")
    allowed = work/"allowed_signers"
    allowed.write_text("ironcell-ch-release "+SSH_KEY+"\n",encoding="ascii")
    pub=work/"release.pub"
    pub.write_text(SSH_KEY+"\n",encoding="ascii")
    need(SSH_FP.encode() in command(["/usr/bin/ssh-keygen","-lf",str(pub)],"SSH public key check failed"),
         "release signer fingerprint mismatch")
    git(repo,"-c","gpg.format=ssh","-c","gpg.ssh.allowedSignersFile="+str(allowed),
        "verify-tag","refs/tags/v55.0")
    need(digest(repo/"Cargo.lock")==LOCK,"pinned source Cargo.lock mismatch")
    return repo


def files(root, skip=(), include_mode=False):
    result={}
    for path in root.rglob("*"):
        rel=path.relative_to(root)
        if rel.parts[0] in skip:
            continue
        need(not path.is_symlink(), "unexpected source/vendor symlink")
        if path.is_file():
            need(path.stat().st_nlink==1,"unexpected source/vendor hardlink")
            result[rel.as_posix()]=(digest(path), bool(path.stat().st_mode & 0o111)) if include_mode else digest(path)
        else:
            need(path.is_dir(),"unexpected source/vendor object")
    return result


def compare_vendor_archive(repo, archive):
    upstream=files(repo,(".git",),include_mode=True)
    released=files(archive,("vendor",),include_mode=True)
    config=released.pop(".cargo/config.toml",None)
    need(config is not None and upstream==released,"archive source tree differs from signed tag")
    need(digest(archive/"Cargo.lock")==LOCK,"archive Cargo.lock mismatch")
    vendor=archive/"vendor"
    need(vendor.is_dir() and not vendor.is_symlink(),"vendor tree missing")
    return vendor,archive/".cargo/config.toml"


def normalized_dependencies(manifest):
    obj=manifest.get("dependencies",{})
    need(isinstance(obj,dict),"invalid micro_http dependency manifest")
    result={}
    for key,value in obj.items():
        if isinstance(value,str):
            result[key]=value
        elif isinstance(value,dict) and set(value)=={"version"} and isinstance(value["version"],str):
            result[key]=value["version"]
        else:
            raise Refused("unexpected micro_http vendor dependency normalization")
    return result


def compare_micro_manifest(original, candidate):
    old,new=(tomllib.loads(x.read_text(encoding="utf-8")) for x in (original,candidate))
    need(set(old)=={"package","dependencies"} and set(new)<={"package","dependencies","lib"},
         "unexpected micro_http manifest sections")
    oldpkg,newpkg=old["package"],new["package"]
    need(all(newpkg.get(k)==v for k,v in oldpkg.items()),"micro_http package metadata mismatch")
    extra=set(newpkg)-set(oldpkg)
    allowed={"autolib","autobins","autoexamples","autotests","autobenches","build","readme"}
    need(extra<=allowed,"unexpected micro_http normalized package field")
    for key in extra:
        if key=="readme":
            need(newpkg[key] in ("README.md",False),"unexpected normalized readme")
        else:
            need(newpkg[key] is False,"unexpected generated build target")
    if "lib" in new:
        need(new["lib"]=={"name":"micro_http","path":"src/lib.rs"},"unexpected generated library target")
    need(normalized_dependencies(old)==normalized_dependencies(new),"micro_http dependency mismatch")


def compare_micro(repo,vendor):
    candidates=[p for p in vendor.iterdir() if p.is_dir() and
                (p.name=="micro_http" or p.name=="micro_http-0.1.0")]
    need(len(candidates)==1,"exact micro_http vendor package missing")
    crate=candidates[0]
    source=files(repo,(".git",))
    actual=files(crate)
    need("Cargo.toml" in actual,"micro_http manifest missing")
    compare_micro_manifest(repo/"Cargo.toml",crate/"Cargo.toml")
    if "Cargo.toml.orig" in actual:
        need(actual["Cargo.toml.orig"]==source["Cargo.toml"],"micro_http original manifest mismatch")
    generated={"Cargo.toml","Cargo.toml.orig",".cargo-checksum.json",".cargo_vcs_info.json"}
    for path,sha in actual.items():
        if path not in generated:
            need(source.get(path)==sha,"micro_http vendor file differs from pinned Git")
            need(bool((repo/path).stat().st_mode & 0o111)==bool((crate/path).stat().st_mode & 0o111),
                 "micro_http vendor executable mode differs from pinned Git")
    need(all(actual.get(path)==sha for path,sha in source.items() if path.startswith("src/")),
         "micro_http source file missing")
    if ".cargo_vcs_info.json" in actual:
        info=json.loads((crate/".cargo_vcs_info.json").read_text())
        need(info.get("git",{}).get("sha1")==MICRO and not info.get("git",{}).get("dirty",False)
             and info.get("path_in_vcs","")=="","micro_http VCS metadata mismatch")
    checks=json.loads((crate/".cargo-checksum.json").read_text())
    need(checks.get("package") is None and checks.get("files")=={
        key:sha for key,sha in actual.items() if key!=".cargo-checksum.json"},
        "micro_http vendor checksum inventory mismatch")


def rust_manifest(work):
    manifest=work/MANIFEST
    fetch(RUST+MANIFEST,manifest,2*1024*1024,expected=MANIFEST_SHA)
    sig=work/"manifest.asc"
    key=work/"rust-key.asc"
    fetch(RUST+MANIFEST+".asc",sig,64*1024)
    fetch("https://static.rust-lang.org/rust-key.gpg.ascii",key,128*1024)
    home=work/"gpg";home.mkdir(mode=0o700)
    gpg=["/usr/bin/gpg","--no-options","--homedir",str(home),"--batch","--no-tty"]
    command(gpg+["--import",str(key)],"Rust signing key import failed")
    out=command(gpg+["--with-colons","--fingerprint","--list-keys"],"Rust signing key fingerprint failed")
    primary=[]
    pending=False
    for line in out.decode().splitlines():
        fields=line.split(":")
        if fields[0]=="pub":pending=True
        elif fields[0]=="fpr" and pending:
            primary.append(fields[9]);pending=False
    need(primary==[RUST_KEY],"Rust signing key fingerprint mismatch")
    status=command(gpg+["--status-fd","1","--verify",str(sig),str(manifest)],"Rust manifest signature failed")
    valid=[line.split() for line in status.decode().splitlines() if line.startswith("[GNUPG:] VALIDSIG ")]
    need(len(valid)==1 and valid[0][2]==RUST_KEY and not any(
        tag in status for tag in (b" BADSIG ",b" ERRSIG ",b" REVKEYSIG ",b" EXPKEYSIG ",b" EXPSIG ")),
        "Rust manifest exact signature not verified")
    parsed=tomllib.loads(manifest.read_text())
    need(parsed["date"]=="2025-08-07" and parsed["pkg"]["rust"]["version"].startswith("1.89.0 "),
         "Rust release identity mismatch")
    for name,(size,sha) in ARTIFACTS.items():
        package,target=("rust-std","x86_64-unknown-linux-musl") if name.startswith("rust-std") else ("rust","x86_64-unknown-linux-gnu")
        entry=parsed["pkg"][package]["target"][target]
        need(entry["xz_url"]==RUST+name and entry["xz_hash"]==sha,"Rust signed artifact metadata mismatch")
        dest=work/name
        fetch(RUST+name,dest,size,size,sha)
        extract(dest,work/(name+".extracted"),name.removesuffix(".tar.xz"),3*1024**3,100000)


def hosted_guard():
    need(os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted"
         and os.environ.get("GITHUB_EVENT_NAME")=="workflow_dispatch","manual GitHub-hosted CI only")
    need(os.environ.get("GITHUB_JOB")=="ch-v55-config-oracle" and
         re.fullmatch(r"[^/]+/[^/]+/[.]github/workflows/kvm[.]yml@.+",os.environ.get("GITHUB_WORKFLOW_REF",""))
         and os.environ.get("IRONCELL_CH_V55_CONFIG_ORACLE")=="parser-v1"
         and os.environ.get("OTHER_CANDIDATE")=="","exclusive registered oracle workflow only")


def provision(work):
    hosted_guard()
    need(work.is_absolute() and not work.exists(),"private new provision directory required")
    work.mkdir(mode=0o700)
    repo=verify_ch(work)
    asset=work/VENDOR
    fetch("https://github.com/cloud-hypervisor/cloud-hypervisor/releases/download/v55.0/"+VENDOR,
          asset,32738340,32738340,VENDOR_SHA)
    archive=extract(asset,work/"archive","cloud-hypervisor-v55.0",512*1024**2,100000)
    vendor,_=compare_vendor_archive(repo,archive)
    micro=repo_fetch(work/"micro.git","https://github.com/firecracker-microvm/micro-http.git",MICRO,MICRO)
    compare_micro(micro,vendor)
    rust_manifest(work)
    print("IRONCELL_CH_V55_PROVISION_VERIFIED_V1")


class GuardTests(unittest.TestCase):
    def test_exact_hosted_registered_mode(self):
        env={"GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted",
             "GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_JOB":"ch-v55-config-oracle",
             "GITHUB_WORKFLOW_REF":"Dantiox/ironcell/.github/workflows/kvm.yml@refs/heads/feat/ironcell-roadmap",
             "IRONCELL_CH_V55_CONFIG_ORACLE":"parser-v1","OTHER_CANDIDATE":""}
        with patch.dict(os.environ,env,clear=True):
            hosted_guard()
        for key in env:
            with patch.dict(os.environ,{k:v for k,v in env.items() if k!=key},clear=True):
                with self.assertRaises(Refused):
                    hosted_guard()
            with patch.dict(os.environ,dict(env,**{key:"invalid"}),clear=True):
                with self.assertRaises(Refused):
                    hosted_guard()

    def test_bad_path(self):
        for name in ("/root/file","../root/file","root/../escape","other/file","root/\nfile"):
            with self.assertRaises(Refused):
                member_name(name,"root")
        self.assertEqual(member_name("root/vendor/file","root").as_posix(),"root/vendor/file")

    def test_redirect_origin_is_closed(self):
        official={"github.com","release-assets.githubusercontent.com"}
        checked_https("https://release-assets.githubusercontent.com/a?token=redacted",official)
        for url in ("http://github.com/a","https://evil.example/a","https://github.com:444/a",
                    "https://user@github.com/a","https://github.com/a#bad","https://github.com.evil/a"):
            with self.assertRaises((Refused,ValueError)):
                checked_https(url,official)

    def test_dependency_changes(self):
        self.assertEqual(normalized_dependencies({"dependencies":{"libc":"0.2.66"}}),
                         normalized_dependencies({"dependencies":{"libc":{"version":"0.2.66"}}}))
        for invalid in ({"version":"0.2.66","git":"https://evil"}, {"path":"../x"},[]):
            with self.assertRaises(Refused):
                normalized_dependencies({"dependencies":{"libc":invalid}})

    def test_extract_refuses_duplicates_and_links(self):
        with tempfile.TemporaryDirectory(prefix=".ch-v55-provision-test-",dir=Path(__file__).resolve().parents[1]) as tmp:
            root=Path(tmp)
            for bad in ("link","duplicate"):
                archive=root/(bad+".tar.xz")
                with tarfile.open(archive,"w:xz") as tar:
                    entry=tarfile.TarInfo("root/file")
                    entry.size=1
                    tar.addfile(entry,io.BytesIO(b"x"))
                    if bad=="link":
                        entry=tarfile.TarInfo("root/link")
                        entry.type=tarfile.SYMTYPE
                        entry.linkname="/etc/passwd"
                        tar.addfile(entry)
                    else:
                        tar.addfile(entry,io.BytesIO(b"y"))
                with self.assertRaises(Refused):
                    extract(archive,root/bad,"root",1024,10)

    def test_file_inventory_refuses_hardlinks(self):
        with tempfile.TemporaryDirectory(prefix=".ch-v55-provision-test-",dir=Path(__file__).resolve().parents[1]) as tmp:
            root=Path(tmp)
            (root/"file").write_text("fixture")
            os.link(root/"file",root/"link")
            with self.assertRaises(Refused):
                files(root)

    def test_micro_manifest_normalization_is_narrow(self):
        with tempfile.TemporaryDirectory(prefix=".ch-v55-provision-test-",dir=Path(__file__).resolve().parents[1]) as tmp:
            original, candidate=Path(tmp)/"original",Path(tmp)/"candidate"
            common='[package]\nname="micro_http"\nversion="0.1.0"\n'
            original.write_text(common+'[dependencies]\nlibc="0.2.66"\n')
            normalized=common+'autolib=false\n[lib]\nname="micro_http"\npath="src/lib.rs"\n[dependencies.libc]\nversion="0.2.66"\n'
            candidate.write_text(normalized)
            compare_micro_manifest(original,candidate)
            for bad in (normalized.replace("0.2.66","9.9.9"),normalized.replace("autolib=false","autolib=true"),
                        normalized+'git="https://evil"\n'):
                candidate.write_text(bad)
                with self.assertRaises(Refused):
                    compare_micro_manifest(original,candidate)

    def test_pins_present(self):
        for value in (CH,TAG,MICRO):
            self.assertRegex(value,r"^[0-9a-f]{40}$")
        for value in (LOCK,VENDOR_SHA,MANIFEST_SHA,*[sha for _,sha in ARTIFACTS.values()]):
            self.assertRegex(value,r"^[0-9a-f]{64}$")


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test",action="store_true")
    parser.add_argument("--work",type=Path)
    args=parser.parse_args()
    if args.self_test:
        return 0 if unittest.TextTestRunner(verbosity=2).run(
            unittest.defaultTestLoader.loadTestsFromTestCase(GuardTests)).wasSuccessful() else 1
    if args.work is None:parser.error("--work required")
    try:
        provision(args.work)
    except (Refused,OSError,ValueError,KeyError,tarfile.TarError) as exc:
        print("NOT VERIFIED:",str(exc) if isinstance(exc,Refused) else "provision input invalid or unavailable")
        return 2
    return 0


if __name__=="__main__":
    raise SystemExit(main())
