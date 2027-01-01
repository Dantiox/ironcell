#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Closed same-run stock, signed-tool and fixed-seed handoff; no boot/import/network."""
import hashlib
import importlib.util
import json
import os
import platform
from pathlib import Path
import re
import sys
import subprocess
import types

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT/"scripts"/(name+".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


p = load("kvm-memos-preboot")
acquisition = load("ci-acquire-memos-seed")
seed = acquisition.seed
require = p.require
EVIDENCE = "ironcell-memos-prerequisites"
STOCK = "STOCK.json"
SEED = "SEED-EVIDENCE.json"
RESULT = "PREREQUISITES.json"


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def identity(source, run_id):
    require(re.fullmatch(r"[a-f0-9]{40}",source) and source != "0"*40
            and re.fullmatch(r"[1-9][0-9]{0,19}",run_id))
    return {"schema":1,"source_commit":source,"run_id":run_id,"run_attempt":"1"}


def builder_id(builder):
    require(re.fullmatch(r"sha256:[a-f0-9]{64}",builder) and builder != "sha256:"+"0"*64)
    return builder


def read_record(directory,name,cap=16384):
    raw=p.read_small(directory/name,cap)
    value=json.loads(raw.decode("ascii"),object_pairs_hook=p.unique)
    require(p.canonical_json(value)==raw)
    return value,sha(raw)


def private(fd):
    p.spent.require_dir(fd,True)


def capture_stock(temp,source,run_id,builder):
    ident=identity(source,run_id)
    builder=builder_id(builder)
    bundle=ROOT/"dist/guest"
    hashes={name:p.checked_input(bundle/name,cap)[0] for name,cap in p.CAPS.items()}
    require((bundle/"rootfs.ext4").stat().st_size==768<<20)
    p.stock_evidence(ROOT,source,hashes)
    value={**ident,"builder_image_id":builder,"asset_sha256":hashes}
    fd=p.spent.open_dir(temp/EVIDENCE)
    try:
        private(fd)
        require(set(os.listdir(fd))=={"registry-auth.json"})
        p.stage_record(fd,STOCK,p.canonical_json(value))
    finally:
        os.close(fd)


def stock_receipt(temp,source,run_id,builder,expected_sha=None):
    directory=temp/EVIDENCE
    value,digest=read_record(directory,STOCK)
    require(expected_sha is None or (p.spent.sha(expected_sha) and digest==expected_sha))
    expected=identity(source,run_id)|{"builder_image_id":builder_id(builder),"asset_sha256":value.get("asset_sha256")}
    require(p.canonical_json(value)==p.canonical_json(expected))
    hashes=value["asset_sha256"]
    require(type(hashes) is dict and set(hashes)==set(p.CAPS)
            and all(p.spent.sha(v) for v in hashes.values()))
    require((ROOT/"dist/guest/rootfs.ext4").stat().st_size==768<<20)
    p.stock_evidence(ROOT,source,hashes)
    return hashes,digest


def observed(temp,source,run_id,builder,expected_stock,expected_tool,expected_seed,scope):
    require(scope in (p.spent.SOURCE_PREREQUISITE_SCOPE,p.spent.RUNTIME_PREREQUISITE_SCOPE))
    require(all(p.spent.sha(value) for value in (expected_stock,expected_tool,expected_seed)))
    hashes,stock_digest=stock_receipt(temp,source,run_id,builder,expected_stock)
    tool=temp/p.TOOL_DIR
    fd=p.spent.open_dir(tool)
    try:
        private(fd)
        require(set(os.listdir(fd))=={"skopeo","skopeo.rpm","builder-rpms","SEED-PROVENANCE.json"})
        for file in os.listdir(fd):
            info=os.stat(file,dir_fd=fd,follow_symlinks=False)
            require(info.st_uid==os.geteuid() and info.st_mode&0o777==0o600)
        receipt,tool_digest=read_record(tool,"SEED-PROVENANCE.json",4096)
        require(receipt.get("builder_image_id")==builder and tool_digest==expected_tool)
        # Exact preboot consumer schema, binaries and stock RPM inventory.
        guard=types.SimpleNamespace(temp=temp,source=source,marker="run-"+run_id+"-attempt-1.spent")
        require(p.verify_skopeo(guard,tool_digest,hashes["GUEST-RPMS.txt"])==tool/"skopeo")
    finally:
        os.close(fd)
    seed_receipt=seed.verify(temp/p.SEED_DIR)
    raw=p.canonical_json(seed_receipt)
    require(sha(raw)==expected_seed)
    result={**identity(source,run_id),"scope":scope,
            "builder_image_id":builder,"stock_receipt_sha256":stock_digest,
            "stock_rpms_sha256":hashes["GUEST-RPMS.txt"],"signed_skopeo_receipt_sha256":tool_digest,
            "seed_receipt_sha256":sha(raw),"memos_manifest_digest":seed.MANIFEST,
            "memos_config_digest":seed.CONFIG,"layer_count":len(seed.LAYERS),
            "compressed_layer_bytes":seed.COMPRESSED_BYTES,
            "uncompressed_layer_bytes":seed_receipt["uncompressed_layer_bytes"]}
    return raw,p.canonical_json(result)


def finish(temp,source,run_id,builder,verify,expected_stock,expected_tool,expected_seed,scope):
    raw,result=observed(temp,source,run_id,builder,expected_stock,expected_tool,expected_seed,scope)
    directory=temp/EVIDENCE
    fd=p.spent.open_dir(directory)
    try:
        private(fd)
        names={"registry-auth.json",STOCK}
        if verify:
            require(set(os.listdir(fd))==names|{SEED,RESULT})
            require(p.read_small(directory/SEED,16384)==raw and p.read_small(directory/RESULT,16384)==result)
        else:
            require(set(os.listdir(fd))==names)
            p.stage_record(fd,SEED,raw)
            p.stage_record(fd,RESULT,result)
        return sha(result)
    finally:
        os.close(fd)


def main():
    scope=p.spent.prerequisite_scope(os.environ)
    source,run_id=p.spent.hosted_identity(os.environ)
    require(os.getuid()==os.geteuid()!=0 and platform.system()=="Linux" and platform.machine()=="x86_64"
            and os.environ.get("GITHUB_WORKSPACE")==str(ROOT) and Path.cwd()==ROOT)
    def git(*args):
        return subprocess.check_output(["/usr/bin/git",*args],cwd=ROOT,stderr=subprocess.DEVNULL,
                                       env={"PATH":"/usr/bin:/bin","LC_ALL":"C","GIT_CONFIG_NOSYSTEM":"1",
                                            "GIT_CONFIG_GLOBAL":"/dev/null"},timeout=5)
    # This evidence reader runs AFTER the stock build. Only its exact three
    # nonignored metadata paths may appear; acquisition's clean checkout
    # guard remains unchanged and is executed before stock build.
    require(git("rev-parse","HEAD")==source.encode()+b"\n")
    status=git("status","--porcelain","--untracked-files=all").splitlines()
    require(len(status)==3 and set(status)=={b"?? dist/guest/GUEST-BUILD.txt",
            b"?? dist/guest/GUEST-RPMS.txt",b"?? dist/guest/SHA256SUMS.txt"})
    temp=p.spent.canonical(os.environ.get("RUNNER_TEMP",""))
    fd=p.spent.open_dir(temp)
    try:
        p.spent.require_dir(fd,False)
        require(os.fstat(fd).st_uid==os.geteuid())
    finally:
        os.close(fd)
    require(len(sys.argv)==3)
    mode,builder=sys.argv[1:]
    expected_stock=os.environ.get("MEMOS_EXPECTED_STOCK_RECEIPT_SHA","")
    expected_tool=os.environ.get("MEMOS_EXPECTED_SKOPEO_RECEIPT_SHA","")
    expected_seed=os.environ.get("MEMOS_EXPECTED_SEED_RECEIPT_SHA","")
    if mode=="capture-stock":
        capture_stock(temp,source,run_id,builder)
        print("Verified same-run stock Memos prerequisite inventory")
    elif mode=="verify-stock":
        require(p.spent.sha(expected_stock))
        stock_receipt(temp,source,run_id,builder,expected_stock)
        print("Verified unchanged same-run stock Memos prerequisite inventory")
    elif mode=="capture":
        finish(temp,source,run_id,builder,False,expected_stock,expected_tool,expected_seed,scope)
        print("Verified fixed Memos seed and signed Skopeo prerequisite handoff")
    elif mode=="verify":
        digest=finish(temp,source,run_id,builder,True,expected_stock,expected_tool,expected_seed,scope)
        print("Verified same-run Memos offline prerequisite receipt sha256:"+digest)
    else:
        require(False)


if __name__=="__main__":
    try:
        main()
    except Exception:
        sys.exit("Fixed Memos prerequisite evidence refused")
