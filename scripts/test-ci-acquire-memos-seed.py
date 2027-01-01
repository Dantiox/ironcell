#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Pure mock transport/filesystem tests; no actual registry requests."""
from email.message import Message
import gzip
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import urllib.error
from itertools import product

spec = importlib.util.spec_from_file_location("acquire", Path(__file__).with_name("ci-acquire-memos-seed.py"))
acquire = importlib.util.module_from_spec(spec)
spec.loader.exec_module(acquire)
seed = acquire.seed


class Reply(io.BytesIO):
    def __init__(self, data, headers=None):
        super().__init__(data)
        self.status = 200
        self.headers = Message()
        for key,value in headers if headers is not None else [("Content-Length",str(len(data)))]:
            self.headers[key] = value


class Client:
    def __init__(self, routes):
        self.routes = routes
        self.requests = []

    def open(self, request, timeout):
        self.requests.append((request.full_url, request.get_header("Authorization"), timeout))
        result = self.routes[request.full_url]
        if isinstance(result, Exception):
            raise result
        return result


def redirection(url):
    headers = Message()
    headers["Location"] = url
    return urllib.error.HTTPError("https://registry-1.docker.io",302,"",headers,io.BytesIO(b""))


class AcquisitionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.temp = Path(tmp.name).resolve()
        os.chmod(self.temp,0o700)

    def fake_source(self, corrupt=False):
        layers=[]; blobs={}
        for i in range(5):
            plain=bytes([i])*100
            raw=gzip.compress(plain,mtime=0)
            sha=hashlib.sha256(raw).hexdigest()
            layers.append((len(raw),sha,hashlib.sha256(plain).hexdigest()))
            blobs[acquire.REGISTRY+"/blobs/sha256:"+sha]=Reply(raw if not corrupt or i != 4 else raw[:-1]+bytes([raw[-1]^1]))
        config=json.dumps({"architecture":"amd64","os":"linux","created":"x",
            "history":[{"comment":"x","created":"x","created_by":"x"} for _ in range(11)],
            "config":{"User":"root","Volumes":{"/var/opt/memos":{}},"Env":[],"WorkingDir":"/",
                      "ExposedPorts":{"5230/tcp":{}},"Entrypoint":["/usr/local/memos/entrypoint.sh","/usr/local/memos/memos"]},
            "rootfs":{"type":"layers","diff_ids":["sha256:"+d for _,_,d in layers]}}).encode()
        csha=seed.digest(config)
        manifest=json.dumps({"schemaVersion":2,"mediaType":seed.MEDIA,
            "config":seed.descriptor(seed.CONFIG_MEDIA,len(config),csha),
            "layers":[seed.descriptor(seed.LAYER_MEDIA,n,"sha256:"+sha) for n,sha,_ in layers]}).encode()
        msha=seed.digest(manifest)
        client=Client({acquire.TOKEN_URL:Reply(b'{"token":"synthetic"}'),
            acquire.REGISTRY+"/manifests/"+msha:Reply(manifest,[("Content-Length",str(len(manifest))),("Content-Type",seed.MEDIA)]),
            acquire.REGISTRY+"/blobs/"+csha:Reply(config),**blobs})
        return client,patch.multiple(seed, MANIFEST=msha,MANIFEST_SIZE=len(manifest),CONFIG=csha,CONFIG_SIZE=len(config),
                                     LAYERS=tuple(layers),COMPRESSED_BYTES=sum(n for n,_,_ in layers))

    def test_real_verifier_atomic_publish_and_no_reuse(self):
        client, pins=self.fake_source()
        with pins:
            receipt=acquire.acquire(self.temp,client)
            path=self.temp/acquire.OUT_NAME/seed.DIR_NAME
            self.assertEqual(receipt,seed.verify(path))
            self.assertEqual(receipt["uncompressed_layer_bytes"],500)
            self.assertEqual(len(client.requests),8)
            self.assertEqual(client.requests[0][1],None)
            self.assertTrue(all(auth=="Bearer synthetic" for _,auth,_ in client.requests[1:]))
            self.assertEqual(path.stat().st_mode & 0o777,0o700)
            self.assertTrue(all(p.stat().st_mode & 0o777==0o600 for p in path.iterdir()))
            with self.assertRaises(FileExistsError):
                acquire.acquire(self.temp,client)
            self.assertEqual(len(client.requests),8)

    def test_failure_is_sticky_and_never_publishes(self):
        client,pins=self.fake_source(corrupt=True)
        with pins,self.assertRaises(ValueError):
            acquire.acquire(self.temp,client)
        parent=self.temp/acquire.OUT_NAME
        self.assertTrue((parent/"pending"/seed.DIR_NAME).is_dir())
        self.assertFalse((parent/seed.DIR_NAME).exists())
        with self.assertRaises(FileExistsError):
            acquire.acquire(self.temp,Client({}))

    def test_redirect_is_exact_single_https_without_bearer(self):
        start=acquire.REGISTRY+"/blobs/"+seed.CONFIG
        dest="https://"+acquire.CDN+"/fixed?mock=1"
        client=Client({start:redirection(dest),dest:Reply(b"x")})
        with acquire.response(client,start,"abc",True) as reply:
            self.assertEqual(acquire.stream(reply,1,1),b"x")
        self.assertEqual([auth for _,auth,_ in client.requests],["Bearer abc",None])
        for bad in ("http://"+acquire.CDN+"/x","https://evil.invalid/x",
                    "https://"+acquire.CDN+"@evil.invalid/x","https://"+acquire.CDN+":443/x",
                    "https://"+acquire.CDN+"/x#fragment"):
            client=Client({start:redirection(bad)})
            with self.assertRaises(ValueError):
                acquire.response(client,start,"abc",True)
            self.assertEqual(len(client.requests),1)
        client=Client({start:redirection(dest),dest:redirection(dest)})
        with self.assertRaises(urllib.error.HTTPError):
            acquire.response(client,start,"abc",True)
        self.assertEqual(len(client.requests),2)

    def test_framing_bounds_before_file_writes(self):
        bad = [
            [("Content-Length","1"),("Content-Length","1")],
            [("Content-Length","1"),("Transfer-Encoding","chunked")],
            [("Content-Encoding","gzip"),("Content-Length","1")],
            [("Content-Length","2")], [],
        ]
        for headers in bad:
            writes=[]
            with self.assertRaises(ValueError):
                acquire.stream(Reply(b"a",headers),1,1,writes.append)
            self.assertEqual(writes,[])
        writes=[]
        with self.assertRaises(ValueError):
            acquire.stream(Reply(b"ab",[("Transfer-Encoding","chunked")]),1,1,writes.append)
        self.assertEqual(writes,[])
        self.assertEqual(acquire.stream(Reply(b"a",[("Transfer-Encoding","chunked")]),1,1),b"a")

    def test_bad_metadata_never_reaches_layers_and_token_injection_refused(self):
        client,pins=self.fake_source()
        with pins:
            key=acquire.REGISTRY+"/manifests/"+seed.MANIFEST
            client.routes[key]=Reply(b"x",[("Content-Length","1"),("Content-Type",seed.MEDIA)])
            with self.assertRaises(ValueError):
                acquire.acquire(self.temp,client)
        self.assertEqual(len(client.requests),2)
        self.assertFalse((self.temp/acquire.OUT_NAME/seed.DIR_NAME).exists())
        with self.assertRaises(ValueError):
            acquire.anonymous_token(Client({acquire.TOKEN_URL:Reply(b'{"token":"abc\\r\\nInjected"}')}))

    def test_spent_claim_before_first_http(self):
        class Failing:
            def open(_,request,timeout):
                self.assertTrue((self.temp/acquire.OUT_NAME/"pending").is_dir())
                raise OSError("synthetic private diagnostic")
        with self.assertRaises(OSError):
            acquire.acquire(self.temp,Failing())
        with self.assertRaises(FileExistsError):
            acquire.acquire(self.temp,Client({}))

    def test_local_cli_refuses_before_mutation(self):
        env={"PATH":"/usr/bin:/bin","RUNNER_TEMP":str(self.temp)}
        result=subprocess.run([sys.executable,"-B",acquire.__file__],env=env,capture_output=True,timeout=5)
        self.assertEqual(result.returncode,1)
        self.assertEqual(result.stdout,b"")
        self.assertEqual(result.stderr,b"Fixed Memos offline seed acquisition refused\n")
        self.assertEqual(list(self.temp.iterdir()),[])

    def test_guard_rejects_mismatched_facts_before_git(self):
        sha="1"*40
        env={"GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","GITHUB_EVENT_NAME":"workflow_dispatch",
             "GITHUB_REPOSITORY":acquire.REPO,"GITHUB_REF":acquire.REF,"GITHUB_REF_TYPE":"branch",
             "GITHUB_WORKFLOW_REF":acquire.WORKFLOW_REF,"MEMOS_OBJECT_BINDING_ONLY":"true","GITHUB_SHA":sha,
             "EXPECTED_MEMOS_SOURCE":sha,"GITHUB_WORKFLOW_SHA":sha,"GITHUB_RUN_ATTEMPT":"1","GITHUB_RUN_ID":"12",
             "GITHUB_WORKSPACE":str(acquire.ROOT),"RUNNER_TEMP":str(self.temp),
             "MEMOS_SEED_PREREQUISITE_ONLY":"true","MEMOS_RUNTIME_ONLY":"false",
             **dict.fromkeys(acquire.COMPETITORS,"false")}
        with patch.object(acquire.os,"geteuid",return_value=1000),patch.object(acquire.platform,"system",return_value="Linux"),patch.object(acquire.platform,"machine",return_value="x86_64"):
            for key in env:
                if key=="RUNNER_TEMP":
                    continue
                for invalid in ("wrong", "", None):
                    with patch.object(acquire.subprocess,"run") as git,self.assertRaises(ValueError):
                        candidate = dict(env)
                        if invalid is None:
                            del candidate[key]
                        else:
                            candidate[key] = invalid
                        acquire.hosted(candidate)
                    git.assert_not_called()
            for mode in ({"MEMOS_SEED_PREREQUISITE_ONLY":"true","MEMOS_RUNTIME_ONLY":"false"},
                         {"MEMOS_SEED_PREREQUISITE_ONLY":"false","MEMOS_RUNTIME_ONLY":"true"}):
                for flags in product(("false","true"),repeat=len(acquire.COMPETITORS)):
                    candidate={**env,**mode,**dict(zip(acquire.COMPETITORS,flags))}
                    if all(value=="false" for value in flags):
                        with patch.object(acquire.subprocess,"run",side_effect=[
                                subprocess.CompletedProcess([],0,stdout=(sha+"\n").encode()),
                                subprocess.CompletedProcess([],0,stdout=b"")]) as git:
                            self.assertEqual(acquire.hosted(candidate),self.temp)
                            self.assertEqual(git.call_count,2)
                    else:
                        with patch.object(acquire.subprocess,"run") as git,self.assertRaises(ValueError):
                            acquire.hosted(candidate)
                        git.assert_not_called()
            for source_mode,runtime_mode in product(("false","true","",None,"True","0"),repeat=2):
                if (source_mode,runtime_mode) in (("true","false"),("false","true")):
                    continue
                candidate=dict(env)
                for key,value in (("MEMOS_SEED_PREREQUISITE_ONLY",source_mode),("MEMOS_RUNTIME_ONLY",runtime_mode)):
                    if value is None:
                        del candidate[key]
                    else:
                        candidate[key]=value
                # A separately present alias/ambient environment may not
                # fill a missing exact key in the supplied hosted context.
                candidate["MEMOS_SEED_ONLY"]="true"
                with patch.dict(os.environ,env),patch.object(acquire.subprocess,"run") as git,self.assertRaises(ValueError):
                    acquire.hosted(candidate)
                git.assert_not_called()
            for candidate in ({**env,"EXPECTED_MEMOS_SOURCE":"2"*40},
                              {**env,"GITHUB_WORKFLOW_SHA":"2"*40},
                              {**env,"GITHUB_SHA":"0"*40,"EXPECTED_MEMOS_SOURCE":"0"*40,"GITHUB_WORKFLOW_SHA":"0"*40},
                              {k:v for k,v in {**env,"EXPECTED_NUMERIC_SOURCE":sha}.items() if k!="EXPECTED_MEMOS_SOURCE"}):
                with patch.object(acquire.subprocess,"run") as git,self.assertRaises(ValueError):
                    acquire.hosted(candidate)
                git.assert_not_called()


if __name__=="__main__":
    unittest.main()
