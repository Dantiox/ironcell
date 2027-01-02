import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch

S=importlib.util.spec_from_file_location("memos_driver",Path(__file__).with_name("kvm-memos-object-binding.py"))
M=importlib.util.module_from_spec(S);S.loader.exec_module(M)
D=M.D

def wire(body=b'{"version":1}',status=b"200 OK",extras=b"",length=None):
    if length is None:length=str(len(body)).encode()
    return b"HTTP/1.1 "+status+b"\r\ncontent-type: application/json\r\ncache-control: no-store\r\ncontent-length: "+length+b"\r\n"+extras+b"\r\n"+body

class Tests(unittest.TestCase):
    def test_strict_http_and_request(self):
        self.assertEqual(M.parse_http(wire()),(200,["no-store"],b'{"version":1}'))
        self.assertEqual(M.parse_http(wire(status=b"409 Conflict"))[0],409)
        for raw in (wire(status=b"302 Found"),wire(extras=b"content-length: 13\r\n"),
                    wire(extras=b"transfer-encoding: chunked\r\n"),wire(length=b"013"),wire(length=b"1"),
                    wire()+b"x",wire(body=b"x"*4097),wire().replace(b"no-store",b"public"),
                    wire().replace(b"HTTP/1.1",b"HTTP/1.0")):
            self.assertRaises(ValueError,M.parse_http,raw)
        request=M.request_bytes("POST",D.POST,"a"*64)
        self.assertIn(b"Host: 192.0.2.2:9444\r\n",request)
        self.assertTrue(request.endswith(b"\r\n\r\n"))
        for method,path,token in (("POST",D.POST,None),("GET","/other","a"*64),("GET",D.HEALTH,"x")):
            self.assertRaises(ValueError,M.request_bytes,method,path,token)
    def test_prerequisite_exact_same_run_and_pins(self):
        source="a"*40;run_id="12";builder="sha256:"+"b"*64
        assets={k:"c"*64 for k in M.P.CAPS};assets["vmlinux"]=M.P.assets.KERNEL
        ident={"schema":1,"source_commit":source,"run_id":run_id,"run_attempt":"1"}
        stock=M.P.canonical_json({**ident,"builder_image_id":builder,"asset_sha256":assets})
        seed=M.P.canonical_json({"schema":1,"image":M.SEED.IMAGE,"manifest_digest":D.MANIFEST,"config_digest":D.CONFIG,
            "layer_count":5,"compressed_layer_bytes":M.SEED.COMPRESSED_BYTES,"uncompressed_layer_bytes":123,
            "declared_volumes":["/var/opt/memos"],"files":{"manifest.json":D.MANIFEST,D.CONFIG[7:]:D.CONFIG,
            "version":M.SEED.digest(M.SEED.VERSION),**{layer:"sha256:"+layer for _,layer,_ in M.SEED.LAYERS}}})
        pins={M.ENV_KEYS[1]:M.digest(stock),M.ENV_KEYS[2]:"d"*64,M.ENV_KEYS[3]:M.digest(seed),M.ENV_KEYS[4]:"e"*64}
        result={**ident,"scope":"offline_memos_runtime_prerequisites_only","builder_image_id":builder,
            "stock_receipt_sha256":pins[M.ENV_KEYS[1]],"stock_rpms_sha256":assets["GUEST-RPMS.txt"],
            "signed_skopeo_receipt_sha256":pins[M.ENV_KEYS[2]],"seed_receipt_sha256":pins[M.ENV_KEYS[3]],
            "memos_manifest_digest":D.MANIFEST,"memos_config_digest":D.CONFIG,"layer_count":5,
            "compressed_layer_bytes":M.SEED.COMPRESSED_BYTES,"uncompressed_layer_bytes":123}
        raw=M.P.canonical_json(result);pins[M.ENV_KEYS[0]]=M.digest(raw)
        kw=dict(source=source,run_id=run_id,builder=builder,pins=pins,stock_raw=stock,seed_raw=seed,result_raw=raw)
        self.assertEqual(M.prerequisite_records(**kw),assets)
        self.assertRaises(ValueError,M.prerequisite_records,**{**kw,"run_id":"13"})
        self.assertRaises(ValueError,M.prerequisite_records,**{**kw,"seed_raw":seed+b" "})
        bad=M.P.canonical_json({**result,"scope":"offline_memos_seed_prerequisites_only"});badpins={**pins,M.ENV_KEYS[0]:M.digest(bad)}
        self.assertRaises(ValueError,M.prerequisite_records,**{**kw,"result_raw":bad,"pins":badpins})
    def test_runtime_environment_closed_and_prerequisite_owner(self):
        env={**M.P.spent.HOSTED,**{key:"false" for key in M.P.spent.COMPETITORS},
             "GITHUB_SHA":"a"*40,"GITHUB_WORKFLOW_SHA":"a"*40,"EXPECTED_MEMOS_SOURCE":"a"*40,
             "GITHUB_RUN_ID":"12","MEMOS_RUNTIME_ONLY":"true","MEMOS_SEED_PREREQUISITE_ONLY":"false"}
        self.assertEqual(M.runtime_env(env),("a"*40,"12"))
        self.assertRaises(ValueError,M.runtime_env,{**env,"HTTPS_PROXY":"unexpected"})
        self.assertRaises(ValueError,M.runtime_env,{**env,"MEMOS_SEED_PREREQUISITE_ONLY":"true"})
        import os,tempfile
        with tempfile.TemporaryDirectory() as work:
            path=Path(work)/"STOCK.json";path.write_bytes(b"fixture");path.chmod(0o600)
            fd=os.open(work,M.A.DIR_FLAGS)
            try:
                self.assertEqual(M.read_runner_record(fd,"STOCK.json",os.getuid()),b"fixture")
                self.assertRaises(ValueError,M.read_runner_record,fd,"STOCK.json",os.getuid()+1)
                self.assertRaises(ValueError,M.read_runner_record,fd,"registry-auth.json",os.getuid())
                path.chmod(0o644)
                self.assertRaises(ValueError,M.read_runner_record,fd,"STOCK.json",os.getuid())
            finally:os.close(fd)

    def test_fresh_namespace_read_only_exact_and_all_stock_pins(self):
        def enc(value):return json.dumps(value).encode()
        lo={"ifname":"lo","ifindex":1,"link_type":"loopback","flags":["LOOPBACK"]}
        policy=[{"priority":0,"src":"all","table":"local"},{"priority":32766,"src":"all","table":"main"}]
        rows={
          ("ip","-j","-details","link","show"):enc([lo]),
          ("ip","-j","addr","show"):enc([{**lo,"addr_info":[]}]),
          ("ip","-4","-j","route","show","table","all"):enc([]),
          ("ip","-6","-j","route","show","table","all"):enc([]),
          ("ip","-4","-j","rule","show"):enc(policy+[{"priority":32767,"src":"all","table":"default"}]),
          ("ip","-6","-j","rule","show"):enc(policy),
          ("nft","-j","list","tables"):enc({"nftables":[{"metainfo":{"version":"1.0.9","release_name":"Lester Gooch","json_schema_version":1}}]})}
        with patch.object(M,"namespace",return_value="net:[20]"),patch.object(M.DIRECT,"run",side_effect=lambda args:rows[tuple(args)]) as read:
            M.fresh_namespace("net:[10]","net:[20]")
            self.assertEqual(read.call_count,7)
            rows[("ip","-j","-details","link","show")]=enc([{**lo,"flags":["LOOPBACK","UP"]}])
            self.assertRaises(ValueError,M.fresh_namespace,"net:[10]","net:[20]")
        guard=type("Guard",(),{"bundle":Path("/fixed/rootfs.ext4")})()
        assets={name:"a"*64 for name in M.P.CAPS}
        calls=[]
        with patch.object(M.P,"checked_input",side_effect=lambda path,cap:calls.append(path.name) or (assets[path.name],1)):
            M.verify_stock_assets(guard,assets)
        self.assertEqual(set(calls),set(M.P.CAPS))
        with patch.object(M.P,"checked_input",side_effect=lambda path,cap:("b"*64 if path.name=="GUEST-RPMS.txt" else assets[path.name],1)):
            self.assertRaises(ValueError,M.verify_stock_assets,guard,assets)

    def test_privileged_namespace_still_requires_exact_pid1_outer_and_distinct_private_self(self):
        for own,initial,outer,expected,good in (
                ("net:[20]","net:[10]","net:[10]","net:[20]",True),
                ("net:[10]","net:[10]","net:[10]",None,False),
                ("net:[20]","net:[11]","net:[10]",None,False),
                ("net:[20]","net:[10]","net:[10]","net:[21]",False),
                ("net:[20]","net:[10]","net:[0]",None,False)):
            with self.subTest(own=own,initial=initial,outer=outer,expected=expected),patch.object(
                    M.os,"readlink",side_effect=[own,initial]) as read:
                if good:self.assertEqual(M.namespace(outer,expected),"net:[20]")
                else:self.assertRaises(ValueError,M.namespace,outer,expected)
                self.assertEqual([x.args[0] for x in read.call_args_list],["/proc/self/ns/net","/proc/1/ns/net"])
        with patch.object(M.os,"readlink",side_effect=["net:[20]",PermissionError("synthetic")]):
            self.assertRaises(PermissionError,M.namespace,"net:[10]")

    def test_binding_stage_labels_exact_first_observation_only(self):
        import ast
        directory=Path(__file__).parent
        names=("kvm-memos-runtime-adapter.py","kvm-memos-runtime-collect.py","kvm-memos-runtime-observe.py")
        labels=set()
        for name in names:
            tree=ast.parse((directory/name).read_text())
            for node in ast.walk(tree):
                if isinstance(node,ast.Call) and isinstance(node.func,ast.Name) and node.func.id=="diagnostic":
                    self.assertEqual(len(node.args),1)
                    self.assertIsInstance(node.args[0],ast.Constant)
                    labels.add(node.args[0].value)
        self.assertEqual(labels,{x for x in M.STAGES if x.startswith("binding-")})
        self.assertEqual(len(M.STAGES),len(set(M.STAGES)))
        tree=ast.parse((directory/"kvm-memos-object-binding.py").read_text())
        driver=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=="run_inner")
        calls=[n for n in ast.walk(driver) if isinstance(n,ast.Call) and isinstance(n.func,ast.Attribute)
               and n.func.attr in ("Adapter","observe")]
        supplied=[n for n in calls if any(k.arg=="diagnostic" for k in n.keywords)]
        self.assertEqual([n.func.attr for n in supplied],["Adapter","observe"])
        self.assertTrue(all(isinstance(n.keywords[0].value,ast.Name) and n.keywords[0].value.id=="stage" for n in supplied))
        self.assertGreater(len(calls),len(supplied))
        # Unknown stages fail without updating the public category.
        M.stage("binding")
        with self.assertRaises(ValueError):M.stage("binding-raw-private")
        self.assertEqual(M.STAGE,"binding")

    def test_preflight_closed_substage_each_refusal_before_reservation(self):
        from contextlib import ExitStack
        import sys
        class Env(dict):
            def update(self,*args,**kw):
                if failed=="env-apply":raise ValueError("private synthetic exception")
                super().update(*args,**kw)
        phases=("invocation","mode","env-keys","hosted-identity","env-apply",
                "namespace-read","namespace-pin","workspace-devices","host-state","source","pins")
        self.assertEqual(tuple("preflight-"+p for p in phases),tuple(
            p for p in M.STAGES if p.startswith("preflight-") and p!="preflight-env-projection"))
        for failed in (*phases,None):
            with self.subTest(failed=failed),ExitStack() as stack:
                env=Env({**M.P.spent.HOSTED,**dict.fromkeys(M.P.spent.COMPETITORS,"false"),
                    **dict.fromkeys(M.ENV_KEYS,"c"*64),"GITHUB_SHA":"a"*40,"GITHUB_WORKFLOW_SHA":"a"*40,
                    "EXPECTED_MEMOS_SOURCE":"a"*40,"GITHUB_RUN_ID":"12","MEMOS_RUNTIME_ONLY":"true",
                    "MEMOS_SEED_PREREQUISITE_ONLY":"false","MEMOS_OUTER_NETNS":"net:[10]",
                    "MEMOS_EXPECTED_BUILDER_ID":"sha256:"+"b"*64})
                if failed=="env-keys":env["PRIVATE_SYNTHETIC_KEY"]="private synthetic value"
                if failed=="hosted-identity":env["GITHUB_RUN_ATTEMPT"]="2"
                if failed=="pins":env[M.ENV_KEYS[0]]="0"*64
                stack.enter_context(patch.object(M.os,"environ",env))
                stack.enter_context(patch.object(sys,"argv",["fixture","bad" if failed=="invocation" else "--inner"]))
                stack.enter_context(patch.object(M.os,"geteuid",return_value=1000 if failed=="mode" else 0))
                reads=["net:[20]",PermissionError("private synthetic exception")] if failed=="namespace-read" else [
                    "net:[20]","net:[11]" if failed=="namespace-pin" else "net:[10]"]
                read=stack.enter_context(patch.object(M.os,"readlink",side_effect=reads))
                stack.enter_context(patch.object(M.Path,"cwd",return_value=Path("/wrong") if failed=="workspace-devices" else M.ROOT))
                stack.enter_context(patch.object(M.Path,"is_char_device",return_value=True))
                stack.enter_context(patch.object(M.Path,"exists",return_value=failed=="host-state"))
                stack.enter_context(patch.object(M.Path,"is_symlink",return_value=False))
                stack.enter_context(patch.object(M.H,"check_source",side_effect=ValueError("private synthetic exception") if failed=="source" else None))
                stack.enter_context(patch.object(M.os,"umask"))
                reserve=stack.enter_context(patch.object(M.P.spent,"reserve"))
                fresh=stack.enter_context(patch.object(M,"fresh_namespace"))
                if failed:
                    with self.assertRaises((ValueError,PermissionError)):M.run_inner()
                    self.assertEqual(M.STAGE,"preflight-"+failed)
                else:
                    source,run_id,outer,ns,pins,builder=M.preflight()
                    self.assertEqual((source,run_id,outer,ns),("a"*40,"12","net:[10]","net:[20]"))
                    self.assertEqual(set(pins),set(M.ENV_KEYS))
                    self.assertEqual(builder,"sha256:"+"b"*64)
                    self.assertEqual([x.args[0] for x in read.call_args_list],["/proc/self/ns/net","/proc/1/ns/net"])
                reserve.assert_not_called();fresh.assert_not_called()

    def test_scoped_command_whitelist_mock(self):
        calls=[]
        with patch.object(M,"namespace",return_value="net:[20]"),patch.object(M.DIRECT,"run",side_effect=lambda *a,**k:calls.append((a,k)) or b"{}"),patch.object(M.os,"stat") as st:
            st.return_value.st_mode=0o100755;st.return_value.st_uid=0
            reader=M.scoped_network_commands("net:[10]","net:[20]")
            self.assertEqual(reader(["ip","-j","link","show"]),b"{}")
            self.assertEqual(calls[0][0][0][0],"/usr/sbin/ip")
            for argv,extra in ((["ip","route","add","default"],{}),(["nft","flush","ruleset"],{}),
                               (["nft","-f","-"],{"input_data":b"invalid"})):
                self.assertRaises(ValueError,reader,argv,**extra)
            self.assertEqual(len(calls),1)

if __name__=="__main__":unittest.main()
