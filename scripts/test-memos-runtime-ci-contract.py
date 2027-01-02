#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Pure staging with synthetic ELF markers; no actual compile, namespace or boot."""
import hashlib
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest

spec=importlib.util.spec_from_file_location("contract",Path(__file__).with_name("memos-runtime-ci-contract.py"))
c=importlib.util.module_from_spec(spec);spec.loader.exec_module(c)
p=c.preboot


class Contract(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name).resolve()
        self.source=self.root/c.CARGO_BINARY
        self.source.parent.mkdir(parents=True,mode=0o700)
        data=bytearray(20);data[:6]=b"\x7fELF\x02\x01";data[18:20]=b"\x3e\x00"
        self.data=bytes(data)+p.MARKER+p.ROUTE+b"/guest/v1/health"
        self.source.write_bytes(self.data)
        self.source.chmod(0o700)

    def hosted_env(self):
        sha="a"*40
        return {**p.spent.HOSTED,**dict.fromkeys(p.spent.COMPETITORS,"false"),
             "MEMOS_RUNTIME_ONLY":"true","MEMOS_SEED_PREREQUISITE_ONLY":"false",
             "MEMOS_EXPECTED_BUILDER_ID":"sha256:"+"b"*64,"MEMOS_OUTER_NETNS":"net:[1234]",
             "GITHUB_WORKSPACE":"/home/runner/work/ironcell/ironcell",
             "RUNNER_TEMP":"/home/runner/work/_temp","GITHUB_SHA":sha,"EXPECTED_MEMOS_SOURCE":sha,
             "GITHUB_WORKFLOW_SHA":sha,"GITHUB_RUN_ID":"12",**dict.fromkeys(c.DIGEST_INPUTS,"c"*64)}

    def test_exact_runtime_handoff_only_closed_nonsecret_inputs(self):
        env=self.hosted_env()
        projected=c.runtime_handoff({**env,"SUDO_UID":"9999","SUDO_GID":"9999","SUDO_USER":"fake",
                                     "GITHUB_TOKEN":"synthetic","HTTP_PROXY":"synthetic"})
        self.assertEqual(projected,env)
        self.assertEqual(set(projected),set(c.SUDO_PRESERVE))
        for key in env:
            for replacement in (None,"invalid"):
                invalid=dict(env)
                if replacement is None:del invalid[key]
                else:invalid[key]=replacement
                with self.assertRaises((ValueError,TypeError)):
                    c.runtime_handoff(invalid)
        for key in c.DIGEST_INPUTS:
            with self.assertRaises(ValueError):
                c.runtime_handoff({**env,key:"0"*64})
        for conflict in ({"MEMOS_RUNTIME_ONLY":"false"},{"MEMOS_SEED_PREREQUISITE_ONLY":"true"},
                         {"GITHUB_RUN_ATTEMPT":"2"},{"RUNNER_TEMP":env["GITHUB_WORKSPACE"]},
                         {"MEMOS_EXPECTED_BUILDER_ID":"sha256:"+"0"*64}):
            with self.assertRaises(ValueError):
                c.runtime_handoff({**env,**conflict})

    def test_outer_namespace_pin_and_sudo_argv_stays_inert(self):
        env=self.hosted_env()
        calls=[]
        def fixed(path):
            calls.append(path)
            if path=="/proc/1/ns/net":
                raise PermissionError("synthetic nonroot cannot read PID1")
            return "net:[1234]"
        self.assertEqual(c.outer_namespace(fixed),"net:[1234]")
        argv=c.runtime_command_plan({**env,"SUDO_UID":"9999","SUDO_GID":"9999","SUDO_USER":"fake",
                                      "GITHUB_TOKEN":"synthetic"},fixed)
        self.assertEqual(calls,["/proc/self/ns/net","/proc/self/ns/net"])
        self.assertEqual(argv[:4],("/usr/bin/env","-i","PATH=/usr/bin:/bin","LC_ALL=C"))
        start=argv.index("/usr/bin/sudo")
        self.assertEqual(argv[4:start],tuple(key+"="+env[key] for key in c.SUDO_PRESERVE))
        self.assertEqual(argv[start:],("/usr/bin/sudo","-n","--preserve-env="+",".join(c.SUDO_PRESERVE),"--",
                     "/usr/bin/timeout","--kill-after=60","1200",
                     "/usr/bin/unshare","--net","--","/usr/bin/python3","-I","-B",
                     "scripts/kvm-memos-object-binding.py","--inner"))
        self.assertFalse(any("SUDO_UID" in arg or "SUDO_GID" in arg or "SUDO_USER" in arg
                             or "GITHUB_TOKEN" in arg for arg in argv))
        for own in ("net:[9]","net:[0]","net:[5678]","net:[01234]","net:[1234]\n"):
            with self.assertRaises(ValueError):
                c.runtime_command_plan(env,lambda path:own)
        with self.assertRaises(PermissionError):
            c.outer_namespace(lambda path: (_ for _ in ()).throw(PermissionError("synthetic self denied")))
        self.assertEqual(c.DEBUG_BUILD_ARGV,("cargo","build","--locked","-p","ironcell-guestd","--features",
                         "kvm-memos-object-binding","--target-dir","target/memos-object-binding-fixture"))
        self.assertNotIn("--release",c.DEBUG_BUILD_ARGV)

    def test_fixed_private_target_hardlink_producer_and_single_link_copy(self):
        sibling=self.source.with_name("cargo-output")
        os.link(self.source,sibling)
        before=self.source.stat()
        result=c.stage_fixture(self.root)
        staged=self.root/c.STAGED_BINARY
        self.assertEqual(result,hashlib.sha256(self.data).hexdigest())
        self.assertEqual(staged.read_bytes(),self.data)
        self.assertEqual(staged.stat().st_nlink,1)
        self.assertEqual(staged.stat().st_mode&0o777,0o700)
        self.assertNotEqual(staged.stat().st_ino,before.st_ino)
        self.assertEqual(self.source.stat().st_nlink,2)
        self.assertEqual(self.source.read_bytes(),self.data)
        with self.assertRaises((ValueError,FileExistsError)):
            c.stage_fixture(self.root)

    def test_wrong_marker_refused_and_not_reused(self):
        self.source.write_bytes(self.data+p.assets.NUMERIC_MARKER)
        with self.assertRaises(ValueError):
            c.stage_fixture(self.root)
        self.source.write_bytes(self.data)
        with self.assertRaises((ValueError,FileExistsError)):
            c.stage_fixture(self.root)

    def test_symlink_and_insecure_source_refused_before_stage(self):
        self.source.chmod(0o777)
        with self.assertRaises(ValueError):
            c.stage_fixture(self.root)
        self.source.chmod(0o700)
        other=self.source.with_name("other");self.source.rename(other);self.source.symlink_to(other)
        with self.assertRaises(OSError):
            c.stage_fixture(self.root)
        self.assertFalse((self.root/c.STAGED_BINARY).exists())

    def test_source_symlink_directory_and_oversize_refused(self):
        self.source.unlink()
        with self.source.open("wb") as file:
            file.truncate(c.MAX_BINARY+1)
        with self.assertRaises(ValueError):
            c.stage_fixture(self.root)
        debug=self.source.parent
        debug.rename(debug.with_name("other-debug"))
        debug.symlink_to(debug.with_name("other-debug"),target_is_directory=True)
        with self.assertRaises(OSError):
            c.stage_fixture(self.root)
        self.assertFalse((self.root/c.STAGED_BINARY).exists())


if __name__=="__main__":
    unittest.main()
