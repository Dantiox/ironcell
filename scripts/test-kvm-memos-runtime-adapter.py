import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch, Mock
from contextlib import ExitStack
from types import SimpleNamespace
import stat

S=importlib.util.spec_from_file_location("adapter",Path(__file__).with_name("kvm-memos-runtime-adapter.py"))
A=importlib.util.module_from_spec(S);S.loader.exec_module(A)

class Stream:
    def __init__(self):self.closed=False
    def fileno(self):return 42
    def close(self):self.closed=True

class Child:
    def __init__(self):self.stdout=Stream();self.exit=None;self.killed=False
    def wait(self,timeout):self.exit=0;return 0
    def poll(self):return self.exit
    def kill(self):self.killed=True

class Selector:
    def __enter__(self):return self
    def __exit__(self,*_):return False
    def register(self,*_):pass
    def select(self,*_):return [object()]

class Tests(unittest.TestCase):
    def test_constructor_closed_stages_mock_only(self):
        root=A.ROOT; work=Path("/tmp/ironcell-memos-object-binding-12")
        source="a"*40; token="b"*64; generation="c"*64
        guard=Mock(root=root,source=source,work=work,generation_sha256=generation,_clone_identity=(1,2))
        class FakeProcess:
            pid=9
            args=A.D.fixed_argv(root,work,source,"12",generation,token)
            def poll(self):return None
        info=SimpleNamespace(st_dev=1,st_ino=2,st_mode=stat.S_IFREG)
        env={"RUNNER_TEMP":"/tmp","GITHUB_WORKSPACE":str(root)}
        labels=("binding-guard","binding-proc-open","binding-namespace","binding-pidfd","binding-clone-exe",
                "binding-anchor-read","binding-anchor-contract")
        for fail in (*labels,None):
            seen=[]
            def controlled(label):
                seen.append(label)
                if label==fail:raise RuntimeError("mock refusal")
            with ExitStack() as stack:
                for obj,key,value in (
                    (A.os,"geteuid",0),(A.S,"hosted_identity",(source,"12")),(A.Path,"cwd",root),
                    (A.os,"open",11),(A,"fixed_dir",12),(A.os,"pidfd_open",13),(A.S,"open_dir",14),
                    (A.S,"require_dir",(1,2)),(A.os,"fstat",info),(A.os,"stat",info),(A.os,"close",None),
                    (A.Adapter,"current",("net:[20]","net:[10]")),(A.Adapter,"anchor",{}),
                    (A.C,"process_anchor",None)):
                    stack.enter_context(patch.object(obj,key,return_value=value))
                stack.enter_context(patch.object(A.subprocess,"Popen",FakeProcess))
                stack.enter_context(patch.dict(A.os.environ,env,clear=True))
                if fail:
                    with self.assertRaises(RuntimeError):
                        A.Adapter(guard,FakeProcess(),"net:[10]",token,(1,2),diagnostic=controlled)
                    self.assertEqual(tuple(seen),labels[:labels.index(fail)+1])
                else:
                    adapter=A.Adapter(guard,FakeProcess(),"net:[10]",token,(1,2),diagnostic=controlled)
                    adapter.close()
                    self.assertEqual(tuple(seen),labels)

    def test_inspect_substages_and_first_only_observe(self):
        adapter=A.Adapter.__new__(A.Adapter)
        adapter.guard=Mock();adapter.process=Mock(pid=9);adapter.outer="net:[10]"
        adapter.clone_id=(1,2);adapter.exe_identity=(1,2);adapter.argv=()
        adapter.workfd=adapter.procdir=adapter.procfd=adapter.procnet=81
        info=SimpleNamespace(st_dev=1,st_ino=2,st_uid=0,st_mode=stat.S_IFSOCK)
        labels=("binding-process-paths","binding-process-fds","binding-unix-read")
        for fail in (*labels,None):
            seen=[]
            def controlled(label):
                seen.append(label)
                if label==fail:raise RuntimeError("mock refusal")
            with patch.object(adapter,"current"),patch.object(A.os,"stat",return_value=info), \
                 patch.object(A,"bounded_read",return_value=b"/bin/fixed\0"),patch.object(A,"decimal_fds",return_value=[]):
                if fail:
                    with self.assertRaises(RuntimeError):adapter.inspect(diagnostic=controlled)
                    self.assertEqual(tuple(seen),labels[:labels.index(fail)+1])
                else:
                    adapter.inspect(diagnostic=controlled)
                    self.assertEqual(tuple(seen),labels)
        seen=[]
        def net(**kwargs):
            kwargs["diagnostic"]("binding-net-links");return ("net:[20]",2)
        def process(**kwargs):
            kwargs["diagnostic"]("binding-process-before")
            kwargs["inspect"]();return ("fixed",)
        with patch.object(A.C,"collect_network",side_effect=net),patch.object(A.C,"collect_process",side_effect=process), \
             patch.object(adapter,"inspect",side_effect=lambda *,diagnostic:diagnostic("binding-process-paths")):
            self.assertEqual(adapter.observe(diagnostic=seen.append),("fixed",))
            self.assertEqual(seen,["binding-guard","binding-net-links","binding-process-before",
                                   "binding-process-paths","binding-final-guard"])
            previous=list(seen)
            self.assertEqual(adapter.observe(),("fixed",))
            self.assertEqual(seen,previous)
            for fail in previous:
                seen=[]
                def controlled(label):
                    seen.append(label)
                    if label==fail:raise RuntimeError("mock refusal")
                with self.assertRaises(RuntimeError):adapter.observe(diagnostic=controlled)
                self.assertEqual(seen,previous[:previous.index(fail)+1])

    def test_bounded_temp_files_no_follow(self):
        with tempfile.TemporaryDirectory() as work:
            root=Path(work);(root/"plain").write_bytes(b"abc");(root/"link").symlink_to(root/"plain")
            (root/"subdir").mkdir()
            fd=os.open(root,A.DIR_FLAGS)
            try:
                self.assertEqual(A.bounded_read(fd,"plain",3),b"abc")
                self.assertRaises(ValueError,A.bounded_read,fd,"plain",2)
                self.assertRaises(OSError,A.bounded_read,fd,"link",3)
                self.assertRaises(ValueError,A.bounded_read,fd,"../plain",3)
                self.assertRaises(ValueError,A.bounded_read,fd,"subdir",3)
            finally:os.close(fd)
    def test_bounded_fd_inventory_and_cmdline(self):
        with tempfile.TemporaryDirectory() as work:
            path=Path(work);(path/"2").touch();(path/"1").touch()
            fd=os.open(path,A.DIR_FLAGS)
            try:
                self.assertEqual(A.decimal_fds(fd),["1","2"])
                (path/"other").touch();self.assertRaises(ValueError,A.decimal_fds,fd)
            finally:os.close(fd)
        self.assertEqual(A.cmdline(b"/bin/fixed\0arg\0"),("/bin/fixed","arg"))
        for raw in (b"/bin/fixed",b"\0",b"/bin/fixed\0\0",b"a"*8193):
            self.assertRaises(ValueError,A.cmdline,raw)
    def test_child_strict_argv_and_success_mock(self):
        child=Child();calls=[]
        def popen(argv,**kwargs):calls.append((argv,kwargs));return child
        with patch.object(A.os,"read",side_effect=[b"abc",b""]):
            self.assertEqual(A.read_child(A.C.COMMANDS["links"],1,A.C.COMMAND_MAX,A.C.ENV,
                 popen=popen,selector=Selector,clock=lambda:1),(0,b"abc"))
        self.assertTrue(child.stdout.closed);self.assertFalse(child.killed)
        self.assertEqual(len(calls),1);self.assertTrue(calls[0][1]["close_fds"])
        self.assertRaises(ValueError,A.read_child,("/bin/sh","-c","true"),1,A.C.COMMAND_MAX,A.C.ENV,popen=popen)
        self.assertEqual(len(calls),1)
    def test_child_oversize_or_deadline_is_reaped(self):
        for timeout_case in (False,True):
            child=Child()
            times=iter([1,3]) if timeout_case else None
            clock=(lambda:next(times)) if times else (lambda:1)
            with patch.object(A.os,"read",return_value=b"x"*4096):
                self.assertRaises(ValueError,A.read_child,A.C.COMMANDS["links"],1,A.C.COMMAND_MAX,A.C.ENV,
                    popen=lambda *_,**__:child,selector=Selector,clock=clock)
            self.assertTrue(child.killed);self.assertEqual(child.poll(),0);self.assertTrue(child.stdout.closed)

if __name__=="__main__":unittest.main()
