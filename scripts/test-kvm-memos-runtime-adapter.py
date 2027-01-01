import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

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
