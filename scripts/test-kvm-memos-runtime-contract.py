import copy
import importlib.util
import json
from pathlib import Path
import stat
import unittest

spec=importlib.util.spec_from_file_location("memos_runtime",Path(__file__).with_name("kvm-memos-runtime-contract.py"))
D=importlib.util.module_from_spec(spec);spec.loader.exec_module(D)
GEN="a"*64
OUT="net:[10]"
IN="net:[20]"

def network():
    return {"namespace":IN,"pid1_namespace":OUT,"links":{"lo":{"index":1,"kind":"loopback","master":None,"up":True},
          D.TAP:{"index":2,"kind":"tap","master":None,"up":True}},"addresses":{D.TAP:[D.HOST+"/30"]},
          "routes4":[("main","unicast","192.0.2.0/30",D.TAP,"link"),("local","local",D.HOST,D.TAP,"host"),
            ("local","broadcast","192.0.2.0",D.TAP,"link"),("local","broadcast","192.0.2.3",D.TAP,"link")],
          "routes6":[],"forward4":False,"forward6":False,"nft_exact":True,"denied":0}

def args():return D.fixed_argv(Path("/repo"),Path("/tmp/ironcell-memos-object-binding-12"),"a"*40,"12",GEN,"b"*64)

def process():
    return {"pid":3,"start_ticks":4,"pidfd_live":True,"namespace":IN,"tap_index":2,
          "argv":args(),"exe":(1,2),"clone":(1,3),"clone_fd":(1,3),
          "socket_path":(1,4),"socket_owner":0,"socket_mode":stat.S_IFSOCK|0o700,
          "socket_table_inode":5,"socket_fd_inode":5,"tap_fd_iff":D.TAP}

def health():return {"version":1,"fixture":D.FIXTURE,"generation_sha256":GEN,"descriptor_sha256":D.DESCRIPTOR}

def proof():return {**health(),"manifest_digest":D.MANIFEST,"config_digest":D.CONFIG,"object_id_sha256":"b"*64,**{key:True for key in D.FLAGS}}

def reply(value,status=200):return status,["no-store"],json.dumps(value).encode()

class Guard:
    generation_sha256=GEN
    def __init__(self):self.actions=[]
    def recheck(self):self.actions.append("check")
    def consume_post(self):self.actions.append("consume")
    def close(self):self.actions.append("close")

class TestContract(unittest.TestCase):
    def test_exact_boot_no_gateway(self):
        argv=args();self.assertIn("ironcell.memos_run_attempt=1",argv[6]);self.assertNotIn("ironcell.gw=",argv[6])
        self.assertIn("ironcell.memos_generation_hash="+GEN,argv[6])
        self.assertRaises(ValueError,D.fixed_argv,Path("/repo"),Path("/tmp/other"),"a"*40,"12",GEN,"b"*64)
    def test_network_fails_closed(self):
        self.assertEqual(D.check_network(network(),OUT),(IN,2))
        for key,value in (("namespace",OUT),("forward4",True),("forward6",True),("nft_exact",False),
                          ("denied",1),("denied",False),("routes6",[("default",)]),("addresses",{})):
            obs=network();obs[key]=value
            self.assertRaises(ValueError,D.check_network,obs,OUT)
        obs=network();obs["links"]["other"]=obs["links"]["lo"]
        self.assertRaises(ValueError,D.check_network,obs,OUT)
        obs=network();obs["routes4"][0]=("main","unicast","default",D.TAP,"link")
        self.assertRaises(ValueError,D.check_network,obs,OUT)
    def test_process_fd_and_binding(self):
        obs=process();returned=D.check_process(obs,(IN,2),args(),(1,3),(1,2))
        self.assertEqual(returned[:2],(3,4))
        for key,value in (("clone_fd",(1,8)),("socket_fd_inode",7),("tap_fd_iff","other"),
                          ("socket_owner",1),("pidfd_live",False),("namespace",OUT),("socket_mode",stat.S_IFSOCK|0o777)):
            bad=process();bad[key]=value
            self.assertRaises(ValueError,D.check_process,bad,(IN,2),args(),(1,3),(1,2))
        self.assertEqual(D.process_start("3 (name ) test) S "+"0 "*18+"55",3),55)
    def test_exact_health_and_receipt(self):
        D.health_reply(reply(health()),GEN);self.assertEqual(D.proof_reply(reply(proof()),GEN),"b"*64)
        for key,value in (("version",True),("version",1.0),("generation_sha256","c"*64),("object_id_sha256","0"*64),
                          ("selected_init_verified",1),("manifest_digest","sha256:"+"f"*64),("extra",False)):
            data=proof();data[key]=value
            self.assertRaises(ValueError,D.proof_reply,reply(data),GEN)
        self.assertRaises(ValueError,D.proof_reply,(200,["no-store"],b'{"version":1,"version":1}'),GEN)
        self.assertRaises(ValueError,D.proof_reply,reply(proof(),206),GEN)
    def test_one_post_only_uncertain(self):
        guard=Guard();calls=[];binding=(1,2,3,4,5,6,7)
        session=D.OneShot(guard,GEN,lambda:binding)
        def request(method,path,timeout):
            calls.append(method)
            if method=="POST":self.assertEqual(guard.actions[-1],"consume");raise TimeoutError()
            return reply(health())
        self.assertRaises(TimeoutError,session.exercise,request)
        self.assertRaises(ValueError,session.exercise,request)
        self.assertEqual(calls,["GET","POST"]);self.assertEqual(guard.actions[-1],"close")
    def test_late_drift_blocks_result(self):
        guard=Guard();binding=(1,2,3,4,5,6,7)
        observations=iter([binding,binding,(*binding[:-1],8)])
        session=D.OneShot(guard,GEN,lambda:next(observations))
        self.assertRaises(ValueError,session.exercise,lambda method,*_:reply(health() if method=="GET" else proof()))
        self.assertEqual(guard.actions[-1],"close")
    def test_confirmed_no_second_attempt(self):
        guard=Guard();session=D.OneShot(guard,GEN,lambda:(1,2,3,4,5,6,7))
        self.assertEqual(session.exercise(lambda method,*_:reply(health() if method=="GET" else proof())),"b"*64)
        self.assertRaises(ValueError,session.exercise,lambda *_:self.fail("second request"))

if __name__=="__main__":unittest.main()
