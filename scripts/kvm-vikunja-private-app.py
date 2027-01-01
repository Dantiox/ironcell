#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Closed disposable app fixture for pinned Vikunja 2.9.1; no raw output."""
import base64
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import signal
import stat
import sys
import contextlib

MAX=65536
PORT=3456
PREFIX="/api/v1"
FILENAME="ironcell-fixture.bin"

def require(ok):
    if not ok:raise ValueError("fixed Vikunja app contract rejected")

def numeric(value):
    require(type(value) is int and 0<value<1<<63)
    return value

def unique(items):
    result={}
    for key,value in items:
        require(key not in result);result[key]=value
    return result

def constant(_):raise ValueError("invalid application JSON")

@contextlib.contextmanager
def deadline():
    def expired(_sig,_frame):raise TimeoutError("fixed application deadline")
    original=signal.signal(signal.SIGALRM,expired)
    old=signal.setitimer(signal.ITIMER_REAL,10)
    try:
        require(old==(0.0,0.0));yield
    finally:
        signal.setitimer(signal.ITIMER_REAL,0);signal.signal(signal.SIGALRM,original)
        if old!=(0.0,0.0):signal.setitimer(signal.ITIMER_REAL,*old)

def path_allowed(method,path):
    fixed={("GET","/health"),("GET",PREFIX+"/info"),("POST",PREFIX+"/register"),
           ("POST",PREFIX+"/login"),("GET",PREFIX+"/user"),("PUT",PREFIX+"/projects")}
    if (method,path) in fixed:return True
    p=PREFIX+r"/"
    patterns={"GET":r"(?:projects/[1-9][0-9]{0,18}|tasks/[1-9][0-9]{0,18}(?:/attachments(?:/[1-9][0-9]{0,18})?)?)",
              "PUT":r"(?:projects/[1-9][0-9]{0,18}/tasks|tasks/[1-9][0-9]{0,18}/attachments)"}
    return method in patterns and re.fullmatch(p+patterns[method],path) is not None

class Client:
    def __init__(self,address):
        match=re.fullmatch(r"10\.77\.0\.([1-9][0-9]{0,2})",address)
        require(match and 2<=int(match[1])<=254)
        self.address=address;self.token=None
    def request(self,method,path,body=None,*,auth=False,status=200,raw=False,attachment=None):
        require(path_allowed(method,path))
        headers={"Accept":"application/json","Connection":"close"}
        if auth:
            require(type(self.token) is str and re.fullmatch(r"[A-Za-z0-9._~-]{16,8192}",self.token))
            headers["Authorization"]="Bearer "+self.token
        payload=None
        if attachment is not None:
            require(method=="PUT" and path.endswith("/attachments") and body is None and type(attachment) is bytes and len(attachment)==48)
            boundary="ironcell-"+secrets.token_hex(16)
            payload=(f"--{boundary}\r\nContent-Disposition: form-data; name=\"files\"; filename=\"{FILENAME}\"\r\n"
                     "Content-Type: application/octet-stream\r\n\r\n").encode()+attachment+f"\r\n--{boundary}--\r\n".encode()
            headers["Content-Type"]="multipart/form-data; boundary="+boundary
        elif body is not None:
            payload=json.dumps(body,separators=(",",":"),ensure_ascii=True).encode("ascii")
            headers["Content-Type"]="application/json"
        require(payload is None or len(payload)<=MAX)
        con=http.client.HTTPConnection(self.address,PORT,timeout=10)
        try:
            with deadline():
                con.request(method,path,payload,headers)
                reply=con.getresponse();require(reply.status==status)
                data=reply.read(MAX+1);require(len(data)<=MAX)
                if raw:return data
                if status>=400:return None
                require(reply.getheader("Content-Type","").split(";",1)[0].strip()=="application/json")
                return json.loads(data,object_pairs_hook=unique,parse_constant=constant)
        finally:con.close()

def info(c,registration):
    require(c.request("GET","/health",raw=True)==b"OK")
    v=c.request("GET",PREFIX+"/info")
    require(v.get("version") in ("v2.9.1","2.9.1") and v.get("demo_mode_enabled") is False
            and v.get("link_sharing_enabled") is False and v.get("task_attachments_enabled") is True
            and v["auth"]["local"]["enabled"] is True and v["auth"]["local"]["registration_enabled"] is registration)

def user(value,state):
    require(type(value) is dict and numeric(value.get("id"))==state["user_id"] and value.get("username")==state["username"])

def signin(c,state):
    c.token=None
    result=c.request("POST",PREFIX+"/login",{"username":state["username"],"password":state["password"]})
    token=result.get("token")
    require(type(token) is str and re.fullmatch(r"[A-Za-z0-9._~-]{16,8192}",token))
    c.token=token
    user(c.request("GET",PREFIX+"/user",auth=True),state)

def project_receipt(v,state):
    require(numeric(v.get("id"))==state["project_id"] and v.get("title")==state["project_title"])
    user(v["owner"],state)

def task_receipt(v,state):
    require(numeric(v.get("id"))==state["task_id"] and numeric(v.get("project_id"))==state["project_id"]
            and v.get("title")==state["task_title"])
    user(v["created_by"],state)

def attachment_receipt(v,state):
    require(numeric(v.get("id"))==state["attachment_id"] and numeric(v.get("task_id"))==state["task_id"])
    user(v["created_by"],state)
    require(v["file"].get("name")==FILENAME and type(v["file"].get("size")) is int and v["file"]["size"]==48)

def verify_objects(c,state):
    p=PREFIX+"/projects/"+str(state["project_id"])
    t=PREFIX+"/tasks/"+str(state["task_id"])
    a=t+"/attachments/"+str(state["attachment_id"])
    project_receipt(c.request("GET",p,auth=True),state)
    task_receipt(c.request("GET",t,auth=True),state)
    attachments=c.request("GET",t+"/attachments",auth=True)
    require(type(attachments) is list and len(attachments)==1)
    attachment_receipt(attachments[0],state)
    require(c.request("GET",a,auth=True,raw=True)==base64.b64decode(state["blob"],validate=True))
    for path in (p,t,a):c.request("GET",path,status=401,raw=True)

def initialize(c):
    info(c,True)
    state={"username":"fixture"+secrets.token_hex(6),"password":"Aa1!"+secrets.token_hex(16),
           "project_title":"IronCell private project "+secrets.token_hex(8),
           "task_title":"IronCell private task "+secrets.token_hex(8),
           "blob":base64.b64encode(secrets.token_bytes(48)).decode("ascii")}
    new=c.request("POST",PREFIX+"/register",{"username":state["username"],"password":state["password"],"email":state["username"]+"@example.invalid"})
    state["user_id"]=numeric(new.get("id"));user(new,state)
    signin(c,state)
    p=c.request("PUT",PREFIX+"/projects",{"title":state["project_title"]},auth=True,status=201)
    state["project_id"]=numeric(p.get("id"));project_receipt(p,state)
    t=c.request("PUT",PREFIX+"/projects/"+str(state["project_id"])+"/tasks",
                {"title":state["task_title"]},auth=True,status=201)
    state["task_id"]=numeric(t.get("id"));task_receipt(t,state)
    path=PREFIX+"/tasks/"+str(state["task_id"])+"/attachments"
    upload=c.request("PUT",path,auth=True,attachment=base64.b64decode(state["blob"]))
    require(type(upload) is dict and upload.get("errors") in (None,[]) and type(upload.get("success")) is list and len(upload["success"])==1)
    state["attachment_id"]=numeric(upload["success"][0].get("id"))
    verify_objects(c,state)
    return state

def verify(c,state,registration):
    info(c,registration)
    signin(c,state)
    verify_objects(c,state)
    if not registration:
        denied="denied"+secrets.token_hex(6)
        c.request("POST",PREFIX+"/register",
                  {"username":denied,"password":"Aa1!"+secrets.token_hex(16),"email":denied+"@example.invalid"},status=404)

def save(path,state):
    with open(os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600),"w") as stream:
        json.dump(state,stream,separators=(",",":"))

def load(path):
    with open(os.open(path,os.O_RDONLY|os.O_NOFOLLOW),"rb") as stream:
        st=os.fstat(stream.fileno())
        require(stat.S_ISREG(st.st_mode) and st.st_uid==os.getuid() and st.st_nlink==1 and stat.S_IMODE(st.st_mode)==0o600)
        raw=stream.read(4097)
    require(len(raw)<=4096)
    v=json.loads(raw,object_pairs_hook=unique,parse_constant=constant)
    require(set(v)=={"username","password","project_title","task_title","blob","user_id","project_id","task_id","attachment_id"})
    for key,pattern in (("username",r"fixture[0-9a-f]{12}"),("password",r"Aa1![0-9a-f]{32}"),
                        ("project_title",r"IronCell private project [0-9a-f]{16}"),("task_title",r"IronCell private task [0-9a-f]{16}")):
        require(type(v[key]) is str and re.fullmatch(pattern,v[key]))
    require(len(base64.b64decode(v["blob"],validate=True))==48)
    for k in ("user_id","project_id","task_id","attachment_id"):numeric(v[k])
    return v

def main():
    try:
        require(os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted"
                and os.environ.get("GITHUB_EVENT_NAME")=="workflow_dispatch"
                and os.environ.get("IRONCELL_KVM_VIKUNJA_ACCEPTANCE")=="vikunja-private-v1" and os.getuid()==0)
        require(len(sys.argv)==4 and sys.argv[1] in ("initialize","verify-setup","verify-closed"))
        mode,address,path=sys.argv[1:];path=Path(path)
        require(re.fullmatch(r"/tmp/ironcell-vikunja-private\.[A-Za-z0-9]{6}/app-state\.json",str(path)))
        st=path.parent.lstat()
        require(stat.S_ISDIR(st.st_mode) and st.st_uid==0 and stat.S_IMODE(st.st_mode)==0o700)
        c=Client(address)
        if mode=="initialize":save(path,initialize(c))
        else:verify(c,load(path),mode=="verify-setup")
        return 0
    except Exception:return 1

if __name__=="__main__":sys.exit(main())
