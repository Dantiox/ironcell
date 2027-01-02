/* SPDX-License-Identifier: AGPL-3.0-only */
"use strict";
const fs=require("node:fs"),vm=require("node:vm"),assert=require("node:assert/strict");
const source=fs.readFileSync("crates/ironcelld/web/workloads.js","utf8");
const time="2026-01-01T00:00:00Z";
const a={name:"alpha",cell_name:"iso-alpha",created_at:time,image:"alpine"};
const b={...a,name:"beta",cell_name:"iso-beta"};
const rows=[a,b];
const deferred=()=>{let resolve,reject;const promise=new Promise((y,n)=>{resolve=y;reject=n});return {promise,resolve,reject}};
const spin=()=>new Promise(resolve=>setImmediate(resolve));
class Node {
 constructor(tag,attrs={},...children){this.tag=tag;this.attrs={...attrs};this.children=children;this.isConnected=true;this.value="";
  this.hidden=!!attrs.hidden;this.disabled=!!attrs.disabled;this.listeners={};this.text="";}
 get textContent(){return this.text+this.children.map(x=>typeof x==="object"?x.textContent:String(x)).join("");}
 set textContent(x){this.text=String(x);this.children=[];}
 append(...nodes){this.children.push(...nodes)}
 replaceChildren(...nodes){this.text="";this.children=nodes}
 addEventListener(event,fn){this.listeners[event]=fn}
 setAttribute(k,v){this.attrs[k]=String(v)}
 getAttribute(k){return this.attrs[k]}
 removeAttribute(k){delete this.attrs[k]}
}
const walk=x=>x instanceof Node?[x,...x.children.flatMap(walk)]:[];
function setup(initial=rows,role="admin"){
 const state={role,current:true,inventory:rows,answer:{name:"alpha",logs:"first"},calls:[]};
 const IC={el:(...args)=>new Node(...args),view(){},captureScope:()=>()=>state.current,currentRole:()=>state.role,
   api:async(path,opts)=>{state.calls.push([path,opts]);assert.equal(path,"/v1/containers");
      return typeof state.inventory==="function"?state.inventory():state.inventory;},
   readWorkloadLogs:async name=>{const path="/v1/containers/"+name+"/logs";state.calls.push([path,{method:"GET",responseLimit:1048576}]);
      return typeof state.answer==="function"?state.answer(path):state.answer;}};
 const window={IC};
 const instrumented=source.replace(/\}\)\(\);\s*$/,"window.__fixture={initLogPanel,logReceipt,logOwner};})();");
 vm.runInNewContext(instrumented,{window,IC,TextEncoder,AbortController,document:{addEventListener(){}}});
 const ui=window.__fixture.initLogPanel(initial);
 const find=id=>walk(ui.panel).find(n=>n.attrs.id===id);
 return {state,ui,find,receipt:window.__fixture.logReceipt,
     text:()=>find("workload-log-text").textContent,
     status:()=>find("workload-log-status").attrs["data-state"],
     search:q=>{const el=find("workload-log-search");el.value=q;el.listeners.input()},
     close:()=>find("workload-log-close").listeners.click(),
     refresh:()=>find("workload-log-refresh").listeners.click()};
}
(async()=>{
 let r=setup();
 assert.equal(r.state.calls.length,0);assert.equal(r.ui.panel.hidden,true);
 r.state.answer={name:"alpha",logs:"<img src=x onerror=alert(1)>\x1b[31m\u202e\nfirst first"};
 await r.ui.observe(a);
 assert.equal(r.status(),"received");
 assert.equal(r.state.calls.map(x=>x[0]).join(","),"/v1/containers,/v1/containers/alpha/logs,/v1/containers");
 assert.ok(r.state.calls.every(x=>x[1].method==="GET"&&x[1].responseLimit===1048576&&!x[1].body));
 assert.match(r.text(),/<img src=x onerror=alert\(1\)>\\u001b\[31m\\u202e/);
 r.search("first");assert.equal(walk(r.find("workload-log-text")).filter(n=>n.tag==="mark").length,2);
 assert.equal(r.state.calls.length,3);r.search("<img");assert.equal(walk(r.find("workload-log-text")).filter(n=>n.tag==="img").length,0);
 r.state.answer={name:"alpha",logs:"container state: stopped\nlast_error: none"};
 await r.refresh();assert.equal(r.status(),"possible-state");assert.equal(r.state.calls.length,6);
 assert.equal(r.find("workload-log-search").value,"");
 r.close();assert.equal(r.ui.panel.hidden,true);assert.equal(r.text(),"");
 await r.refresh();assert.equal(r.state.calls.length,6);
 for(const role of ["viewer",null]){
   r=setup(rows,role);await r.ui.observe(a);assert.equal(r.status(),"denied");assert.equal(r.state.calls.length,0);
 }
 for(const answer of [null,{}, {name:"beta",logs:"wrong"}, {name:"alpha",logs:[]},{name:"alpha",logs:"x",extra:"private"},
   {name:"alpha",logs:"x".repeat(1048577)},{name:"alpha",logs:"π".repeat(600000)}]){
   r=setup();r.state.answer=answer;await r.ui.observe(a);assert.equal(r.status(),"invalid-response");assert.equal(r.text(),"");
 }
 r=setup();r.state.answer={name:"alpha",logs:"x".repeat(200001)};await r.ui.observe(a);
 assert.equal(r.text().length,200000);assert.match(r.find("workload-log-detail").textContent,/200 000/);
 r.search("x");assert.equal(walk(r.find("workload-log-text")).filter(n=>n.tag==="mark").length,512);assert.equal(r.state.calls.length,3);
 for(const inventory of [[],[a,a,b],[{...a,created_at:"2026-01-02T00:00:00Z"},b],[{...a,image:"other"},b]]){
   r=setup();r.state.inventory=inventory;await r.ui.observe(a);assert.equal(r.status(),"stale");
   assert.equal(r.state.calls.length,1);assert.equal(r.text(),"");
 }
 r=setup([a,a,b]);await r.ui.observe(a);assert.equal(r.status(),"stale");assert.equal(r.state.calls.length,0);
 r=setup();let n=0;r.state.inventory=()=>++n===1?rows:[{...a,created_at:"2026-01-02T00:00:00Z"},b];
 await r.ui.observe(a);assert.equal(r.status(),"stale");assert.equal(r.state.calls.length,3);assert.equal(r.text(),"");
 r=setup();const pending=deferred();r.state.answer=path=>path.includes("/alpha/")?pending.promise:{name:"beta",logs:"B"};
 const first=r.ui.observe(a);await spin();assert.equal(r.status(),"loading");
 await r.ui.observe(b);assert.equal(r.text(),"B");pending.resolve({name:"alpha",logs:"A"});await first;
 assert.equal(r.text(),"B");assert.equal(r.state.calls.length,5);
 for(const action of ["close","scope","role","detach"]){
   r=setup();const pending=deferred();r.state.answer=()=>pending.promise;
   const task=r.ui.observe(a);await spin();
   if(action==="close")r.close();else if(action==="role")r.state.role="viewer";else if(action==="scope")r.state.current=false;else r.ui.panel.isConnected=false;
   pending.resolve({name:"alpha",logs:"stale private"});await task;
   assert.equal(r.text(),"");assert.equal(r.state.calls.length,2);
 }
 for(const status of [403,401,404,429,0]){
   r=setup();r.state.answer=()=>Promise.reject(Object.assign(new Error("RAW_PRIVATE"),{status}));await r.ui.observe(a);
   assert.equal(r.text(),"");assert.doesNotMatch(r.find("workload-log-status").textContent,/RAW_PRIVATE/);
   assert.equal(r.status(),[401,403].includes(status)?"denied":status===404?"stale":"unknown");
 }
 r=setup();r.state.answer={name:"alpha",logs:""};await r.ui.observe(a);assert.equal(r.status(),"received");assert.equal(r.text(),"Текст ответа пуст.");
 console.log("Workload log inspector selection, bounds, literal text and stale guards passed");
})().catch(error=>{console.error(error);process.exitCode=1;});
