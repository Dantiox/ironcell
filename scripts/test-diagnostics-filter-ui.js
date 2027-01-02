/* SPDX-License-Identifier: AGPL-3.0-only */
"use strict";
const fs=require("node:fs"),vm=require("node:vm"),assert=require("node:assert/strict");
const source=fs.readFileSync("crates/ironcelld/web/settings.js","utf8");
class Node {
 constructor(tag,attrs={},...children){this.tag=tag;this.attrs=attrs;this.children=children;this.id=attrs.id;
   this.dataset={};this.hidden=!!attrs.hidden;this.isConnected=true;this.value=tag==="select"?"all":"";this.listeners={};this.text="";}
 get textContent(){return this.text+this.children.map(x=>typeof x==="object"?x.textContent:String(x)).join("");}
 set textContent(x){this.text=String(x);this.children=[];}
 append(...nodes){this.children.push(...nodes)}
 replaceChildren(...nodes){this.text="";this.children=nodes}
 addEventListener(event,fn){this.listeners[event]=fn}
}
const walk=x=>x instanceof Node?[x,...x.children.flatMap(walk)]:[];
const rows=[
 {id:"kvm",status:"pass",summary:"KVM device opened and API version 12 confirmed; no VM was created"},
 {id:"guest_kernel",status:"fail",summary:"Missing kernel"},
 {id:"firmware",status:"warn",summary:"Optional firmware"},
 {id:"future_check",status:"future",summary:"Future check"},
];
async function render(report,live=true){
 let handler;const state={live,calls:[]};
 const IC={el:(...args)=>new Node(...args),view:(id,t,d,fn)=>{if(id==="diagnostics")handler=fn;},
   captureScope:()=>()=>state.live,api:async(path,opts)=>{state.calls.push([path,opts]);return report;}};
 vm.runInNewContext(source,{window:{IC},TextEncoder,AbortController,document:{addEventListener(){}}});
 const root=new Node("main");await handler(root);
 const find=id=>walk(root).find(n=>n.id===id);
 return {root,state,find,filter:value=>{const el=find("diagnostics-filter");el.value=value;el.listeners.change()},
  rows:()=>walk(find("diagnostics-check-rows")).filter(n=>n.tag==="tr").map(n=>n.attrs["data-status"]),
  readiness:()=>walk(root).find(n=>n.attrs["data-ready"])?.attrs["data-ready"]};
}
(async()=>{
 const r=await render({ready_for_workloads:false,checks:rows});
 assert.equal(r.state.calls.length,1);assert.equal(r.state.calls[0][0],"/v1/diagnostics");
 assert.equal(r.state.calls[0][1].responseLimit,32768);assert.equal(r.readiness(),"false");
 assert.deepEqual(r.rows(),["pass","fail","warn","unknown"]);
 for(const state of ["fail","warn","unknown","pass"]){
   r.filter(state);assert.deepEqual(r.rows(),[state]);assert.match(r.find("diagnostics-filter-status").textContent,/ошибок 1, предупреждений 1, неизвестных 1, пройденных 1/);
   assert.equal(r.readiness(),"false");
 }
 r.filter("all");assert.equal(r.rows().length,4);assert.equal(r.state.calls.length,1);
 r.state.live=false;r.filter("fail");assert.equal(r.rows().length,4);
 const ready=await render({ready_for_workloads:true,checks:[rows[0]]});
 ready.filter("fail");assert.equal(ready.find("diagnostics-no-matches").hidden,false);
 assert.equal(ready.rows().length,0);assert.equal(ready.readiness(),"true");
 ready.filter("all");assert.equal(ready.find("diagnostics-no-matches").hidden,true);
 const unknown=await render({checks:rows});assert.equal(unknown.readiness(),"unknown");
 const empty=await render({ready_for_workloads:true,checks:[]});assert.equal(empty.readiness(),"unknown");
 assert.equal(empty.find("diagnostics-filter-status").attrs["data-state"],"empty");
 for(const checks of [null,{},[rows[0],rows[0]], [{...rows[0],id:"bad\n"}],[{...rows[0],summary:42}],
    [{...rows[0],status:null}],Array.from({length:129},(_,i)=>({...rows[0],id:"v"+i}))]){
   const bad=await render({ready_for_workloads:true,checks});
   assert.equal(bad.readiness(),"unknown");
   assert.equal(bad.find("diagnostics-filter-status").attrs["data-state"],"invalid");
   assert.equal(bad.find("diagnostics-filter"),undefined);
 }
 const stale=await render({ready_for_workloads:true,checks:rows},false);assert.equal(stale.root.children.length,0);
 console.log("Diagnostics local status filter, counts, malformed and stale guards passed");
})().catch(error=>{console.error(error);process.exitCode=1;});
