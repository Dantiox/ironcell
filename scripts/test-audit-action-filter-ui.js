/* SPDX-License-Identifier: AGPL-3.0-only */
"use strict";
const fs=require("node:fs"),vm=require("node:vm"),assert=require("node:assert/strict");
const source=fs.readFileSync("crates/ironcelld/web/settings.js","utf8");
class Node {
 constructor(tag,attrs={},...children){this.tag=tag;this.attrs=attrs;this.children=children;this.id=attrs.id;
   this.dataset={};this.hidden=!!attrs.hidden;this.isConnected=true;this.value="";this.listeners={};this.text="";}
 get textContent(){return this.text+this.children.map(x=>typeof x==="object"?x.textContent:String(x)).join("");}
 set textContent(x){this.text=String(x);this.children=[];}
 append(...nodes){this.children.push(...nodes)}
 replaceChildren(...nodes){this.text="";this.children=nodes}
 addEventListener(event,fn){this.listeners[event]=fn}
}
const walk=x=>x instanceof Node?[x,...x.children.flatMap(walk)]:[];
const event={ts:"2027-01-01T00:00:00Z",actor:"synthetic",source:"unix",target:"test",request_id:"fixture",detail:"details omitted"};
const events=[{...event,action:"container.deploy",outcome:"success"},{...event,action:"container.deploy",outcome:"failure"},
 {...event,action:"cell.stop",outcome:"success"},{...event,action:"future.action",outcome:"denied"},{...event,action:"unknown",outcome:"failure"}];
async function setup(response={events,next_cursor:"cursor"},live=true){
 let handler;const state={live,calls:[],response};
 const IC={el:(...args)=>new Node(...args),view:(id,t,d,fn)=>{if(id==="audit")handler=fn;},
   captureScope:()=>()=>state.live,api:async(path)=>{state.calls.push(path);if(state.response instanceof Error)throw state.response;return state.response;}};
 vm.runInNewContext(source,{window:{IC},URLSearchParams,TextEncoder,AbortController,document:{addEventListener(){}}});
 const root=new Node("main");await handler(root);
 const find=id=>walk(root).find(n=>n.id===id);
 return {root,state,find,change:(id,value,name="change")=>{const el=find(id);el.value=value;el.listeners[name]()},
  count:()=>find("audit-summary").dataset.filtered};
}
(async()=>{
 const r=await setup();
 assert.equal(r.count(),"5");assert.equal(r.state.calls.length,1);
 const values=walk(r.find("audit-action")).filter(n=>n.tag==="option").map(n=>n.attrs.value);
 assert.ok(values.includes("container.deploy")&&values.includes("__other__"));
 assert.ok(!values.includes("future.action")&&!values.includes("unknown"));
 r.change("audit-action","container.deploy");assert.equal(r.count(),"2");
 r.change("audit-outcome","failure");assert.equal(r.count(),"1");
 r.change("audit-search","Развёртывание","input");assert.equal(r.count(),"1");
 r.change("audit-search","no match","input");assert.equal(r.count(),"0");
 r.find("audit-clear-filters").listeners.click();assert.equal(r.count(),"5");
 r.change("audit-action","__other__");assert.equal(r.count(),"2");
 assert.match(r.find("audit-summary").textContent,/только на этой странице/);
 assert.equal(r.state.calls.length,1);assert.equal(r.find("audit-download").disabled,false);
 r.state.response={events:[events[2]],next_cursor:null};
 await r.find("audit-older").listeners.click();
 // Event callback does not return the async request; flush its continuation.
 await new Promise(resolve=>setImmediate(resolve));
 assert.equal(r.state.calls.length,2);assert.match(r.state.calls[1],/before=cursor/);
 assert.equal(r.count(),"0");assert.equal(r.find("audit-summary").dataset.page,"2");
 r.find("audit-clear-filters").listeners.click();assert.equal(r.count(),"1");
 r.state.live=false;r.change("audit-action","container.deploy");assert.equal(r.count(),"1");
 r.find("audit-reload").listeners.click();assert.equal(r.state.calls.length,2);
 const denied=await setup(Object.assign(new Error("synthetic"),{status:403}));
 assert.equal(denied.find("audit-summary").dataset.status,"denied");assert.equal(denied.find("audit-action").disabled,true);
 const stale=await setup({events,next_cursor:null},false);assert.equal(stale.state.calls.length,0);
 console.log("Audit exact action, combined page-local filters, reset, pagination and stale guards passed");
})().catch(error=>{console.error(error);process.exitCode=1;});
