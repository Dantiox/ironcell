/* SPDX-License-Identifier: AGPL-3.0-only */
"use strict";
const fs=require("node:fs"),vm=require("node:vm"),assert=require("node:assert/strict");
const source=fs.readFileSync("crates/ironcelld/web/workloads.js","utf8");
const time="2026-01-01T00:00:00Z";
const mapping=(host,guest)=>({host_port:host,container_port:guest,protocol:"tcp"});
const c=(name,ip)=>({name,kind:"isolated",state:"running",created_at:time,container_count:1,ip_address:ip});
const w=(name,cell_name,ports,scope)=>({name,cell_name,ports,publication_scope:scope,created_at:time,image:"alpine",state:"running",stack:null});
const cells=[c("iso-private","10.77.0.100"),c("iso-web","10.77.0.101"),c("iso-empty","10.77.0.102")];
const workloads=[w("private","iso-private",[mapping(5230,5230)],"guest_only"),w("web","iso-web",[mapping(8080,80)]),w("empty","iso-empty",[])];
const rules=[{...mapping(8080,80),container_name:"web",cell_name:"iso-web",target_ip:"10.77.0.101",active:true}];
const projects={version:1,groups:[{stack:null,cells:cells.map(x=>({name:x.name,kind:x.kind,state:x.state,other_registered_workloads:0})),
    workloads:workloads.map(x=>({name:x.name,cell_name:x.cell_name,image:x.image,state:x.state,port_count:x.ports.length,
        publication:x.publication_scope??(x.ports.length?"host_intent":"none"),has_error:false}))}],pending:[]};
function node(tag,attrs={},...children){return {tag,attrs,children,isConnected:true,value:"",listeners:{},textContent:"",
 append(...x){this.children.push(...x)},replaceChildren(...x){this.children=x},addEventListener(e,f){this.listeners[e]=f}}}
function walk(x){return x&&typeof x==="object"?[x,...x.children.flatMap(walk)]:[]}
function text(x){return x&&typeof x==="object"?x.textContent+" "+x.children.map(text).join(" "):String(x)}
async function render(overrides={},current=true,role="viewer"){
 const calls=[],nav=[],views=new Map(),state={current,role},data={"/v1/ports":rules,"/v1/containers":workloads,"/v1/projects":projects,"/v1/cells":cells,...overrides};
 const IC={el:node,view:(id,_t,_d,f)=>views.set(id,f),captureScope:()=>()=>state.current,currentRole:()=>state.role,
   openWorkload:(...args)=>nav.push(args),api:async(path,options)=>{calls.push([path,options]);if(data[path] instanceof Error)throw data[path];return data[path]}};
 const browser={IC};
 // Exercise the real private destination helper without adding a shipped
 // global API; browser smoke separately tests the actual navigation event.
 const instrumented=source.replace(/\}\)\(\);\s*$/, "window.__freshAccessBinding=freshAccessBinding;})();");
 vm.runInNewContext(instrumented,{window:browser,IC,TextEncoder,TextDecoder,AbortController,document:{addEventListener(){}}});
 assert.equal(typeof browser.__freshAccessBinding,"function");
 assert.equal(browser.__freshAccessBinding(workloads[0],cells),browser.__freshAccessBinding(workloads[0],[cells[0]]));
 assert.equal(browser.__freshAccessBinding(workloads[0],[cells[0],cells[0]]),null);
 assert.equal(browser.__freshAccessBinding(workloads[0],cells.slice(1)),null);
 const root=node("main");await views.get("ports")(root);return {root,calls,nav,state};
}
(async()=>{
 const r=await render();
 assert.equal(r.calls.length,4);assert.ok(r.calls.every(x=>x[1].responseLimit===1048576&&!x[1].method&&!x[1].body));
 assert.match(text(r.root),/Только внутри гостя; внешняя публикация не предусмотрена/);
 assert.match(text(r.root),/Активное правило в реестре/);assert.match(text(r.root),/Нет заявленных портов/);
 assert.doesNotMatch(text(r.root),/10\.77\.0\./);
 const buttons=()=>walk(r.root).filter(n=>n.attrs["data-open-access-workload"]);
 assert.equal(buttons().length,3);buttons()[0].attrs.onClick();assert.equal(r.nav[0][0],"private");
 assert.equal(typeof r.nav[0][1],"string");
 const filter=walk(r.root).find(n=>n.attrs.id==="access-map-filter");filter.value="5230";filter.listeners.input();
 assert.equal(buttons().length,1);assert.equal(r.calls.length,4);
 r.state.current=false;buttons()[0].attrs.onClick();assert.equal(r.nav.length,1);
 for(const override of [
   {"/v1/ports":[]},{"/v1/ports":[{...rules[0],target_ip:cells[0].ip_address}]},
   {"/v1/ports":[rules[0],{...rules[0],container_name:"private",cell_name:cells[0].name,target_ip:cells[0].ip_address}]},
   {"/v1/containers":[...workloads,workloads[0]]},{"/v1/cells":new Error("raw private error")},
   {"/v1/projects":{...projects,groups:[]}},
 ]){const bad=await render(override);assert.match(text(bad.root),/Неизвестно/);assert.doesNotMatch(text(bad.root),/raw private error|Активное правило/);assert.equal(walk(bad.root).filter(n=>n.attrs["data-open-access-workload"]).length,0)}
 assert.equal((await render({},false)).root.children.length,0);
 const old=await render({"/v1/containers":workloads.map(x=>({...x,created_at:undefined}))});
 assert.equal(walk(old.root).filter(n=>n.attrs["data-open-access-workload"]).length,0);
 console.log("Access map UI contract/render passed");
})().catch(error=>{console.error(error);process.exitCode=1;});
