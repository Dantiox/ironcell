// SPDX-License-Identifier: AGPL-3.0-only
// Deterministic contract/render fixture; not a genuine browser or guest.
"use strict";
const fs=require("node:fs"), vm=require("node:vm"), assert=require("node:assert/strict");
const code=fs.readFileSync("crates/ironcelld/web/projects.js","utf8");
const workload=(name, overrides={})=>({name,image:"alpine",cell_name:"pool",state:"running",vcpus:1,
    memory_mib:128,volume_claim_count:0,publication:"none",port_count:0,has_error:false,...overrides});
const cell=n=>({name:"pool",kind:"shared",state:"running",other_registered_workloads:n});
const fixture={version:1,groups:[
    {stack:"home",workloads:[workload("web"),workload("db",{vcpus:null,publication:"guest_only",port_count:1,volume_claim_count:1,has_error:true})],
        cells:[cell(1)],logical_vcpus:null,logical_memory_mib:256},
    {stack:null,workloads:[workload("standalone",{state:"unknown"})],cells:[cell(2)],logical_vcpus:1,logical_memory_mib:128}
],pending:[{name:"pending",cell_name:"pending-cell"}],retained_volume_owners:[{name:"retained",cell_name:"retained-cell"}]};
function node(tag,attrs={},...children) {
    return {tag,attrs,children,isConnected:true,value:"",listeners:{},
        append(...items){this.children.push(...items);},
        replaceChildren(...items){this.children=items;},
        addEventListener(event,fn){this.listeners[event]=fn;}};
}
function walk(n) {
    return n && typeof n==="object" ? [n,...n.children.flatMap(walk)] : [];
}
function text(n) {
    return n && typeof n==="object" ? n.children.map(text).join(" ") : String(n);
}
async function render(data,current=true) {
    let handler; const calls=[],navigation=[];
    const context={IC:{api:async(path,options)=>{calls.push([path,options]);return data;},
        el:node,view:(id,title,desc,fn)=>{assert.equal(id,"projects");handler=fn;},
        captureScope:()=>()=>current,openWorkload:name=>navigation.push(name)}};
    vm.runInNewContext(code,context);
    const root=node("main");
    await handler(root);
    assert.equal(calls.length,1);
    assert.equal(calls[0][0],"/v1/projects");
    assert.equal(calls[0][1].method,undefined);
    assert.equal(calls[0][1].body,undefined);
    root.navigation=navigation;return root;
}
(async()=>{
    const root=await render(fixture);
    const all=text(root);
    assert.match(all,/Стек: home/);
    assert.match(all,/Без стека/);
    assert.match(all,/неизвестно \(старая запись\)/);
    assert.match(all,/Только внутри гостя/);
    assert.match(all,/Требуется|требуется внимание/);
    assert.match(all,/pending/);
    assert.match(all,/retained/);
    const elements=walk(root);
    const actions=elements.filter(n=>n.tag==="button");
    assert.equal(actions.length,3);
    assert.ok(actions.every(n=>n.attrs["data-open-workload"]));
    actions.find(n=>n.attrs["data-open-workload"]==="db").attrs.onClick();
    assert.deepEqual(root.navigation,["db"]);
    const filter=elements.find(n=>n.attrs.id==="project-filter");
    filter.value="standalone";filter.listeners.input();
    assert.doesNotMatch(text(root),/Стек: home/);
    assert.match(text(root),/standalone/);
    assert.match(text(root),/pending/);
    const invalid=structuredClone(fixture);invalid.groups[0].cells[0].other_registered_workloads=9;
    await assert.rejects(render(invalid),/несогласованные/);
    const leaked=structuredClone(fixture);leaked.groups[0].workloads[0].raw_error="private";
    await assert.rejects(render(leaked),/несогласованные/);
    const stale=await render(fixture,false);
    assert.equal(stale.children.length,0);
    console.log("Projects UI contract/render passed");
})().catch(error=>{console.error(error);process.exitCode=1;});
