/* SPDX-License-Identifier: AGPL-3.0-only */
"use strict";
const fs=require("node:fs"),vm=require("node:vm"),assert=require("node:assert/strict");
const source=fs.readFileSync("crates/ironcelld/web/workloads.js","utf8");
const app=fs.readFileSync("crates/ironcelld/web/app.js","utf8");
const time="2026-01-01T00:00:00Z",later="2026-01-02T00:00:00Z";
const target={cellName:"alpha",cellCreatedAt:time};
const makeCell=(name,count)=>({name,kind:"isolated",state:"running",created_at:time,container_count:count,
    pending_deployments:[],vcpus:1,memory_mib:512,reserved_memory_mib:128,disk_gib:8,ip_address:"10.77.0.100"});
const cell=makeCell("alpha",2),other=makeCell("alpha-other",1);
const make=(name,cell_name)=>({name,cell_name,created_at:later,image:"alpine",state:"running",ports:[],vcpus:1,memory_mib:128,stack:null});
const workloads=[make("one","alpha"),make("two","alpha"),make("other","alpha-other")];
class Element {
    constructor(tag,attr,children){this.tag=tag;this.attrs={...attr};this.children=children;this.handlers={};this.dataset={};
        this.disabled=Boolean(attr.disabled);this.value=attr.value??"";this.isConnected=true;this.id=attr.id;this.textContent="";}
    append(...items){this.children.push(...items)}
    replaceChildren(...items){this.children=items}
    addEventListener(event,callback){this.handlers[event]=callback}
    setAttribute(name,value){this.attrs[name]=value}
    removeAttribute(name){delete this.attrs[name]}
    focus(){}
}
const nodes=x=>x instanceof Element?[x,...x.children.flatMap(nodes)]:[];
function setup(cells=[cell,other],items=workloads,role="viewer",current=true){
    const views=new Map(),calls=[],nav=[],state={role,current,refresh:0,clear:0};
    const IC={el:(t,a={},...c)=>new Element(t,a,c),view:(id,_t,_d,f)=>views.set(id,f),captureScope:()=>()=>state.current,
        currentRole:()=>state.role,openCellWorkloads:(...a)=>nav.push(a),refresh:()=>state.refresh++,showAllCellWorkloads:()=>state.clear++,
        api:async(path,options)=>{calls.push([path,options]);if(path==="/v1/cells")return cells;if(path==="/v1/containers")return items;
            if(path==="/v1/maintenance")return {enabled:false,persistence_healthy:true};if(path==="/v1/cell-metrics")return [];throw Error("unexpected request")}};
    const browser={IC};
    const instrumented=source.replace(/\}\)\(\);\s*$/,"window.__cellDrilldown=cellDrilldown;window.__cellButton=cellDrilldownButton;})();");
    vm.runInNewContext(instrumented,{window:browser,IC,TextEncoder,TextDecoder,AbortController,document:{addEventListener(){}}});
    return {views,calls,nav,state,browser};
}
async function render(cells,items,t=target,current=true){
    const f=setup(cells,items,"viewer",current);const root=new Element("main",{},[]);
    await f.views.get("containers")(root,t);return {...f,root};
}
const find=(r,id)=>nodes(r.root).find(n=>n.id===id);
(async()=>{
    const r=await render([cell,other],workloads);
    assert.equal(find(r,"cell-drilldown-status").attrs["data-state"],"exact");
    assert.deepEqual(nodes(r.root).filter(n=>n.attrs["data-container-name"]).map(n=>n.attrs["data-container-name"]),["one","two"]);
    assert.equal(find(r,"container-deploy-form"),undefined);
    assert.deepEqual(r.calls.map(x=>x[0]).sort(),["/v1/cells","/v1/containers","/v1/maintenance"]);
    assert.ok(r.calls.filter(x=>x[0]!=="/v1/maintenance").every(x=>x[1].responseLimit===1048576));
    find(r,"cell-drilldown-clear").attrs.onClick();assert.equal(r.state.clear,1);assert.equal(r.state.refresh,0);
    const zero=await render([makeCell("alpha",0),other],[workloads[2]]);
    assert.equal(find(zero,"cell-drilldown-status").attrs["data-state"],"exact");
    assert.equal(nodes(zero.root).filter(n=>n.attrs["data-container-name"]).length,0);
    for(const [cells,items,t] of [
        [[{...cell,created_at:later},other],workloads,target],[[other],workloads,target],
        [[cell,cell,other],workloads,target],[[{...cell,container_count:3},other],workloads,target],[[{...cell,state:"invalid"},other],workloads,target],
        [[cell,other],[...workloads,workloads[0]],target],[[cell,other],[...workloads,make("orphan","missing")],target],
        [[cell,other],[{...workloads[0],created_at:"malformed"},...workloads.slice(1)],target],
        [[{...cell,pending_deployments:["one"]},other],workloads,target],
        [[cell,other],workloads,{cellName:"alpha",cellCreatedAt:"unknown"}],
    ]){
        const bad=await render(cells,items,t);
        assert.equal(find(bad,"cell-drilldown-status").attrs["data-state"],"unknown");
        assert.equal(nodes(bad.root).filter(n=>n.attrs["data-container-name"]).length,0);
    }
    const stale=await render([cell,other],workloads,target,false);assert.equal(stale.root.children.length,0);
    const f=setup(),button=f.browser.__cellButton([cell,other],cell,()=>f.state.current,"viewer");
    assert.ok(button);button.attrs.onClick();assert.deepEqual(f.nav,[["alpha",time]]);
    f.state.current=false;button.attrs.onClick();assert.equal(f.nav.length,1);
    assert.equal(f.browser.__cellButton([cell,cell],cell,()=>true,"viewer"),null);
    assert.equal(f.browser.__cellButton([cell],cell,()=>true,null),null);
    const denied=setup([cell,other],workloads,null),deniedRoot=new Element("main",{},[]);
    await denied.views.get("containers")(deniedRoot,target);
    assert.deepEqual(denied.calls,[]);
    assert.equal(find({root:deniedRoot},"cell-drilldown-status").attrs["data-state"],"unknown");
    // Run the real shell navigation/refresh code, with only DOM and transport mocked.
    // The destination is the same renderer above, not a stubbed target echo.
    const shellFixture=setup();const roots=[];
    const field=()=>({textContent:"",focus(){}});
    const shellDom={title:field(),breadcrumb:field(),description:field(),lastRefresh:field(),
        content:{appendChild(node){roots.push(node)}}};
    const shellViews=new Map(["cells","containers","dashboard","snapshots"].map(id=>[id,{title:id,description:id,
        renderFn:id==="containers"?async(host,selected)=>{
            const f=setup(shellFixture.state.cells??[cell,other],workloads);
            await f.views.get("containers")(host,selected);
        }:async()=>{}}]));
    const handlers=vm.runInNewContext(`
        let signedIn=true,initialized=true,activeView="cells",snapshotTarget=null,cellTarget=null,viewVersion=0,sessionVersion=1;
        const views=shellViews,dom=shellDom;
        const closeConfirm=()=>{},resetScope=()=>{},clearView=()=>{},renderNav=()=>{};
        `+app.slice(app.indexOf("  async function renderView("),app.indexOf("  function loginError("))+
        "\n({renderView,openCellWorkloads,showAllCellWorkloads,refresh})",{
        shellDom,shellViews,window:{IC:{currentRole:()=>shellFixture.state.role}},
        el:(tag,attrs,...children)=>{const n=new Element(tag,attrs,children);n.querySelector=()=>null;n.hasChildNodes=()=>true;return n;},
        Intl,Date,ApiError:Error});
    await handlers.openCellWorkloads("alpha",time);
    assert.equal(find({root:roots.at(-1)},"cell-drilldown-status").attrs["data-state"],"exact");
    for(const changed of [[{...cell,created_at:later},other],[other]]){
        shellFixture.state.cells=changed;
        await handlers.refresh();
        const refreshed={root:roots.at(-1)};
        assert.equal(find(refreshed,"cell-drilldown-status").attrs["data-state"],"unknown");
        assert.equal(nodes(refreshed.root).filter(n=>n.attrs["data-container-name"]).length,0);
    }
    shellFixture.state.cells=[cell,other];
    await handlers.refresh();
    assert.equal(find({root:roots.at(-1)},"cell-drilldown-status").attrs["data-state"],"exact");
    await handlers.showAllCellWorkloads();
    assert.equal(find({root:roots.at(-1)},"cell-drilldown-status"),undefined);
    assert.ok(nodes(roots.at(-1)).some(n=>n.attrs["data-container-name"]==="other"));
    await handlers.renderView("cells");
    await handlers.openCellWorkloads("alpha",time);
    await handlers.renderView("dashboard");
    await handlers.renderView("containers");
    assert.equal(find({root:roots.at(-1)},"cell-drilldown-status"),undefined);
    console.log("Cell drilldown exact registry contract/render and persistent shell refresh passed");
})().catch(error=>{console.error(error);process.exitCode=1;});
