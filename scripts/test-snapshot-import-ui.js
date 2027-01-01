// SPDX-License-Identifier: AGPL-3.0-only
// Actual classic scripts in a mock DOM; no API, filesystem or guest writes.
async function snapshotImportTests(workloads, app) {
  function assert(value, label) { if (!value) throw new Error(label); }
  function rejects(callback,label) { let failed=false;try{callback();}catch(_){failed=true;}assert(failed,label); }
  const timestamp="2026-01-01T00:00:00Z";
  const hash="a".repeat(64), manifest="b".repeat(64);
  const receipt={schema_version:1,cell_name:"alpha",snapshot_id:"saved",cell_created_at:timestamp,created_at:timestamp,
    disk_bytes:8589934592,sha256:hash,cell_config_sha256:"c".repeat(64),workloads:[]};
  // Exercise the real private parser body, without exposing it through the
  // production global API. The exact source is supplied by the runner.
  const parserStart=app.indexOf("  function parseSnapshotImport(raw)");
  const parserEnd=app.indexOf("  async function api(",parserStart);
  assert(parserStart>=0 && parserEnd>parserStart,"private parser found");
  const parse=new Function("snapshotImportResponseError",app.slice(parserStart,parserEnd)+"\nreturn parseSnapshotImport;")(()=>new Error("invalid receipt"));
  const raw=JSON.stringify(receipt);
  assert(parse(raw).sha256===hash,"exact JSON accepted");
  for (const bad of [raw.replace('"schema_version":1','"schema_version":1.0'),raw.replace('"schema_version":1','"schema_version":1,"schema_version":1'),
    raw.replace('"sha256":','"\\u0073ha256":"x","sha256":'),raw.replace('"disk_bytes":8589934592','"disk_bytes":1e9'),
    raw.replace('"workloads":[]','"workloads":[{"name":"x","name":"x","created_at":"'+timestamp+'"}]'),
    raw.replace('"workloads":[]','"workloads":[{"name":{"hidden":1}}]'),"\ufeff"+raw,raw+"{}"]) rejects(()=>parse(bad),"malformed wire refused");

  class Element {
    constructor(tag,attr,children){this.tag=tag;this.attrs={...attr};this.children=children;this.handlers={};this.dataset={};
      this.disabled=Boolean(attr.disabled);this.value=attr.value??(tag==="select"?children[0]?.value??"":"");
      this.isConnected=true;this.id=attr.id;this.textContent="";this.className=attr.className||"";}
    append(...items){this.children.push(...items);}
    replaceChildren(...items){this.children.forEach(item=>{if(item instanceof Element)item.isConnected=false;});this.children=items;}
    addEventListener(event,callback){this.handlers[event]=callback;}
    setAttribute(name,value){this.attrs[name]=value;}
    removeAttribute(name){delete this.attrs[name];}
    async trigger(event){await this.handlers[event]?.({preventDefault(){}});}
    get elements(){return nodes(this).filter(x=>["input","button","select"].includes(x.tag));}
  }
  const nodes=el=>[el,...el.children.flatMap(x=>x instanceof Element?nodes(x):[])];
  const byId=(host,id)=>nodes(host).find(x=>x.id===id);
  const make=async options=>{
    const views=new Map(),calls=[],notices=[],confirmations=[],reads=[];
    let cellReads=0;
    let generation=0,refresh=0;
    const cfg={name:"alpha",state:options.state??"stopped",created_at:timestamp,guest_variant:options.variant,
      pid:null,process_identity:null,pending_deployments:[],disk_gib:8};
    const IC={
      el:(tag,attr={},...children)=>new Element(tag,attr,children),view:(id,_title,_desc,render)=>views.set(id,render),
      currentRole:()=>options.role??"admin",captureScope:()=>{const current=generation;return ()=>generation===current;},
      confirm:async text=>{confirmations.push(text);if(options.onConfirm)options.onConfirm(()=>generation++);return options.confirm!==false;},
      notify:(message,kind)=>notices.push({message,kind}),refresh:async()=>{refresh++;},
      api:async(path)=>{reads.push(path);if(path==="/v1/cells"){
          cellReads++;
          if (options.invalidateAt===cellReads) generation++;
          if (options.cellsAt) return options.cellsAt(cellReads,cfg);
          return [cfg];
        }if(path==="/v1/containers")return [];
        if(path==="/v1/ports")return [];if(path==="/v1/maintenance")return {enabled:false,persistence_healthy:true};
        if(path==="/v1/cells/alpha/snapshots")return options.snapshots??[];throw new Error("unexpected request");},
      importSnapshot:async(...args)=>{calls.push(args);if(options.error)throw options.error;return options.result??receipt;},
    };
    const window={IC},document={addEventListener(){},querySelector(){return null;}};
    new Function("window","IC","document","TextEncoder",workloads)(window,IC,document,globalThis.TextEncoder);
    async function render() {
      const host=new Element("div",{},[]);
      await views.get("snapshots")(host,options.target??null);
      const form=byId(host,"snapshot-import-form");
      if(form){byId(host,"snapshot-import-id").value="saved";byId(host,"snapshot-import-disk").value=hash;byId(host,"snapshot-import-manifest").value=manifest;}
      return {host,form};
    }
    const initial=await render();
    return {...initial,calls,notices,confirmations,reads,refresh:()=>refresh,render};
  };
  const target={name:"alpha",createdAt:timestamp};
  let exact=await make({target});
  assert(exact.form && exact.calls.length===0 &&
    exact.reads.filter(p=>p==="/v1/cells").length===2 &&
    exact.reads.filter(p=>p.endsWith("/snapshots")).join(",")==="/v1/cells/alpha/snapshots","exact targeted read only");
  for (const options of [
    {target:{...target,createdAt:"2026-01-02T00:00:00Z"}},
    {target:{...target,name:"missing"}},
    {target,cellsAt:(_n,c)=>[c,{...c}]},
    {target,cellsAt:(_n,c)=>[{...c,name:"other"}]},
    {target,role:"viewer"}, {target,invalidateAt:1}
  ]) {
    exact=await make(options);
    assert(!exact.form && exact.calls.length===0 && !exact.reads.some(p=>p.endsWith("/snapshots")),"target stale/missing/duplicate/role/scope never falls back");
  }
  exact=await make({target,cellsAt:(n,c)=>n===1?[c]:[{...c,created_at:"2026-01-02T00:00:00Z"}]});
  assert(!exact.form && exact.calls.length===0 && exact.reads.filter(p=>p.endsWith("/snapshots")).length===1,"replacement between reads refuses actions");
  exact=await make({target,cellsAt:(n,c)=>n<=2?[c]:[{...c,created_at:"2026-01-02T00:00:00Z"}]});
  await exact.form.trigger("submit");
  assert(exact.calls.length===0 && exact.reads.filter(p=>p==="/v1/cells").length===3,"replacement after confirmation refuses targeted import");

  let f=await make({role:"viewer"});
  assert(!f.form && f.calls.length===0,"viewer no action");
  f=await make({state:"running"});assert(f.form.elements.every(x=>x.disabled),"running blocked");
  f=await make({variant:"workload_root_remap_v1"});assert(f.form.elements.every(x=>x.disabled),"remap blocked");
  f=await make({confirm:false});await f.form.trigger("submit");
  assert(f.calls.length===0 && f.confirmations.length===1,"cancel no POST");
  f=await make({});byId(f.host,"snapshot-import-manifest").value="wrong";await f.form.trigger("submit");
  assert(f.calls.length===0 && byId(f.host,"snapshot-import-status").dataset.state==="invalid","invalid digest denied");
  f=await make({onConfirm:invalidate=>invalidate()});await f.form.trigger("submit");assert(f.calls.length===0,"stale confirm denied");
  f=await make({snapshots:[receipt]});await f.form.trigger("submit");assert(f.calls.length===0,"duplicate denied");
  f=await make({});await f.form.trigger("submit");
  assert(JSON.stringify(f.calls)===JSON.stringify([["alpha","saved",hash,manifest]]) && f.refresh()===1,"exact single POST");
  assert(f.notices.some(x=>x.kind==="success"&&x.message.includes("Восстановление не выполнялось")),"separate restore success wording");
  for (const options of [{error:Object.assign(new Error("raw sensitive data"),{status:409})},{result:{...receipt,sha256:"f".repeat(64)}},
    {result:{...receipt,cell_created_at:"2026-01-02T00:00:00Z"}},{result:{...receipt,extra:"raw sensitive data"}}]) {
    f=await make(options);await f.form.trigger("submit");await f.form.trigger("submit");
    assert(f.calls.length===1 && f.refresh()===0 && byId(f.host,"snapshot-import-status").dataset.state==="uncertain","unknown outcome no retry");
    assert(!JSON.stringify(f.notices).includes("raw sensitive data"),"no raw errors");
    const rerendered=await f.render();
    await rerendered.form.trigger("submit");
    assert(f.calls.length===1 && byId(rerendered.host,"snapshot-import-status").dataset.state==="uncertain","same-session refresh cannot repost uncertain identity");
  }
  return "snapshot import UI and private wire regression PASS";
}
if (typeof module!=="undefined" && require.main===module) {
  const fs=require("node:fs"),path=require("node:path");
  const root=path.join(__dirname,"..");
  snapshotImportTests(fs.readFileSync(path.join(root,"crates/ironcelld/web/workloads.js"),"utf8"),
    fs.readFileSync(path.join(root,"crates/ironcelld/web/app.js"),"utf8")).then(console.log).catch(error=>{console.error(error);process.exitCode=1;});
}
