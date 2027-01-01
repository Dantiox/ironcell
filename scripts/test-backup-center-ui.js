/* SPDX-License-Identifier: AGPL-3.0-only */
// Deterministic production parser/view fixture. No daemon, disk or browser.
"use strict";
const fs=require("node:fs"), vm=require("node:vm"), assert=require("node:assert/strict");
const code=fs.readFileSync("crates/ironcelld/web/backups.js","utf8");
const app=fs.readFileSync("crates/ironcelld/web/app.js","utf8");
const stamp="2027-01-01T12:00:00.000000001Z", newer="2027-01-01T12:00:00.000000002Z";
const fixture={schema_version:2,snapshot_count:3,logical_bytes:60,recovery_copies:"excluded_unknown",staged_imports:"excluded_unknown",
    cells:[{cell_name:"alpha",registered:true,cell_created_at:stamp,snapshot_count:2,logical_bytes:30,newest_at:newer,
        snapshots:[{snapshot_id:"new-1",created_at:newer,disk_bytes:10,incarnation:"current"},
            {snapshot_id:"old-1",created_at:stamp,disk_bytes:20,incarnation:"previous"}]},
        {cell_name:"empty",registered:true,cell_created_at:newer,snapshot_count:0,logical_bytes:0,newest_at:null,snapshots:[]},
        {cell_name:"orphan",registered:false,cell_created_at:null,snapshot_count:1,logical_bytes:30,newest_at:stamp,
            snapshots:[{snapshot_id:"retained",created_at:stamp,disk_bytes:30,incarnation:"unknown"}]}]};
const wire=vm.runInNewContext(app.slice(app.indexOf("  const BACKUP_INVENTORY_POLICY"),app.indexOf("  async function api(path,"))+
    "\nparseBackupInventory", {ApiError:Error});
assert.equal(wire(JSON.stringify(fixture)).snapshot_count,3);
const raw=JSON.stringify(fixture);
for (const modified of [
    raw.replace('"schema_version":2','"schema_version":2.0'),
    raw.replace('"schema_version":2','"schema_version":2e0'),
    raw.replace('"disk_bytes":10','"disk_bytes":9007199254740993'),
    raw.replace('"schema_version":2','"schema_version":2,"schema_\\u0076ersion":2'),
    raw.replace('"cell_name":"alpha"','"cell_name":"alpha","cell_\\u006eame":"alpha"'),
    raw.replace('"created_at":"'+newer+'"','"created_at":"'+newer+'","created_at":"'+newer+'"'),
    raw.replace('"disk_bytes":10','"disk_bytes":-0'),
    "\ufeff"+raw, raw+" null", raw.replace('"disk_bytes":10','"disk_bytes":[[[[[[0]]]]]]')
]) assert.throws(()=>wire(modified));
function node(tag,attrs={},...children) {
    return {tag,attrs,children,isConnected:true,value:"",listeners:{},
        append(...items){this.children.push(...items);},replaceChildren(...items){this.children=items;},
        addEventListener(event,fn){this.listeners[event]=fn;}};
}
function walk(n) { return n && typeof n==="object" ? [n,...n.children.flatMap(walk)] : []; }
function text(n) { return n && typeof n==="object" ? n.children.map(text).join(" ") : String(n); }
async function render(data,role="admin",live=true) {
    const navigation=[]; let currentRole=role, current=live;
    let handler;const calls=[];const root=node("main");
    const context={IC:{readBackupInventory:async()=>{calls.push("read");return data;},currentRole:()=>currentRole,openSnapshotCell:(name,createdAt)=>navigation.push([name,createdAt]),
        el:node,view:(id,title,desc,fn)=>{assert.equal(id,"backup-center");handler=fn;},
        captureScope:()=>()=>current}};
    vm.runInNewContext(code,context);await handler(root);
    assert.deepEqual(calls,role==="admin"?["read"]:[]);root.navigation=navigation;root.expire=()=>{current=false;};root.role=role=>{currentRole=role;};return root;
}
(async()=>{
    const root=await render(fixture);
    const all=text(root);
    for(const pattern of [/alpha/,/empty/,/orphan/,/Предыдущая/,/отсутствует в реестре/,/Время создания микроВМ совпадает/,
        /не учтены/,/Логические байты/,/контрольные суммы/i,/нет именованных локальных снимков/i,/не подтверждает возможность восстановления/])
        assert.match(all,pattern);
    const links=walk(root).filter(n=>n.attrs["data-action"]==="open-snapshot-cell");
    assert.equal(links.length,2);
    assert.deepEqual(root.navigation,[]);
    links[0].attrs.onClick({currentTarget:links[0]});
    links[0].attrs.onClick({currentTarget:links[0]});
    assert.deepEqual(root.navigation,[["alpha",stamp]]);
    root.role("viewer");links[1].attrs.onClick({currentTarget:links[1]});
    root.role("admin");root.expire();links[1].attrs.onClick({currentTarget:links[1]});
    assert.equal(root.navigation.length,1);
    root.role("admin");
    const fresh=await render(fixture);
    const filter=walk(fresh).find(n=>n.attrs.id==="backup-center-filter");
    filter.value="retained";filter.listeners.input();
    assert.match(text(fresh),/orphan/);assert.doesNotMatch(text(fresh),/alpha/);
    assert.match(text(fresh),/Суммарный логический размер/);
    filter.value="none-not-found";filter.listeners.input();assert.match(text(fresh),/Подходящих/);
    for(const role of ["viewer","operator",null]) {
        const denied=await render(fixture,role);assert.match(text(denied),/Только для администратора/);assert.doesNotMatch(text(denied),/alpha/);
    }
    const stale=await render(fixture,"admin",false);assert.equal(stale.children.length,0);
    const empty=await render({...fixture,snapshot_count:0,logical_bytes:0,cells:[]});assert.match(text(empty),/нет микроВМ/);
    for(const edit of [
        v=>v.schema_version=1,v=>delete v.cells[0].cell_created_at,v=>v.cells[0].cell_created_at=null,v=>v.cells[2].cell_created_at=stamp,
        v=>v.snapshot_count++,v=>v.logical_bytes++,v=>v.cells[0].logical_bytes++,
        v=>v.cells[0].newest_at=stamp, v=>v.cells[0].snapshots.reverse(),v=>v.cells.reverse(),
        v=>v.cells[0].snapshots[0].incarnation="bad",v=>v.cells[0].snapshots[0].disk_bytes=0,
        v=>v.cells[0].snapshots[0].created_at="2027-02-31T12:00:00Z",v=>v.cells[2].snapshots[0].incarnation="current",
        v=>v.cells[0].snapshots[0].raw_path="private",v=>v.cells[0].snapshots[0].disk_bytes=Number.MAX_SAFE_INTEGER+1,
        v=>v.staged_imports="none",v=>v.recovery_copies="zero",v=>v.cells[0].registered=1,
        v=>v.cells[0].snapshots[0].snapshot_id="new-1\n",
        v=>v.cells=Array(257).fill(v.cells[0]),v=>v.cells[0].snapshots=Array(1025).fill(v.cells[0].snapshots[0]),
    ]) {
        const bad=structuredClone(fixture);edit(bad);await assert.rejects(render(bad),/несогласованные/);
    }
    console.log("Backup Center UI contract/render and closed wire parser passed");
})().catch(error=>{console.error(error);process.exitCode=1;});
