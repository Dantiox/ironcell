// SPDX-License-Identifier: AGPL-3.0-only
// Regression for actual classic-script validators and views using an
// in-memory DOM/API fixture. No network, host access or deployment.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const workloads = readFileSync(new URL("../crates/ironcelld/web/workloads.js", import.meta.url), "utf8");
const stacks = readFileSync(new URL("../crates/ironcelld/web/stacks.js", import.meta.url), "utf8");

class Element {
    constructor(tag, attrs, children) {
        this.tag = tag; this.attrs = { ...attrs }; this.children = children; this.handlers = {};
        this.disabled = Boolean(attrs.disabled); this.value = attrs.value ?? (tag === "select" ? children[0]?.value ?? "" : "");
        this.isConnected = true; this.id = attrs.id; this.textContent = ""; this.dataset = {}; this.checked = false;
    }
    get elements() { return nodes(this).filter(node => ["input", "select", "textarea", "button"].includes(node.tag)); }
    get valueAsNumber() { return Number(this.value); }
    append(...items) { this.children.push(...items); }
    replaceChildren(...items) { this.children = items; }
    addEventListener(event, callback) { this.handlers[event] = callback; }
    setAttribute(name, value) { this.attrs[name] = value; }
    removeAttribute(name) { delete this.attrs[name]; }
    focus() {}
    async trigger(event) { await this.handlers[event]?.({ preventDefault() {} }); }
}
const nodes = element => [element, ...element.children.flatMap(item => item instanceof Element ? nodes(item) : [])];
const visible = element => [element.textContent,
    ...element.children.map(item => item instanceof Element ? visible(item) : String(item ?? ""))].join(" ");
const cell = (name, owner) => ({
    name, kind: "isolated", state: "running", volume_owner: owner, ip_address: "10.1.1.2",
    vcpus: 2, reserved_memory_mib: 0, memory_mib: 1024, disk_gib: 8, container_count: 0,
});
function fixture() {
    const calls = [], views = new Map(), confirmations = [], notices = [], modalText = [];
    let generation = 0, observation = null;
    const cells = [cell("plain-cell", undefined), cell("iso-owner", "owner"), cell("broken-cell", "UNSAFE_OWNER")];
    const records = [
        { name: "owner", image: "alpine", cell_name: "iso-owner", state: "running", vcpus: 1, memory_mib: 128,
            ports: [], volumes: ["data:/var/lib/postgresql/data"] },
        { name: "other", image: "alpine", cell_name: "plain-cell", state: "stopped", vcpus: 1, memory_mib: 128,
            ports: [], volumes: ["UNSAFE_VOLUME:/etc"] },
    ];
    const IC = {
        el: (tag, attrs = {}, ...items) => new Element(tag, attrs, items),
        view: (id, _t, _d, render) => views.set(id, render),
        confirm: async text => { modalText.push(text); return confirmations.shift() ?? true; },
        notify: (message, kind) => notices.push({message,kind}),
        refresh: async () => {},
        captureScope: () => { const captured = generation; return () => captured === generation; },
        api: async (path, opts = {}) => {
            calls.push({path, opts});
            if (path === "/v1/maintenance") return {enabled:false,persistence_healthy:true};
            if (path === "/v1/cells") return cells;
            if (path === "/v1/containers" && opts.method !== "POST") return records;
            if (path === "/v1/containers" && opts.method === "POST") return {name:opts.body.name,state:"running",volumes:opts.body.volumes};
            if (path === "/v1/containers/owner/volumes") {
                if (typeof observation === "function") return observation();
                if (observation instanceof Error) throw observation;
                return observation;
            }
            if (path === "/v1/containers/plan") return {
                mode:"live_registered_preview",live_guest_checked:false,maintenance_enabled:false,
                persistence_healthy:true,plan_digest:"a".repeat(64),
                entries:opts.body.containers.map((item,index) => ({
                    entry:index+1,name:item.name,action:"create",reason:"new workload fits projected registered logical capacity; guest and host readiness not checked",
                    registered_cell:null,registered_state:null,pending_cell:null,proposed_cell:"iso-"+item.name,creates_cell:true,
                })),
            };
            if (path === "/v1/containers/apply") return {
                mode:"checked_registered_apply",complete:true,live_guest_checked:false,
                entries:opts.body.containers.map((item,index) => ({
                    entry:index+1,name:item.name,action:"created",reason:"registered_deployment_created",
                    registered_cell:"iso-"+item.name,registered_state:"running",pending_cell:null,failure_status:null,
                })),
            };
            throw new Error("unexpected mock request");
        },
    };
    const window = {IC}, document = {addEventListener(){},querySelector(){return null;}};
    new Function("window","IC","document","TextEncoder",workloads)(window,IC,document,TextEncoder);
    new Function("window","IC","document","TextEncoder",stacks)(window,IC,document,TextEncoder);
    async function render(id) {
        const host = new Element("div",{},[]);
        await views.get(id)(host);
        return host;
    }
    return {window,render,calls,confirmations,notices,modalText,
        setObservation: value => { observation = value; }, invalidateScope: () => { generation++; }};
}
const byId = (root,id) => nodes(root).find(item => item.id === id);
const byName = (root,name) => nodes(root).find(item => item.attrs.name === name);

test("shared validator matches canonical backend claims and rejects namespace/options/overlaps", () => {
    const f = fixture();
    const validate = f.window.ICVolumeClaims.validate;
    assert.deepEqual(validate(["data:/data","db:/var/lib/postgresql/data"],"isolated"),["data:/data","db:/var/lib/postgresql/data"]);
    for (const placement of [undefined,"auto","shared",{named:"iso-owner"}]) assert.throws(() => validate(["data:/data"],placement));
    for (const claim of ["bad", "/tmp:/data", "../source:/data", "x:relative", "x:/", "x:/data/", "x:/data//nested",
        "x:/data/../secret", "x:/data/./secret", "x:/data:ro", "x:/data,bind", "x:/proc", "x:/proc/something", "x:/sys",
        "x:/dev/shm", "x:/run", "x:/etc/foo", "x:/boot", "x:/usr/bin", "x:/var", "x:/var/lib", "x:/var/lib/containers",
        "x:/var/lib/ironcell", "x:/var/run", "x:/d ata", "x:/foo\n", "x\n:/data", "x:/кириллица",
        "x:/"+"a".repeat(256), "a".repeat(49)+":/data"]) assert.throws(() => validate([claim],"isolated"), claim);
    for (const claims of [["a:/data","a:/other"],["a:/data","b:/data"],["a:/data","b:/data/sub"],["a:/data/sub","b:/data"],
        Array.from({length:9},(_,i)=>"claim"+i+":/data"+i)]) assert.throws(() => validate(claims,"isolated"));
});

test("manual deployment requires isolated placement and retention confirmation; inventory hides malformed claims", async () => {
    const f = fixture(), host = await f.render("containers");
    assert.ok(visible(host).includes("data:/var/lib/postgresql/data"));
    assert.ok(!visible(host).includes("UNSAFE_VOLUME"));
    const form = byId(host,"container-deploy-form");
    const name=byName(form,"name"), image=byName(form,"image"), placement=byName(form,"placement"), named=byName(form,"named_cell"), volumes=byId(form,"container-volume-claims");
    name.value="other"; await name.trigger("input");
    assert.deepEqual(named.children.map(item=>item.value),["","plain-cell"]);
    name.value="owner"; await name.trigger("input");
    assert.deepEqual(named.children.map(item=>item.value),["","plain-cell","iso-owner"]);
    image.value="alpine"; volumes.value="data:/data"; placement.value="auto";
    await form.trigger("submit");
    assert.ok(!f.calls.some(c=>c.opts.method==="POST"));
    placement.value="isolated"; volumes.value="/etc:/data";
    await form.trigger("submit");
    assert.ok(!f.calls.some(c=>c.opts.method==="POST"));
    volumes.value="data:/data\nwork:/var/lib/postgresql/data";
    assert.equal(byId(form,"container-identity-ack").checked,false);
    await form.trigger("submit");
    assert.ok(!f.calls.some(c=>c.opts.method==="POST"));
    byId(form,"container-identity-ack").checked=true;
    f.confirmations.push(false);
    await form.trigger("submit");
    assert.ok(!f.calls.some(c=>c.opts.method==="POST"));
    await form.trigger("submit");
    const post=f.calls.find(c=>c.opts.method==="POST");
    assert.deepEqual(post.opts.body.volumes,["data:/data","work:/var/lib/postgresql/data"]);
    assert.equal(post.opts.body.placement,"isolated");
    assert.equal(post.opts.body.identity_policy,"image_user_acknowledged");
    assert.ok(f.notices.some(item=>item.kind==="success"));
    assert.match(f.modalText.at(-1), /Удаление микроВМ уничтожает/);
    assert.match(visible(byId(host,"container-volume-warning")), /схему v2/);
    assert.match(f.modalText.at(-1), /откатом ОС через API блокируется/);
    const cellHost = await f.render("cells");
    assert.ok(nodes(cellHost).some(item=>item.attrs["data-volume-owner"]==="owner"));
    assert.ok(!visible(cellHost).includes("UNSAFE_OWNER"));
});

test("checked stack accepts exact validated volume manifest, blocks invalid claims and applies only reviewed digest", async () => {
    const f = fixture(), host = await f.render("stacks");
    const input=byId(host,"stack-batch-manifest"), preview=byId(host,"stack-batch-preview"), apply=byId(host,"stack-batch-apply");
    const entry={name:"db",image:"alpine",placement:"isolated",user:"1000:1000",volumes:["data:/var/lib/postgresql/data"]};
    for (const invalid of [{...entry,placement:"auto"},{...entry,volumes:["/etc:/data"]},{...entry,volumes:["a:/data","b:/data/sub"]}]) {
        input.value=JSON.stringify({containers:[invalid]}); await input.trigger("input");
        assert.ok(preview.disabled);
        await preview.trigger("click");
    }
    assert.equal(f.calls.length,0);
    input.value=JSON.stringify({containers:[entry]}); await input.trigger("input");
    assert.ok(!preview.disabled && apply.disabled);
    await preview.trigger("click");
    assert.ok(!apply.disabled);
    f.confirmations.push(false); await apply.trigger("click");
    assert.equal(f.calls.length,1);
    await apply.trigger("click");
    assert.deepEqual(f.calls.map(c=>c.path),["/v1/containers/plan","/v1/containers/apply"]);
    assert.deepEqual(f.calls[1].opts.body,{plan_digest:"a".repeat(64),containers:[entry]});
    assert.match(f.modalText.at(-1),/Удаление микроВМ уничтожает/);
    assert.match(visible(byId(host,"stack-volume-warning")),/схему v2/);
    assert.match(f.modalText.at(-1),/откатом ОС через API блокируется/);
    assert.equal(byId(host,"stack-batch-status").attrs["data-state"],"result");
});

test("named-volume observation is explicit, bounded, redacted and strictly scoped", async () => {
    const f = fixture(), host = await f.render("containers");
    const requests = () => f.calls.filter(c=>c.path.endsWith("/volumes"));
    const controls = nodes(host).filter(node=>node.attrs["data-action"]==="observe-volumes");
    assert.equal(controls.length,1);
    const control=controls[0];
    const status=nodes(host).find(node=>node.attrs["data-volume-observation"]==="idle");
    const valid={name:"owner",declared_claims:["data"],status:"verified_metadata",reason:"metadata_matches"};
    assert.equal(requests().length,0);
    f.setObservation(valid);
    await control.trigger("click");
    assert.equal(status.attrs["data-volume-observation"],"verified");
    assert.match(visible(status),/текущему реестру узла на момент проверки/);
    assert.match(visible(status),/совпадение путей на экране не проверяется/);
    assert.match(visible(status),/Обновите раздел/);
    assert.deepEqual(requests()[0],{path:"/v1/containers/owner/volumes",opts:{method:"GET",responseLimit:4096}});
    for (const [reason,text] of [["workload_not_running",/не работает/],
        ["guest_capability_unavailable",/Версия гостевого агента/],
        ["node_busy",/занят/], ["future_PRIVATE_REASON",/Узел не подтвердил/]]) {
        f.setObservation({...valid,status:"unknown",reason:reason.toLowerCase()});
        await control.trigger("click");
        assert.equal(status.attrs["data-volume-observation"],"unknown");
        assert.match(visible(status),text);
        assert.ok(!visible(status).includes("private_reason"));
    }
    for (const invalid of [{...valid,mountpoint:"/PRIVATE_RAW"},
        {...valid,reason:"/PRIVATE_RAW"}, {...valid,status:"unknown",reason:"metadata_matches"}]) {
        f.setObservation(invalid); await control.trigger("click");
        assert.equal(status.attrs["data-volume-observation"],"invalid-response");
        assert.ok(!visible(status).includes("PRIVATE_RAW"));
    }
    for (const stale of [{...valid,name:"other"}, {...valid,declared_claims:["different"]},
        {...valid,declared_claims:[],status:"not_declared",reason:"no_registered_claims"}]) {
        f.setObservation(stale); await control.trigger("click");
        assert.equal(status.attrs["data-volume-observation"],"stale");
    }
    for (const [code,state] of [[403,"denied"],[401,"denied"],[404,"unsupported"],[405,"unsupported"],[503,"unavailable"]]) {
        f.setObservation(Object.assign(new Error("RAW_SECRET"),{status:code}));
        await control.trigger("click");
        assert.equal(status.attrs["data-volume-observation"],state);
        assert.ok(!visible(status).includes("RAW_SECRET"));
    }
    let resolve;
    f.setObservation(()=>new Promise(r=>{resolve=r;}));
    const pending=control.trigger("click");
    assert.equal(status.attrs["data-volume-observation"],"loading");
    const count=requests().length;
    await control.trigger("click");
    assert.equal(requests().length,count);
    // Token rotation, logout, view or refresh invalidate the shell guard
    // even if the previous DOM has not yet been detached.
    f.invalidateScope();
    resolve(valid); await pending;
    assert.equal(status.attrs["data-volume-observation"],"loading");
    assert.ok(!visible(status).includes("на момент проверки"));
    assert.equal(requests().length,count);
    assert.ok(f.calls.every(c=>c.opts.method!=="POST"));
});

test("observation also rejects a detached row despite current shell scope", async () => {
    const f=fixture(),host=await f.render("containers");
    const control=nodes(host).find(node=>node.attrs["data-action"]==="observe-volumes");
    const status=nodes(host).find(node=>node.attrs["data-volume-observation"]==="idle");
    let resolve;
    f.setObservation(()=>new Promise(r=>{resolve=r;}));
    const pending=control.trigger("click");
    control.isConnected=false;
    resolve({name:"owner",declared_claims:["data"],status:"verified_metadata",reason:"metadata_matches"});
    await pending;
    assert.equal(status.attrs["data-volume-observation"],"loading");
    assert.ok(!visible(status).includes("на момент проверки"));
});
