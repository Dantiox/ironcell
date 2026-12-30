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
        api: async (path, opts = {}) => {
            calls.push({path, opts});
            if (path === "/v1/maintenance") return {enabled:false,persistence_healthy:true};
            if (path === "/v1/cells") return cells;
            if (path === "/v1/containers" && opts.method !== "POST") return records;
            if (path === "/v1/containers" && opts.method === "POST") return {name:opts.body.name,state:"running",volumes:opts.body.volumes};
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
    return {window,render,calls,confirmations,notices,modalText};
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
    f.confirmations.push(false);
    await form.trigger("submit");
    assert.ok(!f.calls.some(c=>c.opts.method==="POST"));
    await form.trigger("submit");
    const post=f.calls.find(c=>c.opts.method==="POST");
    assert.deepEqual(post.opts.body.volumes,["data:/data","work:/var/lib/postgresql/data"]);
    assert.equal(post.opts.body.placement,"isolated");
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
    const entry={name:"db",image:"alpine",placement:"isolated",volumes:["data:/var/lib/postgresql/data"]};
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
