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
function fixture(options = {}) {
    const calls = [], views = new Map(), confirmations = [], notices = [], modalText = [], securitySignals = [];
    let generation = 0, observation = null, securitySample = null;
    const cells = options.cells || [cell("plain-cell", undefined), cell("iso-owner", "owner"), cell("broken-cell", "UNSAFE_OWNER")];
    const records = options.records || [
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
        refresh: async () => { options.refreshCount = (options.refreshCount || 0) + 1; },
        currentRole: () => options.role ?? null,
        captureScope: () => { const captured = generation; return () => captured === generation; },
        observeInitSecurity: (name,signal) => { securitySignals.push(signal); return IC.api('/v1/containers/'+name+'/security',{method:'GET',responseLimit:4096}); },
        api: async (path, opts = {}) => {
            calls.push({path, opts});
            if (path === "/v1/maintenance") return options.policy || {enabled:false,persistence_healthy:true};
            if (path === "/v1/cells") return cells;
            if (path === "/v1/ports") return [];
            if (path.endsWith("/snapshots") && path.startsWith("/v1/cells/")) return options.snapshots || [];
            if (path === "/v1/containers" && opts.method !== "POST") return records;
            if (path === "/v1/containers" && opts.method === "POST") return {name:opts.body.name,state:"running",volumes:opts.body.volumes,publication_scope:opts.body.publication_scope};
            if (path.endsWith("/start") && path.startsWith("/v1/containers/")) {
                if (options.startError) throw options.startError;
                return options.startResult;
            }
            if (path.startsWith("/v1/containers/") && path.endsWith("/security")) {
                if (typeof securitySample === "function") return securitySample(path);
                if (securitySample instanceof Error) throw securitySample;
                return securitySample;
            }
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
    async function render(id, requestedName = null) {
        const host = new Element("div",{},[]);
        await views.get(id)(host,requestedName);
        return host;
    }
    return {window,render,calls,confirmations,notices,modalText,securitySignals,
        setObservation: value => { observation = value; }, setSecuritySample: value => { securitySample = value; }, invalidateScope: () => { generation++; }};
}
const byId = (root,id) => nodes(root).find(item => item.id === id);
const byName = (root,name) => nodes(root).find(item => item.attrs.name === name);

test("exact workload navigation never broadens; local filter and clear do not fetch or mutate", async () => {
    const rows=[
        {name:"owner",image:"alpine",cell_name:"iso-owner",stack:"home",state:"stopped",vcpus:1,memory_mib:128,ports:[]},
        {name:"owner-other",image:"alpine",cell_name:"plain-cell",stack:"other",state:"stopped",vcpus:1,memory_mib:128,ports:[]}
    ];
    const f=fixture({records:rows,role:"viewer"});
    let root=await f.render("containers","owner");
    const result=()=>byId(root,"workload-filter-results");
    const names=()=>nodes(result()).filter(n=>n.attrs["data-container-name"]).map(n=>n.attrs["data-container-name"]);
    assert.deepEqual(names(),["owner"]);
    assert.equal(byId(root,"workload-filter-status").dataset.state,"exact");
    const calls=f.calls.length;
    const search=byId(root,"workload-filter");
    assert.equal(search.disabled,true);
    search.value="other";await search.trigger("input");assert.deepEqual(names(),["owner"]);
    await byId(root,"workload-filter-clear").trigger("click");assert.deepEqual(names(),["owner","owner-other"]);
    assert.equal(search.disabled,false);
    search.value="plain-cell";await search.trigger("input");assert.deepEqual(names(),["owner-other"]);
    search.value="home";await search.trigger("input");assert.deepEqual(names(),["owner"]);
    assert.equal(f.calls.length,calls);
    assert.ok(f.calls.every(c=>c.opts.method===undefined||c.opts.method==="GET"));
    root=await f.render("containers","owne");
    assert.equal(byId(root,"workload-filter-status").dataset.state,"missing");
    assert.deepEqual(names(),[]);
    root=await f.render("containers","owner\\n");
    assert.equal(byId(root,"workload-filter-status").dataset.state,"missing");
    assert.deepEqual(names(),[]);
    const duplicates=fixture({records:[rows[0],rows[0]],role:"viewer"});
    root=await duplicates.render("containers","owner");
    assert.equal(byId(root,"workload-filter-status").dataset.state,"missing");
    assert.deepEqual(names(),[]);
});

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

test("guest-only manual port requires explicit isolated TCP scope and confirmation; inspection shows no DNAT", async () => {
    const f=fixture({records:[{name:"private",image:"alpine",cell_name:"plain-cell",state:"running",vcpus:1,memory_mib:128,
        publication_scope:"guest_only",ports:[{host_port:18080,container_port:8080,protocol:"tcp"}],volumes:[]}]});
    const host=await f.render("containers");
    assert.ok(visible(host).includes("без DNAT узла"));
    const form=byId(host,"container-deploy-form");
    byName(form,"name").value="private-new";byName(form,"image").value="alpine";
    byName(form,"user").value="101:101";byName(form,"guest_only").checked=true;
    byName(form,"ports").value="18080:8080/tcp";
    byName(form,"placement").value="auto";
    await form.trigger("submit");
    assert.ok(!f.calls.some(c=>c.opts.method==="POST"));
    byName(form,"placement").value="isolated";
    f.confirmations.push(false);await form.trigger("submit");
    assert.ok(!f.calls.some(c=>c.opts.method==="POST"));
    await form.trigger("submit");
    const calls=f.calls.filter(c=>c.opts.method==="POST");
    assert.equal(calls.length,1);assert.equal(calls[0].opts.body.publication_scope,"guest_only");
    assert.deepEqual(calls[0].opts.body.ports,[{host_port:18080,container_port:8080,protocol:"tcp"}]);
    assert.match(f.modalText.at(-1),/не публикует его через DNAT/);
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

test("explicit typed start is role- and state-gated, confirms exact empty POST, never deploys or retries", async () => {
    const workload = {name:"typed-fixture",image:"ghcr.io/traefik/whoami@sha256:4f90b33ddca9c4d4f06527070d6e503b16d71016edea036842be2a84e60c91cb",
        runtime_profile:"whoami_readonly_v1",cell_name:"iso-typed-fixture",state:"stopped",vcpus:1,memory_mib:128,
        ports:[{host_port:8085,container_port:8080,protocol:"tcp"}]};
    const target = {...cell("iso-typed-fixture",null),pid:123,process_identity:{boot_id:"fixture",start_ticks:1},container_count:1};
    const options = {role:"operator",cells:[target],records:[workload],startResult:{...workload,state:"running"}};
    const getStart = host => nodes(host).find(node => node.dataset.action==="start");
    let f=fixture(options), host=await f.render("containers"), start=getStart(host);
    assert.ok(start && !start.disabled);
    assert.ok(visible(host).includes("старые записи могут быть отклонены"));
    f.confirmations.push(false);
    await start.trigger("click");
    assert.equal(f.calls.filter(c=>c.opts.method==="POST").length,0);
    assert.ok(f.modalText[0].includes("контейнер не пересоздаётся") && f.modalText[0].includes("соседние нагрузки не запускаются"));
    await start.trigger("click");
    assert.deepEqual(f.calls.filter(c=>c.opts.method==="POST"),[{path:"/v1/containers/typed-fixture/start",opts:{method:"POST",body:undefined,responseLimit:65536}}]);
    assert.ok(f.notices.some(n=>n.kind==="success" && n.message.includes("Узел подтвердил запуск")));
    for (const patch of [
        {role:"viewer"},{role:null},{policy:{enabled:true,persistence_healthy:true}},
        {policy:{enabled:false,persistence_healthy:false}},
        {cells:[{...target,state:"stopped"}]},{cells:[{...target,pid:null}]},{cells:[{...target,process_identity:null}]},
        {cells:[{...target,process_identity:{}}]},
        {cells:[{...target,ip_address:null}]},{cells:[{...target,pending_deployments:["pending"]}]},
        {cells:[{...target,container_count:2}]},{cells:[{...target,volume_owner:"typed-fixture"}]},
        {records:[{...workload,state:"unknown"}]},{records:[{...workload,runtime_profile:null}]},
        {records:[{...workload,image:"ghcr.io/traefik/whoami:v1.11"}]},
        {records:[{...workload,volumes:["data:/data"]}]},
    ]) {
        const denied=fixture({...options,...patch});const deniedHost=await denied.render("containers");
        const disabled=getStart(deniedHost);assert.ok(disabled.disabled);
        await disabled.trigger("click");assert.equal(denied.calls.filter(c=>c.opts.method==="POST").length,0);
    }
    for (const status of [403,409,502,504]) {
        const o={...options,startError:Object.assign(new Error("PRIVATE_RESPONSE_BODY"),{status})};
        f=fixture(o);host=await f.render("containers");await getStart(host).trigger("click");
        assert.equal(f.calls.filter(c=>c.opts.method==="POST").length,1);
        assert.ok(f.notices.some(n=>n.kind==="error"));assert.ok(!f.notices.some(n=>n.message.includes("PRIVATE_RESPONSE_BODY")));
        assert.ok(!f.notices.some(n=>n.kind==="success"));
    }
    f=fixture({...options,startResult:{...workload,state:"running",runtime_profile:null}});
    host=await f.render("containers");await getStart(host).trigger("click");
    assert.equal(f.calls.filter(c=>c.opts.method==="POST").length,1);
    assert.ok(!f.notices.some(n=>n.kind==="success"));
});

test("only exact closed readonly and remap descriptors are candidates for individual start", async () => {
    const descriptors=[
        ["nginx_readonly_v1","docker.io/nginx/nginx-unprivileged@sha256:eacb615ec4fa54e6b5d0781606f43b015fcee40016a309be63f22b41464d0ec8",8080],
        ["cyberchef_readonly_v1","ghcr.io/gchq/cyberchef@sha256:5b13e8c8bd766da40d9905987a6dc84059975535aa1f313bc82fe668ce3b9947",8080],
        ["http_echo_remap_v1","docker.io/hashicorp/http-echo@sha256:2c213d6c05a0f68adfe9c7fe1a78a314e5c4fee783e2ee8592d49f10d0c4513f",5678],
    ];
    for (const [profile,image,port] of descriptors) {
        const record={name:"typed-fixture",image,runtime_profile:profile,cell_name:"iso-typed-fixture",state:"stopped",vcpus:1,memory_mib:128,ports:[{host_port:8085,container_port:port,protocol:"tcp"}]};
        const target={...cell(record.cell_name,null),pid:123,process_identity:{boot_id:"fixture",start_ticks:1},container_count:1};
        if(profile==="http_echo_remap_v1"){
            target.guest_variant="workload_root_remap_v1";target.remap_owner=record.name;
            target.guest_bundle_pin={manifest_sha256:"a".repeat(64),kernel_sha256:"b".repeat(64),rootfs_sha256:"c".repeat(64)};
        }
        const testCase={role:"admin",records:[record],cells:[target]};
        const host=await fixture(testCase).render("containers");
        assert.ok(!nodes(host).find(n=>n.dataset.action==="start").disabled);
        if(profile==="http_echo_remap_v1") {
            const invalid=await fixture({...testCase,cells:[{...target,guest_bundle_pin:{}}]}).render("containers");
            assert.ok(nodes(invalid).find(n=>n.dataset.action==="start").disabled);
        }
    }
});

test("interrupted VM state has visible no-clear warning and all target mutation buttons inert", async () => {
    const fenced={...cell("fenced-cell",null),state:"recovery_required",pid:null,process_identity:null,
        pending_deployments:["held-pending"],container_count:1,created_at:"2026-01-01T00:00:00Z"};
    const sibling={...cell("healthy-cell",null),state:"running",pid:123};
    const workload={name:"held-workload",image:"alpine",cell_name:fenced.name,state:"unknown",
        vcpus:1,memory_mib:128,ports:[],volumes:[]};
    const snapshot={snapshot_id:"retained",cell_name:fenced.name,cell_created_at:fenced.created_at,
        sha256:"a".repeat(64),created_at:fenced.created_at,disk_bytes:4096,workloads:[]};
    const f=fixture({role:"admin",cells:[fenced,sibling],records:[workload],snapshots:[snapshot]});
    const cells=await f.render("cells");
    assert.match(visible(cells),/Требуется восстановление/);
    assert.match(visible(cells),/снять блокировку онлайн пока нет/);
    const target=nodes(cells).find(n=>n.attrs["data-cell-name"]===fenced.name);
    const other=nodes(cells).find(n=>n.attrs["data-cell-name"]===sibling.name);
    const pending=nodes(cells).find(n=>n.dataset.action==="delete-pending");
    for(const control of [...nodes(target).filter(n=>["start","stop","delete"].includes(n.dataset.action)),pending]){
        assert.ok(control.disabled);await control.trigger("click");
    }
    assert.ok(!nodes(other).find(n=>n.dataset.action==="stop").disabled);
    const containers=await f.render("containers");
    assert.match(visible(containers),/снять блокировку онлайн пока нет/);
    const targetWorkload=nodes(containers).find(n=>n.attrs["data-container-name"]===workload.name);
    for(const action of ["start","stop","delete"]){
        const control=nodes(targetWorkload).find(n=>n.dataset.action===action);
        assert.ok(control.disabled);await control.trigger("click");
    }
    assert.ok(!nodes(targetWorkload).find(n=>n.dataset.action==="logs").disabled);
    const snapshots=await f.render("snapshots");
    assert.match(visible(snapshots),/снять блокировку онлайн пока нет/);
    for(const action of ["restore-snapshot","delete-snapshot"]){
        const control=nodes(snapshots).find(n=>n.dataset.action===action);
        assert.ok(control.disabled);await control.trigger("click");
    }
    const form=byId(snapshots,"snapshot-create-form");
    assert.ok(nodes(form).find(n=>n.attrs.type==="submit").disabled);
    assert.equal(f.calls.filter(c=>c.opts.method==="POST"||c.opts.method==="DELETE").length,0);
});


const observedSecurity=(name="owner",overrides={})=>({name,status:"observed",reason:"init_process_observed",observation:{
    version:1,configured_numeric_identity:"matches",guest_uid_nonzero:true,guest_gid_nonzero:true,root_supplementary_group:false,
    all_capability_sets_zero:true,no_new_privileges:true,seccomp_filter:true,pids_limit_512:true,...overrides
}});
const securityAction=(host,name)=>nodes(nodes(host).find(e=>e.attrs["data-container-name"]===name))
    .find(e=>e.dataset.action==="observe-init-security");
const securityStatus=host=>byId(host,"init-security-status").attrs["data-security-observation"];
const securityFact=(host,key)=>nodes(byId(host,"init-security-facts")).find(e=>e.attrs["data-security-fact"]===key);
const securityCalls=f=>f.calls.filter(c=>c.path.endsWith("/security"));

test("selected init observations are explicit, bounded and available to Viewer; each true and false fact is independent",async()=>{
    const f=fixture({role:"viewer"}), host=await f.render("containers");
    assert.equal(securityCalls(f).length,0);
    const action=securityAction(host,"owner");
    assert.ok(action && !action.disabled);
    f.setSecuritySample(observedSecurity());
    await action.trigger("click");
    assert.deepEqual(securityCalls(f),[{path:"/v1/containers/owner/security",opts:{method:"GET",responseLimit:4096}}]);
    assert.equal(securityStatus(host),"observed");
    assert.match(visible(securityFact(host,"configured_numeric_identity")),/Совпадает с текущей числовой настройкой/);
    assert.match(visible(securityFact(host,"guest_uid_nonzero")),/Все четыре ненулевые/);
    assert.match(visible(securityFact(host,"root_supplementary_group")),/Не наблюдалась/);
    assert.match(visible(securityFact(host,"pids_limit_512")),/Равен 512/);
    assert.match(visible(byId(host,"init-security-panel")),/не к эффективному пределу предков/);
    assert.match(visible(byId(host,"init-security-status")),/не оценка безопасности/);
    assert.match(visible(byId(host,"init-security-panel")),/не подтверждает прежнюю запись или исходную заявку/);
    f.setSecuritySample(observedSecurity("owner",{configured_numeric_identity:"differs",guest_uid_nonzero:false,guest_gid_nonzero:false,
        root_supplementary_group:true,all_capability_sets_zero:false,no_new_privileges:false,seccomp_filter:false,pids_limit_512:false}));
    await action.trigger("click");
    assert.equal(securityStatus(host),"observed");
    for(const [key,text] of [
        ["configured_numeric_identity","Отличается от текущей"],["guest_uid_nonzero","один UID равен 0"],
        ["guest_gid_nonzero","один GID равен 0"],["root_supplementary_group","Присутствует"],
        ["all_capability_sets_zero","Не все наборы нулевые"],["no_new_privileges","Не включён"],
        ["seccomp_filter","Наличие фильтра не наблюдалось"],["pids_limit_512","Не равен 512"]
    ]) assert.ok(visible(securityFact(host,key)).includes(text),key);
    f.setSecuritySample(observedSecurity("owner",{configured_numeric_identity:"not_numeric"}));
    await action.trigger("click");
    assert.match(visible(securityFact(host,"configured_numeric_identity")),/Не сравнивалось/);
    assert.ok(!f.calls.some(c=>c.opts.method==="POST"||c.opts.method==="DELETE"));
    assert.equal(securityCalls(f).length,3);
});

test("unknown/stopped reasons are closed and malformed or stale receipts never display facts",async()=>{
    const f=fixture(),host=await f.render("containers"), action=securityAction(host,"other");
    assert.ok(action&&!action.disabled);
    const unknown=reason=>({name:"other",status:"unknown",reason,observation:null});
    for(const reason of ["node_busy","persistence_unhealthy","pending_deployment","invalid_registry","unsupported_guest_variant",
        "workload_not_running","vmm_unverified","guest_unavailable","guest_capability_unavailable","observation_unverified"]) {
        f.setSecuritySample(unknown(reason));await action.trigger("click");
        assert.equal(securityStatus(host),"unknown");
        assert.equal(byId(host,"init-security-facts").children.length,0);
    }
    const good=observedSecurity("other");
    for(const response of [null,[],{...good,extra:"PRIVATE_RAW_ERROR"},
        {...good,observation:{...good.observation,pid:"PRIVATE_RAW_ERROR"}},
        {...good,observation:{...good.observation,version:2}},
        {...good,observation:{...good.observation,guest_uid_nonzero:1}},
        {...good,observation:{...good.observation,configured_numeric_identity:"PRIVATE_RAW_ERROR"}},
        {...good,observation:{...good.observation,pids_limit_512:null}},
        {...good,observation:null},unknown("PRIVATE_RAW_ERROR"),
        {...unknown("workload_not_running"),observation:good.observation},
        {...good,reason:"workload_not_running"},
        {...good,observation:Object.fromEntries(Object.entries(good.observation).filter(([k])=>k!=="seccomp_filter"))}
    ]) {
        f.setSecuritySample(response);await action.trigger("click");
        assert.equal(securityStatus(host),"invalid-response");
        assert.equal(byId(host,"init-security-facts").children.length,0);
        assert.ok(!visible(byId(host,"init-security-panel")).includes("PRIVATE_RAW_ERROR"));
    }
    f.setSecuritySample(observedSecurity("owner"));await action.trigger("click");
    assert.equal(securityStatus(host),"stale");
    assert.equal(byId(host,"init-security-facts").children.length,0);
    for(const [code,expected] of [[401,"denied"],[403,"denied"],[404,"unsupported"],[405,"unsupported"],[501,"unsupported"],
        [429,"unavailable"],[503,"unavailable"],[504,"unavailable"]]){
        const count=securityCalls(f).length;
        f.setSecuritySample(Object.assign(new Error("PRIVATE_RAW_ERROR"),{status:code}));
        await action.trigger("click");
        assert.equal(securityStatus(host),expected);
        assert.equal(securityCalls(f).length,count+1);
        assert.equal(byId(host,"init-security-facts").children.length,0);
        assert.ok(!visible(byId(host,"init-security-panel")).includes("PRIVATE_RAW_ERROR"));
    }
});

test("close, another selection, detached DOM and changed shell scope discard late result",async()=>{
    const f=fixture(),host=await f.render("containers"), owner=securityAction(host,"owner"),other=securityAction(host,"other");
    const panel=byId(host,"init-security-panel");
    let release;
    f.setSecuritySample(()=>new Promise(resolve=>{release=resolve;}));
    const pending=owner.trigger("click");
    assert.equal(securityStatus(host),"loading");assert.ok(owner.disabled);
    await owner.trigger("click");assert.equal(securityCalls(f).length,1);
    await byId(host,"init-security-close").trigger("click");
    assert.equal(f.securitySignals.at(-1).aborted,true);
    release(observedSecurity());await pending;
    assert.equal(panel.hidden,true);assert.equal(securityStatus(host),"idle");
    assert.equal(byId(host,"init-security-facts").children.length,0);
    f.setSecuritySample(path=>path.includes("/owner/")?new Promise(resolve=>{release=resolve;}):
        {name:"other",status:"unknown",reason:"workload_not_running",observation:null});
    const old=owner.trigger("click");const replacedSignal=f.securitySignals.at(-1);await other.trigger("click");
    assert.equal(replacedSignal.aborted,true);
    assert.equal(securityStatus(host),"unknown");
    release(observedSecurity());await old;
    assert.equal(securityStatus(host),"unknown");
    assert.match(visible(byId(host,"init-security-title")),/other/);
    f.setSecuritySample(()=>new Promise(resolve=>{release=resolve;}));
    const stale=owner.trigger("click");f.invalidateScope();release(observedSecurity());await stale;
    assert.equal(securityStatus(host),"loading");
    assert.equal(byId(host,"init-security-facts").children.length,0);
    const fresh=await f.render("containers");
    assert.equal(securityStatus(fresh),"idle");
    f.setSecuritySample(()=>new Promise(resolve=>{release=resolve;}));
    const detached=securityAction(fresh,"owner").trigger("click");byId(fresh,"init-security-panel").isConnected=false;
    release(observedSecurity());await detached;
    assert.equal(byId(fresh,"init-security-facts").children.length,0);
    assert.equal(securityCalls(f).length,5);
});

test("invalid workload names cannot issue observation requests",async()=>{
    const f=fixture({records:[{name:"../raw",image:"alpine",cell_name:"plain-cell",state:"running",vcpus:1,memory_mib:128,ports:[],volumes:[]}]});
    const host=await f.render("containers");
    const action=securityAction(host,"../raw");assert.ok(action.disabled);
    await action.trigger("click");
    assert.equal(securityCalls(f).length,0);
});
