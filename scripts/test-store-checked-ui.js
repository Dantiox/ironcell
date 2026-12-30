// SPDX-License-Identifier: AGPL-3.0-only
// Actual production catalog JS with deterministic DOM and API fixtures.
// No real network, workload, filesystem mount, or browser storage access.
async function testStore(source, assert, cryptoProvider, Encoder) {
    class Element {
        constructor(tag, attrs, children) {
            this.tag = tag; this.attrs = {...attrs}; this.children = children; this.handlers = {};
            this.dataset = {};
            for (const [k,v] of Object.entries(attrs)) if (k.startsWith("data-")) {
                this.dataset[k.slice(5).replace(/-([a-z])/g, (_,x)=>x.toUpperCase())] = v;
            }
            this.disabled = Boolean(attrs.disabled); this.value = attrs.value ?? ""; this.checked = Boolean(attrs.checked);
            this.isConnected = true; this.textContent = "";
        }
        append(...items) { this.children.push(...items); }
        replaceChildren(...items) { this.children = items; }
        addEventListener(event, callback) { this.handlers[event] = callback; }
        setAttribute(name, value) { this.attrs[name] = value; }
        removeAttribute(name) { delete this.attrs[name]; }
        get valueAsNumber() { return this.value === "" ? NaN : Number(this.value); }
    }
    const nodes = element => [element, ...element.children.flatMap(item => item instanceof Element ? nodes(item) : [])];
    const visible = element => [element.textContent,
        ...element.children.map(item => item instanceof Element ? visible(item) : String(item ?? ""))].join(" ");
    const D = "a".repeat(64);
    async function expected(name) {
        const raw = "iso-" + name;
        const clean = raw.replace(/-{2,}/g,"-").replace(/^-+|-+$/g,"");
        if (clean.length <= 48) return clean;
        const hash = new Uint8Array(await cryptoProvider.subtle.digest("SHA-256",new Encoder().encode(raw)));
        return clean.slice(0,35) + "-" + Array.from(hash.slice(0,6),b=>b.toString(16).padStart(2,"0")).join("");
    }
    async function plan(body) {
        return { mode:"live_registered_preview", live_guest_checked:false, maintenance_enabled:false,
            persistence_healthy:true, plan_digest:D, entries:[{entry:1,name:body.name,action:"create",
                reason:"new workload fits projected registered logical capacity; guest and host readiness not checked",
                registered_cell:null,registered_state:null,pending_cell:null,proposed_cell:await expected(body.name),creates_cell:true}] };
    }
    async function success(body) {
        return {mode:"checked_registered_apply",complete:true,live_guest_checked:false,entries:[{
            entry:1,name:body.name,action:"created",reason:"registered_deployment_created",
            registered_cell:await expected(body.name),registered_state:"running",pending_cell:null,failure_status:null,
        }]};
    }
    async function fixture(planReply = plan, applyReply = success) {
        const calls = [], confirms = [], views = new Map();
        const IC = {
            el:(tag,attrs,...children)=>new Element(tag,attrs,children),
            view:(id,_title,_desc,render)=>views.set(id,render),
            confirm:async()=>confirms.length ? confirms.shift() : true,
            api:async(path,opts)=>{
                calls.push({path,opts});
                if(path === "/v1/containers/plan") return planReply(opts.body.containers[0]);
                if(path === "/v1/containers/apply") return applyReply(opts.body.containers[0]);
                throw Error("unexpected request");
            },
        };
        new Function("window","globalThis","TextEncoder",source)({IC},{crypto:cryptoProvider},Encoder);
        const host = new Element("div",{},[]);
        await views.get("store")(host);
        const byId = id => nodes(host).find(n=>n.attrs.id===id);
        const byAction = action => nodes(host).find(n=>n.attrs["data-action"]===action);
        const select = id => nodes(host).find(n=>n.attrs["data-action"]==="select-template"&&n.attrs["data-template"]===id).handlers.click();
        function change(id,value) { const field=byId(id); field.value=String(value); field.handlers.input(); }
        async function review() { await byId("store-deploy-form").handlers.submit({preventDefault(){}}); }
        async function deploy() { await byAction("deploy-template").handlers.click(); }
        return {host,calls,confirms,byId,byAction,select,change,review,deploy,state:()=>byId("store-deploy-form").dataset.state};
    }

    // Preserve all six fixed template inputs, including unpublished defaults
    // and exact opt-in port mapping. No catalog browse invokes an API.
    const templates = [
        ["nginx","docker.io/nginx/nginx-unprivileged:stable-alpine",1,128,8080,8080,[]],
        ["it-tools","docker.io/corentinth/it-tools:latest",1,128,80,8081,["CHOWN","SETUID","SETGID"]],
        ["drawio","docker.io/jgraph/drawio:latest",2,1024,8080,8082,[]],
        ["whoami","ghcr.io/traefik/whoami:v1.11",1,64,80,8083,[]],
        ["openspeedtest","docker.io/openspeedtest/latest:latest",1,256,3000,3000,[]],
        ["cyberchef","ghcr.io/gchq/cyberchef:latest",1,128,8080,8084,[]],
    ];
    for (const [id,image,cpu,memory,port,hostPort,caps] of templates) {
        const f=await fixture(); f.select(id);
        assert.equal(f.calls.length,0);
        await f.review();
        assert.equal(f.state(),"ready");
        assert.deepEqual(f.calls[0].opts.body,{containers:[{name:id,image,placement:"isolated",vcpus:cpu,memory_mib:memory,ports:[],cap_add:caps}]});
        const publish=f.byId("store-publish");
        publish.checked=true; publish.handlers.change();
        // Validate the fixed default from the UI rather than rewriting it.
        const actualHost=Number(f.byId("store-host-port").value);
        assert.equal(actualHost,hostPort);
        await f.review();
        assert.deepEqual(f.calls[1].opts.body.containers[0].ports,[{host_port:hostPort,container_port:port,protocol:"tcp"}]);
    }

    let f=await fixture(); f.select("nginx"); await f.review();
    f.confirms.push(false); await f.deploy();
    assert.equal(f.calls.length,1); assert.equal(f.state(),"ready");
    await f.deploy();
    assert.deepEqual(f.calls.map(c=>c.path),["/v1/containers/plan","/v1/containers/apply"]);
    assert.deepEqual(f.calls[1].opts.body,{plan_digest:D,containers:f.calls[0].opts.body.containers});
    assert.equal(f.state(),"complete"); assert.equal(f.byAction("deploy-template").disabled,true);
    await f.deploy(); assert.equal(f.calls.length,2);

    for (const alter of [
        p=>{delete p.plan_digest}, p=>{p.plan_digest=D+"\n"},
        p=>{p.entries[0].action="match"}, p=>{p.entries[0].action="conflict"},
        p=>{p.entries[0].creates_cell=false}, p=>{p.entries[0].proposed_cell="wrong-cell"},
        p=>{p.entries[0].registered_state="stopped"}, p=>{p.entries[0].pending_cell="pending-cell"},
        p=>{p.maintenance_enabled=true}, p=>{p.persistence_healthy=false},
    ]) {
        f=await fixture(async body=>{const p=await plan(body);alter(p);return p;});
        f.select("nginx"); await f.review();
        assert.equal(f.state(),"blocked"); assert.equal(f.byAction("deploy-template").disabled,true);
        await f.deploy(); assert.equal(f.calls.length,1);
    }
    f=await fixture(async body=>{const p=await plan(body);p.entries[0].name="different";return p;});
    f.select("nginx");await f.review();assert.equal(f.state(),"failed");assert.equal(f.byAction("deploy-template").disabled,true);

    // Direct DOM edit without event cannot apply a different request.
    f=await fixture();f.select("nginx");await f.review();
    f.byId("store-instance-name").value="other";await f.deploy();
    assert.equal(f.calls.length,1);assert.equal(f.byAction("deploy-template").disabled,true);

    // Long names preserve deterministic server placement suffix.
    f=await fixture();f.select("nginx");const long="a".repeat(48);
    assert.equal(await expected(long), "iso-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-e638aa0ae163");
    f.change("store-instance-name",long);await f.review();assert.equal(f.state(),"ready");
    await f.deploy();assert.equal(f.state(),"complete");

    const partial=async body=>({mode:"checked_registered_apply",complete:false,live_guest_checked:false,entries:[{
        entry:1,name:body.name,action:"failed",reason:"deployment_failed_or_uncertain",registered_cell:null,
        registered_state:null,pending_cell:await expected(body.name),failure_status:503,
    }]});
    f=await fixture(plan,partial);f.select("nginx");await f.review();await f.deploy();
    assert.equal(f.state(),"partial");assert.ok(visible(f.byId("store-review")).includes("Незавершённая операция"));
    assert.equal(f.byAction("deploy-template").disabled,true);

    f=await fixture(plan, async()=>{throw Object.assign(Error("SECRET_ERROR"),{status:409})});
    f.select("nginx");await f.review();await f.deploy();assert.equal(f.state(),"stale");
    assert.ok(!visible(f.byId("store-status")).includes("SECRET_ERROR"));assert.equal(f.calls.length,2);
    f=await fixture(plan, async()=>{throw Object.assign(Error("SECRET_ERROR"),{status:0})});
    f.select("nginx");await f.review();await f.deploy();assert.equal(f.state(),"uncertain");
    assert.ok(!visible(f.byId("store-status")).includes("SECRET_ERROR"));assert.equal(f.calls.length,2);

    for (const alter of [
        r=>{r.entries[0].action="matched"},r=>{r.entries[0].registered_cell="wrong-cell"},
        r=>{r.entries[0].registered_state="stopped"},r=>{r.entries[0].reason="SECRET_ERROR"},
        r=>{r.live_guest_checked=true}, r=>{r.entries[0].failure_status=503},
    ]) {
        f=await fixture(plan,async body=>{const r=await success(body);alter(r);return r;});
        f.select("nginx");await f.review();await f.deploy();
        assert.equal(f.state(),"uncertain");assert.ok(!visible(f.host).includes("SECRET_ERROR"));
        assert.equal(f.byAction("deploy-template").disabled,true);assert.equal(f.calls.length,2);
    }
    f=await fixture(async()=>{throw Object.assign(Error("SECRET_ERROR"),{status:403})});
    f.select("nginx");await f.review();assert.equal(f.state(),"denied");assert.equal(f.byAction("deploy-template").disabled,true);
}

// NODE_CLI
if (require.main === module) {
    const fs=require("node:fs"), path=require("node:path");
    testStore(fs.readFileSync(path.join(__dirname,"../crates/ironcelld/web/store.js"),"utf8"),
        require("node:assert/strict"),require("node:crypto").webcrypto,TextEncoder)
        .then(()=>console.log("Checked stateless store UI fixtures passed"),e=>{console.error(e);process.exitCode=1;});
}
