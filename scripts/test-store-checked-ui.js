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
        insertBefore(item, before) { this.children.splice(this.children.indexOf(before), 0, item); }
        replaceChildren(...items) { this.children = items; }
        addEventListener(event, callback) { this.handlers[event] = callback; }
        setAttribute(name, value) { this.attrs[name] = value; }
        removeAttribute(name) { delete this.attrs[name]; }
        focus() {}
        select() { this.selected = true; }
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
    async function fixture(planReply = plan, applyReply = success, publicReply = null, role = "admin", inventoryReply = null) {
        const calls = [], confirms = [], views = new Map(), confirmationText = [], clipboardWrites = [], navigation = [];
        let scope = 0;
        const IC = {
            el:(tag,attrs,...children)=>new Element(tag,attrs,children),
            view:(id,_title,_desc,render)=>views.set(id,render),
            confirm:async message=>{confirmationText.push(message);return confirms.length ? confirms.shift() : true;},
            captureScope:()=>{const captured=scope;return ()=>captured===scope;},
            currentRole:()=>role,
            openWorkload:name=>navigation.push(name),
            api:async(path,opts)=>{
                calls.push({path,opts});
                if(path === "/v1/containers" && inventoryReply) return inventoryReply();
                if(path === "/v1/containers/plan") return planReply(opts.body.containers[0]);
                if(path === "/v1/containers/apply") return applyReply(opts.body.containers[0]);
                if(path === "/v1/catalog/uptime-kuma/plan") return planReply(opts.body);
                if(path === "/v1/catalog/uptime-kuma/apply") return applyReply(opts.body);
                if(path === "/v1/catalog/memos/plan") return planReply(opts.body);
                if(path === "/v1/catalog/vikunja/plan") return planReply(opts.body);
                if(path === "/v1/catalog/memos/apply") return applyReply(opts.body);
                if(path === "/v1/catalog/vikunja/apply") return applyReply(opts.body);
                if((path.startsWith("/v1/catalog/public/") || path.startsWith("/v1/catalog/quay/") || path.startsWith("/v1/catalog/ghcr/")) && publicReply) return publicReply(path,opts);
                throw Error("unexpected request");
            },
        };
        new Function("window","globalThis","TextEncoder","navigator",source)({IC},{crypto:cryptoProvider},Encoder,
            {clipboard:{writeText:async value=>clipboardWrites.push(value)}});
        const host = new Element("div",{},[]);
        await views.get("store")(host);
        const byId = id => nodes(host).find(n=>n.attrs.id===id);
        const byAction = action => nodes(host).find(n=>n.attrs["data-action"]===action);
        const select = id => nodes(host).find(n=>n.attrs["data-action"]==="select-template"&&n.attrs["data-template"]===id).handlers.click();
        function acknowledgeImage() {
            const field=byId("store-image-user-ack");assert.ok(field);
            field.checked=true;field.handlers.change();
        }
        function change(id,value) { const field=byId(id); field.value=String(value); field.handlers.input(); }
        async function review() { await byId("store-deploy-form").handlers.submit({preventDefault(){}}); }
        async function deploy() { await byAction("deploy-template").handlers.click(); }
        return {host,calls,confirms,confirmationText,clipboardWrites,navigation,byId,byAction,select,acknowledgeImage,change,review,deploy,invalidateScope:()=>scope++,setRole:value=>{role=value;},state:()=>byId("store-deploy-form").dataset.state};
    }

    // Explicit, nonmutating registered matching. A mutable tag/reference does
    // not imply a pulled digest, and a manual same-profile instance can match.
    {
        const nginx="docker.io/nginx/nginx-unprivileged:stable-alpine";
        const readOnly="docker.io/nginx/nginx-unprivileged@sha256:eacb615ec4fa54e6b5d0781606f43b015fcee40016a309be63f22b41464d0ec8";
        const kuma="docker.io/louislam/uptime-kuma:2.5.13-slim-rootless@sha256:095cd15bbd8cb5dee65bdfa52456eabbe0e6b8985341250d6632769b08ba30b2";
        const memos="docker.io/neosmemo/memos@sha256:5466b9cc0b652b7f93bba3a3e5f4d77fd8552420c6e98ea07508a04d4bcef86a";
        const item=(name,image,extra={})=>({name,image,cell_name:"iso-"+name,state:"running",ports:[],...extra});
        const data=[item("web",nginx,{last_error:"PRIVATE-RAW",state:"PRIVATE-STATE"}),
            item("wrong-profile",readOnly),item("nginx-ro",readOnly,{runtime_profile:"nginx_readonly_v1"}),
            item("different-tag",nginx.replace("stable-alpine","latest")),
            item("kuma",kuma,{volumes:["data:/app/data"],state:"stopped"}),
            item("memos",memos,{volumes:["data:/var/opt/memos"],publication_scope:"guest_only",
                ports:[{host_port:5230,container_port:5230,protocol:"tcp"}]}),
            item("memos-other",memos,{volumes:["secret:/PRIVATE-VOLUME"],ports:[{host_port:5230,container_port:5230,protocol:"tcp"}]})];
        let f=await fixture(plan,success,null,"viewer",async()=>data);
        assert.equal(f.calls.length,0);
        f.select("nginx");assert.equal(f.calls.length,0);
        await f.byId("store-instances-refresh").handlers.click();
        assert.equal(f.calls.length,1);
        assert.deepEqual(f.calls[0],{path:"/v1/containers",opts:{responseLimit:1024*1024}});
        const result=f.byId("store-instances-result");
        const rows=nodes(result).filter(n=>n.attrs["data-store-instance"]).map(n=>n.attrs["data-store-instance"]).sort();
        assert.deepEqual(rows,["kuma","memos","memos-other","nginx-ro","web"]);
        const open=nodes(result).find(n=>n.attrs["data-open-workload"]==="memos");
        open.attrs.onClick();assert.deepEqual(f.navigation,["memos"]);
        assert.equal(f.calls.length,1);
        const output=visible(result);
        assert.ok(output.includes("Неизвестно")&&output.includes("Остановлен")&&output.includes("Только внутри гостя"));
        assert.ok(output.includes("Заявки отличаются"));
        assert.ok(!output.includes("PRIVATE")&&!output.includes("wrong-profile")&&!output.includes("different-tag"));
        const filter=f.byId("store-instances-filter");filter.value="uptime-kuma";filter.handlers.change();
        assert.equal(f.calls.length,1);
        assert.ok(visible(result).includes("kuma")&&!visible(result).includes("memos"));
        filter.value="it-tools";filter.handlers.change();
        assert.equal(f.byId("store-instances-status").dataset.state,"empty");
        f=await fixture(plan,success,null,"admin",async()=>[item("duplicate",nginx),item("duplicate",nginx)]);
        await f.byId("store-instances-refresh").handlers.click();
        assert.equal(f.byId("store-instances-status").dataset.state,"error");
        assert.ok(!visible(f.byId("store-instances-status")).includes("duplicate"));
        f=await fixture(plan,success,null,"admin",async()=>{throw new Error("PRIVATE-error");});
        await f.byId("store-instances-refresh").handlers.click();
        assert.equal(f.byId("store-instances-status").dataset.state,"error");
        let resolve;
        f=await fixture(plan,success,null,"admin",()=>new Promise(r=>{resolve=r;}));
        const request=f.byId("store-instances-refresh").handlers.click();
        f.invalidateScope();resolve(data);await request;
        assert.equal(f.byId("store-instances-result").children.length,0);
        assert.equal(f.calls.length,1);
    }

    // Preserve all six fixed template inputs, including unpublished defaults
    // and exact opt-in port mapping. No catalog browse invokes an API.
    const templates = [
        ["nginx","docker.io/nginx/nginx-unprivileged:stable-alpine",1,128,8080,8080,[]],
        ["it-tools","docker.io/corentinth/it-tools:latest",1,128,80,8081,["CHOWN","SETUID","SETGID","NET_BIND_SERVICE"]],
        ["drawio","docker.io/jgraph/drawio:latest",2,1024,8080,8082,[]],
        ["whoami","ghcr.io/traefik/whoami:v1.11",1,64,80,8083,["NET_BIND_SERVICE"]],
        ["openspeedtest","docker.io/openspeedtest/latest:latest",1,256,3000,3000,[]],
        ["cyberchef","ghcr.io/gchq/cyberchef:latest",1,128,8080,8084,[]],
    ];
    for (const [id,image,cpu,memory,port,hostPort,caps] of templates) {
        const f=await fixture(); f.select(id);
        assert.equal(f.calls.length,0);
        assert.equal(f.byId("store-image-user-ack").checked,false);
        assert.equal(f.byAction("review-template").disabled,true);
        await f.review();assert.equal(f.calls.length,0);
        f.acknowledgeImage();
        await f.review();
        assert.equal(f.state(),"ready");
        assert.deepEqual(f.calls[0].opts.body,{containers:[{name:id,image,placement:"isolated",vcpus:cpu,memory_mib:memory,ports:[],cap_add:caps,identity_policy:"image_user_acknowledged"}]});
        assert.ok(visible(f.byId("store-review")).includes("USER образа (может быть UID 0"));
        assert.ok(!Object.hasOwn(f.calls[0].opts.body.containers[0],"user"));
        const publish=f.byId("store-publish");
        publish.checked=true; publish.handlers.change();
        // Validate the fixed default from the UI rather than rewriting it.
        const actualHost=Number(f.byId("store-host-port").value);
        assert.equal(actualHost,hostPort);
        await f.review();
        assert.deepEqual(f.calls[1].opts.body.containers[0].ports,[{host_port:hostPort,container_port:port,protocol:"tcp"}]);
    }

    // Closed readonly descriptors have fixed resource and feature-specific
    // payloads. NGINX keeps its exact existing wire bytes and omitted user.
    const readonlyCases = [
        ["nginx-readonly", "docker.io/nginx/nginx-unprivileged@sha256:eacb615ec4fa54e6b5d0781606f43b015fcee40016a309be63f22b41464d0ec8", 8080, {runtime_profile:"nginx_readonly_v1"}, "схему v3", "16 МиБ"],
        ["whoami-readonly", "ghcr.io/traefik/whoami@sha256:4f90b33ddca9c4d4f06527070d6e503b16d71016edea036842be2a84e60c91cb", 8085,
            {runtime_profile:"whoami_readonly_v1",identity_policy:"non_root_numeric",user:"65534:65534",command:["--port=8080"]}, "схему v6", "псевдомонтирования"],
        ["cyberchef-readonly", "ghcr.io/gchq/cyberchef@sha256:5b13e8c8bd766da40d9905987a6dc84059975535aa1f313bc82fe668ce3b9947", 8086,
            {runtime_profile:"cyberchef_readonly_v1",identity_policy:"non_root_numeric",user:"101:101"}, "схему v8", "cyberchef_readonly_profile:1"],
    ];
    for (const [id,image,hostPort,fields,fence,policy] of readonlyCases) {
        const f=await fixture();f.select(id);
        assert.equal(f.calls.length,0);assert.equal(f.byId("store-image-user-ack"),undefined);
        assert.ok(f.byId("store-vcpus").disabled && f.byId("store-memory").disabled);
        assert.equal(f.byId("store-vcpus").value,"1");assert.equal(f.byId("store-memory").value,"128");
        assert.equal(f.byId("store-publish").checked,false);
        assert.ok(visible(f.byId("store-readonly-policy")).includes(policy));
        assert.ok(visible(f.byId("store-readonly-schema")).includes(fence));
        await f.review();assert.equal(f.state(),"ready");
        const exact={name:id,image,placement:"isolated",vcpus:1,memory_mib:128,ports:[],cap_add:[],...fields};
        assert.deepEqual(f.calls[0].opts.body,{containers:[exact]});
        f.confirms.push(false);await f.deploy();assert.equal(f.calls.length,1);assert.equal(f.state(),"ready");
        assert.ok(f.confirmationText[0].includes(fence));
        if(id==="whoami-readonly") {
            assert.ok(f.confirmationText[0].includes("не отправляйте токены и пароли"));
            assert.ok(f.confirmationText[0].includes("не EROFS"));
        }
        if(id==="cyberchef-readonly") {
            assert.ok(f.confirmationText[0].includes("не EROFS"));
            assert.ok(f.confirmationText[0].includes("чувствительных данных"));
            assert.ok(f.confirmationText[0].includes("16 МиБ"));
            assert.ok(f.confirmationText[0].includes("cyberchef_readonly_profile:1"));
            // Actual IC.confirmAction truncates at 1500 characters. Leave
            // room for the longest instance name and five-digit publication.
            assert.ok(f.confirmationText[0].length + 64 <= 1500);
        }
        const publish=f.byId("store-publish");publish.checked=true;publish.handlers.change();
        assert.equal(f.byAction("deploy-template").disabled,true);
        await f.review();assert.deepEqual(f.calls[1].opts.body,{containers:[{...exact,ports:[{host_port:hostPort,container_port:8080,protocol:"tcp"}]}]});
        f.byId("store-memory").value="256";await f.deploy();assert.equal(f.calls.length,2);
        assert.equal(f.byAction("deploy-template").disabled,true);
    }
    for (const id of ["whoami-readonly","cyberchef-readonly"]) {
        const denied=await fixture(async()=>{throw Object.assign(Error("PRIVATE_ERROR"),{status:403})});
        denied.select(id);await denied.review();assert.equal(denied.state(),"denied");
        assert.ok(denied.byAction("deploy-template").disabled);assert.equal(denied.calls.length,1);
        assert.ok(!visible(denied.host).includes("PRIVATE_ERROR"));
        const stale=await fixture(plan,async()=>{throw Object.assign(Error("PRIVATE_ERROR"),{status:409})});
        stale.select(id);await stale.review();await stale.deploy();
        assert.equal(stale.state(),"stale");assert.equal(stale.calls.length,2);
        assert.deepEqual(stale.calls[1].opts.body,{plan_digest:D,containers:stale.calls[0].opts.body.containers});
    }

    // Removing USER acknowledgement invalidates the reviewed digest;
    // checking it again requires a fresh preview, not automatic apply.
    let f=await fixture(); f.select("nginx");f.acknowledgeImage(); await f.review();
    const identity=f.byId("store-image-user-ack");
    identity.checked=false;identity.handlers.change();
    assert.ok(f.byAction("review-template").disabled && f.byAction("deploy-template").disabled);
    await f.deploy();assert.equal(f.calls.length,1);
    f.acknowledgeImage();assert.ok(f.byAction("deploy-template").disabled);
    await f.review();assert.equal(f.calls.length,2);
    assert.equal(f.state(),"ready");

    f=await fixture(); f.select("nginx");f.acknowledgeImage(); await f.review();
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
        f.select("nginx");f.acknowledgeImage(); await f.review();
        assert.equal(f.state(),"blocked"); assert.equal(f.byAction("deploy-template").disabled,true);
        await f.deploy(); assert.equal(f.calls.length,1);
    }
    f=await fixture(async body=>{const p=await plan(body);p.entries[0].name="different";return p;});
    f.select("nginx");f.acknowledgeImage();await f.review();assert.equal(f.state(),"failed");assert.equal(f.byAction("deploy-template").disabled,true);

    // Direct DOM edit without event cannot apply a different request.
    f=await fixture();f.select("nginx");f.acknowledgeImage();await f.review();
    f.byId("store-instance-name").value="other";await f.deploy();
    assert.equal(f.calls.length,1);assert.equal(f.byAction("deploy-template").disabled,true);

    // Long names preserve deterministic server placement suffix.
    f=await fixture();f.select("nginx");f.acknowledgeImage();const long="a".repeat(48);
    assert.equal(await expected(long), "iso-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-e638aa0ae163");
    f.change("store-instance-name",long);await f.review();assert.equal(f.state(),"ready");
    await f.deploy();assert.equal(f.state(),"complete");

    const partial=async body=>({mode:"checked_registered_apply",complete:false,live_guest_checked:false,entries:[{
        entry:1,name:body.name,action:"failed",reason:"deployment_failed_or_uncertain",registered_cell:null,
        registered_state:null,pending_cell:await expected(body.name),failure_status:503,
    }]});
    f=await fixture(plan,partial);f.select("nginx");f.acknowledgeImage();await f.review();await f.deploy();
    assert.equal(f.state(),"partial");assert.ok(visible(f.byId("store-review")).includes("Незавершённая операция"));
    assert.equal(f.byAction("deploy-template").disabled,true);

    f=await fixture(plan, async()=>{throw Object.assign(Error("SECRET_ERROR"),{status:409})});
    f.select("nginx");f.acknowledgeImage();await f.review();await f.deploy();assert.equal(f.state(),"stale");
    assert.ok(!visible(f.byId("store-status")).includes("SECRET_ERROR"));assert.equal(f.calls.length,2);
    f=await fixture(plan, async()=>{throw Object.assign(Error("SECRET_ERROR"),{status:0})});
    f.select("nginx");f.acknowledgeImage();await f.review();await f.deploy();assert.equal(f.state(),"uncertain");
    assert.ok(!visible(f.byId("store-status")).includes("SECRET_ERROR"));assert.equal(f.calls.length,2);

    for (const alter of [
        r=>{r.entries[0].action="matched"},r=>{r.entries[0].registered_cell="wrong-cell"},
        r=>{r.entries[0].registered_state="stopped"},r=>{r.entries[0].reason="SECRET_ERROR"},
        r=>{r.live_guest_checked=true}, r=>{r.entries[0].failure_status=503},
    ]) {
        f=await fixture(plan,async body=>{const r=await success(body);alter(r);return r;});
        f.select("nginx");f.acknowledgeImage();await f.review();await f.deploy();
        assert.equal(f.state(),"uncertain");assert.ok(!visible(f.host).includes("SECRET_ERROR"));
        assert.equal(f.byAction("deploy-template").disabled,true);assert.equal(f.calls.length,2);
    }
    f=await fixture(async()=>{throw Object.assign(Error("SECRET_ERROR"),{status:403})});
    f.select("nginx");f.acknowledgeImage();await f.review();assert.equal(f.state(),"denied");assert.equal(f.byAction("deploy-template").disabled,true);

    // Stateful preset has a dedicated typed contract and never falls back
    // to the generic checked stack routes. No arbitrary mount UI or secret.
    const kumaPlan="/v1/catalog/uptime-kuma/plan", kumaApply="/v1/catalog/uptime-kuma/apply";
    const kumaImage="docker.io/louislam/uptime-kuma:2.5.13-slim-rootless@sha256:095cd15bbd8cb5dee65bdfa52456eabbe0e6b8985341250d6632769b08ba30b2";
    f=await fixture();f.select("uptime-kuma");
    assert.equal(f.calls.length,0);
    assert.ok(f.byId("store-vcpus").disabled && f.byId("store-memory").disabled);
    assert.equal(f.byId("store-vcpus").value,"1");
    assert.equal(f.byId("store-memory").value,"1024");
    assert.equal(f.byId("store-publish").checked,false);
    assert.ok(f.byId("store-private-setup-ack").disabled);
    assert.ok(visible(f.byId("store-private-setup-warning")).includes("открыта до создания первого администратора"));
    assert.ok(visible(f.byId("store-stateful-retention")).includes("удаление microVM уничтожает"));
    assert.ok(visible(f.byId("store-stateful-retention")).includes("схему v2"));
    assert.ok(visible(f.host).includes(kumaImage));
    await f.review();
    assert.equal(f.state(),"ready");
    assert.deepEqual(f.calls[0].opts.body,{name:"uptime-kuma",host_port:null});
    assert.equal(f.calls[0].path,kumaPlan);
    assert.ok(visible(f.byId("store-review")).includes("data:/app/data"));
    assert.ok(visible(f.byId("store-review")).includes("1000:1000"));
    f.confirms.push(false);await f.deploy();assert.equal(f.calls.length,1);
    assert.ok(f.confirmationText.at(-1).includes("первого администратора"));
    assert.ok(f.confirmationText.at(-1).includes("не восстанавливает удержанные данные"));
    await f.deploy();assert.equal(f.state(),"complete");
    assert.deepEqual(f.calls.map(c=>c.path),[kumaPlan,kumaApply]);
    assert.deepEqual(f.calls[1].opts.body,{name:"uptime-kuma",host_port:null,plan_digest:D});

    // Publishing requires a separate private-setup acknowledgement. Edits
    // after preview, even direct programmatic changes, invalidate the digest.
    f=await fixture();f.select("uptime-kuma");
    const pub=f.byId("store-publish"), ack=f.byId("store-private-setup-ack");
    pub.checked=true;pub.handlers.change();assert.equal(f.byAction("review-template").disabled,true);
    await f.review();assert.equal(f.calls.length,0);
    ack.checked=true;ack.handlers.change();await f.review();
    assert.deepEqual(f.calls[0].opts.body,{name:"uptime-kuma",host_port:3001});
    f.byId("store-host-port").value="3002";await f.deploy();assert.equal(f.calls.length,1);
    await f.review();ack.checked=false;await f.deploy();assert.equal(f.calls.length,2);
    assert.ok(f.byAction("deploy-template").disabled);
    f=await fixture();f.select("uptime-kuma");f.byId("store-memory").value="512";await f.review();
    assert.equal(f.calls.length,0);

    for(const alter of [
        p=>{p.entries[0].action="match"},p=>{p.entries[0].creates_cell=false},
        p=>{p.entries[0].action="conflict";p.entries[0].reason="catalog requires a fresh isolated cell; retained data recovery is manual";p.plan_digest=null},
        p=>{p.entries[0].pending_cell="pending-cell"},p=>{delete p.plan_digest},
    ]){
        f=await fixture(async body=>{const p=await plan(body);alter(p);return p;});
        f.select("uptime-kuma");await f.review();assert.equal(f.state(),"blocked");
        await f.deploy();assert.deepEqual(f.calls.map(c=>c.path),[kumaPlan]);
    }
    f=await fixture(async()=>{throw Object.assign(Error("SECRET_ERROR"),{status:404})});
    f.select("uptime-kuma");await f.review();assert.equal(f.state(),"failed");
    assert.deepEqual(f.calls.map(c=>c.path),[kumaPlan]);
    f=await fixture(plan,async()=>{throw Object.assign(Error("SECRET_ERROR"),{status:409})});
    f.select("uptime-kuma");await f.review();await f.deploy();assert.equal(f.state(),"stale");
    await f.deploy();assert.deepEqual(f.calls.map(c=>c.path),[kumaPlan,kumaApply]);
    let release;
    f=await fixture(body=>new Promise(resolve=>{release=async()=>resolve(await plan(body));}));
    f.select("uptime-kuma");
    const pending=f.review();await Promise.resolve();await Promise.resolve();
    f.invalidateScope();await release();await pending;
    assert.equal(f.state(),"checking");assert.ok(f.byAction("deploy-template").disabled);
    assert.deepEqual(f.calls.map(c=>c.path),[kumaPlan]);

    // Advanced private Memos: explicit administrative role and separate
    // trusted host-admin acknowledgement, no public mapping or fallback.
    const memosPlan="/v1/catalog/memos/plan", memosApply="/v1/catalog/memos/apply";
    const memosReview=f=>f.byId("memos-deploy-form").handlers.submit({preventDefault(){}});
    const memosDeploy=f=>f.byId("memos-apply-button").handlers.click();
    const memosState=f=>f.byId("memos-deploy-form").dataset.state;
    const memosAck=(f,value=true)=>{const a=f.byId("memos-trusted-host-ack");a.checked=value;a.handlers.change();};
    for (const role of ["viewer","operator",null]) {
        f=await fixture(plan,success,null,role);f.select("memos-private");
        assert.equal(memosState(f),"denied");
        assert.ok(f.byId("memos-review-button").disabled && f.byId("memos-apply-button").disabled);
        assert.ok(f.byId("memos-trusted-host-ack").disabled);
        memosAck(f);await memosReview(f);await memosDeploy(f);
        assert.equal(f.calls.length,0);
    }
    f=await fixture();f.select("memos-private");
    assert.equal(f.calls.length,0);assert.equal(f.byId("memos-trusted-host-ack").checked,false);
    assert.ok(f.byId("memos-review-button").disabled && f.byId("memos-apply-button").disabled);
    assert.equal(f.byId("store-publish"),undefined);
    assert.ok(visible(f.byId("memos-access-warning")).includes("Роль администратора IronCell сама по себе"));
    assert.ok(visible(f.byId("memos-private-scope")).includes("без публичного порта"));
    assert.ok(visible(f.byId("memos-schema-warning")).includes("схему v9"));
    assert.ok(visible(f.byId("memos-retention")).includes("Удаление microVM уничтожает данные"));
    await memosReview(f);await memosDeploy(f);assert.equal(f.calls.length,0);
    memosAck(f);await memosReview(f);assert.equal(memosState(f),"ready");
    assert.deepEqual(f.calls[0].opts.body,{name:"memos",trusted_host_access_acknowledged:true});
    assert.equal(f.calls[0].path,memosPlan);
    assert.ok(visible(f.byId("memos-review")).includes("10001:10001"));
    assert.ok(visible(f.byId("memos-review")).includes("data:/var/opt/memos"));
    assert.ok(visible(f.byId("memos-review")).includes("guest_only; нет DNAT"));
    assert.ok(visible(f.byId("memos-review")).includes("--trusted-proxies=none --config-apply=off"));
    assert.ok(visible(f.byId("memos-review")).includes("sha256:5466b9cc0b652b7f93bba3a3e5f4d77fd8552420c6e98ea07508a04d4bcef86a"));
    assert.ok(!nodes(f.byId("memos-deploy-form")).some(n=>n.tag==="a"||n.tag==="iframe"));
    f.confirms.push(false);await memosDeploy(f);assert.equal(memosState(f),"ready");
    assert.equal(f.calls.length,1);assert.ok(f.confirmationText.at(-1).length+64<=1500);
    assert.ok(f.confirmationText.at(-1).includes("не даёт такого доступа"));
    await memosDeploy(f);assert.equal(memosState(f),"complete");
    assert.deepEqual(f.calls.map(c=>c.path),[memosPlan,memosApply]);
    assert.deepEqual(f.calls[1].opts.body,{name:"memos",trusted_host_access_acknowledged:true,plan_digest:D});
    assert.ok(visible(f.byId("memos-status")).includes("настройка администратора не проверены"));
    await memosDeploy(f);assert.equal(f.calls.length,2);

    f=await fixture();f.select("memos-private");memosAck(f);await memosReview(f);
    f.byId("memos-trusted-host-ack").checked=false;await memosDeploy(f);
    assert.equal(f.calls.length,1);assert.ok(f.byId("memos-apply-button").disabled);
    memosAck(f);await memosReview(f);f.change("memos-instance-name","memos-new");
    await memosDeploy(f);assert.equal(f.calls.length,2);assert.equal(memosState(f),"idle");
    await memosReview(f);f.setRole("operator");await memosDeploy(f);
    assert.equal(f.calls.length,3);assert.equal(memosState(f),"denied");

    for(const alter of [
        p=>{p.entries[0].action="match"},p=>{p.entries[0].creates_cell=false},
        p=>{p.entries[0].pending_cell="pending-cell"},p=>{p.plan_digest=null},
        p=>{p.entries[0].proposed_cell="wrong-owner"},p=>{p.maintenance_enabled=true},
        p=>{p.persistence_healthy=false}
    ]) {
        f=await fixture(async body=>{const p=await plan(body);alter(p);return p;});
        f.select("memos-private");memosAck(f);await memosReview(f);assert.equal(memosState(f),"blocked");
        await memosDeploy(f);assert.deepEqual(f.calls.map(c=>c.path),[memosPlan]);
    }
    f=await fixture(async()=>{throw Object.assign(Error("PRIVATE_RAW"),{status:403})});
    f.select("memos-private");memosAck(f);await memosReview(f);assert.equal(memosState(f),"denied");
    assert.ok(!visible(f.host).includes("PRIVATE_RAW"));await memosDeploy(f);assert.equal(f.calls.length,1);
    f=await fixture(plan,async()=>{throw Object.assign(Error("PRIVATE_RAW"),{status:409})});
    f.select("memos-private");memosAck(f);await memosReview(f);await memosDeploy(f);
    assert.equal(memosState(f),"stale");await memosDeploy(f);assert.equal(f.calls.length,2);
    assert.ok(!visible(f.host).includes("PRIVATE_RAW"));
    f=await fixture(plan,async()=>{throw Object.assign(Error("PRIVATE_RAW"),{status:504})});
    f.select("memos-private");memosAck(f);await memosReview(f);await memosDeploy(f);
    assert.equal(memosState(f),"uncertain");await memosDeploy(f);assert.equal(f.calls.length,2);
    let releaseMemos;
    f=await fixture(body=>new Promise(resolve=>{releaseMemos=async()=>resolve(await plan(body));}));
    f.select("memos-private");memosAck(f);const memosPending=memosReview(f);
    await Promise.resolve();await Promise.resolve();f.invalidateScope();await releaseMemos();await memosPending;
    assert.equal(memosState(f),"checking");assert.ok(f.byId("memos-apply-button").disabled);
    assert.equal(f.calls.length,1);

    const vplan=async body=>({...await plan(body),note:"registered preview only"});
    const vReview=f=>f.byId("vikunja-deploy-form").handlers.submit({preventDefault(){}});
    const vApply=f=>f.byId("vikunja-apply-button").handlers.click();
    const vState=f=>f.byId("vikunja-deploy-form").dataset.state;
    const vAck=(f,id,value=true)=>{const a=f.byId("vikunja-"+id+"-ack");a.checked=value;a.handlers.change();};
    for(const role of ["viewer","operator",null]) {
        f=await fixture(vplan,success,null,role);f.select("vikunja-private");
        assert.equal(vState(f),"denied");vAck(f,"trusted-host");vAck(f,"registration");
        await vReview(f);await vApply(f);assert.equal(f.calls.length,0);
    }
    f=await fixture(vplan);f.select("vikunja-private");assert.equal(f.calls.length,0);
    assert.ok(visible(f.byId("vikunja-private-scope")).includes("InternetOnly"));
    assert.ok(visible(f.byId("vikunja-setup-warning")).includes("ВКЛЮЧЕНА"));
    assert.equal(f.byId("store-publish"),undefined);
    vAck(f,"trusted-host");await vReview(f);assert.equal(f.calls.length,0);
    vAck(f,"registration");await vReview(f);assert.equal(vState(f),"ready");
    assert.deepEqual(f.calls[0],{path:"/v1/catalog/vikunja/plan",opts:{method:"POST",
        body:{name:"vikunja",trusted_host_access_acknowledged:true,private_registration_setup_acknowledged:true},responseLimit:262144}});
    for(const label of ["1000:1000","3456:3456","db:/db","files:/app/vikunja/files","guest_only"])
        assert.ok(visible(f.byId("vikunja-review")).includes(label));
    f.confirms.push(false);await vApply(f);assert.equal(vState(f),"ready");assert.equal(f.calls.length,1);
    assert.ok(f.confirmationText.at(-1).length+64<=1500);
    await vApply(f);assert.equal(vState(f),"complete");
    assert.deepEqual(f.calls[1].opts.body,{name:"vikunja",trusted_host_access_acknowledged:true,private_registration_setup_acknowledged:true,plan_digest:D});
    assert.equal(f.calls[1].path,"/v1/catalog/vikunja/apply");await vApply(f);assert.equal(f.calls.length,2);
    f=await fixture(vplan);f.select("vikunja-private");vAck(f,"trusted-host");vAck(f,"registration");await vReview(f);
    vAck(f,"registration",false);await vApply(f);assert.equal(f.calls.length,1);
    for(const mutate of [p=>p.extra="PRIVATE_RAW",p=>p.entries[0].extra="PRIVATE_RAW",p=>p.entries[0].proposed_cell="wrong-owner"]) {
        f=await fixture(async body=>{const p=await vplan(body);mutate(p);return p;});
        f.select("vikunja-private");vAck(f,"trusted-host");vAck(f,"registration");await vReview(f);await vApply(f);
        assert.equal(f.calls.length,1);assert.ok(!visible(f.host).includes("PRIVATE_RAW"));
    }
    f=await fixture(vplan,async body=>({...await success(body),extra:"PRIVATE_RAW"}));
    f.select("vikunja-private");vAck(f,"trusted-host");vAck(f,"registration");await vReview(f);await vApply(f);
    assert.equal(vState(f),"uncertain");assert.ok(!visible(f.host).includes("PRIVATE_RAW"));await vApply(f);assert.equal(f.calls.length,2);

    // Public discovery is a separate, bounded, explicitly read-only flow.
    const searchPath="/v1/catalog/public/search", resolvePath="/v1/catalog/public/resolve";
    const time="2026-12-30T12:00:00Z", repo="library/nginx", tag="Stable-Alpine";
    const image="docker.io/"+repo+"@sha256:"+D;
    const searchReply=(page=1,query="nginx alpine")=>({registry:"docker.io",source:"docker_hub_search",
        query,page,has_more:page<5,observed_at:time,results:[{repository:repo,description:"PRIVATE_RAW <b> https://evil.invalid",official:true,stars:5,pulls:100}]});
    const ticket="v1.1798632300."+"b".repeat(64);
    const resolveReply=()=>({registry:"docker.io",source:"docker_hub_tag_metadata",repository:repo,tag,
        platform:"linux/amd64",manifest_digest:"sha256:"+D,image_reference:image,
        verification:"registry_reported_unverified",observed_at:time,resolution_ticket:ticket});
    const currentState=(f,id)=>f.byId(id).attrs["data-state"];
    const searchUi=async f=>f.byId("public-oci-search-form").handlers.submit({preventDefault(){}});
    const resolveUi=async f=>f.byId("public-oci-resolve-form").handlers.submit({preventDefault(){}});
    const choose=f=>nodes(f.host).find(n=>n.attrs["data-public-repository"]===repo).handlers.click();
    let resolvePayload=resolveReply();
    let searchPayload=null;
    const discovery=async(path,opts)=>{
        assert.equal(opts.method,"GET");
        assert.ok(!Object.hasOwn(opts,"body"));
        if(path.startsWith(searchPath+"?")) {
            assert.equal(opts.responseLimit,65536);
            if(searchPayload instanceof Error) throw searchPayload;
            return searchPayload || searchReply(Number(path.slice(path.lastIndexOf("=")+1)));
        }
        assert.equal(path,resolvePath+"?repository=library%2Fnginx&tag=Stable-Alpine");
        assert.equal(opts.responseLimit,8192);
        if(resolvePayload instanceof Error) throw resolvePayload;
        return resolvePayload;
    };
    f=await fixture(plan,success,discovery);
    assert.equal(f.calls.length,0);
    for(const invalid of ["x"," https://evil.invalid ","-nginx","nginx!","nginx\n","nginx-"]) {
        f.change("public-oci-query",invalid);
        assert.ok(f.byId("public-oci-search").disabled);
        await searchUi(f);
    }
    assert.equal(f.calls.length,0);
    f.change("public-oci-query","  NGINX   Alpine  ");
    assert.ok(!f.byId("public-oci-search").disabled);
    await searchUi(f);
    assert.equal(f.calls[0].path,searchPath+"?q=nginx%20alpine&page=1");
    assert.equal(currentState(f,"public-oci-search-status"),"ready");
    assert.ok(visible(f.byId("public-oci-results")).includes("Непроверенный публичный образ"));
    assert.ok(!visible(f.host).includes("PRIVATE_RAW") && !visible(f.host).includes("evil.invalid"));
    assert.ok(f.byId("public-oci-prev").disabled && !f.byId("public-oci-next").disabled);
    for(let page=2;page<=5;page++){
        await f.byId("public-oci-next").handlers.click();
        assert.equal(f.calls.at(-1).path,searchPath+"?q=nginx%20alpine&page="+page);
    }
    assert.ok(f.byId("public-oci-next").disabled);
    await f.byId("public-oci-next").handlers.click(); assert.equal(f.calls.length,5);
    await f.byId("public-oci-prev").handlers.click();
    assert.equal(f.calls.at(-1).path,searchPath+"?q=nginx%20alpine&page=4");
    choose(f);
    assert.equal(f.calls.length,6);
    assert.ok(f.byId("public-oci-resolve").disabled);
    for(const invalid of ["",":tag","tag/part","tag\n"]){
        f.change("public-oci-tag",invalid);
        assert.ok(f.byId("public-oci-resolve").disabled);
        await resolveUi(f);
    }
    assert.equal(f.calls.length,6);
    f.change("public-oci-tag",tag);
    await resolveUi(f);
    assert.equal(f.byId("public-oci-reference").value,image);
    assert.equal(currentState(f,"public-oci-resolve-status"),"ready");
    assert.ok(!f.byId("public-oci-copy").disabled);
    assert.equal(f.clipboardWrites.length,0);
    await f.byId("public-oci-copy").handlers.click();
    assert.deepEqual(f.clipboardWrites,[image]);
    assert.ok(!visible(f.host).includes(ticket));
    const legacy=resolveReply();delete legacy.resolution_ticket;
    resolvePayload=legacy;await resolveUi(f);
    assert.equal(f.byId("public-oci-reference").value,image);
    f.change("public-oci-tag","changed");assert.ok(f.byId("public-oci-copy").disabled);
    assert.equal(f.byId("public-oci-reference").value,"");
    f.change("public-oci-tag",tag);
    for(const invalid of [
        {...resolveReply(),image_reference:"https://evil.invalid"},
        {...resolveReply(),repository:"other/repo"},
        {...resolveReply(),tag:"wrong-tag"},
        {...resolveReply(),platform:"linux/arm64"},
        {...resolveReply(),manifest_digest:"sha256:"+D+"\n"},
        {...resolveReply(),verification:"verified"},
        {...resolveReply(),resolution_ticket:ticket+"\n"},
        {...resolveReply(),resolution_ticket:"PRIVATE_RAW_PROVIDER"},
        {...resolveReply(),provider_url:"https://evil.invalid"},
    ]){
        resolvePayload=invalid;await resolveUi(f);
        assert.equal(currentState(f,"public-oci-resolve-status"),"invalid-response");
        assert.equal(f.byId("public-oci-reference").value,"");
        assert.ok(f.byId("public-oci-copy").disabled);
    }
    for(const [code,state] of [[400,"invalid"],[403,"denied"],[404,"unsupported"],[429,"rate-limited"],
        [502,"unavailable"],[504,"unavailable"]]){
        resolvePayload=Object.assign(new Error("RAW_SECRET"),{status:code});
        await resolveUi(f);assert.equal(currentState(f,"public-oci-resolve-status"),state);
        assert.ok(!visible(f.host).includes("RAW_SECRET"));
    }
    for(const invalid of [
        {...searchReply(),query:"other"}, {...searchReply(),page:2},
        {...searchReply(),registry:"evil.invalid"},
        {...searchReply(),results:[{...searchReply().results[0],repository:"library/nginx\n"}]},
        {...searchReply(),results:[{...searchReply().results[0],pulls:Infinity}]},
        {...searchReply(),results:[searchReply().results[0],searchReply().results[0]]},
        {...searchReply(),url:"https://evil.invalid"},
    ]){
        searchPayload=invalid;await searchUi(f);
        assert.equal(currentState(f,"public-oci-search-status"),"invalid-response");
        assert.ok(!visible(f.byId("public-oci-results")).includes("docker.io/"));
    }
    assert.ok(f.calls.every(c=>c.opts.method==="GET" && c.path.startsWith("/v1/catalog/public/")));

    // Delayed requests canceled or edited cannot restore old data. No
    // overlapping retries are allowed while the canceled one drains.
    let finish;
    f=await fixture(plan,success,()=>new Promise(resolve=>{finish=resolve;}));
    f.change("public-oci-query","nginx alpine");
    const pendingSearch=searchUi(f);
    assert.equal(currentState(f,"public-oci-search-status"),"loading");
    f.byId("public-oci-cancel").handlers.click();
    assert.equal(currentState(f,"public-oci-search-status"),"cancelled");
    assert.ok(f.byId("public-oci-search").disabled);
    await searchUi(f);assert.equal(f.calls.length,1);
    finish(searchReply());await pendingSearch;
    assert.equal(currentState(f,"public-oci-search-status"),"cancelled");
    assert.ok(!visible(f.byId("public-oci-results")).includes("docker.io/"));

    f=await fixture(plan,success,path=>path.startsWith(searchPath)?searchReply():new Promise(resolve=>{finish=resolve;}));
    f.change("public-oci-query","nginx alpine");await searchUi(f);choose(f);
    f.change("public-oci-tag",tag);
    const pendingResolve=resolveUi(f);
    assert.equal(currentState(f,"public-oci-resolve-status"),"loading");
    f.change("public-oci-tag","changed");
    finish(resolveReply());await pendingResolve;
    assert.equal(f.byId("public-oci-reference").value,"");assert.ok(f.byId("public-oci-copy").disabled);
    f.change("public-oci-tag",tag);
    const late=resolveUi(f);f.invalidateScope();finish(resolveReply());await late;
    assert.equal(f.byId("public-oci-reference").value,"");assert.ok(f.byId("public-oci-copy").disabled);


    const quayRepo="prometheus/prometheus", quayTag="v3.5.0";
    const quayImage="quay.io/"+quayRepo+"@sha256:"+D;
    const quayReceipt=()=>({registry:"quay.io",source:"quay_registry_manifest",repository:quayRepo,tag:quayTag,
        platform:"linux/amd64",index_digest:"sha256:"+"b".repeat(64),manifest_digest:"sha256:"+D,
        manifest_bytes:123,manifest_media_type:"application/vnd.oci.image.manifest.v1+json",
        image_reference:quayImage,verification:"manifest_bytes_verified_publisher_unverified",observed_at:time});
    const quayRun=async x=>x.byId("quay-form").handlers.submit({preventDefault(){}});
    let quayPayload=quayReceipt();
    f=await fixture(plan,success,async(path,opts)=>{
        assert.equal(path,"/v1/catalog/quay/resolve?repository=prometheus%2Fprometheus&tag=v3.5.0");
        assert.deepEqual(opts,{method:"GET",responseLimit:8192});
        if(quayPayload instanceof Error) throw quayPayload;
        return quayPayload;
    });
    assert.equal(f.calls.length,0);
    f.change("quay-tag",quayTag);
    for(const invalid of ["https://quay.io/foo/bar","Foo/bar","foo","foo/bar/extra","foo/bar\n"]){
        f.change("quay-repository",invalid);assert.ok(f.byId("quay-resolve").disabled);await quayRun(f);
    }
    assert.equal(f.calls.length,0);
    f.change("quay-repository",quayRepo);await quayRun(f);
    assert.equal(currentState(f,"quay-status"),"ready");
    assert.equal(f.byId("quay-reference").value,quayImage);
    assert.ok(visible(f.byId("quay-panel")).includes("Издатель не проверен"));
    await f.byId("quay-copy").handlers.click();assert.deepEqual(f.clipboardWrites,[quayImage]);
    for(const patch of [{index_digest:"sha256:bad"},{manifest_bytes:0},{manifest_bytes:131073},
        {manifest_media_type:"text/html"},{verification:"verified"},{platform:"linux/arm64"},
        {image_reference:"https://evil.invalid"},{resolution_ticket:"PRIVATE_RAW_PROVIDER"}]){
        quayPayload={...quayReceipt(),...patch};await quayRun(f);
        assert.equal(currentState(f,"quay-status"),"invalid-response");
        assert.equal(f.byId("quay-reference").value,"");assert.ok(f.byId("quay-copy").disabled);
        assert.ok(!visible(f.byId("quay-panel")).includes("PRIVATE_RAW_PROVIDER"));
    }
    for(const [code,state] of [[400,"invalid"],[403,"denied"],[404,"unsupported"],[429,"rate-limited"],[502,"unavailable"],[504,"unavailable"]]){
        quayPayload=Object.assign(new Error("RAW_SECRET"),{status:code});await quayRun(f);
        assert.equal(currentState(f,"quay-status"),state);assert.ok(!visible(f.host).includes("RAW_SECRET"));
    }
    f=await fixture(plan,success,()=>new Promise(resolve=>{finish=resolve;}));
    f.change("quay-repository",quayRepo);f.change("quay-tag",quayTag);
    let quayPending=quayRun(f);f.byId("quay-cancel").handlers.click();
    assert.equal(currentState(f,"quay-status"),"cancelled");assert.ok(f.byId("quay-resolve").disabled);
    await quayRun(f);assert.equal(f.calls.length,1);finish(quayReceipt());await quayPending;
    assert.equal(f.byId("quay-reference").value,"");
    quayPending=quayRun(f);f.change("quay-tag","other");finish(quayReceipt());await quayPending;
    assert.equal(f.byId("quay-reference").value,"");
    f.change("quay-tag",quayTag);quayPending=quayRun(f);f.invalidateScope();finish(quayReceipt());await quayPending;
    assert.equal(f.byId("quay-reference").value,"");assert.ok(f.byId("quay-copy").disabled);



    const quaySearchPath="/v1/catalog/quay/search";
    const quaySearchReply=(page=1)=>({registry:"quay.io",source:"quay_repository_search",query:"prometheus monitor",page,
        has_more:page<5,verification:"public_repository_candidates_unverified",observed_at:time,
        results:[{repository:quayRepo,kind:"repository",is_public:true,description:"PRIVATE_RAW_PROVIDER https://evil.invalid"}]});
    let quaySearchPayload=null, finishQuaySearch;
    const searchQuayUi=async x=>x.byId("quay-search-form").handlers.submit({preventDefault(){}});
    f=await fixture(plan,success,(path,opts)=>{
        if(path.startsWith(quaySearchPath+"?")) {
            assert.deepEqual(opts,{method:"GET",responseLimit:32768});
            assert.ok(path.startsWith(quaySearchPath+"?q=prometheus%20monitor&page="));
            if(quaySearchPayload instanceof Error) throw quaySearchPayload;
            return quaySearchPayload || quaySearchReply(Number(path.slice(path.lastIndexOf("=")+1)));
        }
        assert.equal(path,"/v1/catalog/quay/resolve?repository=prometheus%2Fprometheus&tag=v3.5.0");
        return quayReceipt();
    });
    assert.equal(f.calls.length,0);assert.ok(f.byId("quay-search").disabled);
    for(const invalid of ["x","https://evil.invalid","-abc","abc-","a".repeat(65)]){
        f.change("quay-search-query",invalid);assert.ok(f.byId("quay-search").disabled);await searchQuayUi(f);
    }
    assert.equal(f.calls.length,0);
    f.change("quay-search-query"," PROMETHEUS  Monitor ");await searchQuayUi(f);
    assert.equal(currentState(f,"quay-search-status"),"ready");
    assert.ok(visible(f.byId("quay-search-results")).includes("quay.io/"+quayRepo));
    assert.ok(!visible(f.host).includes("PRIVATE_RAW_PROVIDER")&&!visible(f.host).includes("evil.invalid"));
    for(let page=2;page<=5;page++){
        await f.byId("quay-search-next").handlers.click();
        assert.equal(f.calls.at(-1).path,quaySearchPath+"?q=prometheus%20monitor&page="+page);
    }
    assert.ok(f.byId("quay-search-next").disabled);await f.byId("quay-search-next").handlers.click();assert.equal(f.calls.length,5);
    await f.byId("quay-search-prev").handlers.click();assert.equal(f.calls.length,6);
    f.change("quay-tag",quayTag);
    nodes(f.host).find(n=>n.attrs["data-quay-repository"]===quayRepo).handlers.click();
    assert.equal(f.calls.length,6);assert.equal(f.byId("quay-repository").value,quayRepo);
    assert.equal(f.byId("quay-tag").value,"");assert.ok(f.byId("quay-resolve").disabled);
    assert.equal(f.byId("ghcr-repository").value,"");
    f.change("quay-tag",quayTag);await quayRun(f);assert.equal(f.byId("quay-reference").value,quayImage);
    for(const patch of [{registry:"ghcr.io"},{query:"wrong"},{page:2},{verification:"verified"},
        {results:[{...quaySearchReply().results[0],is_public:false}]},{results:[{...quaySearchReply().results[0],repository:"https://bad"}]},
        {results:[quaySearchReply().results[0],quaySearchReply().results[0]]},{results:[{...quaySearchReply().results[0],url:"https://evil.invalid"}]}]){
        quaySearchPayload={...quaySearchReply(),...patch};await searchQuayUi(f);
        assert.equal(currentState(f,"quay-search-status"),"invalid-response");
        assert.ok(!visible(f.byId("quay-search-results")).includes(quayRepo));
    }
    for(const [code,state] of [[400,"invalid"],[403,"denied"],[404,"unsupported"],[429,"rate-limited"],[502,"unavailable"],[504,"unavailable"]]){
        quaySearchPayload=Object.assign(new Error("RAW_SECRET"),{status:code});await searchQuayUi(f);
        assert.equal(currentState(f,"quay-search-status"),state);assert.ok(!visible(f.host).includes("RAW_SECRET"));
    }
    f=await fixture(plan,success,()=>new Promise(resolve=>{finishQuaySearch=resolve;}));
    f.change("quay-search-query","prometheus monitor");let qsPending=searchQuayUi(f);
    f.byId("quay-search-cancel").handlers.click();assert.equal(currentState(f,"quay-search-status"),"cancelled");
    assert.ok(f.byId("quay-search").disabled);await searchQuayUi(f);assert.equal(f.calls.length,1);
    finishQuaySearch(quaySearchReply());await qsPending;
    assert.ok(!visible(f.byId("quay-search-results")).includes(quayRepo));
    qsPending=searchQuayUi(f);f.change("quay-search-query","changed");finishQuaySearch(quaySearchReply());await qsPending;
    assert.ok(!visible(f.byId("quay-search-results")).includes(quayRepo));
    f.change("quay-search-query","prometheus monitor");qsPending=searchQuayUi(f);f.invalidateScope();
    finishQuaySearch(quaySearchReply());await qsPending;
    assert.ok(!visible(f.byId("quay-search-results")).includes(quayRepo));

    const ghcrRepo="home-assistant/home-assistant", ghcrTag="stable";
    const ghcrImage="ghcr.io/"+ghcrRepo+"@sha256:"+D;
    const ghcrReceipt=()=>({...quayReceipt(),registry:"ghcr.io",source:"ghcr_registry_manifest",
        repository:ghcrRepo,tag:ghcrTag,image_reference:ghcrImage});
    const ghcrRun=async x=>x.byId("ghcr-form").handlers.submit({preventDefault(){}});
    let ghcrPayload=ghcrReceipt(), finishGhcr;
    f=await fixture(plan,success,async(path,opts)=>{
        assert.deepEqual(opts,{method:"GET",responseLimit:8192});
        if(path==="/v1/catalog/quay/resolve?repository=prometheus%2Fprometheus&tag=v3.5.0") return quayReceipt();
        assert.equal(path,"/v1/catalog/ghcr/resolve?repository=home-assistant%2Fhome-assistant&tag=stable");
        if(ghcrPayload instanceof Error) throw ghcrPayload;
        return ghcrPayload;
    });
    assert.equal(f.calls.length,0);
    f.change("ghcr-tag",ghcrTag);f.change("ghcr-repository","https://ghcr.io/foo/bar");
    assert.ok(f.byId("ghcr-resolve").disabled);await ghcrRun(f);assert.equal(f.calls.length,0);
    f.change("quay-repository",quayRepo);f.change("quay-tag",quayTag);await quayRun(f);
    f.change("ghcr-repository",ghcrRepo);await ghcrRun(f);
    assert.equal(currentState(f,"ghcr-status"),"ready");
    assert.equal(f.byId("ghcr-reference").value,ghcrImage);
    assert.equal(f.byId("quay-reference").value,quayImage);
    await f.byId("ghcr-copy").handlers.click();assert.deepEqual(f.clipboardWrites,[ghcrImage]);
    for(const patch of [{registry:"quay.io"},{source:"quay_registry_manifest"},{image_reference:quayImage},
        {manifest_bytes:131073},{verification:"verified"},{resolution_ticket:"PRIVATE_RAW_PROVIDER"}]){
        ghcrPayload={...ghcrReceipt(),...patch};await ghcrRun(f);
        assert.equal(currentState(f,"ghcr-status"),"invalid-response");
        assert.ok(f.byId("ghcr-copy").disabled);assert.equal(f.byId("ghcr-reference").value,"");
        assert.equal(f.byId("quay-reference").value,quayImage);
        assert.ok(!visible(f.byId("ghcr-panel")).includes("PRIVATE_RAW_PROVIDER"));
    }
    for(const [code,state] of [[400,"invalid"],[403,"denied"],[404,"unsupported"],[429,"rate-limited"],[502,"unavailable"],[504,"unavailable"]]){
        ghcrPayload=Object.assign(new Error("RAW_SECRET"),{status:code});await ghcrRun(f);
        assert.equal(currentState(f,"ghcr-status"),state);assert.ok(!visible(f.host).includes("RAW_SECRET"));
    }
    f=await fixture(plan,success,path=>path.startsWith("/v1/catalog/quay/")?quayReceipt():
        new Promise(resolve=>{finishGhcr=resolve;}));
    f.change("ghcr-repository",ghcrRepo);f.change("ghcr-tag",ghcrTag);
    let ghcrPending=ghcrRun(f);f.byId("ghcr-cancel").handlers.click();
    assert.equal(currentState(f,"ghcr-status"),"cancelled");assert.ok(f.byId("ghcr-resolve").disabled);
    await ghcrRun(f);assert.equal(f.calls.length,1);
    f.change("quay-repository",quayRepo);f.change("quay-tag",quayTag);await quayRun(f);
    assert.equal(currentState(f,"quay-status"),"ready");
    finishGhcr(ghcrReceipt());await ghcrPending;assert.equal(f.byId("ghcr-reference").value,"");
    ghcrPending=ghcrRun(f);f.change("ghcr-tag","other");finishGhcr(ghcrReceipt());await ghcrPending;
    assert.equal(f.byId("ghcr-reference").value,"");
    f.change("ghcr-tag",ghcrTag);ghcrPending=ghcrRun(f);f.invalidateScope();finishGhcr(ghcrReceipt());await ghcrPending;
    assert.equal(f.byId("ghcr-reference").value,"");assert.ok(f.byId("ghcr-copy").disabled);

    const providerIndex="b".repeat(64), providerConfig="c".repeat(64), providerMac="d".repeat(64);
    const providerV1="v1."+ticket.split(".")[1]+"."+providerIndex+"."+providerMac;
    const providerV2="v2."+ticket.split(".")[1]+"."+providerIndex+"."+providerConfig+"."+providerMac;
    for(const [provider,repoName,tagName,receipt,imageRef] of [
        ["quay",quayRepo,quayTag,quayReceipt,quayImage],
        ["ghcr",ghcrRepo,ghcrTag,ghcrReceipt,ghcrImage]]){
        let responsePatch={}, inspectPatch={}, inspectError=null, installError=null;
        const registry=provider+".io";
        const path="/v1/catalog/"+provider;
        const get=path+"/resolve?repository="+encodeURIComponent(repoName)+"&tag="+tagName;
        const inspection=()=>({registry,repository:repoName,tag:tagName,platform:"linux/amd64",
            index_digest:"sha256:"+providerIndex,manifest_digest:"sha256:"+D,config_digest:"sha256:"+providerConfig,
            verification:"metadata_digest_verified",volumes:"none_declared",install_ticket:providerV2,...inspectPatch});
        const client=async(request,opts)=>{
            if(request===get)return {...receipt(),resolution_ticket:providerV1,...responsePatch};
            if(request===path+"/inspect"){
                assert.deepEqual(opts.body,{repository:repoName,tag:tagName,manifest_digest:"sha256:"+D,resolution_ticket:providerV1});
                if(inspectError)throw inspectError;return inspection();
            }
            if(request===path+"/plan"){
                assert.equal(opts.body.resolution_ticket,providerV2);
                if(installError)throw installError;return plan(opts.body);
            }
            if(request===path+"/apply"){
                assert.equal(opts.body.resolution_ticket,providerV2);return success(opts.body);
            }
            throw Error("unexpected provider route "+request);
        };
        async function selection(){
            const x=await fixture(plan,success,client);
            x.change(provider+"-repository",repoName);x.change(provider+"-tag",tagName);
            await x.byId(provider+"-form").handlers.submit({preventDefault(){}});
            return x;
        }
        const inspectUi=x=>x.byId(provider+"-install-inspect").handlers.click();
        const planProvider=x=>x.byId(provider+"-install-form").handlers.submit({preventDefault(){}});
        const applyProvider=x=>x.byId(provider+"-install-apply").handlers.click();
        f=await selection();assert.equal(f.calls.length,1);
        assert.ok(f.byId(provider+"-install-review").disabled);
        assert.ok(!f.byId(provider+"-install-inspect").disabled);
        f.change(provider+"-install-name","public-demo");await planProvider(f);assert.equal(f.calls.length,1);
        await inspectUi(f);assert.equal(currentState(f,provider+"-install-inspect-status"),"ready");
        assert.ok(!f.byId(provider+"-install-review").disabled);
        await planProvider(f);assert.equal(currentState(f,provider+"-install-status"),"ready");
        assert.deepEqual(f.calls.at(-1).opts.body,{repository:repoName,tag:tagName,manifest_digest:"sha256:"+D,resolution_ticket:providerV2,
            name:"public-demo",user_mode:"non_root_default",port:null,publish_acknowledged:false});
        f.confirms.push(false);await applyProvider(f);assert.equal(f.calls.length,3);
        assert.ok(!f.confirmationText.at(-1).includes(providerV2));
        await applyProvider(f);assert.equal(f.calls.length,4);assert.equal(currentState(f,provider+"-install-status"),"complete");
        assert.ok(f.byId(provider+"-install-review").disabled);
        await f.byId(provider+"-copy").handlers.click();assert.deepEqual(f.clipboardWrites,[imageRef]);
        assert.ok(!visible(f.host).includes(providerV1)&&!visible(f.host).includes(providerV2));
        f=await selection();await inspectUi(f);f.change(provider+"-install-name","public-demo");
        f.change(provider+"-install-user-mode","image_user_acknowledged");assert.ok(f.byId(provider+"-install-review").disabled);
        const ack=f.byId(provider+"-install-user-ack");ack.checked=true;ack.handlers.change();
        const pub=f.byId(provider+"-install-publish");pub.checked=true;pub.handlers.change();
        f.change(provider+"-install-host-port","8081");f.change(provider+"-install-container-port","80");
        assert.ok(f.byId(provider+"-install-review").disabled);
        const portAck=f.byId(provider+"-install-publish-ack");portAck.checked=true;portAck.handlers.change();
        await planProvider(f);assert.deepEqual(f.calls.at(-1).opts.body.port,{host_port:8081,container_port:80,protocol:"tcp"});
        assert.equal(f.calls.at(-1).opts.body.user_mode,"image_user_acknowledged");
        for(const patch of [{registry:"docker.io"},{index_digest:"sha256:"+"e".repeat(64)},
            {manifest_digest:"sha256:"+"e".repeat(64)},{config_digest:"sha256:"+"e".repeat(64)},
            {install_ticket:providerV1},{install_ticket:providerV2.replace(providerIndex,"e".repeat(64))},{volumes:"unknown"}]){
            inspectPatch=patch;f=await selection();await inspectUi(f);
            assert.equal(currentState(f,provider+"-install-inspect-status"),"invalid-response");
            assert.ok(f.byId(provider+"-install-review").disabled&&!f.byId(provider+"-copy").disabled);
        }
        inspectPatch={volumes:"declared",install_ticket:null};f=await selection();await inspectUi(f);
        assert.equal(currentState(f,provider+"-install-inspect-status"),"blocked");
        assert.ok(f.byId(provider+"-install-review").disabled);
        inspectPatch={};
        for(const [code,state] of [[409,"stale"],[404,"unsupported"],[429,"rate-limited"],[502,"unavailable"]]){
            inspectError=Object.assign(Error("PRIVATE_TICKET"),{status:code});f=await selection();await inspectUi(f);
            assert.equal(currentState(f,provider+"-install-inspect-status"),state);
            assert.ok(!visible(f.host).includes("PRIVATE_TICKET"));
        }
        inspectError=null;
        responsePatch={resolution_ticket:"v1."+ticket.split(".")[1]+"."+providerMac};
        f=await selection();assert.equal(currentState(f,provider+"-status"),"invalid-response");
        assert.ok(f.byId(provider+"-install-inspect").disabled);
        responsePatch={};
        installError=Object.assign(Error("PRIVATE_TICKET"),{status:409});
        f=await selection();await inspectUi(f);f.change(provider+"-install-name","public-demo");await planProvider(f);
        assert.equal(currentState(f,provider+"-install-status"),"stale");assert.ok(f.byId(provider+"-install-review").disabled);
        installError=null;
        // A late inspection after token/scope invalidation cannot enable installation.
        let resolveInspect;
        f=await fixture(plan,success,(request,opts)=>request===get?client(request,opts):new Promise(resolve=>{resolveInspect=resolve;}));
        f.change(provider+"-repository",repoName);f.change(provider+"-tag",tagName);
        await f.byId(provider+"-form").handlers.submit({preventDefault(){}});
        const pending=inspectUi(f);f.invalidateScope();resolveInspect(inspection());await pending;
        assert.ok(f.byId(provider+"-install-review").disabled);
    }

    // Separate guarded installer: exact ticket/body only in request memory,
    // default UID 1000, no implicit port/privilege and no generic fallback.
    const publicPlan="/v1/catalog/public/plan", publicApply="/v1/catalog/public/apply";
    const publicInspect="/v1/catalog/public/inspect", configDigest="sha256:"+"c".repeat(64);
    const installTicket="v2."+ticket.split(".")[1]+"."+configDigest.slice(7)+"."+"d".repeat(64);
    const inspectReceipt=()=>({registry:"docker.io",repository:repo,tag,platform:"linux/amd64",manifest_digest:"sha256:"+D,
        config_digest:configDigest,verification:"metadata_digest_verified",volumes:"none_declared",install_ticket:installTicket});
    let installationInspect=inspectReceipt;
    let installationPlan=plan, installationApply=success, installationResolve=resolveReply;
    const installerApi=async(path,opts)=>{
        if(path.startsWith(searchPath+"?"))return searchReply();
        if(path.startsWith(resolvePath+"?"))return installationResolve();
        if(path===publicInspect){
            assert.deepEqual(opts.body,{repository:repo,tag,manifest_digest:"sha256:"+D,resolution_ticket:ticket});
            return installationInspect();
        }
        if(path===publicPlan)return installationPlan(opts.body);
        if(path===publicApply)return installationApply(opts.body);
        throw Error("unexpected installer request");
    };
    async function selectedInstall(inspect=true){
        const x=await fixture(plan,success,installerApi);
        x.change("public-oci-query","nginx alpine");await searchUi(x);choose(x);
        x.change("public-oci-tag",tag);await resolveUi(x);
        if(inspect && !x.byId("public-oci-inspect").disabled) await x.byId("public-oci-inspect").handlers.click();
        return x;
    }
    const planUi=async f=>f.byId("public-install-form").handlers.submit({preventDefault(){}});
    const applyUi=async f=>f.byId("public-install-apply").handlers.click();
    f=await selectedInstall(false);
    assert.equal(f.calls.length,2);
    assert.ok(visible(f.byId("public-install-form")).includes("OCI VOLUME должен отсутствовать"));
    f.change("public-install-name","public-demo");await planUi(f);
    assert.equal(f.calls.length,2);assert.ok(f.byId("public-install-review").disabled);
    assert.ok(!f.byId("public-oci-copy").disabled && !f.byId("public-oci-inspect").disabled);
    for(const patch of [{volumes:"unknown"},{install_ticket:ticket},{config_digest:"sha256:"+"e".repeat(64)},
        {manifest_digest:"sha256:"+"f".repeat(64)},{install_ticket:"v2."+ticket.split(".")[1]+"."+"e".repeat(64)+"."+"d".repeat(64)},
        {install_ticket:"v2.99999999999."+configDigest.slice(7)+"."+"d".repeat(64)},{verification:"verified"}]){
        installationInspect=()=>({...inspectReceipt(),...patch});f=await selectedInstall();
        assert.equal(currentState(f,"public-oci-inspect-status"),"invalid-response");
        assert.ok(f.byId("public-install-review").disabled && !f.byId("public-oci-copy").disabled);
    }
    installationInspect=()=>({...inspectReceipt(),volumes:"declared",install_ticket:null});
    f=await selectedInstall();assert.equal(currentState(f,"public-oci-inspect-status"),"blocked");
    assert.ok(f.byId("public-install-review").disabled && f.byId("public-oci-inspect").disabled);
    assert.ok(!f.byId("public-oci-copy").disabled);
    for(const [code,state] of [[409,"stale"],[404,"unsupported"],[429,"rate-limited"],[502,"unavailable"],[504,"unavailable"]]){
        installationInspect=()=>{throw Object.assign(Error("PRIVATE_TICKET"),{status:code})};
        f=await selectedInstall();assert.equal(currentState(f,"public-oci-inspect-status"),state);
        assert.ok(f.byId("public-install-review").disabled && !f.byId("public-oci-copy").disabled);
        assert.ok(!visible(f.host).includes("PRIVATE_TICKET"));
    }
    let finishInspect;
    installationInspect=()=>new Promise(resolve=>{finishInspect=resolve;});
    f=await selectedInstall(false);let inspectPending=f.byId("public-oci-inspect").handlers.click();
    f.change("public-oci-tag","changed");finishInspect(inspectReceipt());await inspectPending;
    assert.ok(f.byId("public-install-review").disabled && f.byId("public-oci-copy").disabled);
    f=await selectedInstall(false);inspectPending=f.byId("public-oci-inspect").handlers.click();
    f.invalidateScope();finishInspect(inspectReceipt());await inspectPending;
    assert.ok(f.byId("public-install-review").disabled);
    installationInspect=inspectReceipt;
    f=await selectedInstall();
    assert.equal(f.calls.length,3);
    assert.ok(f.byId("public-install-review").disabled);
    assert.equal(f.byId("public-install-user-mode").value,"non_root_default");
    assert.ok(!f.byId("public-install-publish").checked);
    assert.ok(f.byId("public-install-host-port").disabled && f.byId("public-install-image-user-ack").disabled);
    f.change("public-install-name","public-demo");
    await planUi(f);
    const exact={repository:repo,tag,manifest_digest:"sha256:"+D,resolution_ticket:installTicket,name:"public-demo",
        user_mode:"non_root_default",port:null,publish_acknowledged:false};
    assert.equal(f.calls.at(-1).path,publicPlan);
    assert.deepEqual(f.calls.at(-1).opts.body,exact);
    assert.equal(currentState(f,"public-install-status"),"ready");
    assert.ok(visible(f.byId("public-install-review-output")).includes("отсутствие OCI VOLUME проверено") && visible(f.byId("public-install-review-output")).includes("резервное копирование не гарантируются"));
    assert.ok(!visible(f.host).includes(ticket) && !visible(f.host).includes(installTicket));
    f.confirms.push(false);await applyUi(f);
    assert.equal(f.calls.length,4);assert.equal(currentState(f,"public-install-status"),"ready");
    assert.ok(!f.confirmationText.at(-1).includes(ticket) && !f.confirmationText.at(-1).includes(installTicket) && f.confirmationText.at(-1).includes("1000:1000"));
    assert.ok(f.confirmationText.at(-1).includes("отсутствие OCI VOLUME проверено") && f.confirmationText.at(-1).includes("резервное копирование не гарантируются"));
    await applyUi(f);
    assert.equal(f.calls.at(-1).path,publicApply);
    assert.deepEqual(f.calls.at(-1).opts.body,{...exact,plan_digest:D});
    assert.equal(currentState(f,"public-install-status"),"complete");
    assert.ok(f.byId("public-install-review").disabled && f.byId("public-install-apply").disabled);
    await planUi(f);await applyUi(f);assert.equal(f.calls.length,5);
    await f.byId("public-oci-copy").handlers.click();assert.deepEqual(f.clipboardWrites,[image]);
    assert.ok(!visible(f.host).includes(ticket) && !visible(f.host).includes(installTicket));

    f=await selectedInstall();f.change("public-install-name","public-demo");
    f.change("public-install-user-mode","image_user_acknowledged");
    assert.ok(f.byId("public-install-review").disabled);
    const userAck=f.byId("public-install-image-user-ack");
    userAck.checked=true;userAck.handlers.change();
    const publish=f.byId("public-install-publish"), publishAck=f.byId("public-install-publish-ack");
    publish.checked=true;publish.handlers.change();
    f.change("public-install-host-port","8081");f.change("public-install-container-port","80");
    assert.ok(f.byId("public-install-review").disabled);
    publishAck.checked=true;publishAck.handlers.change();await planUi(f);
    assert.deepEqual(f.calls.at(-1).opts.body,{...exact,user_mode:"image_user_acknowledged",
        port:{host_port:8081,container_port:80,protocol:"tcp"},publish_acknowledged:true});
    f.confirms.push(false);await applyUi(f);
    assert.ok(f.confirmationText.at(-1).includes("UID 0"));
    f.byId("public-install-host-port").value="8082";await applyUi(f);
    assert.equal(f.calls.length,4);assert.ok(f.byId("public-install-apply").disabled);

    installationResolve=()=>{const {resolution_ticket,...legacy}=resolveReply();return legacy;};
    f=await selectedInstall();f.change("public-install-name","public-demo");await planUi(f);
    assert.equal(f.calls.length,2);assert.ok(f.byId("public-install-review").disabled);
    assert.ok(!f.byId("public-oci-copy").disabled);
    assert.equal(currentState(f,"public-install-status"),"unsupported");
    installationResolve=resolveReply;
    for(const alter of [p=>{delete p.plan_digest},p=>{p.entries[0].creates_cell=false},p=>{p.entries[0].action="match"},
        p=>{p.entries[0].pending_cell="pending"},p=>{p.maintenance_enabled=true}]){
        installationPlan=async body=>{const p=await plan(body);alter(p);return p;};
        f=await selectedInstall();f.change("public-install-name","public-demo");await planUi(f);
        assert.equal(currentState(f,"public-install-status"),"blocked");
        await applyUi(f);assert.equal(f.calls.length,4);
    }
    installationPlan=async()=>{throw Object.assign(Error("PRIVATE_TICKET"),{status:409})};
    f=await selectedInstall();f.change("public-install-name","public-demo");await planUi(f);
    assert.equal(currentState(f,"public-install-status"),"stale");
    assert.ok(f.byId("public-install-review").disabled);await planUi(f);assert.equal(f.calls.length,4);
    await resolveUi(f);assert.equal(f.calls.length,5); // explicit resolution only
    installationPlan=plan;
    installationApply=async()=>{throw Object.assign(Error("PRIVATE_TICKET"),{status:409})};
    f=await selectedInstall();f.change("public-install-name","public-demo");await planUi(f);await applyUi(f);
    assert.equal(currentState(f,"public-install-status"),"stale");
    assert.ok(f.byId("public-install-review").disabled);await applyUi(f);assert.equal(f.calls.length,5);
    assert.ok(!visible(f.host).includes("PRIVATE_TICKET"));
    installationApply=async()=>{throw Object.assign(Error("PRIVATE_TICKET"),{status:0})};
    f=await selectedInstall();f.change("public-install-name","public-demo");await planUi(f);await applyUi(f);
    assert.equal(currentState(f,"public-install-status"),"uncertain");
    assert.ok(f.byId("public-install-review").disabled);assert.equal(f.calls.length,5);
    installationApply=success;
    let finishPlan;
    installationPlan=body=>new Promise(resolve=>{finishPlan=async()=>resolve(await plan(body));});
    f=await selectedInstall();f.change("public-install-name","public-demo");
    const planPending=planUi(f);await Promise.resolve();await Promise.resolve();
    f.invalidateScope();await finishPlan();await planPending;
    assert.ok(f.byId("public-install-apply").disabled);
    assert.equal(f.calls.length,4);
}

// NODE_CLI
if (require.main === module) {
    const fs=require("node:fs"), path=require("node:path");
    testStore(fs.readFileSync(path.join(__dirname,"../crates/ironcelld/web/store.js"),"utf8"),
        require("node:assert/strict"),require("node:crypto").webcrypto,TextEncoder)
        .then(()=>console.log("Checked stateless/stateful store and public OCI metadata UI fixtures passed"),e=>{console.error(e);process.exitCode=1;});
}
