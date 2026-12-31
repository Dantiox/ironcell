// SPDX-License-Identifier: AGPL-3.0-only
// Test the production Stacks view with a deterministic DOM/API fixture.
// No browser navigation, host access, storage, or real network requests.
async function testCheckedStack(source, assert, Encoder) {
    class Element {
        constructor(tag, attrs, children) {
            this.tag = tag; this.attrs = attrs; this.children = children; this.handlers = {};
            this.disabled = Boolean(attrs.disabled); this.value = attrs.value ?? ""; this.isConnected = true;
            this.id = attrs.id; this.textContent = "";
        }
        append(...items) { this.children.push(...items); }
        replaceChildren(...items) { this.children = items; }
        addEventListener(event, callback) { this.handlers[event] = callback; }
        setAttribute(name, value) { this.attrs[name] = value; }
        focus() {}
    }
    const nodes = element => [element, ...element.children.flatMap(item => item instanceof Element ? nodes(item) : [])];
    const visible = element => [element.textContent,
        ...element.children.map(item => item instanceof Element ? visible(item) : String(item ?? ""))].join(" ");
    const digest = "a".repeat(64);
    const manifest = { containers: [
        { name: "app", image: "alpine", user: "1000:1000", env: { SECRET_KEY: "SECRET_VALUE" } },
        { name: "other", image: "alpine", user: "1000:1000" },
    ] };
    const plan = {
        mode: "live_registered_preview", live_guest_checked: false, maintenance_enabled: false,
        persistence_healthy: true, plan_digest: digest, entries: [
            { entry: 1, name: "app", action: "create", registered_cell: null, registered_state: null,
                pending_cell: null, proposed_cell: "fixture-cell", creates_cell: true },
            { entry: 2, name: "other", action: "match", registered_cell: "prior-cell", registered_state: "stopped",
                pending_cell: null, proposed_cell: null, creates_cell: null },
        ],
    };
    const partial = { mode: "checked_registered_apply", complete: false, live_guest_checked: false, entries: [
        { entry: 1, name: "app", action: "failed", reason: "deployment_failed_or_uncertain",
            registered_cell: null, registered_state: null, pending_cell: "fixture-cell", failure_status: 503 },
        { entry: 2, name: "other", action: "skipped", reason: "earlier_entry_not_completed",
            registered_cell: "prior-cell", registered_state: "stopped", pending_cell: null, failure_status: null },
    ] };
    const complete = { mode: "checked_registered_apply", complete: true, live_guest_checked: false, entries: [
        { entry: 1, name: "app", action: "created", reason: "registered_deployment_created",
            registered_cell: "fixture-cell", registered_state: "running", pending_cell: null, failure_status: null },
        { entry: 2, name: "other", action: "matched", reason: "registered_spec_matches_noop",
            registered_cell: "prior-cell", registered_state: "stopped", pending_cell: null, failure_status: null },
    ] };

    async function fixture(planReply, applyReply) {
        const calls = [], views = new Map(), confirmations = [], confirmationText=[];
        const IC = {
            el: (tag, attrs, ...children) => new Element(tag, attrs, children),
            view: (id, _title, _description, render) => views.set(id, render),
            confirm: async message => {confirmationText.push(message);return confirmations.length ? confirmations.shift() : true;},
            api: async (path, opts) => {
                calls.push({path, opts});
                const result = path === "/v1/containers/plan" ? planReply :
                    path === "/v1/containers/apply" ? applyReply : new Error("unexpected request");
                if (result instanceof Error) throw result;
                return result;
            },
        };
        new Function("window", "IC", "TextEncoder", source)({IC}, IC, Encoder);
        const host = new Element("div", {}, []);
        await views.get("stacks")(host);
        const byId = id => nodes(host).find(element => element.id === id);
        const input = byId("stack-batch-manifest"), preview = byId("stack-batch-preview");
        const apply = byId("stack-batch-apply"), status = byId("stack-batch-status");
        const output = byId("stack-batch-result");
        const enter = (value = JSON.stringify(manifest)) => { input.value = value; input.handlers.input(); };
        const doPreview = async () => { await preview.handlers.click(); };
        const doApply = async () => { await apply.handlers.click(); };
        return { calls, confirmations, confirmationText, input, preview, apply, status, output, enter, doPreview, doApply };
    }

    // Older daemons cannot accidentally enable unguarded batch apply.
    let f = await fixture({...plan, plan_digest: undefined}, partial);
    f.enter(); await f.doPreview();
    assert.equal(f.status.attrs["data-state"], "plan-blocked");
    assert.equal(f.apply.disabled, true);
    assert.deepEqual(f.calls.map(c => c.path), ["/v1/containers/plan"]);

    // No API call on cancel; then exact digest and manifest sent once, with
    // no second preview or batch route. Partial receipt is truthful/redacted.
    f = await fixture(plan, partial);
    f.enter(); await f.doPreview();
    assert.equal(f.status.attrs["data-state"], "planned-ready");
    assert.equal(f.apply.disabled, false);
    f.confirmations.push(false);
    await f.doApply();
    assert.equal(f.calls.length, 1);
    assert.equal(f.status.attrs["data-state"], "planned-ready");
    await f.doApply();
    assert.deepEqual(f.calls.map(c => c.path), ["/v1/containers/plan", "/v1/containers/apply"]);
    assert.deepEqual(f.calls[1].opts.body, {plan_digest: digest, containers: manifest.containers});
    assert.equal(f.status.attrs["data-state"], "partial");
    assert.equal(f.input.value, "");
    assert.equal(f.apply.disabled, true);
    assert.ok(!visible(f.output).includes("SECRET_"));
    assert.deepEqual(nodes(f.output).filter(n => n.attrs["data-outcome"]).map(n => n.attrs["data-outcome"]), ["failed","skipped"]);

    f = await fixture(plan, complete);
    f.enter(); await f.doPreview(); await f.doApply();
    assert.equal(f.status.attrs["data-state"], "result");
    assert.deepEqual(nodes(f.output).filter(n => n.attrs["data-outcome"]).map(n => n.attrs["data-outcome"]), ["created","matched"]);
    assert.ok(visible(f.output).includes("без изменений"));

    // Explicit 409 differs from an uncertain transport or malformed receipt.
    f = await fixture(plan, Object.assign(new Error("SECRET_ERROR"),{status:409}));
    f.enter(); await f.doPreview(); await f.doApply();
    assert.equal(f.status.attrs["data-state"], "plan-drift");
    assert.equal(f.input.value, JSON.stringify(manifest));
    assert.equal(f.apply.disabled, true);
    assert.equal(f.preview.disabled, false);
    assert.ok(!f.status.textContent.includes("SECRET_"));

    f = await fixture(plan, Object.assign(new Error("SECRET_ERROR"),{status:0}));
    f.enter(); await f.doPreview(); await f.doApply();
    assert.equal(f.status.attrs["data-state"], "uncertain");
    assert.equal(f.input.value, "");
    assert.equal(f.apply.disabled, true);
    assert.equal(f.calls.length, 2);

    const malformed = {...complete, entries:[{...complete.entries[0], reason:"SECRET_ERROR"}, complete.entries[1]]};
    f = await fixture(plan, malformed);
    f.enter(); await f.doPreview(); await f.doApply();
    assert.equal(f.status.attrs["data-state"], "uncertain");
    assert.ok(!f.status.textContent.includes("SECRET_"));

    f = await fixture(Object.assign(new Error("SECRET_ERROR"),{status:403}), complete);
    f.enter(); await f.doPreview();
    assert.equal(f.status.attrs["data-state"], "denied");
    assert.equal(f.apply.disabled, true);

    f = await fixture(plan, complete);
    f.enter(); await f.doPreview();
    f.enter(JSON.stringify({...manifest, containers:[{...manifest.containers[0], image:"busybox"}, manifest.containers[1]]}));
    assert.equal(f.apply.disabled, true);
    f.enter('{"containers":[{"name":"app","image":"alpine","env":{"SECRET":"a","\\u0053ECRET":"b"}}]}');
    assert.equal(f.status.attrs["data-state"], "invalid");
    assert.equal(f.preview.disabled, true);
    assert.equal(f.calls.length, 1);

    // Explicit capability and bounded USER syntax mirror server validation.
    f = await fixture(plan, complete);
    f.enter(JSON.stringify({containers:[{name:"minimal",image:"alpine",user:"1000:1000",cap_add:["NET_BIND_SERVICE"]}]}));
    assert.equal(f.preview.disabled, false);
    for (const fields of [{user:"../root"}, {user:"4294967295"}, {user:"root:"},
                          {cap_add:["NET_BIND_SERVICE","NET_BIND_SERVICE"]}, {cap_add:["SYS_ADMIN"]}]) {
        f.enter(JSON.stringify({containers:[{name:"minimal",image:"alpine",...fields}]}));
        assert.equal(f.status.attrs["data-state"], "invalid");
        assert.equal(f.preview.disabled, true);
    }
    assert.equal(f.calls.length, 0);

    // Explicit isolated guest-only scope is not a public node reservation.
    const privateManifest={containers:[
        {...manifest.containers[0],placement:"isolated",publication_scope:"guest_only",
            ports:[{host_port:18080,container_port:8080,protocol:"tcp"}]},
        {...manifest.containers[1],ports:[{host_port:18080,container_port:80,protocol:"tcp"}]},
    ]};
    f=await fixture(plan,complete);
    f.enter(JSON.stringify(privateManifest));await f.doPreview();
    assert.equal(f.status.attrs["data-state"],"planned-ready");
    f.confirmations.push(false);await f.doApply();
    assert.equal(f.calls.length,1);assert.ok(f.confirmationText.at(-1).includes("не публикуются через DNAT"));
    await f.doApply();
    assert.deepEqual(f.calls[1].opts.body,{plan_digest:digest,containers:privateManifest.containers});
    f=await fixture(plan,complete);
    for(const entry of [{...privateManifest.containers[0],placement:"auto"},
        {...privateManifest.containers[0],publication_scope:"public"},
        {...privateManifest.containers[0],ports:[]}]){
        f.enter(JSON.stringify({containers:[entry]}));
        assert.equal(f.status.attrs["data-state"],"invalid");
    }
    assert.equal(f.calls.length,0);

    // Rejected or malformed digest never enables apply.
    f = await fixture({...plan, plan_digest: digest+"\n"}, complete);
    f.enter(); await f.doPreview();
    assert.equal(f.apply.disabled, true);
}

// NODE_CLI
if (require.main === module) {
    const fs = require("node:fs");
    const path = require("node:path");
    const source = fs.readFileSync(path.join(__dirname, "../crates/ironcelld/web/stacks.js"), "utf8");
    testCheckedStack(source, require("node:assert/strict"), TextEncoder).then(
        () => console.log("Checked Stacks UI fixtures passed"),
        error => { console.error(error); process.exitCode = 1; });
}
