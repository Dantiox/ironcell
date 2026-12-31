# SPDX-License-Identifier: AGPL-3.0-only
"""Actual-browser extension for the disposable web_browser_smoke fixture.

Call exercise_named_volume_panel(cdp, navigate, click, mark, writes_since,
wait_http) in its authenticated Admin/open-maintenance section. Uses real
bundled scripts and read-only registered planning. Never creates a cell,
deploys a workload, or advances inventory schema.
"""
import json


def exercise_named_volume_panel(cdp, navigate, click, mark, writes_since, wait_http):
    def exists(selector):
        return "!!document.querySelector(" + json.dumps(selector) + ")"

    def set_value(selector, value):
        cdp.evaluate("(()=>{const e=document.querySelector(" + json.dumps(selector) +
                     ");e.value=" + json.dumps(value) +
                     ";e.dispatchEvent(new Event('input',{bubbles:true}));"
                     "e.dispatchEvent(new Event('change',{bubbles:true}));})()")

    def inventory():
        return cdp.evaluate("Promise.all([IC.api('/v1/cells'),IC.api('/v1/containers')])"
                            ".then(xs=>xs.map(rows=>rows.map(r=>r.name).sort()))")

    baseline = inventory()
    navigate("containers", "#container-deploy-form")
    cdp.wait(exists("#container-volume-claims"), "named volume input")
    assert cdp.evaluate("document.querySelector('#container-volume-warning').innerText.includes('схему v2')")
    form = "#container-deploy-form"
    set_value(form + " [name=name]", "web-volume-preview")
    set_value(form + " [name=image]", "alpine")
    set_value(form + " [name=placement]", "isolated")
    set_value("#container-volume-claims", "data:/data")
    start = mark()
    click(form + " button[type=submit]")
    assert cdp.evaluate("document.querySelector(\'#confirm-dialog\')?.open === false")
    assert writes_since(start) == [], "missing USER intent must not send a request"
    click("#container-identity-ack")
    click(form + " button[type=submit]")
    cdp.wait("document.querySelector('#confirm-dialog')?.open === true", "volume retention confirmation")
    assert cdp.evaluate("document.querySelector('#confirm-dialog').innerText.includes('схему v2')")
    click("#confirm-cancel")
    cdp.wait("document.querySelector('#confirm-dialog')?.open === false", "volume deployment cancelled")
    assert writes_since(start) == [], "cancel must not POST a deployment"
    assert inventory() == baseline

    navigate("stacks", "#stack-batch-manifest")
    assert cdp.evaluate("document.querySelector('#stack-volume-warning').innerText.includes('схему v2')")
    manifest = {"containers": [{"name": "web-volume-preview", "image": "alpine",
                                "placement": "auto", "user": "1000:1000", "volumes": ["data:/data"]}]}
    set_value("#stack-batch-manifest", json.dumps(manifest))
    assert cdp.evaluate("document.querySelector('#stack-batch-preview').disabled")
    manifest["containers"][0]["placement"] = "isolated"
    set_value("#stack-batch-manifest", json.dumps(manifest))
    cdp.wait("!document.querySelector('#stack-batch-preview').disabled", "valid isolated volume plan")
    start = mark()
    click("#stack-batch-preview")
    cdp.wait("document.querySelector('#confirm-dialog')?.open === true", "preview confirmation")
    click("#confirm-accept")
    wait_http(start, "POST", "/v1/containers/plan", 200)
    cdp.wait("!document.querySelector('#stack-batch-apply').disabled", "checked volume plan ready")
    click("#stack-batch-apply")
    cdp.wait("document.querySelector('#confirm-dialog')?.open === true", "checked volume apply confirmation")
    assert cdp.evaluate("document.querySelector('#confirm-dialog').innerText.includes('схему v2')")
    click("#confirm-cancel")
    cdp.wait("document.querySelector('#confirm-dialog')?.open === false", "volume apply cancelled")
    cdp.wait("!document.querySelector('#stack-batch-apply').disabled", "checked plan remains ready")
    observed = writes_since(start)
    assert len(observed) == 1 and observed[0]["path"] == "/v1/containers/plan"
    assert inventory() == baseline
    exercise_volume_observation(cdp, navigate, click, mark, writes_since)


def exercise_volume_observation(cdp, navigate, click, mark, writes_since):
    """Actual Chromium DOM/shell with deterministic observations, no guest.

    The real daemon remains untouched. Intercept only collection and fake
    workload observation GETs in this disposable page; restore fetch after
    the test. The mandatory KVM fixture exercises the actual guest endpoint.
    """
    baseline = cdp.evaluate("Promise.all([IC.api('/v1/cells'),IC.api('/v1/containers')])"
                            ".then(xs=>xs.map(rows=>rows.map(r=>r.name).sort()))")
    cdp.evaluate("""(() => {
        const original = window.fetch;
        const fixture = {mode:"verified", reads:0, release:null, original};
        window.__volumeObservationFixture = fixture;
        const record = {name:"web-volume-observation", image:"alpine", cell_name:"mock-cell",
            state:"running", volumes:["data:/data"], vcpus:1, memory_mib:128, ports:[]};
        const payload = (data,status=200) => new Response(JSON.stringify(data),{
            status,headers:{"Content-Type":"application/json","Cache-Control":"no-store"}});
        window.fetch = async (input, options) => {
            const path = new URL(typeof input==="string"?input:input.url,location.origin).pathname;
            const method = (options?.method || "GET").toUpperCase();
            if (method==="GET" && path==="/v1/containers") return payload([record]);
            if (path!=="/v1/containers/web-volume-observation/volumes") return original(input,options);
            if (method!=="GET" || options.body!==undefined || options.cache!=="no-store")
                throw new Error("unexpected observation request");
            fixture.reads++;
            const valid={name:record.name,declared_claims:["data"],status:"verified_metadata",reason:"metadata_matches"};
            if(fixture.mode==="delayed") await new Promise(resolve=>{fixture.release=resolve;});
            if(fixture.mode==="denied") return payload({error:"PRIVATE_RAW_ERROR"},403);
            if(fixture.mode==="missing") return payload({error:"PRIVATE_RAW_ERROR"},404);
            if(fixture.mode==="unknown") return payload({...valid,status:"unknown",reason:"guest_capability_unavailable"});
            if(fixture.mode==="invalid") return payload({...valid,mountpoint:"/PRIVATE_RAW_ERROR"});
            return payload(valid);
        };
        return true;
    })()""")
    start = mark()
    control = '[data-action="observe-volumes"]'
    state = lambda value: f'document.querySelector(\'[data-volume-observation="{value}"]\')'
    try:
        navigate("containers", control)
        cdp.wait("!!" + state("idle"), "declared-only initial observation")
        assert cdp.evaluate("window.__volumeObservationFixture.reads===0")
        for mode, expected, message in (
            ("verified", "verified", "текущему реестру узла на момент проверки"),
            ("unknown", "unknown", "Версия гостевого агента"),
            ("denied", "denied", "Недостаточно прав"),
            ("missing", "unsupported", "либо нагрузка уже удалена"),
            ("invalid", "invalid-response", "Не удалось подтвердить"),
        ):
            cdp.evaluate("window.__volumeObservationFixture.mode=" + json.dumps(mode))
            click(control)
            cdp.wait("!!" + state(expected), "observation state " + expected)
            assert cdp.evaluate(state(expected) + ".innerText.includes(" + json.dumps(message) + ")")
            if mode == "verified":
                assert cdp.evaluate(state(expected) + ".innerText.includes('совпадение путей на экране не проверяется')")
                assert cdp.evaluate(state(expected) + ".innerText.includes('Обновите раздел')")
            assert cdp.evaluate("!document.querySelector('#view-content').innerText.includes('PRIVATE_RAW_ERROR')")
        assert cdp.evaluate("window.__volumeObservationFixture.reads===5")
        cdp.evaluate("window.__volumeObservationFixture.mode='delayed'")
        click(control)
        cdp.wait("typeof window.__volumeObservationFixture.release==='function'", "delayed observation started")
        assert cdp.evaluate(f"document.querySelector('{control}').disabled")
        navigate("ports", "#view-content")
        # Return the late successful receipt against the departed scope.
        cdp.evaluate("window.__volumeObservationFixture.release()")
        navigate("containers", control)
        cdp.wait("!!" + state("idle"), "new render has no stale observation")
        assert cdp.evaluate("!document.querySelector('[data-volume-observation=verified]')")
        assert cdp.evaluate("window.__volumeObservationFixture.reads===6")
        assert writes_since(start) == [], "mock observation UI must not send real writes"
    finally:
        cdp.evaluate("""(() => {
            const fixture=window.__volumeObservationFixture;
            if(fixture?.release) fixture.release();
            if(fixture) window.fetch=fixture.original;
            delete window.__volumeObservationFixture;
        })()""")
    # Clicking the currently active navigation entry is intentionally a
    # no-op. Explicit refresh restores real inventory after the mock.
    cdp.evaluate("IC.refresh().then(()=>true)")
    cdp.wait("!!document.querySelector('#container-deploy-form')", "real inventory restored")
    assert cdp.evaluate("!document.querySelector('[data-action=observe-volumes]')")
    assert baseline == cdp.evaluate("Promise.all([IC.api('/v1/cells'),IC.api('/v1/containers')])"
                                    ".then(xs=>xs.map(rows=>rows.map(r=>r.name).sort()))")
