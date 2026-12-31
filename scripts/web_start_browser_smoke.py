# SPDX-License-Identifier: AGPL-3.0-only
"""Actual Chromium presentation and stale-inventory start acceptance.

The fixture augments only authenticated, successful GET inventory responses
with a synthetic typed row. It does NOT create a registered workload or
intercept the start POST: a confirmed stale row must be rejected by the real
daemon without deployment fallback. The positive lifecycle is verified by
the separate host/guest test fixtures, not this presentation smoke.
"""
import json


def exercise_individual_start(cdp, navigate, click, mark, writes_since, wait_http, viewer):
    def actual_inventory():
        return cdp.evaluate("Promise.all([IC.api('/v1/cells'),IC.api('/v1/containers'),IC.api('/v1/ports')])"
                            ".then(xs=>xs.map(rows=>rows.map(r=>r.name??r.container_name).sort()))")

    baseline = actual_inventory()
    cdp.evaluate("""(() => {
        const original=window.fetch;
        const rec={name:'web-stale-typed',image:'ghcr.io/traefik/whoami@sha256:4f90b33ddca9c4d4f06527070d6e503b16d71016edea036842be2a84e60c91cb',
            runtime_profile:'whoami_readonly_v1',cell_name:'iso-web-stale-typed',state:'stopped',
            vcpus:1,memory_mib:128,ports:[],placement:{reason:'explicit_isolated'}};
        const cell={name:rec.cell_name,kind:'isolated',state:'running',ip_address:'10.77.0.77',
            pid:123,process_identity:{boot_id:'fixture',start_ticks:1},container_count:1,
            vcpus:2,memory_mib:1024,reserved_memory_mib:128,disk_gib:8};
        const fixture={original,posts:0,empty:true};
        window.__individualStartFixture=fixture;
        window.fetch=async (input,options) => {
            const path=new URL(typeof input==='string'?input:input.url,location.href).pathname;
            const method=(options?.method||input.method||'GET').toUpperCase();
            if(method==='POST' && path==='/v1/containers/web-stale-typed/start'){
                fixture.posts++;fixture.empty=fixture.empty && options.body===undefined;
            }
            const result=await original(input,options);
            if(method!=='GET'||!result.ok||!['/v1/cells','/v1/containers'].includes(path))return result;
            const rows=await result.json();
            if(!Array.isArray(rows))throw Error('invalid fixture inventory');
            const headers=new Headers(result.headers);headers.delete('content-length');
            return new Response(JSON.stringify([...rows,path==='/v1/cells'?cell:rec]),{status:200,headers});
        };
        return true;
    })()""")
    selector = '[data-container-name="web-stale-typed"] [data-action="start"]'
    try:
        start = mark()
        navigate("containers", "#container-deploy-form")
        # If already on Containers, explicitly refresh the view so the
        # stale synthetic GET row is rendered rather than reused DOM.
        cdp.evaluate("IC.refresh().then(()=>true)")
        try:
            cdp.wait("!!document.querySelector(" + json.dumps(selector) + ")", "typed start control")
        except AssertionError as error:
            info=cdp.evaluate("({render:document.querySelector('.view-render')?.dataset.renderView,"
                              "fixtureRow:!!document.querySelector('[data-container-name=web-stale-typed]'),"
                              "hasStart:!!document.querySelector('[data-action=start]'),"
                              "hasForm:!!document.querySelector('#container-deploy-form')})")
            raise AssertionError(f"{error}; rendering status {info}") from error
        disabled = cdp.evaluate("document.querySelector(" + json.dumps(selector) + ").disabled")
        assert disabled is viewer, "role hint must disable Viewer start"
        assert writes_since(start) == []
        if viewer:
            click(selector)
            assert writes_since(start) == [], "Viewer control must not POST"
            return
        click(selector)
        cdp.wait("document.querySelector('#confirm-dialog')?.open === true", "explicit existing-object start confirmation")
        assert cdp.evaluate("document.querySelector('#confirm-dialog').innerText.includes('контейнер не пересоздаётся') && "
                            "document.querySelector('#confirm-dialog').innerText.includes('соседние нагрузки не запускаются')")
        click("#confirm-cancel")
        cdp.wait("document.querySelector('#confirm-dialog')?.open === false", "cancelled existing start")
        assert writes_since(start) == [] and cdp.evaluate("window.__individualStartFixture.posts===0")
        click(selector)
        cdp.wait("document.querySelector('#confirm-dialog')?.open === true", "confirmed stale existing start")
        click("#confirm-accept")
        wait_http(start,"POST","/v1/containers/web-stale-typed/start",404)
        assert cdp.evaluate("window.__individualStartFixture.posts===1 && window.__individualStartFixture.empty")
        assert writes_since(start) == [{"method":"POST","path":"/v1/containers/web-stale-typed/start","status":404}]
    finally:
        cdp.evaluate("""(() => {
            const fixture=window.__individualStartFixture;
            if(fixture)window.fetch=fixture.original;
            delete window.__individualStartFixture;
        })()""")
        assert actual_inventory() == baseline
