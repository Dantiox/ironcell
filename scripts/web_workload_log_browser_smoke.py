# SPDX-License-Identifier: AGPL-3.0-only
"""Synthetic browser log receipt after actual authorized disposable API GETs.
No real workload, log bytes, credential collection, network or mutation.
"""


def exercise_workload_logs(cdp, navigate, click, mark, writes_since, viewer):
    cdp.evaluate(r"""(() => {
        const original=window.fetch, t="2026-01-01T00:00:00Z";
        const fixture={original,replaced:false,changeAfter:false,reads:0,bad:null};
        window.__logFixture=fixture;
        const cell={name:"iso-log-fixture",created_at:t,kind:"isolated",state:"running",
            container_count:1,vcpus:1,memory_mib:128,pending_deployments:[]};
        const workload={name:"log-fixture",cell_name:cell.name,created_at:t,image:"alpine",
            state:"running",stack:null,vcpus:1,memory_mib:128,ports:[],placement:{reason:"explicit_isolated"}};
        window.fetch=async (input,options) => {
            const path=new URL(typeof input==="string"?input:input.url,location.href).pathname;
            const method=(options?.method||input.method||"GET").toUpperCase();
            const res=await original(input,options);
            if(method!=="GET")return res;
            let data;
            if(path==="/v1/containers"&&res.ok){
                data=[fixture.replaced?{...workload,created_at:"2026-01-02T00:00:00Z"}:workload];
            }else if(path==="/v1/cells"&&res.ok){
                data=[cell];
            }else if(path==="/v1/containers/log-fixture/logs"&&res.status===404){
                fixture.reads++;
                if(fixture.bad==="duplicate")return new Response('{"name":"log-fixture","logs":"x","lo\\u0067s":"y"}',
                    {status:200,headers:{"content-type":"application/json"}});
                if(fixture.bad==="partial")return new Response('{"name":"log-fixture","logs":"x"}',
                    {status:206,headers:{"content-type":"application/json"}});
                if(fixture.bad==="type")return new Response('{"name":"log-fixture","logs":"x"}',
                    {status:200,headers:{"content-type":"text/plain"}});
                data={name:workload.name,logs:fixture.reads===1?
                    "<img src=x onerror=alert(1)>\x1b[31m\nfixture fixture":
                    "container state: stopped\nlast_error: none"};
                if(fixture.changeAfter)fixture.replaced=true;
            }else return res;
            return new Response(JSON.stringify(data),{status:200,headers:{"content-type":"application/json"}});
        };
    })()""")
    try:
        navigate("containers", "#workload-filter-results")
        # The preceding fixture can leave Containers active; clicking its
        # active navigation button is intentionally a no-op. Refresh once
        # to read this fixture's inventory instead of the prior rendered DOM.
        cdp.evaluate("IC.refresh().then(()=>true)")
        action = '[data-container-name="log-fixture"] [data-action="logs"]'
        cdp.wait("!!document.querySelector('" + action + "')", "synthetic exact log workload")
        start = mark()
        click(action)
        if viewer:
            cdp.wait("document.querySelector('#workload-log-status')?.dataset.state==='denied'",
                     "viewer cannot request logs")
            assert mark() == start
            assert cdp.evaluate("window.__logFixture.reads===0")
        else:
            cdp.wait("document.querySelector('#workload-log-status')?.dataset.state==='received'",
                     "explicit bounded synthetic log received")
            assert cdp.evaluate("document.querySelector('#workload-log-text').textContent.includes('<img src=x onerror=alert(1)>')"
                                " && !document.querySelector('#workload-log-text img') && window.__logFixture.reads===1")
            assert cdp.evaluate(f"window.__smokeHttp.slice({start}).filter(x=>x.method==='GET').map(x=>x.path).join(',')"
                                "==='/v1/containers,/v1/containers/log-fixture/logs,/v1/containers'")
            before=mark()
            cdp.evaluate("document.querySelector('#workload-log-search').value='fixture';"
                         "document.querySelector('#workload-log-search').dispatchEvent(new Event('input'))")
            assert cdp.evaluate("document.querySelectorAll('#workload-log-text mark').length===2")
            assert mark()==before
            click("#workload-log-refresh")
            cdp.wait("document.querySelector('#workload-log-status')?.dataset.state==='possible-state'",
                     "fallback-like response truthfully labelled")
            for bad in ("duplicate", "partial", "type"):
                cdp.evaluate("window.__logFixture.bad='" + bad + "'")
                click("#workload-log-refresh")
                cdp.wait("document.querySelector('#workload-log-status')?.dataset.state==='invalid-response'",
                         "strict malformed log wire rejected")
                assert cdp.evaluate("!document.querySelector('#workload-log-text').textContent")
            cdp.evaluate("window.__logFixture.bad=null;window.__logFixture.changeAfter=true")
            click("#workload-log-refresh")
            cdp.wait("document.querySelector('#workload-log-status')?.dataset.state==='stale'",
                     "observed registry replacement hides response")
            assert cdp.evaluate("!document.querySelector('#workload-log-text').textContent")
            assert cdp.evaluate("document.querySelector('#workload-log-refresh').disabled")
        click("#workload-log-close")
        assert cdp.evaluate("document.querySelector('#workload-log-panel').hidden && !document.querySelector('#workload-log-text').textContent")
        assert writes_since(start)==[]
    finally:
        cdp.evaluate("window.fetch=window.__logFixture.original;delete window.__logFixture")
