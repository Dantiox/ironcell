# SPDX-License-Identifier: AGPL-3.0-only
"""Actual Chromium UI discovery acceptance without a live external provider.

The local, real management route must reject an invalid query. Valid
public search/resolve receipts are deterministic browser-only fixtures;
no registry credentials, provider calls, image pulls or deployments occur.
Backend transport/normalization have independent tests.
"""
import json


def exercise_public_oci(cdp, navigate, click, mark, writes_since, wait_http):
    navigate("store", "#public-oci-panel")
    baseline = cdp.evaluate("Promise.all([IC.api('/v1/cells'),IC.api('/v1/containers')])"
                            ".then(xs=>xs.map(rows=>rows.map(r=>r.name).sort()))")
    start = mark()
    assert cdp.evaluate("IC.api('/v1/catalog/public/search?q=x&page=1',"
                        "{responseLimit:4096}).then(()=>false,e=>e.status===400)")
    wait_http(start, "GET", "/v1/catalog/public/search", 400)
    assert cdp.evaluate("document.querySelector('#public-oci-search').disabled")
    cdp.evaluate("""(() => {
        const original=window.fetch;
        const fixture={original,requests:[],mode:"ready",release:null};
        window.__publicOciFixture=fixture;
        const digest="sha256:"+"a".repeat(64), repo="library/nginx";
        const observed="2026-12-30T12:00:00Z";
        const response=(data,status=200)=>new Response(JSON.stringify(data),{
            status,headers:{"Content-Type":"application/json","Cache-Control":"no-store"}});
        window.fetch=async (input,options) => {
            const url=new URL(typeof input==="string"?input:input.url,location.origin);
            if(!url.pathname.startsWith("/v1/catalog/public/")) return original(input,options);
            if(options.method!=="GET" || options.body!==undefined || options.cache!=="no-store")
                throw new Error("unexpected discovery request");
            // Only synthetic path/parameters, never bearer or response headers.
            fixture.requests.push({path:url.pathname,q:url.searchParams.get("q"),
                page:url.searchParams.get("page"),repo:url.searchParams.get("repository"),
                tag:url.searchParams.get("tag")});
            if(fixture.mode==="delay") await new Promise(resolve=>{fixture.release=resolve;});
            if(fixture.mode==="throttle") return response({error:"PRIVATE_RAW_PROVIDER"},429);
            if(url.pathname.endsWith("/search")) {
                const page=Number(url.searchParams.get("page"));
                return response({registry:"docker.io",source:"docker_hub_search",
                    query:url.searchParams.get("q"),page,has_more:page<5,observed_at:observed,
                    results:[{repository:repo,official:true,stars:5,pulls:100,
                              description:"PRIVATE_RAW_PROVIDER <script> https://evil.invalid"}]});
            }
            if(fixture.mode==="missing") return response({error:"PRIVATE_RAW_PROVIDER"},404);
            const result={registry:"docker.io",source:"docker_hub_tag_metadata",repository:repo,
                tag:url.searchParams.get("tag"),platform:"linux/amd64",manifest_digest:digest,
                image_reference:"docker.io/"+repo+"@"+digest,verification:"registry_reported_unverified",
                observed_at:observed,resolution_ticket:"v1.1798632300."+"b".repeat(64)};
            if(fixture.mode==="invalid") result.image_reference="https://evil.invalid";
            return response(result);
        };
        return true;
    })()""")

    def change(selector, value):
        cdp.evaluate("(()=>{const e=document.querySelector(" + json.dumps(selector) +
                     ");e.value=" + json.dumps(value) +
                     ";e.dispatchEvent(new Event('input',{bubbles:true}));})()")

    def state(selector, name, description):
        cdp.wait("document.querySelector(" + json.dumps(selector) + ")?.dataset.state === " +
                 json.dumps(name), description)

    start = mark()
    try:
        assert cdp.evaluate("window.__publicOciFixture.requests.length===0")
        change("#public-oci-query", "https://evil.invalid")
        assert cdp.evaluate("document.querySelector('#public-oci-search').disabled")
        change("#public-oci-query", "  NGINX   Alpine  ")
        click("#public-oci-search")
        state("#public-oci-search-status", "ready", "public search result")
        assert cdp.evaluate("window.__publicOciFixture.requests[0].q==='nginx alpine' && "
                            "window.__publicOciFixture.requests[0].page==='1'")
        assert cdp.evaluate("!document.querySelector('#public-oci-panel').innerText.includes('PRIVATE_RAW_PROVIDER') && "
                            "!document.querySelector('#public-oci-panel').innerText.includes('evil.invalid')")
        assert cdp.evaluate("document.querySelector('#public-oci-results').innerText.includes('Непроверенный публичный образ')")
        click("#public-oci-next")
        state("#public-oci-search-status", "ready", "explicit next search page")
        assert cdp.evaluate("window.__publicOciFixture.requests.at(-1).page==='2'")
        click('[data-public-repository="library/nginx"]')
        assert cdp.evaluate("window.__publicOciFixture.requests.length===2 && document.querySelector('#public-oci-resolve').disabled")
        change("#public-oci-tag", "Stable-Alpine")
        click("#public-oci-resolve")
        state("#public-oci-resolve-status", "ready", "explicit tag metadata result")
        assert cdp.evaluate("window.__publicOciFixture.requests.at(-1).tag==='Stable-Alpine' && "
                            "window.__publicOciFixture.requests.at(-1).repo==='library/nginx'")
        assert cdp.evaluate("document.querySelector('#public-oci-reference').value==='docker.io/library/nginx@sha256:'+'a'.repeat(64) && "
                            "!document.querySelector('#public-oci-copy').disabled")
        assert cdp.evaluate("!document.querySelector('#public-oci-panel').innerText.includes('v1.1798632300.')")
        # No OS clipboard interaction is needed for this browser fixture.
        for mode, expected in (("invalid","invalid-response"),("missing","unsupported"),("throttle","rate-limited")):
            cdp.evaluate("window.__publicOciFixture.mode=" + json.dumps(mode))
            click("#public-oci-resolve")
            state("#public-oci-resolve-status", expected, "redacted resolution failure")
            assert cdp.evaluate("document.querySelector('#public-oci-reference').value==='' && "
                                "document.querySelector('#public-oci-copy').disabled && "
                                "!document.querySelector('#public-oci-panel').innerText.includes('PRIVATE_RAW_PROVIDER')")
        cdp.evaluate("window.__publicOciFixture.mode='delay'")
        click("#public-oci-search")
        cdp.wait("typeof window.__publicOciFixture.release==='function'", "delayed search pending")
        click("#public-oci-cancel")
        state("#public-oci-search-status", "cancelled", "explicit cancellation")
        cdp.evaluate("window.__publicOciFixture.release()")
        cdp.wait("!document.querySelector('#public-oci-search').disabled", "cancelled search drained")
        assert cdp.evaluate("!document.querySelector('[data-public-repository]')")

        # A late response after navigation must not populate a new view.
        cdp.evaluate("window.__publicOciFixture.release=null")
        click("#public-oci-search")
        cdp.wait("typeof window.__publicOciFixture.release==='function'", "second delayed search")
        navigate("ports", "#view-content")
        cdp.evaluate("window.__publicOciFixture.release()")
        navigate("store", "#public-oci-panel")
        state("#public-oci-search-status", "idle", "new public view remains idle")
        assert cdp.evaluate("document.querySelector('#public-oci-reference').value==='' && "
                            "!document.querySelector('[data-public-repository]')")
        assert writes_since(start) == [], "metadata UI sent a real write"
    finally:
        cdp.evaluate("""(() => {
            const fixture=window.__publicOciFixture;
            if(fixture?.release) fixture.release();
            if(fixture) window.fetch=fixture.original;
            delete window.__publicOciFixture;
        })()""")
    assert baseline == cdp.evaluate("Promise.all([IC.api('/v1/cells'),IC.api('/v1/containers')])"
                                    ".then(xs=>xs.map(rows=>rows.map(r=>r.name).sort()))")
