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
    # The real guarded plan route rejects malformed descriptor before
    # consuming a ticket or allocating resources.
    start = mark()
    assert cdp.evaluate("IC.api('/v1/catalog/public/plan',{method:'POST',body:{},responseLimit:4096}).then(()=>false,e=>e.status===400)")
    wait_http(start, "POST", "/v1/catalog/public/plan", 400)
    start = mark()
    assert cdp.evaluate("IC.api('/v1/catalog/quay/resolve?repository=bad&tag=x',{responseLimit:4096}).then(()=>false,e=>e.status===400)")
    wait_http(start, "GET", "/v1/catalog/quay/resolve", 400)
    start = mark()
    assert cdp.evaluate("IC.api('/v1/catalog/ghcr/resolve?repository=bad&tag=x',{responseLimit:4096}).then(()=>false,e=>e.status===400)")
    wait_http(start, "GET", "/v1/catalog/ghcr/resolve", 400)
    start = mark()
    assert cdp.evaluate("IC.api('/v1/catalog/public/inspect',{method:'POST',body:{},responseLimit:4096}).then(()=>false,e=>e.status===400)")
    wait_http(start, "POST", "/v1/catalog/public/inspect", 400)
    start = mark()
    assert cdp.evaluate("IC.api('/v1/catalog/quay/search?q=x&page=1',{responseLimit:4096}).then(()=>false,e=>e.status===400)")
    wait_http(start, "GET", "/v1/catalog/quay/search", 400)
    for provider in ("quay","ghcr"):
        start = mark()
        endpoint = "/v1/catalog/"+provider+"/inspect"
        assert cdp.evaluate("IC.api("+json.dumps(endpoint)+",{method:'POST',body:{},responseLimit:4096}).then(()=>false,e=>e.status===400)")
        wait_http(start, "POST", endpoint, 400)
    assert cdp.evaluate("document.querySelector('#public-oci-search').disabled")
    cdp.evaluate("""(() => {
        const original=window.fetch;
        const fixture={original,requests:[],mode:"ready",release:null};
        window.__publicOciFixture=fixture;
        const digest="sha256:"+"a".repeat(64), repo="library/nginx";
        const observed="2026-12-30T12:00:00Z";
        const ticket="v1.1798632300."+"b".repeat(64);
        const configDigest="sha256:"+"c".repeat(64), installTicket="v2.1798632300."+"c".repeat(64)+"."+"d".repeat(64);
        const response=(data,status=200)=>new Response(JSON.stringify(data),{
            status,headers:{"Content-Type":"application/json","Cache-Control":"no-store"}});
        window.fetch=async (input,options) => {
            const url=new URL(typeof input==="string"?input:input.url,location.origin);


            if(url.pathname==="/v1/catalog/quay/search") {
                if(options.method!=="GET" || options.body!==undefined || options.cache!=="no-store" ||
                    url.searchParams.get("q")!=="prometheus monitor") throw new Error("unexpected Quay search request");
                const page=Number(url.searchParams.get("page"));
                fixture.requests.push({path:url.pathname,method:"GET",page});
                if(fixture.mode==="delay") await new Promise(resolve=>{fixture.release=resolve;});
                if(fixture.mode==="throttle") return response({error:"PRIVATE_RAW_PROVIDER"},429);
                const r={registry:"quay.io",source:"quay_repository_search",query:"prometheus monitor",page,has_more:page<5,
                    results:[{repository:"prometheus/prometheus",kind:"repository",is_public:true,description:"PRIVATE_RAW_PROVIDER https://evil.invalid"}],
                    verification:"public_repository_candidates_unverified",observed_at:observed};
                if(fixture.mode==="invalid") r.results[0].is_public=false;
                return response(r);
            }
            if(url.pathname==="/v1/catalog/quay/resolve") {
                if(options.method!=="GET" || options.body!==undefined || options.cache!=="no-store" ||
                    url.searchParams.get("repository")!=="prometheus/prometheus" ||
                    url.searchParams.get("tag")!=="v3.5.0") throw new Error("unexpected Quay request");
                fixture.requests.push({path:url.pathname,method:"GET"});
                if(fixture.mode==="delay") await new Promise(resolve=>{fixture.release=resolve;});
                if(fixture.mode==="throttle") return response({error:"PRIVATE_RAW_PROVIDER"},429);
                const r={registry:"quay.io",source:"quay_registry_manifest",repository:"prometheus/prometheus",
                    tag:"v3.5.0",platform:"linux/amd64",index_digest:"sha256:"+"b".repeat(64),manifest_digest:digest,
                    manifest_bytes:123,manifest_media_type:"application/vnd.oci.image.manifest.v1+json",
                    image_reference:"quay.io/prometheus/prometheus@"+digest,verification:"manifest_bytes_verified_publisher_unverified",
                    observed_at:observed,resolution_ticket:"v1.1798632300."+"b".repeat(64)+"."+"a".repeat(64)};
                if(fixture.mode==="invalid") r.image_reference="https://evil.invalid";
                return response(r);
            }

            if(url.pathname==="/v1/catalog/ghcr/resolve") {
                if(options.method!=="GET" || options.body!==undefined || options.cache!=="no-store" ||
                    url.searchParams.get("repository")!=="home-assistant/home-assistant" ||
                    url.searchParams.get("tag")!=="stable") throw new Error("unexpected GHCR request");
                fixture.requests.push({path:url.pathname,method:"GET"});
                if(fixture.mode==="delay") await new Promise(resolve=>{fixture.release=resolve;});
                if(fixture.mode==="throttle") return response({error:"PRIVATE_RAW_PROVIDER"},429);
                const r={registry:"ghcr.io",source:"ghcr_registry_manifest",repository:"home-assistant/home-assistant",
                    tag:"stable",platform:"linux/amd64",index_digest:"sha256:"+"b".repeat(64),manifest_digest:digest,
                    manifest_bytes:123,manifest_media_type:"application/vnd.oci.image.manifest.v1+json",
                    image_reference:"ghcr.io/home-assistant/home-assistant@"+digest,verification:"manifest_bytes_verified_publisher_unverified",
                    observed_at:observed,resolution_ticket:"v1.1798632300."+"b".repeat(64)+"."+"e".repeat(64)};
                if(fixture.mode==="invalid") r.registry="quay.io";
                return response(r);
            }

            const providerParts=url.pathname.split("/");
            const providerAction=providerParts.length===5 && providerParts[1]==="v1" && providerParts[2]==="catalog" &&
                ["quay","ghcr"].includes(providerParts[3]) && ["inspect","plan","apply"].includes(providerParts[4]) ?
                [null,providerParts[3],providerParts[4]] : null;
            if(providerAction) {
                const [,provider,action]=providerAction;
                if(options.method!=="POST"||options.cache!=="no-store"||action==="apply")throw new Error("unexpected provider request");
                const body=JSON.parse(options.body), repo=provider==="quay"?"prometheus/prometheus":"home-assistant/home-assistant",
                    tag=provider==="quay"?"v3.5.0":"stable", mac=(provider==="quay"?"a":"e").repeat(64),
                    v1="v1.1798632300."+"b".repeat(64)+"."+mac,
                    v2="v2.1798632300."+"b".repeat(64)+"."+"c".repeat(64)+"."+mac;
                if(body.repository!==repo||body.tag!==tag||body.manifest_digest!==digest)throw new Error("provider descriptor mismatch");
                fixture.requests.push({path:url.pathname,method:"POST"});
                if(action==="inspect"){
                    if(Object.keys(body).sort().join(",")!=="manifest_digest,repository,resolution_ticket,tag"||body.resolution_ticket!==v1)
                        throw new Error("provider inspect descriptor");
                    return response({registry:provider+".io",repository:repo,tag,platform:"linux/amd64",index_digest:"sha256:"+"b".repeat(64),
                        manifest_digest:digest,config_digest:configDigest,verification:"metadata_digest_verified",
                        volumes:fixture.mode==="declared"?"declared":"none_declared",install_ticket:fixture.mode==="declared"?null:v2});
                }
                if(Object.keys(body).sort().join(",")!=="manifest_digest,name,port,publish_acknowledged,repository,resolution_ticket,tag,user_mode"||
                    body.resolution_ticket!==v2||body.name!==provider+"-web-install"||body.user_mode!=="non_root_default"||
                    body.port!==null||body.publish_acknowledged!==false)throw new Error("provider plan descriptor");
                return response({mode:"live_registered_preview",live_guest_checked:false,maintenance_enabled:false,
                    persistence_healthy:true,plan_digest:"c".repeat(64),entries:[{entry:1,name:body.name,action:"create",
                    reason:"new workload fits projected registered logical capacity",registered_cell:null,registered_state:null,
                    pending_cell:null,proposed_cell:"iso-"+body.name,creates_cell:true}]});
            }
            if(!url.pathname.startsWith("/v1/catalog/public/")) return original(input,options);

            if(url.pathname.endsWith("/inspect")) {
                if(options.method!=="POST" || options.cache!=="no-store") throw new Error("unexpected inspect request");
                const body=JSON.parse(options.body);
                if(Object.keys(body).sort().join(",")!=="manifest_digest,repository,resolution_ticket,tag" ||
                    body.repository!==repo || body.tag!=="Stable-Alpine" || body.manifest_digest!==digest ||
                    body.resolution_ticket!==ticket) throw new Error("unexpected inspect descriptor");
                fixture.requests.push({path:url.pathname,method:"POST"});
                if(fixture.mode==="throttle") return response({error:"PRIVATE_RAW_PROVIDER"},429);
                return response({registry:"docker.io",repository:repo,tag:body.tag,platform:"linux/amd64",
                    manifest_digest:digest,config_digest:configDigest,verification:"metadata_digest_verified",
                    volumes:fixture.mode==="declared"?"declared":"none_declared",
                    install_ticket:fixture.mode==="declared"?null:installTicket});
            }
            if(url.pathname.endsWith("/plan")) {
                if(options.method!=="POST" || options.cache!=="no-store") throw new Error("unexpected plan request");
                const body=JSON.parse(options.body);
                const keys=["manifest_digest","name","port","publish_acknowledged","repository","resolution_ticket","tag","user_mode"];
                if(Object.keys(body).sort().join(",")!==keys.join(",") || body.repository!==repo ||
                    body.tag!=="Stable-Alpine" || body.manifest_digest!==digest || body.resolution_ticket!==installTicket ||
                    body.name!=="web-public-install" || body.user_mode!=="non_root_default" ||
                    body.port!==null || body.publish_acknowledged!==false) throw new Error("unexpected plan descriptor");
                // Do not store or log the ticket or request body.
                fixture.requests.push({path:url.pathname,method:"POST"});
                return response({mode:"live_registered_preview",live_guest_checked:false,maintenance_enabled:false,
                    persistence_healthy:true,plan_digest:"c".repeat(64),entries:[{entry:1,name:body.name,action:"create",
                    reason:"new workload fits projected registered logical capacity",registered_cell:null,
                    registered_state:null,pending_cell:null,proposed_cell:"iso-"+body.name,creates_cell:true}]});
            }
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
                observed_at:observed,resolution_ticket:ticket};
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
        assert cdp.evaluate("document.querySelector('#public-install-review').disabled && "
                            "document.querySelector('#public-install-user-mode').value==='non_root_default' && "
                            "!document.querySelector('#public-install-publish').checked")

        assert cdp.evaluate("document.querySelector('#public-install-name').disabled && !document.querySelector('#public-oci-inspect').disabled")
        cdp.evaluate("window.__publicOciFixture.mode='declared'")
        click("#public-oci-inspect")
        state("#public-oci-inspect-status", "blocked", "OCI VOLUME blocks public install")
        assert cdp.evaluate("document.querySelector('#public-install-name').disabled && !document.querySelector('#public-oci-copy').disabled")
        cdp.evaluate("window.__publicOciFixture.mode='ready'")
        click("#public-oci-resolve")
        state("#public-oci-resolve-status", "ready", "explicit new resolution")
        click("#public-oci-inspect")
        state("#public-oci-inspect-status", "ready", "explicit OCI config digest check")
        assert cdp.evaluate("!document.querySelector('#public-install-name').disabled && "
                            "document.querySelector('#public-oci-inspect-status').innerText.includes('Издатель') && "
                            "!document.querySelector('#public-oci-panel').innerText.includes('v2.1798632300.')")
        change("#public-install-name", "web-public-install")
        click("#public-install-review")
        state("#public-install-status", "ready", "dedicated exact public plan")
        assert cdp.evaluate("window.__publicOciFixture.requests.at(-1).path==='/v1/catalog/public/plan' && "
                            "document.querySelector('#public-install-review-output').innerText.includes('1000:1000') && "
                            "!document.querySelector('#public-install-review-output').innerText.includes('v1.1798632300.')")
        before_cancel = cdp.evaluate("window.__publicOciFixture.requests.length")
        click("#public-install-apply")
        cdp.wait("document.querySelector('#confirm-dialog')?.open===true", "explicit public install confirmation")
        assert cdp.evaluate("document.querySelector('#confirm-message').innerText.includes('1000:1000') && "
                            "!document.querySelector('#confirm-message').innerText.includes('v1.1798632300.')")
        click("#confirm-cancel")
        state("#public-install-status", "ready", "public install cancelled")
        assert cdp.evaluate(f"window.__publicOciFixture.requests.length==={before_cancel}")
        change("#public-install-user-mode", "image_user_acknowledged")
        assert cdp.evaluate("document.querySelector('#public-install-review').disabled && "
                            "!document.querySelector('#public-install-image-user-ack').disabled")
        change("#public-install-user-mode", "non_root_default")
        click("#public-install-publish")
        assert cdp.evaluate("document.querySelector('#public-install-review').disabled && "
                            "!document.querySelector('#public-install-publish-ack').disabled")
        click("#public-install-publish")
        assert cdp.evaluate("document.querySelector('#public-install-apply').disabled")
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

        # Separate Quay resolution is GET-only; neither installs nor accepts
        # arbitrary URLs or provider-controlled text.
        cdp.evaluate("window.__publicOciFixture.mode='ready'")

        change("#quay-search-query", "https://evil.invalid")
        assert cdp.evaluate("document.querySelector('#quay-search').disabled")
        change("#quay-search-query", " PROMETHEUS  Monitor ")
        click("#quay-search")
        state("#quay-search-status", "ready", "Quay public candidates")
        assert cdp.evaluate("document.querySelector('#quay-search-results').innerText.includes('quay.io/prometheus/prometheus') && "
                            "!document.querySelector('#quay-search-results').innerText.includes('PRIVATE_RAW_PROVIDER') && "
                            "!document.querySelector('#quay-search-results').innerText.includes('evil.invalid')")
        click("#quay-search-next")
        state("#quay-search-status", "ready", "Quay second page")
        assert cdp.evaluate("window.__publicOciFixture.requests.at(-1).page===2")
        before_pick = cdp.evaluate("window.__publicOciFixture.requests.length")
        click('[data-quay-repository="prometheus/prometheus"]')
        assert cdp.evaluate(f"window.__publicOciFixture.requests.length==={before_pick} && "
                            "document.querySelector('#quay-repository').value==='prometheus/prometheus' && "
                            "document.querySelector('#quay-tag').value==='' && document.querySelector('#quay-resolve').disabled")
        for mode, expected in (("invalid","invalid-response"),("throttle","rate-limited")):
            cdp.evaluate("window.__publicOciFixture.mode=" + json.dumps(mode))
            click("#quay-search")
            state("#quay-search-status", expected, "redacted Quay search failure")
            assert cdp.evaluate("!document.querySelector('[data-quay-repository]') && "
                                "!document.querySelector('#quay-search-status').innerText.includes('PRIVATE_RAW_PROVIDER')")
        cdp.evaluate("window.__publicOciFixture.mode='delay';window.__publicOciFixture.release=null")
        click("#quay-search")
        cdp.wait("typeof window.__publicOciFixture.release==='function'", "delayed Quay search pending")
        click("#quay-search-cancel")
        state("#quay-search-status", "cancelled", "Quay search cancellation")
        cdp.evaluate("window.__publicOciFixture.release()")
        cdp.wait("!document.querySelector('#quay-search').disabled", "Quay search drained")
        assert cdp.evaluate("!document.querySelector('[data-quay-repository]')")
        cdp.evaluate("window.__publicOciFixture.mode='ready'")
        change("#quay-tag", "v3.5.0")
        change("#quay-repository", "https://evil.invalid")
        assert cdp.evaluate("document.querySelector('#quay-resolve').disabled")
        change("#quay-repository", "prometheus/prometheus")
        click("#quay-resolve")
        state("#quay-status", "ready", "Quay manifest integrity result")
        assert cdp.evaluate("document.querySelector('#quay-reference').value==='quay.io/prometheus/prometheus@sha256:'+'a'.repeat(64) && "
                            "document.querySelector('#quay-status').innerText.includes('Издатель не проверен') && "
                            "!document.querySelector('#quay-copy').disabled && !document.querySelector('#quay-panel button[type=submit]').disabled")
        for mode, expected in (("invalid","invalid-response"),("throttle","rate-limited")):
            cdp.evaluate("window.__publicOciFixture.mode=" + json.dumps(mode))
            click("#quay-resolve")
            state("#quay-status", expected, "redacted Quay failure")
            assert cdp.evaluate("document.querySelector('#quay-reference').value==='' && "
                                "document.querySelector('#quay-copy').disabled && "
                                "!document.querySelector('#quay-panel').innerText.includes('PRIVATE_RAW_PROVIDER')")
        cdp.evaluate("window.__publicOciFixture.mode='delay';window.__publicOciFixture.release=null")
        click("#quay-resolve")
        cdp.wait("typeof window.__publicOciFixture.release==='function'", "delayed Quay pending")
        click("#quay-cancel")
        state("#quay-status", "cancelled", "Quay wait cancelled")
        cdp.evaluate("window.__publicOciFixture.release()")
        cdp.wait("!document.querySelector('#quay-resolve').disabled", "Quay request drained")
        assert cdp.evaluate("document.querySelector('#quay-reference').value===''")

        cdp.evaluate("window.__publicOciFixture.mode='ready'")
        click("#quay-resolve")
        state("#quay-status", "ready", "Quay independent reference restored")
        change("#ghcr-tag", "stable")
        change("#ghcr-repository", "https://evil.invalid")
        assert cdp.evaluate("document.querySelector('#ghcr-resolve').disabled")
        change("#ghcr-repository", "home-assistant/home-assistant")
        click("#ghcr-resolve")
        state("#ghcr-status", "ready", "GHCR manifest integrity result")
        assert cdp.evaluate("document.querySelector('#ghcr-reference').value==='ghcr.io/home-assistant/home-assistant@sha256:'+'a'.repeat(64) && "
                            "document.querySelector('#ghcr-status').innerText.includes('Издатель не проверен') && "
                            "!document.querySelector('#ghcr-copy').disabled && "
                            "document.querySelector('#quay-reference').value==='quay.io/prometheus/prometheus@sha256:'+'a'.repeat(64)")
        for mode, expected in (("invalid","invalid-response"),("throttle","rate-limited")):
            cdp.evaluate("window.__publicOciFixture.mode=" + json.dumps(mode))
            click("#ghcr-resolve")
            state("#ghcr-status", expected, "redacted GHCR failure")
            assert cdp.evaluate("document.querySelector('#ghcr-reference').value==='' && "
                                "document.querySelector('#ghcr-copy').disabled && "
                                "document.querySelector('#quay-reference').value!=='' && "
                                "!document.querySelector('#ghcr-panel').innerText.includes('PRIVATE_RAW_PROVIDER')")
        cdp.evaluate("window.__publicOciFixture.mode='delay';window.__publicOciFixture.release=null")
        click("#ghcr-resolve")
        cdp.wait("typeof window.__publicOciFixture.release==='function'", "delayed GHCR pending")
        click("#ghcr-cancel")
        state("#ghcr-status", "cancelled", "GHCR wait cancelled")
        cdp.evaluate("window.__publicOciFixture.release()")
        cdp.wait("!document.querySelector('#ghcr-resolve').disabled", "GHCR request drained")
        assert cdp.evaluate("document.querySelector('#ghcr-reference').value==='' && document.querySelector('#quay-reference').value!==''")

        for provider in ("quay","ghcr"):
            cdp.evaluate("window.__publicOciFixture.mode='ready'")
            click("#"+provider+"-resolve")
            state("#"+provider+"-status", "ready", "provider-bound manifest resolution")
            assert cdp.evaluate("document.querySelector('#"+provider+"-install-name').disabled && !document.querySelector('#"+provider+"-install-inspect').disabled")
            cdp.evaluate("window.__publicOciFixture.mode='declared'")
            click("#"+provider+"-install-inspect")
            state("#"+provider+"-install-inspect-status", "blocked", "provider OCI VOLUME blocked")
            assert cdp.evaluate("document.querySelector('#"+provider+"-install-name').disabled && !document.querySelector('#"+provider+"-copy').disabled")
            cdp.evaluate("window.__publicOciFixture.mode='ready'")
            click("#"+provider+"-resolve")
            state("#"+provider+"-status", "ready", "explicit provider re-resolution")
            click("#"+provider+"-install-inspect")
            state("#"+provider+"-install-inspect-status", "ready", "provider OCI digest check")
            change("#"+provider+"-install-name", provider+"-web-install")
            click("#"+provider+"-install-review")
            state("#"+provider+"-install-status", "ready", "provider-bound plan result")
            assert cdp.evaluate("document.querySelector('#"+provider+"-install-output').innerText.includes('1000:1000') && "
                                "!document.querySelector('#"+provider+"-panel').innerText.includes('v2.1798632300.')")
            before_cancel = cdp.evaluate("window.__publicOciFixture.requests.length")
            click("#"+provider+"-install-apply")
            cdp.wait("document.querySelector('#confirm-dialog')?.open===true", "provider explicit confirmation")
            click("#confirm-cancel")
            state("#"+provider+"-install-status", "ready", "provider installation cancelled")
            assert cdp.evaluate(f"window.__publicOciFixture.requests.length==={before_cancel}")
        assert writes_since(start) == [], "browser fixture sent a real write"
        assert cdp.evaluate("!window.__publicOciFixture.requests.some(r=>r.path==='/v1/catalog/public/apply')")
    finally:
        cdp.evaluate("""(() => {
            const fixture=window.__publicOciFixture;
            if(fixture?.release) fixture.release();
            if(fixture) window.fetch=fixture.original;
            delete window.__publicOciFixture;
        })()""")
    assert baseline == cdp.evaluate("Promise.all([IC.api('/v1/cells'),IC.api('/v1/containers')])"
                                    ".then(xs=>xs.map(rows=>rows.map(r=>r.name).sort()))")
