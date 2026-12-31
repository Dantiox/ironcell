# SPDX-License-Identifier: AGPL-3.0-only
"""Actual-browser selected init observation UI, mocked sanitized receipts only.

The disposable daemon is untouched: intercept only inventory and exact
synthetic security GETs on the authenticated Viewer page. Hosted KVM
separately exercises the actual guest process endpoint.
"""
import json


def exercise_init_security(cdp, navigate, click, mark, writes_since):
    cdp.evaluate("""(() => {
        const original=window.fetch;
        const fixture={original,mode:"matches",reads:[],release:null,delayedSignal:null,oversizeCancelled:false,invalidUtf8Cancelled:false};
        window.__initSecurityFixture=fixture;
        const records=["web-init-first","web-init-stopped"].map((name,i)=>({
            name,image:"alpine",cell_name:"mock-cell",state:i?"stopped":"running",
            vcpus:1,memory_mib:128,ports:[],volumes:[]}));
        const rawPayload=(raw,status=200)=>new Response(raw,{
            status,headers:{"Content-Type":"application/json","Cache-Control":"no-store"}});
        const payload=(data,status=200)=>rawPayload(JSON.stringify(data),status);
        window.fetch=async(input,options)=>{
            const path=new URL(typeof input==="string"?input:input.url,location.origin).pathname;
            const method=(options?.method||"GET").toUpperCase();
            if(method==="GET"&&path==="/v1/containers") return payload(records);
            const record=records.find(r=>path==="/v1/containers/"+r.name+"/security");
            if(!record) return original(input,options);
            if(method!=="GET"||options.body!==undefined||options.cache!=="no-store"||
               options.credentials!=="omit"||options.redirect!=="error") throw Error("invalid fixture request");
            fixture.reads.push(record.name);
            const mode=fixture.mode;
            if(mode==="delayed"&&record.state==="running") await new Promise(resolve=>{
                fixture.release=resolve;fixture.delayedSignal=options.signal;
            });
            if(record.state==="stopped") return payload({name:record.name,status:"unknown",
                reason:"workload_not_running",observation:null});
            const observation={version:1,configured_numeric_identity:"matches",guest_uid_nonzero:true,
                guest_gid_nonzero:true,root_supplementary_group:false,all_capability_sets_zero:true,
                no_new_privileges:true,seccomp_filter:true,pids_limit_512:true};
            const result={name:record.name,status:"observed",reason:"init_process_observed",observation};
            if(mode==="root") Object.assign(observation,{configured_numeric_identity:"differs",guest_uid_nonzero:false,
                guest_gid_nonzero:false,root_supplementary_group:true,all_capability_sets_zero:false,
                no_new_privileges:false,seccomp_filter:false,pids_limit_512:false});
            if(mode==="not-numeric") observation.configured_numeric_identity="not_numeric";
            if(mode==="invalid") observation.pid="PRIVATE_RAW_ERROR";
            if(mode==="stale") result.name="web-init-stopped";
            if(mode==="unknown") return payload({name:record.name,status:"unknown",
                reason:"node_busy",observation:null});
            if(mode==="denied") return payload({error:"PRIVATE_RAW_ERROR"},403);
            if(mode==="missing") return payload({error:"PRIVATE_RAW_ERROR"},404);
            if(mode==="status201") return payload(result,201);
            if(mode==="status206") return payload(result,206);
            const raw=JSON.stringify(result), slash=String.fromCharCode(92);
            if(mode==="escaped-valid") return rawPayload(raw.replace('"name":','"na'+slash+'u006de":'));
            if(mode==="duplicate-root") return rawPayload(raw.replace('"name":','"name":"PRIVATE_RAW_ERROR","name":'));
            if(mode==="duplicate-escaped") return rawPayload(raw.replace('"name":','"na'+slash+'u006de":"PRIVATE_RAW_ERROR","name":'));
            if(mode==="duplicate-nested") return rawPayload(raw.replace('"guest_uid_nonzero":','"guest_uid_nonzero":false,"guest_uid_nonzero":'));
            if(mode==="duplicate-nested-escaped") return rawPayload(raw.replace('"guest_uid_nonzero":','"guest_uid_nonzer'+slash+'u006f":false,"guest_uid_nonzero":'));
            if(mode==="malformed") return rawPayload(raw+'{');
            if(mode==="oversize") return rawPayload(new ReadableStream({
                start(controller){controller.enqueue(new TextEncoder().encode(raw+' '.repeat(4096)));},
                cancel(){fixture.oversizeCancelled=true;}
            }));
            if(mode==="bom") return rawPayload(String.fromCharCode(0xfeff)+raw);
            if(mode==="invalid-utf8") return rawPayload(new ReadableStream({
                start(controller){controller.enqueue(new Uint8Array([0xff,0xfe]));},
                cancel(){fixture.invalidUtf8Cancelled=true;}
            }));
            if(mode==="version-decimal") return rawPayload(raw.replace('"version":1','"version":1.0'));
            if(mode==="version-exponent") return rawPayload(raw.replace('"version":1','"version":1e0'));
            if(mode==="version-rounded") return rawPayload(raw.replace('"version":1','"version":1.0000000000000001'));
            if(mode==="version-escaped-rounded") return rawPayload(raw.replace('"version":1','"versi'+slash+'u006fn":1.0000000000000001'));
            if(mode==="version-escaped-valid") return rawPayload(raw.replace('"version":1','"versi'+slash+'u006fn":1'));
            return payload(result);
        };
        return true;
    })()""")
    first = '[data-container-name="web-init-first"] [data-action="observe-init-security"]'
    stopped = '[data-container-name="web-init-stopped"] [data-action="observe-init-security"]'
    status = lambda value: f'document.querySelector(\'#init-security-status[data-security-observation="{value}"]\')'
    start = mark()
    try:
        navigate("containers", "#container-deploy-form")
        # Previous Viewer fixture may leave this view active; refresh
        # explicitly rather than assuming clicking the active nav re-renders.
        cdp.evaluate("IC.refresh().then(()=>true)")
        cdp.wait("!!document.querySelector("+json.dumps(first)+")","selected init control")
        assert cdp.evaluate("IC.currentRole()==='viewer' && window.__initSecurityFixture.reads.length===0")
        assert cdp.evaluate("document.querySelector('#init-security-panel').hidden")
        assert cdp.evaluate(f"!document.querySelector({json.dumps(first)}).disabled")
        cases = (
            ("matches", "observed", "не оценка безопасности"),
            ("root", "observed", "не оценка безопасности"),
            ("not-numeric", "observed", "не оценка безопасности"),
            ("unknown", "unknown", "Узел занят"),
            ("invalid", "invalid-response", "Не удалось подтвердить"),
            ("stale", "stale", "другой записи"),
            ("denied", "denied", "авторизоваться"),
            ("missing", "unsupported", "удалена"),
            ("escaped-valid", "observed", "не оценка безопасности"),
            ("status201", "invalid-response", "Не удалось подтвердить"),
            ("status206", "invalid-response", "Не удалось подтвердить"),
            ("duplicate-root", "invalid-response", "Не удалось подтвердить"),
            ("duplicate-escaped", "invalid-response", "Не удалось подтвердить"),
            ("duplicate-nested", "invalid-response", "Не удалось подтвердить"),
            ("duplicate-nested-escaped", "invalid-response", "Не удалось подтвердить"),
            ("malformed", "invalid-response", "Не удалось подтвердить"),
            ("oversize", "invalid-response", "Не удалось подтвердить"),
            ("bom", "invalid-response", "Не удалось подтвердить"),
            ("invalid-utf8", "invalid-response", "Не удалось подтвердить"),
            ("version-decimal", "invalid-response", "Не удалось подтвердить"),
            ("version-exponent", "invalid-response", "Не удалось подтвердить"),
            ("version-rounded", "invalid-response", "Не удалось подтвердить"),
            ("version-escaped-rounded", "invalid-response", "Не удалось подтвердить"),
            ("version-escaped-valid", "observed", "не оценка безопасности"),
        )
        for mode, expected, message in cases:
            cdp.evaluate("window.__initSecurityFixture.mode="+json.dumps(mode))
            click(first)
            cdp.wait("!!"+status(expected), "selected init "+mode)
            assert cdp.evaluate(status(expected)+".innerText.includes("+json.dumps(message)+")")
            if expected=="observed":
                assert cdp.evaluate("document.querySelectorAll('#init-security-facts [data-security-fact]').length===8")
                assert cdp.evaluate("document.querySelector('#init-security-panel').innerText.includes('не к эффективному пределу предков')")
                identity = {"matches":"Совпадает", "escaped-valid":"Совпадает", "version-escaped-valid":"Совпадает", "root":"Отличается", "not-numeric":"Не сравнивалось"}[mode]
                assert cdp.evaluate("document.querySelector('[data-security-fact=configured_numeric_identity]').innerText.includes("+json.dumps(identity)+")")
                if mode=="root":
                    assert cdp.evaluate("document.querySelector('[data-security-fact=guest_uid_nonzero]').innerText.includes('UID равен 0') && "
                                        "document.querySelector('[data-security-fact=root_supplementary_group]').innerText.includes('Присутствует') && "
                                        "document.querySelector('[data-security-fact=all_capability_sets_zero]').innerText.includes('Не все наборы нулевые')")
            else:
                assert cdp.evaluate("document.querySelector('#init-security-facts').childElementCount===0")
            assert cdp.evaluate("!document.querySelector('#init-security-panel').innerText.includes('PRIVATE_RAW_ERROR')")
            if mode=="oversize":
                assert cdp.evaluate("window.__initSecurityFixture.oversizeCancelled")
            if mode=="invalid-utf8":
                assert cdp.evaluate("window.__initSecurityFixture.invalidUtf8Cancelled")
        click(stopped)
        cdp.wait("!!"+status("unknown"),"stopped selected init unknown")
        assert cdp.evaluate(status("unknown")+".innerText.includes('не работает')")
        cdp.evaluate("window.__initSecurityFixture.mode='delayed'")
        click(first)
        cdp.wait("typeof window.__initSecurityFixture.release==='function'","delayed init observation")
        click("#init-security-close")
        cdp.wait("window.__initSecurityFixture.delayedSignal.aborted && "
                 f"!document.querySelector({json.dumps(first)}).disabled","close aborts even unresolved transport")
        cdp.evaluate("window.__initSecurityFixture.release();window.__initSecurityFixture.release=null")
        cdp.wait("document.querySelector('#init-security-panel').hidden && "
                 f"!document.querySelector({json.dumps(first)}).disabled","closed init observation remains hidden")
        assert cdp.evaluate("document.querySelector('#init-security-facts').childElementCount===0")
        click(first)
        cdp.wait("typeof window.__initSecurityFixture.release==='function'","second delayed init")
        click(stopped)
        cdp.wait("!!"+status("unknown"),"selected another workload")
        assert cdp.evaluate("window.__initSecurityFixture.delayedSignal.aborted")
        cdp.evaluate("window.__initSecurityFixture.release();window.__initSecurityFixture.release=null")
        cdp.wait(f"!document.querySelector({json.dumps(first)}).disabled","late first result discarded")
        assert cdp.evaluate(status("unknown")+".innerText.includes('не работает') && "
                            "document.querySelector('#init-security-title').innerText.includes('web-init-stopped')")
        click(first)
        cdp.wait("typeof window.__initSecurityFixture.release==='function'","navigation delayed init")
        navigate("ports","#view-content")
        assert cdp.evaluate("window.__initSecurityFixture.delayedSignal.aborted")
        cdp.evaluate("window.__initSecurityFixture.release();window.__initSecurityFixture.release=null")
        navigate("containers",first)
        cdp.wait("document.querySelector('#init-security-panel').hidden","new render has no stale init facts")
        assert cdp.evaluate(f"window.__initSecurityFixture.reads.length==={len(cases)+5} && "
                            "document.querySelector('#init-security-facts').childElementCount===0")
        # A noncompliant transport that ignores abort cannot keep the UI
        # waiting indefinitely, and its later valid body remains discarded.
        click(first)
        cdp.wait("typeof window.__initSecurityFixture.release==='function'","deadline fixture waiting")
        cdp.wait("!!"+status("unavailable"),"explicit client observation deadline")
        assert cdp.evaluate(status("unavailable")+".innerText.includes('Истёк срок') && "
                            "window.__initSecurityFixture.delayedSignal.aborted && "
                            f"!document.querySelector({json.dumps(first)}).disabled")
        cdp.evaluate("window.__initSecurityFixture.release();window.__initSecurityFixture.release=null")
        assert cdp.evaluate("!!"+status("unavailable")+" && "
                            "document.querySelector('#init-security-facts').childElementCount===0 && "
                            f"window.__initSecurityFixture.reads.length==={len(cases)+6}")
        assert writes_since(start)==[]
    finally:
        cdp.evaluate("""(() => {
            const f=window.__initSecurityFixture;
            if(f?.release) f.release();
            if(f) window.fetch=f.original;
            delete window.__initSecurityFixture;
        })()""")
