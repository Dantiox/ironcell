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
        const fixture={original,mode:"matches",reads:[],release:null};
        window.__initSecurityFixture=fixture;
        const records=["web-init-first","web-init-stopped"].map((name,i)=>({
            name,image:"alpine",cell_name:"mock-cell",state:i?"stopped":"running",
            vcpus:1,memory_mib:128,ports:[],volumes:[]}));
        const payload=(data,status=200)=>new Response(JSON.stringify(data),{
            status,headers:{"Content-Type":"application/json","Cache-Control":"no-store"}});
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
            if(mode==="delayed"&&record.state==="running") await new Promise(resolve=>{fixture.release=resolve;});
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
        for mode, expected, message in (
            ("matches", "observed", "не оценка безопасности"),
            ("root", "observed", "не оценка безопасности"),
            ("not-numeric", "observed", "не оценка безопасности"),
            ("unknown", "unknown", "Узел занят"),
            ("invalid", "invalid-response", "Не удалось подтвердить"),
            ("stale", "stale", "другой записи"),
            ("denied", "denied", "авторизоваться"),
            ("missing", "unsupported", "удалена"),
        ):
            cdp.evaluate("window.__initSecurityFixture.mode="+json.dumps(mode))
            click(first)
            cdp.wait("!!"+status(expected), "selected init "+mode)
            assert cdp.evaluate(status(expected)+".innerText.includes("+json.dumps(message)+")")
            if expected=="observed":
                assert cdp.evaluate("document.querySelectorAll('#init-security-facts [data-security-fact]').length===8")
                assert cdp.evaluate("document.querySelector('#init-security-panel').innerText.includes('не к эффективному пределу предков')")
                identity = {"matches":"Совпадает", "root":"Отличается", "not-numeric":"Не сравнивалось"}[mode]
                assert cdp.evaluate("document.querySelector('[data-security-fact=configured_numeric_identity]').innerText.includes("+json.dumps(identity)+")")
                if mode=="root":
                    assert cdp.evaluate("document.querySelector('[data-security-fact=guest_uid_nonzero]').innerText.includes('UID равен 0') && "
                                        "document.querySelector('[data-security-fact=root_supplementary_group]').innerText.includes('Присутствует') && "
                                        "document.querySelector('[data-security-fact=all_capability_sets_zero]').innerText.includes('Не все наборы нулевые')")
            else:
                assert cdp.evaluate("document.querySelector('#init-security-facts').childElementCount===0")
            assert cdp.evaluate("!document.querySelector('#init-security-panel').innerText.includes('PRIVATE_RAW_ERROR')")
        click(stopped)
        cdp.wait("!!"+status("unknown"),"stopped selected init unknown")
        assert cdp.evaluate(status("unknown")+".innerText.includes('не работает')")
        cdp.evaluate("window.__initSecurityFixture.mode='delayed'")
        click(first)
        cdp.wait("typeof window.__initSecurityFixture.release==='function'","delayed init observation")
        click("#init-security-close")
        cdp.evaluate("window.__initSecurityFixture.release();window.__initSecurityFixture.release=null")
        cdp.wait("document.querySelector('#init-security-panel').hidden && "
                 f"!document.querySelector({json.dumps(first)}).disabled","closed init observation remains hidden")
        assert cdp.evaluate("document.querySelector('#init-security-facts').childElementCount===0")
        click(first)
        cdp.wait("typeof window.__initSecurityFixture.release==='function'","second delayed init")
        click(stopped)
        cdp.wait("!!"+status("unknown"),"selected another workload")
        cdp.evaluate("window.__initSecurityFixture.release();window.__initSecurityFixture.release=null")
        cdp.wait(f"!document.querySelector({json.dumps(first)}).disabled","late first result discarded")
        assert cdp.evaluate(status("unknown")+".innerText.includes('не работает') && "
                            "document.querySelector('#init-security-title').innerText.includes('web-init-stopped')")
        click(first)
        cdp.wait("typeof window.__initSecurityFixture.release==='function'","navigation delayed init")
        navigate("ports","#view-content")
        cdp.evaluate("window.__initSecurityFixture.release();window.__initSecurityFixture.release=null")
        navigate("containers",first)
        cdp.wait("document.querySelector('#init-security-panel').hidden","new render has no stale init facts")
        assert cdp.evaluate("window.__initSecurityFixture.reads.length===13 && "
                            "document.querySelector('#init-security-facts').childElementCount===0")
        assert writes_since(start)==[]
    finally:
        cdp.evaluate("""(() => {
            const f=window.__initSecurityFixture;
            if(f?.release) f.release();
            if(f) window.fetch=f.original;
            delete window.__initSecurityFixture;
        })()""")
