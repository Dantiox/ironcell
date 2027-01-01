/* SPDX-License-Identifier: AGPL-3.0-only */
// Read-only registered grouping; no guest probes, mutations or inferred tenancy.
(() => {
    "use strict";
    const {api, el, view, captureScope} = IC;
    const slug = s => typeof s === "string" && /^[a-z0-9][a-z0-9-]{0,47}$/.test(s);
    const image = s => typeof s === "string" && /^(?!-)[a-zA-Z0-9._/:@-]{1,256}$/.test(s)
        && (!s.includes("@") || /^[^@]+@(?:sha256:[0-9a-f]{64}|sha512:[0-9a-f]{128})$/.test(s));
    const whole = (v, min=0) => Number.isSafeInteger(v) && v >= min;
    const exact = (v, keys) => v && typeof v === "object" && !Array.isArray(v)
        && Object.keys(v).length === keys.length && keys.every(k => Object.hasOwn(v,k));
    const states = Object.freeze({running:"Работает",stopped:"Остановлен",starting:"Запускается",
        degraded:"Нарушена работа",unknown:"Неизвестно",recovery_required:"Требуется восстановление"});
    const kinds = Object.freeze({shared:"Общая",stack:"Стек",isolated:"Изолированная"});
    const publications = Object.freeze({none:"Нет заявленных портов",host_intent:"Заявлена публикация на хосте",guest_only:"Только внутри гостя"});
    const known = (obj,key) => typeof key === "string" && Object.hasOwn(obj,key);
    function parse(v) {
        const bad = () => { throw new Error("Сводка проектов недоступна или содержит несогласованные сведения."); };
        if (!exact(v,["version","groups","pending","retained_volume_owners"]) || v.version !== 1
            || !Array.isArray(v.groups) || v.groups.length > 1024
            || !Array.isArray(v.pending) || !Array.isArray(v.retained_volume_owners)
            || v.pending.length > 1024 || v.retained_volume_owners.length > 512) bad();
        const seen = new Set(), groups = new Set(), total = new Map(), expectations = [];
        for (const g of v.groups) {
            if (!exact(g,["stack","workloads","cells","logical_vcpus","logical_memory_mib"])
                || (g.stack !== null && !slug(g.stack)) || groups.has(g.stack)
                || !Array.isArray(g.workloads) || !g.workloads.length || g.workloads.length > 1024
                || !Array.isArray(g.cells) || g.cells.length > 512) bad();
            groups.add(g.stack);
            let cpu = 0, mem = 0;
            const local = new Map();
            for (const w of g.workloads) {
                if (!exact(w,["name","image","cell_name","state","vcpus","memory_mib","volume_claim_count","publication","port_count","has_error"])
                    || !slug(w.name) || seen.has(w.name) || !image(w.image) || !slug(w.cell_name)
                    || !known(states,w.state) || w.state === "recovery_required"
                    || (w.vcpus !== null && !whole(w.vcpus,1)) || !whole(w.memory_mib,1)
                    || !whole(w.volume_claim_count) || w.volume_claim_count > 8 || !whole(w.port_count) || w.port_count > 128
                    || !known(publications,w.publication) || (w.port_count === 0) !== (w.publication === "none")
                    || typeof w.has_error !== "boolean") bad();
                seen.add(w.name);
                if (seen.size > 1024) bad();
                local.set(w.cell_name,(local.get(w.cell_name)||0)+1);
                total.set(w.cell_name,(total.get(w.cell_name)||0)+1);
                cpu = w.vcpus === null || cpu === null ? null : cpu+w.vcpus;
                mem += w.memory_mib;
            }
            if (!whole(mem,1) || (cpu !== null && !whole(cpu,1)) || mem !== g.logical_memory_mib
                || cpu !== g.logical_vcpus || local.size !== g.cells.length || total.size > 512) bad();
            const check = new Set();
            for (const c of g.cells) {
                if (!exact(c,["name","kind","state","other_registered_workloads"]) || !slug(c.name)
                    || !local.has(c.name) || check.has(c.name) || !known(kinds,c.kind)
                    || !known(states,c.state) || c.state === "unknown" || !whole(c.other_registered_workloads)) bad();
                check.add(c.name);
                expectations.push([c,local.get(c.name)]);
            }
        }
        for (const [c,count] of expectations)
            if (total.get(c.name)-count !== c.other_registered_workloads) bad();
        for (const owners of [v.pending,v.retained_volume_owners]) {
            const names = new Set();
            for (const o of owners) {
                if (!exact(o,["name","cell_name"]) || !slug(o.name) || !slug(o.cell_name)
                    || seen.has(o.name) || names.has(o.name)) bad();
                names.add(o.name);
            }
        }
        if (seen.size + v.pending.length > 1024) bad();
        return v;
    }
    function table(headers, rows, empty) {
        if (!rows.length) return el("p",{className:"muted"},empty);
        return el("div",{className:"table-wrap"},el("table",{},
            el("thead",{},el("tr",{},...headers.map(h=>el("th",{scope:"col"},h)))),
            el("tbody",{},...rows.map(r=>el("tr",{},...r.map(cell=>el("td",{},cell)))))));
    }
    function groupCard(g,current) {
        const heading = g.stack === null ? "Без стека" : "Стек: "+g.stack;
        return el("section",{className:"card stack","data-project-stack":g.stack ?? ""},
            el("h2",{},heading),
            el("p",{className:"muted"},g.workloads.length+" нагрузок · "+g.cells.length+
                " микроВМ · заявлено vCPU: "+(g.logical_vcpus ?? "неизвестно (старая запись)")+
                " · заявленная память: "+g.logical_memory_mib+" МиБ"),
            table(["Нагрузка","Образ","МикроВМ","Состояние реестра","vCPU","Память, МиБ","Заявки томов","Порты","Реестр"],
                g.workloads.map(w=>[w.name,w.image,w.cell_name,states[w.state]+(w.has_error?" · требуется внимание":""),
                    w.vcpus===null?"Неизвестно":String(w.vcpus),String(w.memory_mib),String(w.volume_claim_count),
                    publications[w.publication]+" ("+w.port_count+")",
                    el("button",{type:"button",className:"btn","data-open-workload":w.name,onClick:()=>{if(current())void IC.openWorkload(w.name);}},"Открыть в контейнерах")]), "Нагрузок нет."),
            table(["МикроВМ","Тип","Состояние реестра","Нагрузок других групп в этой микроВМ"],
                g.cells.map(c=>[c.name,kinds[c.kind],states[c.state],String(c.other_registered_workloads)]),"МикроВМ нет."));
    }
    function ownerPanel(title,description,owners) {
        return el("section",{className:"card stack"},el("h2",{},title),el("p",{className:"muted"},description),
            table(["Владелец / нагрузка","МикроВМ"],owners.map(o=>[o.name,o.cell_name]),"Записей нет."));
    }
    view("projects","Проекты","Единый реестр зарегистрированных нагрузок и логических стеков.",async container=>{
        const current = captureScope();
        const data = parse(await api("/v1/projects",{responseLimit:1024*1024}));
        if (!current() || !container.isConnected) return;
        const search = el("input",{id:"project-filter",type:"search",placeholder:"Имя стека, нагрузки или образа",maxlength:256});
        const list = el("div",{id:"project-groups",className:"stack"});
        function render() {
            const needle = search.value.trim().toLowerCase();
            const selected = data.groups.filter(g=>!needle || (g.stack??"").includes(needle) ||
                g.workloads.some(w=>w.name.includes(needle)||w.image.toLowerCase().includes(needle)||w.cell_name.includes(needle)));
            list.replaceChildren(...(selected.length?selected.map(g=>groupCard(g,current)):[el("p",{className:"muted"},"Подходящих групп нет.")]));
        }
        search.addEventListener("input",render);
        container.append(el("section",{className:"card stack"},el("h2",{},"Общий пул приложений"),
            el("p",{className:"muted"},"Группы — логические имена из реестра, а не арендаторы, границы изоляции или общие микроВМ. Заявленные ресурсы не являются фактическим потреблением или физическими резервами узла. Порты — заявленные намерения, а не проверенная доступность. Управляйте отдельными нагрузками на странице «Контейнеры»."),
            el("label",{htmlFor:"project-filter"},"Фильтр групп"),search),list,
            ownerPanel("Незавершённые развёртывания","Стек не установлен: проверяйте восстановление выбранной нагрузки отдельно.",data.pending),
            ownerPanel("Удерживаемые владельцы данных","Владелец тома без зарегистрированной нагрузки. Стек и наличие данных отдельно не проверяются.",data.retained_volume_owners));
        render();
    });
})();
