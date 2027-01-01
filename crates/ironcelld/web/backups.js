/* SPDX-License-Identifier: AGPL-3.0-only */
// Read-only node inventory of named local snapshot manifests, not a backup job.
(() => {
    "use strict";
    const {el, view, readBackupInventory, currentRole, captureScope} = IC;
    const slug = s => typeof s === "string" && /^[a-z0-9][a-z0-9-]{0,47}$/.test(s) && !/[\r\n]/.test(s);
    const whole = (v, min=0) => Number.isSafeInteger(v) && v >= min;
    const exact = (v, keys) => v && typeof v === "object" && !Array.isArray(v)
        && Object.keys(v).length === keys.length && keys.every(k=>Object.hasOwn(v,k));
    const incarnations = Object.freeze({current:"Время создания микроВМ совпадает",previous:"Предыдущая микроВМ с этим именем",
        unknown:"Связь с микроВМ неизвестна"});
    function timestampKey(s) {
        if (typeof s !== "string") return null;
        const m = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?Z$/.exec(s);
        if (!m || /[\r\n]/.test(s)) return null;
        const time = Date.parse(m[1]+"Z");
        if (!Number.isFinite(time) || new Date(time).toISOString() !== m[1]+".000Z") return null;
        return m[1]+"."+(m[2]||"").padEnd(9,"0")+"Z";
    }
    function parse(v) {
        const bad = () => { throw new Error("Инвентаризация снимков недоступна или содержит несогласованные сведения."); };
        if (!exact(v,["schema_version","snapshot_count","logical_bytes","recovery_copies","staged_imports","cells"])
            || v.schema_version !== 2 || !whole(v.snapshot_count) || v.snapshot_count > 1024 || !whole(v.logical_bytes)
            || v.recovery_copies !== "excluded_unknown" || v.staged_imports !== "excluded_unknown"
            || !Array.isArray(v.cells) || v.cells.length > 256) bad();
        let count = 0, bytes = 0, previous = "";
        for (const c of v.cells) {
            if (!exact(c,["cell_name","registered","cell_created_at","snapshot_count","logical_bytes","newest_at","snapshots"])
                || !slug(c.cell_name) || c.cell_name <= previous || typeof c.registered !== "boolean"
                || (c.registered ? timestampKey(c.cell_created_at) === null : c.cell_created_at !== null)
                || !whole(c.snapshot_count) || !whole(c.logical_bytes) || !Array.isArray(c.snapshots)
                || c.snapshots.length !== c.snapshot_count || c.snapshot_count > 1024) bad();
            previous = c.cell_name;
            let name = "", local = 0, newest = null;
            for (const s of c.snapshots) {
                if (!exact(s,["snapshot_id","created_at","disk_bytes","incarnation"])
                    || !slug(s.snapshot_id) || s.snapshot_id <= name || !whole(s.disk_bytes,1)
                    || typeof s.incarnation !== "string" || !Object.hasOwn(incarnations,s.incarnation)
                    || (!c.registered && s.incarnation !== "unknown")) bad();
                const date = timestampKey(s.created_at);
                if (date === null) bad();
                if (newest === null || date > newest) newest = date;
                local += s.disk_bytes; name = s.snapshot_id;
                if (!whole(local)) bad();
            }
            if (local !== c.logical_bytes || (newest === null ? c.newest_at !== null :
                timestampKey(c.newest_at) !== newest)) bad();
            count += c.snapshot_count; bytes += local;
            if (count > 1024 || !whole(bytes)) bad();
        }
        if (count !== v.snapshot_count || bytes !== v.logical_bytes) bad();
        return v;
    }
    const number = n => new Intl.NumberFormat("ru-RU",{maximumFractionDigits:0}).format(n);
    const size = n => number(n)+" Б";
    function table(headers, rows) {
        return el("div",{className:"table-wrap"},el("table",{},
            el("thead",{},el("tr",{},...headers.map(h=>el("th",{scope:"col"},h)))),
            el("tbody",{},...rows.map(r=>el("tr",{},...r.map(cell=>el("td",{},cell)))))));
    }
    function cellCard(c, current, container) {
        const empty = c.registered ? "У зарегистрированной микроВМ нет именованных локальных снимков." :
            "У отсутствующей в реестре микроВМ нет учтённых именованных снимков.";
        const status = c.registered ? "МикроВМ есть в реестре" : "МикроВМ отсутствует в реестре";
        return el("section",{className:"card stack","data-backup-cell":c.cell_name},
            el("h2",{},c.cell_name),el("p",{className:"muted"},status),
            c.registered ? el("button",{type:"button",className:"btn","data-action":"open-snapshot-cell",
                onClick:event=>{
                    if (event.currentTarget.disabled || !current() || !container.isConnected || currentRole() !== "admin") return;
                    event.currentTarget.disabled = true;
                    void IC.openSnapshotCell(c.cell_name,c.cell_created_at);
                }},"Открыть снимки этой микроВМ") : null,
            el("p",{},number(c.snapshot_count)+" снимков · "+size(c.logical_bytes)+" логически · "+
                (c.newest_at === null?"Нет времени последнего снимка":"Самое позднее время создания: "+c.newest_at)),
            c.snapshots.length ? table(["Имя снимка","Время создания (UTC)","Логический размер","Связь с текущей микроВМ"],
                c.snapshots.map(s=>[s.snapshot_id,s.created_at,size(s.disk_bytes),incarnations[s.incarnation]])) :
                el("p",{className:"muted"},empty));
    }
    view("backup-center","Резервные копии","Сводка именованных локальных снимков дисков по всему узлу.",async container=>{
        if (currentRole() !== "admin") {
            container.append(el("section",{className:"card stack"},el("h2",{},"Только для администратора"),
                el("p",{className:"muted"},"Для просмотра этой инвентаризации требуется подтверждённая роль администратора.")));
            return;
        }
        const current = captureScope();
        const data = parse(await readBackupInventory());
        if (!current() || !container.isConnected || currentRole() !== "admin") return;
        const filter = el("input",{id:"backup-center-filter",type:"search",maxlength:48,placeholder:"Имя микроВМ или снимка"});
        const list = el("div",{id:"backup-center-groups",className:"stack"});
        function render() {
            if (!current() || !container.isConnected || currentRole() !== "admin") return;
            const needle = filter.value.trim().toLowerCase();
            const groups = data.cells.filter(c=>!needle || c.cell_name.includes(needle) || c.snapshots.some(s=>s.snapshot_id.includes(needle)));
            list.replaceChildren(...(groups.length ? groups.map(c=>cellCard(c,current,container)) :
                [el("p",{className:"muted"},needle?"Подходящих микроВМ и снимков нет.":"В инвентаризации нет микроВМ и именованных снимков.")]));
        }
        filter.addEventListener("input",render);
        container.append(el("section",{className:"card stack"},el("h2",{},"Снимки на этом узле"),
            el("p",{className:"muted"},"Учёт именованных локальных снимков. Логические байты по манифестам не равны занятым физическим байтам. Контрольные суммы дисков здесь не пересчитываются."),
            table(["Именованные снимки","Суммарный логический размер","МикроВМ в сводке"],
                [[number(data.snapshot_count),size(data.logical_bytes),number(data.cells.length)]]),
            el("p",{className:"muted"},"Восстановительные копии и подготовленные импорты не учтены: их объём неизвестен. Сводка не подтверждает шифрование, вынос с узла, защиту данных или пригодность к восстановлению. Совпадение времени создания микроВМ не подтверждает возможность восстановления."),
            el("p",{className:"muted"},"Для зарегистрированной микроВМ можно открыть её снимки с повторной проверкой времени создания. Отсутствие именованных снимков не означает отсутствие других копий. Здесь данные не создаются, не восстанавливаются и не удаляются."),
            el("label",{htmlFor:"backup-center-filter"},"Фильтр по имени (итоги по всему узлу не меняются)"),filter),list);
        render();
    });
})();
