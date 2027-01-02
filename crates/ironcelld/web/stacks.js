// SPDX-License-Identifier: AGPL-3.0-only
// Bounded, explicitly confirmed checked stack apply. No credentials,
// raw API errors, command/env values or manifest copies outside this view.
(() => {
    "use strict";
    const validContainerUser = value => {
        if (typeof value !== "string") return false;
        const parts = value.split(":");
        return parts.length <= 2 && parts.every(part =>
            /^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$/.test(part) && !/[\r\n]/.test(part) &&
            (!/^\d+$/.test(part) || (Number.isSafeInteger(Number(part)) && Number(part) < 4294967295)));
    };

    const { el, api, view } = window.IC;
    const LIMIT = 256 * 1024;
    const encoder = new TextEncoder();
    const slug = value => typeof value === "string" && /^[a-z0-9][a-z0-9-]{0,47}$/.test(value) && !/[\r\n]/.test(value);
    const record = value => value !== null && typeof value === "object" && !Array.isArray(value);
    const whole = (value, min, max) => Number.isSafeInteger(value) && value >= min && value <= max;
    const fields = new Set(["name", "image", "command", "env", "ports", "volumes", "stack", "placement",
        "memory_mib", "vcpus", "privileged", "cap_add", "user", "host_network", "sensitive", "devices", "identity_policy", "publication_scope"]);
    const actions = Object.freeze({ create: "Создание", match: "Уже зарегистрирован", conflict: "Конфликт", unknown: "Не определено" });
    const states = new Set(["running", "stopped", "configured", "exited", "created", "degraded", "unknown"]);
    const stateLabels = Object.freeze({ running: "Работает", stopped: "Остановлено", configured: "Настроено",
        exited: "Завершено", created: "Создано", degraded: "Сбой", unknown: "Неизвестно" });
    const digestPattern = /^[0-9a-f]{64}$/;
    const outcomeLabels = Object.freeze({
        created: "Создано", matched: "Совпадение спецификации, без изменений", failed: "Ошибка или неопределённый результат",
        drift: "Изменение плана", skipped: "Не выполнялось",
    });
    const outcomeReasons = Object.freeze({
        registered_deployment_created: "Узел зарегистрировал новую запущенную нагрузку.",
        registered_spec_matches_noop: "Сохранённая спецификация совпадает. Запуск или возобновление не выполнялись.",
        deployment_failed_or_uncertain: "Операция завершилась ошибкой или её результат неизвестен. Возможны сохранённые изменения.",
        registered_plan_changed: "Следующее решение о размещении изменилось. Нагрузка не отправлена.",
        deployment_differed_from_plan: "Фактический результат отличался от плана. Необходимо проверить состояние.",
        earlier_entry_not_completed: "Предыдущая запись не завершилась; эта не выполнялась.",
    });

    // JSON.parse silently accepts duplicate object keys (including escaped
    // equivalent names). Scan the already syntactically valid bounded input
    // before serializing it for the strict server API.
    function rejectDuplicateKeys(raw) {
        let i = 0;
        const skip = () => { while (/[\t\r\n ]/.test(raw[i] || "") && i < raw.length) i++; };
        function string() {
            const start = i++;
            while (i < raw.length) {
                if (raw[i] === "\\") { i += 2; continue; }
                if (raw[i++] === '"') return JSON.parse(raw.slice(start, i));
            }
            throw new Error("Недопустимая строка JSON.");
        }
        function value(depth) {
            if (depth > 128) throw new Error("Слишком глубокая вложенность JSON.");
            skip();
            const c = raw[i];
            if (c === "{") {
                i++; skip();
                const keys = new Set();
                if (raw[i] === "}") { i++; return; }
                for (;;) {
                    skip();
                    const key = string();
                    if (keys.has(key)) throw new Error("Манифест содержит повторяющееся поле JSON.");
                    keys.add(key);
                    skip(); i++; // colon, already validated by JSON.parse
                    value(depth + 1); skip();
                    if (raw[i++] === "}") return;
                }
            }
            if (c === "[") {
                i++; skip();
                if (raw[i] === "]") { i++; return; }
                for (;;) {
                    value(depth + 1); skip();
                    if (raw[i++] === "]") return;
                }
            }
            if (c === '"') { string(); return; }
            while (i < raw.length && !/[,\]}\s]/.test(raw[i])) i++;
        }
        value(0);
    }

    function validate(raw) {
        if (raw.length > LIMIT || encoder.encode(raw).length > LIMIT) throw new Error("Манифест не должен превышать 256 КиБ.");
        let body;
        try { body = JSON.parse(raw); } catch (_) { throw new Error("Требуется корректный JSON-объект с массивом containers."); }
        rejectDuplicateKeys(raw);
        if (!record(body) || Object.keys(body).length !== 1 || !Object.hasOwn(body, "containers") ||
            !Array.isArray(body.containers) || !whole(body.containers.length, 1, 128)) {
            throw new Error("Требуется только массив containers из 1–128 записей.");
        }
        const names = new Set(), ports = new Set();
        for (const [index, item] of body.containers.entries()) {
            const invalid = () => { throw new Error("Запись №" + (index + 1) + ": недопустимое или неподдерживаемое поле."); };
            if (!record(item) || Object.keys(item).some(key => !fields.has(key)) ||
                !slug(item.name) || typeof item.image !== "string" || /[\r\n]/.test(item.image) ||
                !/^(?!-)[a-zA-Z0-9._/:@-]{1,256}$/.test(item.image)) invalid();
            if (names.has(item.name)) throw new Error("Запись №" + (index + 1) + ": имя повторяется.");
            names.add(item.name);
            if (Object.hasOwn(item, "placement")) {
                const p = item.placement;
                if (!["auto", "shared", "isolated"].includes(p) &&
                    !(record(p) && Object.keys(p).length === 1 && Object.hasOwn(p, "named") && slug(p.named))) invalid();
            }
            if (Object.hasOwn(item, "sensitive") && typeof item.sensitive !== "boolean") invalid();
            for (const key of ["privileged", "host_network"]) {
                if (Object.hasOwn(item, key) && item[key] !== false) invalid();
            }
            if (item.sensitive && (item.placement === "shared" || record(item.placement))) invalid();
            if (Object.hasOwn(item, "devices") && (!Array.isArray(item.devices) || item.devices.length !== 0)) invalid();
            if (Object.hasOwn(item, "volumes")) {
                if (!Array.isArray(item.volumes)) invalid();
                if (item.volumes.length) {
                    if (!window.ICVolumeClaims) invalid();
                    try { window.ICVolumeClaims.validate(item.volumes, item.placement); }
                    catch (error) { throw new Error("Запись №" + (index + 1) + ": " + error.message); }
                }
            }
            if (item.stack != null && !slug(item.stack)) invalid();
            if (item.user != null && !validContainerUser(item.user)) invalid();
            if (item.vcpus != null && !whole(item.vcpus, 1, 64)) invalid();
            if (item.memory_mib != null && !whole(item.memory_mib, 16, 1048576)) invalid();
            if (Object.hasOwn(item, "command") && (!Array.isArray(item.command) ||
                item.command.some(value => typeof value !== "string" || value.includes("\u0000")))) invalid();
            if (item.identity_policy !== undefined && item.identity_policy !== null &&
                !["non_root_numeric", "image_user_acknowledged", "explicit_user_acknowledged"].includes(item.identity_policy)) invalid();
            if (Object.hasOwn(item, "cap_add") && (!Array.isArray(item.cap_add) ||
                item.cap_add.some(value => !["CHOWN", "SETUID", "SETGID", "FOWNER", "NET_BIND_SERVICE"].includes(value)) || new Set(item.cap_add).size !== item.cap_add.length)) invalid();
            if (Object.hasOwn(item, "env")) {
                if (!record(item.env)) invalid();
                for (const [key, value] of Object.entries(item.env)) {
                    if (/[\r\n]/.test(key) || !/^[a-zA-Z_][a-zA-Z0-9_]{0,127}$/.test(key) ||
                        typeof value !== "string" || /[\u0000\r\n]/.test(value) ||
                        encoder.encode(key + "=" + value).length > 32 * 1024) invalid();
                }
            }
            if (item.publication_scope!=null &&
                (item.publication_scope!=="guest_only" || item.placement!=="isolated" || !Array.isArray(item.ports) ||
                 item.ports.length!==1 || (item.ports[0]?.protocol??"tcp")!=="tcp")) invalid();
            if (Object.hasOwn(item, "ports")) {
                if (!Array.isArray(item.ports) || item.ports.length > 128) invalid();
                for (const p of item.ports) {
                    if (!record(p) || Object.keys(p).some(key => !["host_port", "container_port", "protocol"].includes(key)) ||
                        !whole(p.host_port, 1, 65535) || p.host_port === 9443 || !whole(p.container_port, 1, 65535) ||
                        (Object.hasOwn(p, "protocol") && !["tcp", "udp"].includes(p.protocol))) invalid();
                    const key = p.host_port + "/" + (p.protocol ?? "tcp");
                    if (item.publication_scope!=="guest_only") {
                        if (ports.has(key)) throw new Error("Запись №" + (index + 1) + ": повтор публикации порта.");
                        ports.add(key);
                    }
                }
            }
        }
        if (encoder.encode(JSON.stringify(body)).length > LIMIT) throw new Error("Размер запроса превышает 256 КиБ.");
        return body;
    }

    const pinnedImage = value => typeof value === "string" && value.length <= 256 &&
        /^[a-z0-9][a-z0-9._:/-]*@sha256:[a-f0-9]{64}$/.test(value) && !/[\r\n]/.test(value);
    const numericUser = value => typeof value === "string" &&
        /^[1-9][0-9]{0,9}:[1-9][0-9]{0,9}$/.test(value) &&
        value.split(":").every(part => whole(Number(part), 1, 4294967294));
    const visualFields = new Set(["name", "image", "user", "identity_policy", "placement", "memory_mib",
        "vcpus", "ports", "publication_scope"]);
    // Only round-trip the exact small supported subset; do not normalize or
    // silently remove any advanced field from an imported/raw draft.
    function visualRow(item) {
        return record(item) && Object.keys(item).every(key => visualFields.has(key)) &&
            slug(item.name) && pinnedImage(item.image) && numericUser(item.user) &&
            item.identity_policy === "non_root_numeric" && item.placement === "isolated" &&
            whole(item.memory_mib, 16, 1048576) && whole(item.vcpus, 1, 64) &&
            (!Object.hasOwn(item, "ports") && !Object.hasOwn(item, "publication_scope") ||
                item.publication_scope === "guest_only" && Array.isArray(item.ports) && item.ports.length === 1 &&
                Object.keys(item.ports[0]).length === 3 && item.ports[0].protocol === "tcp" &&
                whole(item.ports[0].host_port, 1, 65535) && ![9443,9444].includes(item.ports[0].host_port) &&
                whole(item.ports[0].container_port, 1, 65535) && item.ports[0].container_port !== 9444);
    }
    function visualDraft(raw) {
        if (!raw) return [];
        try {
            const rows = validate(raw).containers;
            return rows.every(visualRow) ? rows : null;
        } catch (_) { return null; }
    }

    async function readLocalManifest(file) {
        if (!file || typeof file.name !== "string" || !/\.json$/i.test(file.name) ||
            !whole(file.size, 1, LIMIT)) throw new Error("Выберите локальный файл .json до 256 КиБ.");
        const bytes = await file.arrayBuffer();
        if (bytes.byteLength !== file.size || bytes.byteLength > LIMIT) throw new Error("Размер файла изменился.");
        let raw;
        try { raw = new TextDecoder("utf-8", {fatal:true, ignoreBOM:true}).decode(bytes); }
        catch (_) { throw new Error("Требуется корректный UTF-8."); }
        validate(raw);
        return raw;
    }

    function projectPlan(result, body) {
        if (!record(result) || result.mode !== "live_registered_preview" || result.live_guest_checked !== false ||
            typeof result.maintenance_enabled !== "boolean" || typeof result.persistence_healthy !== "boolean" ||
            !Array.isArray(result.entries) || result.entries.length !== body.containers.length) throw new Error("Некорректный ответ планирования.");
        const entries = result.entries.map((entry, index) => {
            if (!record(entry) || entry.entry !== index + 1 || entry.name !== body.containers[index].name ||
                !Object.hasOwn(actions, entry.action) ||
                ![entry.registered_cell, entry.pending_cell, entry.proposed_cell].every(value => value === null || slug(value)) ||
                !(entry.registered_state === null || states.has(entry.registered_state)) ||
                !(entry.creates_cell === null || typeof entry.creates_cell === "boolean")) throw new Error("Некорректная запись плана.");
            // Free-form daemon reason may contain input values. Project only
            // typed, non-secret names, statuses and placement facts.
            return { name: entry.name, action: entry.action, registered: entry.registered_cell,
                registeredState: entry.registered_state, pending: entry.pending_cell,
                proposed: entry.proposed_cell, creates: entry.creates_cell };
        });
        const digest = typeof result.plan_digest === "string" && result.plan_digest.length === 64 && digestPattern.test(result.plan_digest) ? result.plan_digest : null;
        const applicable = entries.every(entry =>
            (entry.action === "create" && entry.registered === null && entry.registeredState === null &&
                entry.pending === null && entry.proposed !== null && typeof entry.creates === "boolean") ||
            (entry.action === "match" && entry.registered !== null && entry.registeredState !== null &&
                entry.pending === null && entry.proposed === null && entry.creates === null));
        const allowed = digest !== null && !result.maintenance_enabled && result.persistence_healthy && applicable;
        return { allowed, digest, maintenance: result.maintenance_enabled, healthy: result.persistence_healthy, entries };
    }

    function projectApply(result, body) {
        if (!record(result) || result.mode !== "checked_registered_apply" || result.live_guest_checked !== false ||
            typeof result.complete !== "boolean" || !Array.isArray(result.entries) ||
            result.entries.length !== body.containers.length) throw new Error("Неоднозначный ответ применения плана.");
        let halted = false;
        const rows = result.entries.map((entry, index) => {
            if (!record(entry) || entry.entry !== index + 1 || entry.name !== body.containers[index].name ||
                !Object.hasOwn(outcomeLabels, entry.action) || !Object.hasOwn(outcomeReasons, entry.reason) ||
                ![entry.registered_cell, entry.pending_cell].every(value => value === null || slug(value)) ||
                !(entry.registered_state === null || states.has(entry.registered_state)) ||
                !(entry.failure_status === null || whole(entry.failure_status, 400, 599)) ||
                halted !== (entry.action === "skipped")) throw new Error("Неоднозначная запись результата.");
            const valid = {
                created: entry.reason === "registered_deployment_created" && entry.registered_cell !== null &&
                    entry.registered_state === "running" && entry.pending_cell === null && entry.failure_status === null,
                matched: entry.reason === "registered_spec_matches_noop" && entry.registered_cell !== null &&
                    entry.pending_cell === null && entry.failure_status === null,
                failed: entry.reason === "deployment_failed_or_uncertain" && entry.failure_status !== null,
                drift: ["registered_plan_changed", "deployment_differed_from_plan"].includes(entry.reason) && entry.failure_status === null,
                skipped: entry.reason === "earlier_entry_not_completed" && entry.failure_status === null,
            };
            if (!valid[entry.action]) throw new Error("Неоднозначная запись результата.");
            if (["failed", "drift"].includes(entry.action)) halted = true;
            return [
                entry.name, el("span", { className: "badge", "data-outcome": entry.action }, outcomeLabels[entry.action]),
                outcomeReasons[entry.reason], entry.registered_cell,
                entry.registered_state === null ? null : stateLabels[entry.registered_state],
                entry.pending_cell, entry.failure_status === null ? null : String(entry.failure_status),
            ];
        });
        if (result.complete === halted) throw new Error("Итог применения не соответствует записям.");
        return { complete: result.complete, rows };
    }

    function table(headers, rows) {
        return el("div", { className: "table-wrap" }, el("table", {},
            el("thead", {}, el("tr", {}, ...headers.map(label => el("th", { scope: "col" }, label)))),
            el("tbody", {}, ...rows.map(row => el("tr", {}, ...row.map(value => el("td", {}, value ?? "—")))))));
    }
    function planView(plan) {
        return [
            el("p", { className: plan.allowed ? "muted" : "error" },
                plan.allowed ? "План допускает создание новых нагрузок и безопасное совпадение сохранённых спецификаций." :
                    plan.maintenance ? "Приём новых нагрузок заморожен." :
                    !plan.healthy ? "Хранилище метаданных недоступно." :
                    !plan.digest ? "Демон не предоставил защищённый идентификатор плана. Применение недоступно." :
                    "Применение заблокировано: есть конфликт, неизвестное состояние или незавершённая операция."),
            table(["Нагрузка", "Действие", "Существующая ячейка", "Незавершённая операция", "Предложенная ячейка", "Ресурс"],
                plan.entries.map(entry => [entry.name, actions[entry.action], entry.registered, entry.pending, entry.proposed,
                    entry.creates === true ? "Новая ячейка" : entry.creates === false ? "Повторное использование" : "—"])),
            el("p", { className: "muted" }, "Это прогноз по реестру без проверки гостевой среды, физической ёмкости или резервирования. Совпадение спецификации не запускает остановленную нагрузку. Сервер повторно проверит этот точный план под блокировкой изменений."),
        ];
    }
    function safeError(error, operation) {
        if (error?.status === 401) return "Необходима повторная авторизация.";
        if (error?.status === 403) return "Требуются права оператора или администратора.";
        if (error?.status === 404 || error?.status === 405) return "Эта версия демона не поддерживает операцию.";
        if ([400, 413, 422].includes(error?.status)) return "Демон отклонил формат или размер запроса.";
        return operation + " не подтверждена сервером.";
    }

    view("stacks", "Стэки", "Проверка и применение точного плана группы нагрузок.", async container => {
        const input = el("textarea", { id: "stack-batch-manifest", name: "manifest", rows: "10",
            maxlength: String(LIMIT), autocomplete: "off", autocapitalize: "off",
            placeholder: '{"containers":[{"name":"web","image":"docker.io/library/nginx:alpine"}]}' });
        input.spellcheck = false;
        const preview = el("button", { id: "stack-batch-preview", type: "button", className: "btn" }, "Проверить план");
        const apply = el("button", { id: "stack-batch-apply", type: "button", className: "btn danger" }, "Применить план");
        const clear = el("button", { id: "stack-batch-clear", type: "button", className: "btn" }, "Очистить");
        const status = el("p", { id: "stack-batch-status", className: "muted", role: "status", "aria-live": "polite", "data-state": "draft" }, "Введите манифест JSON.");
        const output = el("div", { id: "stack-batch-result", className: "stack", "aria-live": "polite" });
        const localFile = el("input", {id:"stack-local-file", type:"file"});
        localFile.accept = ".json,application/json";
        const download = el("button",{id:"stack-draft-download",type:"button",className:"btn",disabled:true},"Скачать черновик JSON");
        const composerStatus = el("p", {id:"stack-composer-status", className:"muted", role:"status", "aria-live":"polite"}, "");
        const rowList = el("div", {id:"stack-composer-rows", className:"stack"});
        const rowFields = {
            name: el("input", {id:"stack-row-name", type:"text", maxlength:"48", autocomplete:"off", placeholder:"web"}),
            image: el("input", {id:"stack-row-image", type:"text", maxlength:"256", autocomplete:"off", placeholder:"docker.io/library/image@sha256:…"}),
            user: el("input", {id:"stack-row-user", type:"text", maxlength:"21", autocomplete:"off", value:"1000:1000"}),
            vcpus: el("input", {id:"stack-row-cpu", type:"number", min:"1", max:"64", value:"1"}),
            memory: el("input", {id:"stack-row-memory", type:"number", min:"16", max:"1048576", value:"128"}),
            guestPort: el("input", {id:"stack-row-guest-port", type:"number", min:"1", max:"65535", placeholder:"Нет"}),
            containerPort: el("input", {id:"stack-row-container-port", type:"number", min:"1", max:"65535", placeholder:"Нет"}),
        };
        const saveRow = el("button", {id:"stack-row-save", type:"button", className:"btn"}, "Добавить в черновик");
        const cancelRow = el("button", {id:"stack-row-cancel", type:"button", className:"btn"}, "Отменить редактирование");
        const editor = el("div", {className:"stack"},
            el("h3", {}, "Конструктор черновика"),
            el("p", {className:"muted"}, "Только изолированные нагрузки с закреплённым SHA-256 образа и явно ненулевыми числовыми UID:GID. Без дополнительных capabilities, env, команд, томов и общих ячеек. OCI USER может требовать другие параметры; проверка и запуск выполняются отдельно. Строка попадёт в JSON только после сохранения."),
            el("div", {className:"form-grid"},
                ...[["Имя",rowFields.name],["Образ с @sha256",rowFields.image],["UID:GID",rowFields.user],
                    ["vCPU",rowFields.vcpus],["Память (МиБ)",rowFields.memory],
                    ["TCP-порт внутри микроВМ (необязательно)",rowFields.guestPort],["TCP-порт контейнера (необязательно)",rowFields.containerPort]]
                    .map(([label,field]) => el("label", {},label,field))),
            el("p",{className:"muted"},"Оба порта либо пустые, либо задают guest_only TCP: без DNAT на узле, без туннеля доступа. Это намерение конфигурации, не доказательство non-root/rootless."),
            el("div",{className:"toolbar"},saveRow,cancelRow),composerStatus,rowList);
        const panel = el("section", { className: "card stack" },
            el("h2", {}, "Проверяемое развёртывание группы"),
            el("p", { className: "muted" }, "1–128 нагрузок. До 256 КиБ JSON. Для плана и развёртывания требуется согласие на отправку всего манифеста, включая env и command, в этот узел по HTTPS. Значения не сохраняются панелью. Для проверки без передачи используйте offline CLI. По умолчанию нет дополнительных capabilities; USER образа может быть root. Указывайте только необходимые полномочия, включая NET_BIND_SERVICE для старых образов с низкими портами."),
            el("p", { className: "muted", id: "stack-volume-warning" }, window.ICVolumeClaims ?
                "Тома: volumes — массив NAME:/абсолютный/путь, до 8 на нагрузку, только placement: isolated. " + window.ICVolumeClaims.retentionNotice :
                "Проверка именованных томов недоступна; манифесты с томами заблокированы."),
            el("label", {}, "Открыть локальный JSON (без отправки)", localFile),
            el("div",{className:"toolbar"},download),
            el("p",{className:"muted"},"Скачивание только сохранённого черновика конструктора: без плана, данных сервера, переменных среды или команд. Имена и образы могут быть чувствительными. При повторном открытии требуется новая проверка плана."),
            editor,
            el("label", {}, "Манифест JSON (расширенный редактор)", input),
            el("div", { className: "toolbar" }, preview, apply, clear), status, output);
        container.append(panel);
        let busy = false, reviewed = null, generation = 0, denied = false, fileRead = 0, editing = null, importing = false, downloading = false;
        const scopeCurrent = IC.captureScope();
        const current = () => scopeCurrent() && panel.isConnected;
        const live = (captured, raw) => current() && generation === captured && input.value === raw;
        const resetEditor = () => {
            editing = null;
            rowFields.name.value=""; rowFields.image.value="";
            rowFields.user.value="1000:1000"; rowFields.vcpus.value="1"; rowFields.memory.value="128";
            rowFields.guestPort.value=""; rowFields.containerPort.value="";
            saveRow.textContent="Добавить в черновик";
        };
        const pendingRow = () => editing!==null || rowFields.name.value!=="" || rowFields.image.value!=="" ||
            rowFields.user.value!=="1000:1000" || rowFields.vcpus.value!=="1" || rowFields.memory.value!=="128" ||
            rowFields.guestPort.value!=="" || rowFields.containerPort.value!=="";
        const downloadable = rows => current() && !busy && !denied && !importing && !downloading &&
            !pendingRow() && Array.isArray(rows) && rows.length>0;
        function downloadControl(rows=visualDraft(input.value)) {
            download.disabled=!downloadable(rows);
        }
        for(const field of Object.values(rowFields)) field.addEventListener("input",()=>downloadControl());
        download.addEventListener("click",()=>{
            const rows=visualDraft(input.value);
            if (download.disabled || !downloadable(rows)) return;
            let url,link;
            try {
                const raw=JSON.stringify({containers:rows},null,2)+"\n";
                // Recheck the exported shape with the same strict local
                // import validator; export only this exact draft, not plan state.
                if (!visualDraft(raw)?.length || encoder.encode(raw).length>LIMIT) throw new Error();
                const blob=new Blob([raw],{type:"application/json"});
                if (blob.size>LIMIT || !downloadable(rows)) return;
                downloading=true;
                downloadControl(rows);
                url=URL.createObjectURL(blob);
                link=document.createElement("a");
                link.href=url;
                link.download="ironcell-stack-draft.json";
                panel.append(link);
                link.click();
            } catch(_) {
                if (current()) composerStatus.textContent="Не удалось скачать локальный черновик.";
            } finally {
                link?.remove();
                if (url) setTimeout(()=>{URL.revokeObjectURL(url);downloading=false;if(current())downloadControl();},1000);
                else {downloading=false;if(current())downloadControl();}
            }
        });
        function drawComposer() {
            if (!current()) return;
            const drawnRaw=input.value, rows=visualDraft(drawnRaw);
            const blocked=busy || denied || rows===null;
            downloadControl(rows);
            for (const field of Object.values(rowFields)) field.disabled=blocked;
            saveRow.disabled=blocked;
            cancelRow.disabled=blocked || editing===null;
            localFile.disabled=busy || denied;
            if (rows===null) {
                composerStatus.textContent="Черновик содержит расширенные или неподдерживаемые поля. Конструктор его не изменит; используйте исходный JSON.";
                rowList.replaceChildren();
                return;
            }
            composerStatus.textContent=rows.length ? "Записей в локальном черновике: "+rows.length : "Добавьте запись или откройте JSON.";
            rowList.replaceChildren(...rows.map((entry,index) => {
                const edit=el("button",{type:"button",className:"btn","data-stack-edit":String(index),disabled:blocked},"Изменить");
                const remove=el("button",{type:"button",className:"btn","data-stack-remove":String(index),disabled:blocked},"Удалить из черновика");
                edit.addEventListener("click",()=>{
                    if (!current() || busy || denied || edit.disabled || input.value!==drawnRaw) return;
                    editing=index;
                    rowFields.name.value=entry.name; rowFields.image.value=entry.image;
                    rowFields.user.value=entry.user; rowFields.vcpus.value=String(entry.vcpus); rowFields.memory.value=String(entry.memory_mib);
                    rowFields.guestPort.value=entry.ports?String(entry.ports[0].host_port):"";
                    rowFields.containerPort.value=entry.ports?String(entry.ports[0].container_port):"";
                    saveRow.textContent="Сохранить строку";
                    controls();
                });
                remove.addEventListener("click",()=>{
                    if (!current() || busy || denied || remove.disabled || input.value!==drawnRaw) return;
                    const rows=visualDraft(input.value);
                    if (rows===null || !rows[index] || rows[index].name!==entry.name) return;
                    rows.splice(index,1); input.value=rows.length?JSON.stringify({containers:rows},null,2):"";
                    changed();
                });
                return el("div",{className:"card stack"},el("strong",{},entry.name),
                    el("p",{className:"muted"},entry.image),
                    el("p",{},entry.user+" · "+entry.vcpus+" vCPU · "+entry.memory_mib+" МиБ"+(entry.ports?" · TCP внутри microVM: "+entry.ports[0].host_port+" → "+entry.ports[0].container_port:"")),
                    el("div",{className:"toolbar"},edit,remove));
            }));
        }
        saveRow.addEventListener("click",()=>{
            if (!current() || busy || denied || saveRow.disabled) return;
            const rows=visualDraft(input.value);
            if (rows===null) return;
            const num=field=>/^[1-9][0-9]*$/.test(field.value)?Number(field.value):NaN;
            const entry={name:rowFields.name.value,image:rowFields.image.value,user:rowFields.user.value,
                identity_policy:"non_root_numeric",placement:"isolated",vcpus:num(rowFields.vcpus),memory_mib:num(rowFields.memory)};
            if (rowFields.guestPort.value || rowFields.containerPort.value) {
                entry.publication_scope="guest_only";
                entry.ports=[{host_port:num(rowFields.guestPort),container_port:num(rowFields.containerPort),protocol:"tcp"}];
            }
            try {
                if (!visualRow(entry)) throw new Error("Заполните имя, образ @sha256, UID:GID, ресурсы и оба порта (либо оставьте оба пустыми).");
                if (editing===null) rows.push(entry); else rows[editing]=entry;
                const raw=JSON.stringify({containers:rows},null,2);
                validate(raw);
                input.value=raw;
                changed();
            } catch(error) { composerStatus.textContent=error.message; }
        });
        cancelRow.addEventListener("click",()=>{ if (current() && !busy && !denied) { resetEditor(); controls(); } });
        localFile.addEventListener("change",async()=>{
            const file=localFile.files?.[0];
            localFile.value="";
            if (!file || !current() || busy || denied) return;
            const sequence=++fileRead,captured=generation,previous=input.value;
            importing=true; downloadControl();
            try {
                const raw=await readLocalManifest(file);
                if (!live(captured,previous) || sequence!==fileRead || busy || denied) return;
                if (previous && !await IC.confirm("Заменить текущий локальный черновик содержимым выбранного JSON? Ничего не отправляется на узел.")) return;
                if (!live(captured,previous) || sequence!==fileRead || busy || denied) return;
                input.value=raw; changed();
            } catch(error) {
                if (live(captured,previous) && sequence===fileRead && !busy && !denied) {
                    composerStatus.textContent=error.message?.startsWith("Запись №")?"Файл содержит неподдерживаемое поле. Черновик не изменён.": "Не удалось открыть корректный манифест UTF-8 .json до 256 КиБ. Черновик не изменён.";
                }
            } finally {
                if (sequence===fileRead) { importing=false; if (current()) downloadControl(); }
            }
        });
        function controls() {
            if (!current()) return;
            let valid = false;
            try { validate(input.value); valid = true; } catch (_) {}
            preview.disabled = busy || denied || editing!==null || !valid;
            apply.disabled = busy || denied || editing!==null || !reviewed || reviewed.raw !== input.value || !reviewed.plan.allowed;
            clear.disabled = busy;
            input.disabled = busy;
            drawComposer();
        }
        function setState(state, message) {
            status.setAttribute("data-state", state);
            status.textContent = message;
        }
        function changed() {
            if (!current()) return;
            generation++;
            resetEditor();
            reviewed = null;
            output.replaceChildren();
            if (denied) { setState("denied", "Требуются права оператора или администратора."); controls(); return; }
            try { validate(input.value); setState("ready-to-preview", "Манифест готов к проверке."); }
            catch (error) { setState(input.value ? "invalid" : "draft", input.value ? error.message : "Введите манифест JSON."); }
            controls();
        }
        input.addEventListener("input", changed);
        clear.addEventListener("click", () => {
            if (!current() || busy) return;
            input.value = "";
            changed();
            input.focus();
        });
        preview.addEventListener("click", async () => {
            if (!current() || busy || denied || preview.disabled) return;
            let body;
            const raw = input.value;
            try { body = validate(raw); } catch (_) { changed(); return; }
            const captured = ++generation;
            reviewed = null;
            busy = true;
            output.replaceChildren();
            controls();
            try {
                setState("preview-confirm", "Подтвердите отправку манифеста.");
                const confirmed = await IC.confirm("Отправить полный манифест, включая переменные среды и команды, в этот узел для проверки плана? Ничего не будет развёрнуто.");
                if (!live(captured, raw)) return;
                if (!confirmed) { setState("ready-to-preview", "Проверка отменена."); return; }
                setState("previewing", "Проверяем зарегистрированное состояние…");
                const plan = projectPlan(await api("/v1/containers/plan", {
                    method: "POST", body, responseLimit: 1024 * 1024,
                }), body);
                if (!live(captured, raw)) return;
                reviewed = { raw, plan };
                output.replaceChildren(...planView(plan));
                setState(plan.allowed ? "planned-ready" : "plan-blocked", "План получен.");
            } catch (error) {
                if (!live(captured, raw) || error?.name === "AbortError") return;
                if (error?.status === 403) denied = true;
                setState(denied ? "denied" : "preview-error", safeError(error, "Проверка"));
            } finally {
                body = null;
                busy = false;
                controls();
            }
        });
        apply.addEventListener("click", async () => {
            if (!current() || busy || denied || apply.disabled || !reviewed?.plan.allowed) return;
            const raw = input.value;
            if (reviewed.raw !== raw) { changed(); return; }
            let body;
            try { body = validate(raw); } catch (_) { changed(); return; }
            const digest = reviewed.plan.digest;
            const creates = reviewed.plan.entries.filter(entry => entry.action === "create").length;
            const matches = reviewed.plan.entries.length - creates;
            const captured = ++generation;
            let attempted = false;
            busy = true;
            controls();
            try {
                setState("apply-confirm", "Подтвердите применение проверенного плана.");
                const includesVolumes = body.containers.some(item => item.volumes?.length);
                const confirmed = await IC.confirm("Применить проверенный план: создание " + creates + ", совпадение спецификации без изменений " + matches + "? Будет повторно отправлен весь манифест с env/command. Сервер отклонит устаревший план до развёртывания. Возможен частичный успех, автоматического повтора или отката нет." +
                    (includesVolumes ? " " + window.ICVolumeClaims.retentionNotice : "") +
                    (body.containers.some(item=>item.publication_scope==="guest_only") ?
                        " Порты guest_only не публикуются через DNAT узла; нет туннеля доступа, закрепление до удаления микроВМ и ограничение отката ОС." : ""));
                if (!live(captured, raw)) return;
                if (!confirmed) { setState("planned-ready", "Применение отменено."); return; }
                reviewed = null; // Every confirmed attempt consumes its preview.
                attempted = true;
                setState("applying", "Применение отправлено. Дождитесь ответа; не повторяйте запрос.");
                const result = projectApply(await api("/v1/containers/apply", {
                    method: "POST", body: { plan_digest: digest, containers: body.containers }, responseLimit: 1024 * 1024,
                }), body);
                if (!live(captured, raw)) return;
                output.replaceChildren(table(["Нагрузка", "Результат", "Причина", "МикроВМ в реестре", "Состояние", "Незавершённая операция", "HTTP-статус ошибки"], result.rows),
                    el("p", { className: "muted" }, "Результаты относятся к реестру, а не проверке приложения. Проверьте незавершённые операции и инвентарь. Автоматического повтора, перезапуска или отката нет. Для дальнейших изменений получите новый план."));
                setState(result.complete ? "result" : "partial", result.complete
                    ? "Сервер подтвердил создание или совпадение спецификации всех записей."
                    : "Применение завершилось не полностью. Последующие записи пропущены; проверьте состояние.");
            } catch (error) {
                if (!live(captured,raw) || error?.name === "AbortError") return;
                if (error?.status === 403) denied = true;
                if (error?.status === 409) {
                    // The checked API explicitly guarantees no entries were
                    // attempted for stale/inapplicable plans.
                    attempted = false;
                    setState("plan-drift", "План устарел или неприменим. Ни одна запись не выполнялась. Получите новый план.");
                    output.replaceChildren();
                } else if ([400, 401, 403, 404, 405, 413, 422].includes(error?.status)) {
                    attempted = false;
                    setState(denied ? "denied" : "apply-rejected", safeError(error, "Применение") + " Ни одна запись не выполнялась; автоматического обхода нет.");
                    output.replaceChildren();
                } else {
                    setState("uncertain", "Результат применения не подтверждён полностью. Изменения могли произойти. Проверьте инвентарь; не повторяйте автоматически.");
                    output.replaceChildren();
                }
            } finally {
                if (attempted && live(captured,raw)) {
                    // Discard potentially sensitive request content even if
                    // the response was lost. Keep the redacted receipt only.
                    input.value = "";
                    reviewed = null;
                    generation++;
                    resetEditor();
                }
                body = null;
                busy = false;
                controls();
            }
        });
        controls();
    });
})();
