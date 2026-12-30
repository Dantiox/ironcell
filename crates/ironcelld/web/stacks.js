// SPDX-License-Identifier: AGPL-3.0-only
// Bounded, explicitly confirmed sequential batch deployment. No credentials,
// raw API errors, command/env values or manifest copies outside this view.
(() => {
    "use strict";
    const { el, api, view } = window.IC;
    const LIMIT = 256 * 1024;
    const encoder = new TextEncoder();
    const slug = value => typeof value === "string" && /^[a-z0-9][a-z0-9-]{0,47}$/.test(value) && !/[\r\n]/.test(value);
    const record = value => value !== null && typeof value === "object" && !Array.isArray(value);
    const whole = (value, min, max) => Number.isSafeInteger(value) && value >= min && value <= max;
    const fields = new Set(["name", "image", "command", "env", "ports", "volumes", "stack", "placement",
        "memory_mib", "vcpus", "privileged", "cap_add", "user", "host_network", "sensitive", "devices"]);
    const actions = Object.freeze({ create: "Создание", match: "Уже зарегистрирован", conflict: "Конфликт", unknown: "Не определено" });
    const states = new Set(["running", "stopped", "configured", "exited", "created", "degraded", "unknown"]);

    function validate(raw) {
        if (raw.length > LIMIT || encoder.encode(raw).length > LIMIT) throw new Error("Манифест не должен превышать 256 КиБ.");
        let body;
        try { body = JSON.parse(raw); } catch (_) { throw new Error("Требуется корректный JSON-объект с массивом containers."); }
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
            for (const key of ["volumes", "devices"]) {
                if (Object.hasOwn(item, key) && (!Array.isArray(item[key]) || item[key].length !== 0)) invalid();
            }
            if (item.stack != null && !slug(item.stack)) invalid();
            if (item.user != null && (typeof item.user !== "string" || item.user.length > 256 || /[\u0000\r\n]/.test(item.user))) invalid();
            if (item.vcpus != null && !whole(item.vcpus, 1, 64)) invalid();
            if (item.memory_mib != null && !whole(item.memory_mib, 16, 1048576)) invalid();
            if (Object.hasOwn(item, "command") && (!Array.isArray(item.command) ||
                item.command.some(value => typeof value !== "string" || value.includes("\u0000")))) invalid();
            if (Object.hasOwn(item, "cap_add") && (!Array.isArray(item.cap_add) ||
                item.cap_add.some(value => !["CHOWN", "SETUID", "SETGID", "FOWNER"].includes(value)))) invalid();
            if (Object.hasOwn(item, "env")) {
                if (!record(item.env)) invalid();
                for (const [key, value] of Object.entries(item.env)) {
                    if (/[\r\n]/.test(key) || !/^[a-zA-Z_][a-zA-Z0-9_]{0,127}$/.test(key) ||
                        typeof value !== "string" || /[\u0000\r\n]/.test(value) ||
                        encoder.encode(key + "=" + value).length > 32 * 1024) invalid();
                }
            }
            if (Object.hasOwn(item, "ports")) {
                if (!Array.isArray(item.ports) || item.ports.length > 128) invalid();
                for (const p of item.ports) {
                    if (!record(p) || Object.keys(p).some(key => !["host_port", "container_port", "protocol"].includes(key)) ||
                        !whole(p.host_port, 1, 65535) || p.host_port === 9443 || !whole(p.container_port, 1, 65535) ||
                        (Object.hasOwn(p, "protocol") && !["tcp", "udp"].includes(p.protocol))) invalid();
                    const key = p.host_port + "/" + (p.protocol ?? "tcp");
                    if (ports.has(key)) throw new Error("Запись №" + (index + 1) + ": повтор публикации порта.");
                    ports.add(key);
                }
            }
        }
        if (encoder.encode(JSON.stringify(body)).length > LIMIT) throw new Error("Размер запроса превышает 256 КиБ.");
        return body;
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
        const allowed = !result.maintenance_enabled && result.persistence_healthy && entries.every(entry =>
            entry.action === "create" && entry.registered === null && entry.registeredState === null &&
            entry.pending === null && entry.proposed !== null && typeof entry.creates === "boolean");
        return { allowed, maintenance: result.maintenance_enabled, healthy: result.persistence_healthy, entries };
    }

    function projectBatch(result, body) {
        if (!record(result) || !Array.isArray(result.deployed) || !Array.isArray(result.errors) ||
            result.deployed.length + result.errors.length !== body.containers.length) throw new Error("Неоднозначный ответ развёртывания.");
        const expected = new Set(body.containers.map(item => item.name)), outcomes = new Map();
        for (const [items, ok] of [[result.deployed, true], [result.errors, false]]) {
            for (const item of items) {
                if (!record(item) || !expected.has(item.name) || outcomes.has(item.name)) throw new Error("Неоднозначная запись результата.");
                // A failed deployment can leave partially changed state or a
                // pending record. Never display raw server errors or claim rollback.
                outcomes.set(item.name, ok ? "Сервер подтвердил операцию" : "Ошибка / требуется проверка состояния");
            }
        }
        return body.containers.map(item => [item.name, outcomes.get(item.name)]);
    }

    function table(headers, rows) {
        return el("div", { className: "table-wrap" }, el("table", {},
            el("thead", {}, el("tr", {}, ...headers.map(label => el("th", { scope: "col" }, label)))),
            el("tbody", {}, ...rows.map(row => el("tr", {}, ...row.map(value => el("td", {}, value ?? "—")))))));
    }
    function planView(plan) {
        return [
            el("p", { className: plan.allowed ? "muted" : "error" },
                plan.allowed ? "Все записи допускают создание по текущему плану." :
                    plan.maintenance ? "Приём новых нагрузок заморожен." :
                    !plan.healthy ? "Хранилище метаданных недоступно." :
                    "Развёртывание заблокировано: требуются только новые записи без конфликтов или незавершённых операций."),
            table(["Нагрузка", "Действие", "Существующая ячейка", "Незавершённая операция", "Предложенная ячейка", "Ресурс"],
                plan.entries.map(entry => [entry.name, actions[entry.action], entry.registered, entry.pending, entry.proposed,
                    entry.creates === true ? "Новая ячейка" : entry.creates === false ? "Повторное использование" : "—"])),
            el("p", { className: "muted" }, "Это прогноз по зарегистрированному состоянию, без проверки гостевой среды, физической ёмкости или резервирования. План может устареть."),
        ];
    }
    function safeError(error, operation) {
        if (error?.status === 401) return "Необходима повторная авторизация.";
        if (error?.status === 403) return "Требуются права оператора или администратора.";
        if (error?.status === 404 || error?.status === 405) return "Эта версия демона не поддерживает операцию.";
        if ([400, 413, 422].includes(error?.status)) return "Демон отклонил формат или размер запроса.";
        return operation + " не подтверждена сервером.";
    }

    view("stacks", "Стэки", "Проверка и последовательное развёртывание новых групп нагрузок.", async container => {
        const input = el("textarea", { id: "stack-batch-manifest", name: "manifest", rows: "10",
            maxlength: String(LIMIT), autocomplete: "off", autocapitalize: "off",
            placeholder: '{"containers":[{"name":"web","image":"docker.io/library/nginx:alpine"}]}' });
        input.spellcheck = false;
        const preview = el("button", { id: "stack-batch-preview", type: "button", className: "btn" }, "Проверить план");
        const apply = el("button", { id: "stack-batch-apply", type: "button", className: "btn danger" }, "Развернуть");
        const clear = el("button", { id: "stack-batch-clear", type: "button", className: "btn" }, "Очистить");
        const status = el("p", { id: "stack-batch-status", className: "muted", role: "status", "aria-live": "polite", "data-state": "draft" }, "Введите манифест JSON.");
        const output = el("div", { id: "stack-batch-result", className: "stack", "aria-live": "polite" });
        const panel = el("section", { className: "card stack" },
            el("h2", {}, "Групповое развёртывание"),
            el("p", { className: "muted" }, "1–128 новых нагрузок. До 256 КиБ JSON. Для плана и развёртывания требуется согласие на отправку всего манифеста, включая env и command, в этот узел по HTTPS. Значения не сохраняются панелью. Для проверки без передачи используйте offline CLI."),
            el("label", {}, "Манифест", input),
            el("div", { className: "toolbar" }, preview, apply, clear), status, output);
        container.append(panel);
        let busy = false, reviewed = null, generation = 0, denied = false;
        const live = (captured, raw) => panel.isConnected && generation === captured && input.value === raw;
        function controls() {
            if (!panel.isConnected) return;
            let valid = false;
            try { validate(input.value); valid = true; } catch (_) {}
            preview.disabled = busy || denied || !valid;
            apply.disabled = busy || denied || !reviewed || reviewed.raw !== input.value || !reviewed.plan.allowed;
            clear.disabled = busy;
            input.disabled = busy;
        }
        function setState(state, message) {
            status.setAttribute("data-state", state);
            status.textContent = message;
        }
        function changed() {
            generation++;
            reviewed = null;
            output.replaceChildren();
            if (denied) { setState("denied", "Требуются права оператора или администратора."); controls(); return; }
            try { validate(input.value); setState("ready-to-preview", "Манифест готов к проверке."); }
            catch (error) { setState(input.value ? "invalid" : "draft", input.value ? error.message : "Введите манифест JSON."); }
            controls();
        }
        input.addEventListener("input", changed);
        clear.addEventListener("click", () => {
            if (busy) return;
            input.value = "";
            changed();
            input.focus();
        });
        preview.addEventListener("click", async () => {
            if (busy || denied || preview.disabled) return;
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
            if (busy || denied || apply.disabled || !reviewed?.plan.allowed) return;
            const raw = input.value;
            if (reviewed.raw !== raw) { changed(); return; }
            let body;
            try { body = validate(raw); } catch (_) { changed(); return; }
            const previous = reviewed.plan;
            const captured = ++generation;
            let attempted = false;
            busy = true;
            controls();
            try {
                setState("apply-confirm", "Подтвердите последовательное развёртывание.");
                const confirmed = await IC.confirm("Развернуть " + body.containers.length + " новых нагрузок? Будет повторно отправлен весь манифест с env/command. Операции выполняются последовательно; возможен частичный успех, откат не предусмотрен. План может измениться между проверкой и запуском.");
                if (!live(captured, raw)) return;
                if (!confirmed) { setState("planned-ready", "Развёртывание отменено."); return; }
                reviewed = null; // Every confirmed attempt consumes its preview.
                setState("rechecking", "Повторная проверка плана перед запуском…");
                const fresh = projectPlan(await api("/v1/containers/plan", {
                    method: "POST", body, responseLimit: 1024 * 1024,
                }), body);
                if (!live(captured, raw)) return;
                if (!fresh.allowed || JSON.stringify(fresh) !== JSON.stringify(previous)) {
                    output.replaceChildren(...planView(fresh));
                    setState("plan-drift", "План изменился либо заблокирован. Развёртывание не отправлено. Проверьте новый план заново.");
                    return;
                }
                attempted = true;
                setState("applying", "Развёртывание отправлено. Дождитесь ответа; не повторяйте запрос.");
                const outcomes = projectBatch(await api("/v1/containers/batch", {
                    method: "POST", body, responseLimit: 1024 * 1024,
                }), body);
                if (!live(captured, raw)) return;
                output.replaceChildren(table(["Нагрузка", "Результат"], outcomes),
                    el("p", { className: "muted" }, "Отдельные ошибки могут оставить изменения или незавершённые операции. Проверьте инвентарь нагрузок и ячеек; автоматического повтора или отката нет. Подтверждение API не является проверкой приложения."));
                setState("result", "Сервер вернул результаты последовательной операции.");
            } catch (error) {
                if (!panel.isConnected || error?.name === "AbortError") return;
                if (error?.status === 403) denied = true;
                setState(attempted ? "uncertain" : denied ? "denied" : "recheck-error", attempted
                    ? "Результат развёртывания не подтверждён полностью. Изменения могли произойти. Проверьте инвентарь; не повторяйте автоматически."
                    : safeError(error, "Повторная проверка") + " Развёртывание не отправлено.");
                if (attempted) output.replaceChildren();
            } finally {
                if (attempted && panel.isConnected) {
                    // Discard potentially sensitive request content even if
                    // the response was lost. Keep the redacted receipt only.
                    input.value = "";
                    reviewed = null;
                    generation++;
                }
                body = null;
                busy = false;
                controls();
            }
        });
        controls();
    });
})();
