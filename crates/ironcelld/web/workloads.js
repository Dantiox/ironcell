// SPDX-License-Identifier: AGPL-3.0-only
// Workload management uses the same authenticated API as the CLI. Keep
// backend-derived content in text nodes and never persist request inputs.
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
    const slugPattern = /^[a-z0-9][a-z0-9-]{0,47}$/;
    const imagePattern = /^(?!-)[a-zA-Z0-9._/:@-]{1,256}$/;
    const envKeyPattern = /^[a-zA-Z_][a-zA-Z0-9_]{0,127}$/;
    const segment = value => encodeURIComponent(value);
    const cellPath = name => "/v1/cells/" + segment(name);
    const containerPath = name => "/v1/containers/" + segment(name);
    const snapshotPath = (name, id) => cellPath(name) + "/snapshots/" + segment(id);

    // Keep this validator aligned with ironcell-core/src/volumes.rs.
    // The daemon and guest remain authoritative; this browser check does
    // not inspect mount state or promise a retained volume will exist.
    const reservedVolumeTargets = Object.freeze([
        "/proc", "/sys", "/dev", "/run", "/etc", "/boot", "/usr", "/bin", "/sbin",
        "/lib", "/lib64", "/var/run", "/var/lock", "/var/lib/containers", "/var/lib/ironcell",
    ]);
    const insideVolumePath = (path, parent) => path === parent || path.startsWith(parent + "/");
    const volumeSlug = value => typeof value === "string" && slugPattern.test(value) && !/[^a-z0-9-]/.test(value);
    function validateVolumeClaims(claims, placement) {
        if (!Array.isArray(claims) || claims.length > 8) throw new Error("Допустимо не более восьми именованных томов.");
        if (claims.length && placement !== "isolated") throw new Error("Именованные тома требуют явного изолированного размещения.");
        const names = new Set(), targets = [];
        for (const claim of claims) {
            if (typeof claim !== "string") throw new Error("Требуется строка NAME:/абсолютный/путь.");
            const separator = claim.indexOf(":");
            const name = claim.slice(0, separator), target = claim.slice(separator + 1);
            if (separator <= 0 || !volumeSlug(name) || !target.startsWith("/") || target.length < 2 || target.length > 256 ||
                target.slice(1).split("/").some(part => !part || part === "." || part === ".." || /[^A-Za-z0-9._-]/.test(part)) ||
                reservedVolumeTargets.some(path => insideVolumePath(target, path) || insideVolumePath(path, target))) {
                throw new Error("Недопустимый именованный том: требуется NAME:/нормализованный/путь внутри контейнера, без опций и системных каталогов.");
            }
            if (names.has(name) || targets.some(path => insideVolumePath(target, path) || insideVolumePath(path, target))) {
                throw new Error("Имена томов должны быть уникальны; монтирования не могут совпадать или пересекаться.");
            }
            names.add(name);
            targets.push(target);
        }
        return claims.slice();
    }
    const retentionNotice = "Именованные тома находятся внутри диска отдельной микроВМ. При удалении контейнера данные сохраняются и закрепление владельца остаётся; то же имя нагрузки и тома в той же сохранившейся микроВМ может использовать прежние данные. Удаление микроВМ уничтожает её тома. Перечня всех томов, отдельного удаления, общего доступа и миграции нет. Первая сохранённая заявка необратимо переводит реестр узла на схему v2 или новее даже при последующем удалении всех микроВМ: управление установкой и откатом ОС через API блокируется до подтверждения совместимости целевого образа. Уже подготовленная загрузка не отменяется автоматически; не перезагружайтесь в неподтверждённый образ. Сделайте независимую резервную копию приложения.";
    // The existing classic scripts load workloads.js before stacks.js.
    // Export only pure validation/text, never request inputs or credentials.
    Object.defineProperty(window, "ICVolumeClaims", {
        value: Object.freeze({ validate: validateVolumeClaims, retentionNotice }),
        writable: false, configurable: false,
    });
    function volumeOwner(cell) {
        return cell?.volume_owner == null ? null : volumeSlug(cell.volume_owner) ? cell.volume_owner : false;
    }
    function volumeOwnerLabel(cell) {
        const owner = volumeOwner(cell);
        return owner === null ? "—" : owner === false ? "Владелец не подтверждён" :
            el("span", { className: "badge", "data-volume-owner": owner }, owner);
    }
    function declaredVolumes(workload) {
        if (workload.volumes === undefined) return [];
        try { return validateVolumeClaims(workload.volumes, "isolated"); }
        catch (_) { return null; }
    }
    const volumeObservationReasons = Object.freeze({
        node_busy: "Узел занят другой операцией.",
        pending_deployment: "Развёртывание ожидает согласования.",
        workload_not_running: "Нагрузка или микроВМ не работает.",
        vmm_unverified: "Не подтверждён работающий процесс микроВМ.",
        invalid_registry: "Сведения о владельце или реестре не подтверждены.",
        persistence_unhealthy: "Постоянное хранилище реестра недоступно.",
        guest_capability_unavailable: "Версия гостевого агента не поддерживает эту проверку.",
        guest_unavailable: "Гостевой агент недоступен или не ответил в установленный срок.",
        metadata_unverified: "Не удалось подтвердить соответствие всех заявленных томов.",
    });
    function observationReceipt(result, name, declared) {
        const exactKeys = ["declared_claims", "name", "reason", "status"];
        if (!result || typeof result !== "object" || Array.isArray(result) ||
            Object.keys(result).sort().join(",") !== exactKeys.join(",") ||
            typeof result.reason !== "string" || !/^[a-z0-9_]{1,96}$/.test(result.reason) ||
            !Array.isArray(result.declared_claims) || result.declared_claims.length > 8 ||
            result.declared_claims.some(claim => !volumeSlug(claim)) ||
            new Set(result.declared_claims).size !== result.declared_claims.length) {
            return ["invalid-response", "Не удалось подтвердить ответ узла."];
        }
        if (result.name !== name || result.declared_claims.length !== declared.length ||
            !declared.every((claim, index) => result.declared_claims[index] === claim)) {
            return ["stale", "Реестр изменился или не подтверждён. Обновите раздел перед повторной проверкой."];
        }
        if (result.status === "verified_metadata" && result.reason === "metadata_matches") {
            return ["verified", "Метаданные всех заявленных томов соответствовали текущему реестру узла на момент проверки. Показанные пути могли устареть: совпадение путей на экране не проверяется. Обновите раздел."];
        }
        if (result.status === "unknown" && !["metadata_matches", "no_registered_claims"].includes(result.reason)) {
            return ["unknown", "Неизвестно. " + (Object.hasOwn(volumeObservationReasons, result.reason)
                ? volumeObservationReasons[result.reason] : "Узел не подтвердил метаданные.")];
        }
        return ["invalid-response", "Не удалось подтвердить ответ узла."];
    }
    function volumeInventory(workload) {
        const values = declaredVolumes(workload);
        if (values === null) return "Некорректные данные реестра";
        if (!values.length) return "—";
        const declared = values.map(value => value.slice(0, value.indexOf(":")));
        const inventory = el("div", { className: "stack", "data-declared-volumes": String(values.length) },
            el("p", { className: "muted" }, "Заявки и пути внутри контейнера (реестр на момент загрузки раздела):"),
            ...values.map(value => el("code", {}, value)));
        if (!volumeSlug(workload.name)) return inventory;
        // The shell scope guard includes credential replacement, logout,
        // refresh and navigation; DOM detachment is a second independent gate.
        const scopeCurrent = IC.captureScope();
        const status = el("p", { className: "muted", role: "status", "aria-live": "polite",
            "data-volume-observation": "idle" }, "Метаданные не проверялись.");
        const control = el("button", { className: "btn", type: "button", "data-action": "observe-volumes",
            title: "Требуются права оператора или администратора" }, "Проверить метаданные томов");
        const current = () => scopeCurrent() && inventory.isConnected && status.isConnected && control.isConnected;
        function setResult(state, message) {
            status.setAttribute("data-volume-observation", state);
            status.replaceChildren(message);
        }
        control.addEventListener("click", async () => {
            if (control.disabled || !current()) return;
            control.disabled = true;
            control.setAttribute("aria-busy", "true");
            setResult("loading", "Проверка метаданных…");
            try {
                const result = await api(containerPath(workload.name) + "/volumes", { method: "GET", responseLimit: 4096 });
                if (current()) setResult(...observationReceipt(result, workload.name, declared));
            } catch (error) {
                if (!current() || error?.name === "AbortError") return;
                if (error?.status === 403) setResult("denied", "Недостаточно прав. Требуется оператор или администратор.");
                else if (error?.status === 401) setResult("denied", "Требуется заново авторизоваться.");
                else if (error?.status === 404) setResult("unsupported", "Проверка отсутствует в этой версии API либо нагрузка уже удалена. Обновите раздел.");
                else if (error?.status === 405 || error?.status === 501) setResult("unsupported", "Эта версия API не поддерживает проверку.");
                else setResult("unavailable", "Не удалось получить подтверждение метаданных от узла.");
            } finally {
                if (current()) {
                    control.disabled = false;
                    control.removeAttribute("aria-busy");
                }
            }
        });
        inventory.append(control, status, el("p", { className: "muted" },
            "Только метаданные Podman, не содержимое файлов, место на диске, активность монтирования или состояние приложения. Без изменений."));
        return inventory;
    }

    // One explicitly selected init-process sample. Keep the protocol closed,
    // render only individual facts, and never turn them into a security score.
    const securityUnknownReasons=Object.freeze({
        node_busy:"Узел занят другой операцией; проверка не ожидала освобождения блокировки.",
        persistence_unhealthy:"Постоянное хранилище реестра недоступно.",
        pending_deployment:"В этой микроВМ есть незавершённое развёртывание.",
        invalid_registry:"Состояние реестра не подтверждено.",
        unsupported_guest_variant:"Этот вариант гостя не поддерживает наблюдение.",
        workload_not_running:"Контейнер или микроВМ не работает.",
        vmm_unverified:"Не подтверждён текущий процесс микроВМ.",
        guest_unavailable:"Гостевой агент недоступен или не ответил в установленный срок.",
        guest_capability_unavailable:"Гостевой агент не подтвердил поддержку этой версии наблюдения.",
        observation_unverified:"Не удалось подтвердить принадлежность или стабильность выбранного процесса и его метаданных.",
    });
    const securityIdentity=Object.freeze({
        matches:"Совпадает с текущей числовой настройкой Podman",
        differs:"Отличается от текущей числовой настройки Podman",
        not_numeric:"Не сравнивалось: текущая настройка Podman не является канонической числовой парой UID:GID",
    });
    const securityBooleanFields=Object.freeze([
        "guest_uid_nonzero","guest_gid_nonzero","root_supplementary_group","all_capability_sets_zero",
        "no_new_privileges","seccomp_filter","pids_limit_512",
    ]);
    const securityRecord=(value,keys)=>value!==null && typeof value==="object" && !Array.isArray(value) &&
        Object.keys(value).length===keys.length && keys.every(key=>Object.hasOwn(value,key));
    function securityReceipt(result,name) {
        const invalid={state:"invalid-response",message:"Не удалось подтвердить формат ответа узла."};
        if (!securityRecord(result,["name","status","reason","observation"]) || !volumeSlug(result.name)) return invalid;
        if (result.name!==name) return {state:"stale",message:"Ответ относится к другой записи. Обновите раздел перед повторной проверкой."};
        if (result.status==="unknown" && result.observation===null &&
            typeof result.reason==="string" && Object.hasOwn(securityUnknownReasons,result.reason)) {
            return {state:"unknown",message:"Неизвестно. "+securityUnknownReasons[result.reason]};
        }
        const facts=result.observation;
        if (result.status!=="observed" || result.reason!=="init_process_observed" ||
            !securityRecord(facts,["version","configured_numeric_identity",...securityBooleanFields]) ||
            facts.version!==1 || typeof facts.configured_numeric_identity!=="string" ||
            !Object.hasOwn(securityIdentity,facts.configured_numeric_identity) ||
            !securityBooleanFields.every(key=>typeof facts[key]==="boolean")) return invalid;
        return {state:"observed",message:"Получено наблюдение выбранного главного процесса (init). Это отдельные факты, а не оценка безопасности.",facts};
    }
    function securityFacts(facts) {
        const fact=(key,label,value)=>el("div",{"data-security-fact":key},el("dt",{},label),el("dd",{},value));
        return el("dl",{className:"definition-list","aria-label":"Наблюдаемые факты выбранного процесса"},
            fact("configured_numeric_identity","UID:GID и текущий Config.User",securityIdentity[facts.configured_numeric_identity]),
            fact("guest_uid_nonzero","UID (реальный, эффективный, сохранённый, файловый) в обычном госте",
                facts.guest_uid_nonzero?"Все четыре ненулевые":"По меньшей мере один UID равен 0"),
            fact("guest_gid_nonzero","GID (реальный, эффективный, сохранённый, файловый) в обычном госте",
                facts.guest_gid_nonzero?"Все четыре ненулевые":"По меньшей мере один GID равен 0"),
            fact("root_supplementary_group","Дополнительная группа GID 0",
                facts.root_supplementary_group?"Присутствует":"Не наблюдалась"),
            fact("all_capability_sets_zero","Все пять наборов capabilities (inheritable, permitted, effective, bounding, ambient)",
                facts.all_capability_sets_zero?"Все нулевые":"Не все наборы нулевые"),
            fact("no_new_privileges","NoNewPrivileges",facts.no_new_privileges?"Включён":"Не включён"),
            fact("seccomp_filter","Seccomp",facts.seccomp_filter?"Наблюдается фильтр":"Наличие фильтра не наблюдалось"),
            fact("pids_limit_512","Собственный cgroup-v2 pids.max выбранного init",
                facts.pids_limit_512?"Равен 512":"Не равен 512"));
    }
    function initSecurityPanel() {
        const panel=el("section",{id:"init-security-panel",className:"card stack",hidden:true});
        const title=el("h2",{id:"init-security-title"},"Наблюдение процесса init");
        const close=el("button",{id:"init-security-close",className:"btn",type:"button"},"Закрыть / не ждать");
        const status=el("p",{id:"init-security-status",className:"muted",role:"status","aria-live":"polite","data-security-observation":"idle"});
        const facts=el("div",{id:"init-security-facts"});
        panel.append(el("div",{className:"toolbar"},title,close),
            el("p",{className:"muted"},"Только явный запрос без изменений. Снимок относится к выбранному процессу контейнера с этим именем на момент проверки; не подтверждает прежнюю запись или исходную заявку. Состояние может измениться сразу после ответа."),
            status,facts,
            el("p",{className:"muted"},"Не подтверждает rootless Podman, ограничения всех дочерних процессов, личность фильтра seccomp или запрет записи. pids.max относится к собственной группе выбранного init, не к эффективному пределу предков или всем потомкам. Числовая настройка сравнивается с текущим Podman, а не с исходной заявкой."));
        let generation=0, selected=null, request=null;
        const scopeCurrent=IC.captureScope();
        const current=(captured,name)=>scopeCurrent() && panel.isConnected && generation===captured && selected===name && !panel.hidden;
        function state(value,message) {
            status.setAttribute("data-security-observation",value);
            status.replaceChildren(message);
        }
        close.addEventListener("click",()=>{
            generation++;
            request?.abort();
            request=null;
            selected=null;
            panel.hidden=true;
            panel.removeAttribute("aria-busy");
            title.replaceChildren("Наблюдение процесса init");
            facts.replaceChildren();
            state("idle","Результат скрыт. Уже отправленный запрос может завершиться на узле; повтор не выполняется.");
        });
        async function observe(name) {
            if (!volumeSlug(name) || !scopeCurrent() || !panel.isConnected) return;
            const captured=++generation;
            request?.abort();
            const controller=new AbortController();
            request=controller;
            selected=name;
            panel.hidden=false;
            panel.setAttribute("aria-busy","true");
            title.replaceChildren("Наблюдение процесса init: "+name);
            facts.replaceChildren();
            state("loading","Запрашиваем наблюдение выбранного процесса…");
            panel.scrollIntoView?.({block:"nearest"});
            try {
                const result=await IC.observeInitSecurity(name,controller.signal);
                if (!current(captured,name)) return;
                const receipt=securityReceipt(result,name);
                state(receipt.state,receipt.message);
                if (receipt.facts) facts.replaceChildren(securityFacts(receipt.facts));
            } catch(error) {
                if (!current(captured,name) || error?.name==="AbortError") return;
                if (error?.name==="ObservationResponseError") state("invalid-response","Не удалось подтвердить формат ответа узла.");
                else if (error?.name==="ObservationTimeout") state("unavailable","Истёк срок ожидания наблюдения. Автоматического повтора нет.");
                else if ([401,403].includes(error?.status)) state("denied","Требуется заново авторизоваться или получить доступ к этой проверке.");
                else if (error?.status===404) state("unsupported","Нагрузка уже удалена или эта версия API не предоставляет наблюдение. Обновите раздел.");
                else if ([405,501].includes(error?.status)) state("unsupported","Эта версия API не предоставляет наблюдение.");
                else if (error?.status===429) state("unavailable","Слишком много запросов. Повторите вручную позже.");
                else state("unavailable","Не удалось получить наблюдение от узла. Автоматического повтора нет.");
            } finally {
                if (current(captured,name)) {
                    panel.removeAttribute("aria-busy");
                    if (request===controller) request=null;
                }
            }
        }
        return {panel,observe};
    }

    function identifier(value, label) {
        if (!slugPattern.test(value)) {
            throw new Error(label + ": от 1 до 48 строчных латинских букв, цифр или дефисов, первый символ — буква или цифра.");
        }
        return value;
    }

    function integer(input, label, min, max = Number.MAX_SAFE_INTEGER) {
        const value = input.valueAsNumber;
        if (!Number.isSafeInteger(value) || value < min || value > max) {
            throw new Error(label + ": целое число от " + min + " до " + max + ".");
        }
        return value;
    }

    function formatDate(value) {
        if (!value) return "—";
        const date = new Date(value);
        return Number.isNaN(date.getTime()) ? String(value) : date.toLocaleString();
    }

    function formatBytes(value) {
        if (!Number.isFinite(value) || value < 0) return "—";
        if (value >= 1024 ** 3) return (value / 1024 ** 3).toFixed(2) + " ГиБ";
        if (value >= 1024 ** 2) return (value / 1024 ** 2).toFixed(1) + " МиБ";
        return value.toLocaleString() + " Б";
    }

    function card(title, description, ...contents) {
        return el("section", { className: "card" },
            el("h2", {}, title),
            description ? el("p", { className: "muted" }, description) : null,
            ...contents);
    }

    function empty(message) {
        return el("p", { className: "empty muted" }, message);
    }

    function errorText(error) {
        const message = error && error.message ? error.message : "Не удалось выполнить запрос.";
        if (error && error.status === 403) return "Недостаточно прав. " + message;
        if (error && error.status === 401) return "Требуется авторизация. " + message;
        return message;
    }

    const stateLabels = Object.freeze({ running: "Работает", stopped: "Остановлено", starting: "Запускается",
        degraded: "Сбой", recovery_required: "Требуется восстановление", configured: "Настроено", exited: "Завершено", created: "Создано",
        shared: "Общая", isolated: "Изолированная", stack: "Стек", active: "Активно", inactive: "Неактивно",
        create: "Создать", match: "Совпадает", conflict: "Конфликт", unknown: "Неизвестно" });
    function stateLabel(value) { return Object.hasOwn(stateLabels, value) ? stateLabels[value] : "Неизвестно"; }
    const placementLabels = Object.freeze({ default_isolated: "Изоляция по умолчанию", explicit_isolated: "Явная изоляция", explicit_shared: "Явный общий пул", explicit_named: "Явно заданная микроВМ", high_risk_isolated: "Изоляция по риску", high_memory_isolated: "Изоляция по памяти", stack_grouped: "Группировка по стеку", shared_packed: "Размещение в общем пуле", new_shared_pool: "Новый общий пул" });
    function placementLabel(value) { return Object.hasOwn(placementLabels, value) ? placementLabels[value] : "Неизвестно"; }
    const recoveryRequired = cell => cell?.state === "recovery_required";
    const recoveryNotice = "Требуется восстановление: запуск микроВМ был прерван, наличие работающего процесса не подтверждено. Изменения заблокированы; поддерживаемого способа снять блокировку онлайн пока нет. Не изменяйте диск; обратитесь к администратору.";
    function badge(value) {
        return el("span", { className: value === "recovery_required" ? "badge danger" : "badge", "data-state": String(value ?? "unknown") }, stateLabel(value));
    }
    function policy(status) {
        const known = typeof status?.enabled === "boolean" && typeof status?.persistence_healthy === "boolean";
        return { mutable: known && status.persistence_healthy, admission: known && status.persistence_healthy && !status.enabled,
            frozen: known && status.enabled, deferred: known && status.recovery_deferred === true,
            state: !known ? "unknown" : !status.persistence_healthy ? "unhealthy" : status.enabled ? "frozen" : "open" };
    }
    function admissionPanel(p) {
        const text = { open: "Приём новых нагрузок открыт. Политики и права доступа по-прежнему действуют.", frozen: "Обслуживание: создание, развёртывание и запуск приостановлены. Явная остановка и восстановление доступны.",
            unhealthy: "Ошибка постоянного хранилища состояния: изменения заблокированы.", unknown: "Состояние приёма неизвестно: изменение данных отключено." };
        return el("p", { id: "workload-admission", "data-state": p.state, className: p.admission ? "muted" : "error" }, text[p.state]);
    }
    async function readPolicy() {
        try { return policy(await api("/v1/maintenance")); }
        catch (error) { if (error?.name === "AbortError" || error?.status === 401) throw error; return policy(null); }
    }
    function reportedState(name, expected, result, label) {
        if (result?.name !== name || result?.state !== expected || (expected === "running" && result.last_error)) {
            throw new Error("Узел не подтвердил операцию. Проверьте обновлённый реестр перед повтором.");
        }
        return label;
    }
    function deleted(name, result, label, pending = false) {
        if (result?.name !== name || result?.status !== "deleted" || (pending && result.pending !== true)) {
            throw new Error("Узел не подтвердил удаление. Проверьте обновлённый реестр перед повтором.");
        }
        return label;
    }

    function table(headers, rows, noRows) {
        if (!rows.length) return empty(noRows);
        const head = el("thead", {}, el("tr", {}, ...headers.map(label =>
            el("th", { scope: "col" }, label))));
        const body = el("tbody", {}, ...rows.map(values =>
            el("tr", {}, ...values.map(value =>
                el("td", {}, value == null ? "—" : value)))));
        return el("div", { className: "table-wrap" }, el("table", {}, head, body));
    }

    function textInput(name, extra = {}) {
        const input = el("input", { type: "text", name, autocomplete: "off", ...extra });
        input.spellcheck = false;
        return input;
    }

    function slugInput(name, placeholder) {
        const input = textInput(name, { placeholder, maxlength: "48", pattern: "[a-z0-9](?:[a-z0-9]|-){0,47}" });
        input.required = true;
        return input;
    }

    function numberInput(name, value, min, max) {
        const input = el("input", { type: "number", name, min: String(min), step: "1" });
        input.value = String(value);
        input.required = true;
        if (max !== undefined) input.max = String(max);
        return input;
    }

    function select(name, options) {
        const control = el("select", { name }, ...options.map(([value, label]) =>
            el("option", { value }, label)));
        control.required = true;
        return control;
    }

    function field(label, control, hint) {
        const wrapper = el("label", {}, el("span", {}, label), control);
        if (hint) wrapper.append(el("small", { className: "muted" }, hint));
        return wrapper;
    }

    function button(label, handler, options = {}) {
        const control = el("button", {
            type: "button", className: options.danger ? "btn danger" : "btn",
        }, label);
        control.disabled = Boolean(options.disabled);
        if (options.title) control.title = options.title;
        if (options.action) control.dataset.action = options.action;
        control.addEventListener("click", async () => {
            if (control.disabled) return;
            control.disabled = true;
            control.setAttribute("aria-busy", "true");
            try {
                if (options.confirm && !(await IC.confirm(options.confirm))) return;
                if (!control.isConnected) return;
                await handler();
            } catch (error) {
                if (control.isConnected && error?.name !== "AbortError") IC.notify(errorText(error), "error");
            } finally {
                control.disabled = Boolean(options.disabled);
                control.removeAttribute("aria-busy");
            }
        });
        return control;
    }

    let mutationInFlight = false;
    async function mutate(path, method, body, success, responseLimit) {
        if (mutationInFlight) throw new Error("Уже выполняется другая операция.");
        const host = document.querySelector("#view-content .view-render");
        const mounted = () => !host || host.isConnected;
        mutationInFlight = true;
        try {
            const result = await api(path, { method, body, ...(responseLimit ? { responseLimit } : {}) });
            const message = typeof success === "function" ? success(result) : success;
            if (mounted()) {
                IC.notify(message, "success");
                await IC.refresh();
            }
            return result;
        } catch (error) {
            // A disconnect, invalid success response, or 5xx can follow a
            // persisted operation. Never retry automatically or trust stale UI.
            if (mounted() && error?.name !== "AbortError" &&
                (!error?.status || error.status >= 500 || (error.status >= 200 && error.status < 300))) {
                IC.notify("Результат операции неизвестен. Проверьте обновлённый реестр перед повтором.", "error");
                try { await IC.refresh(); } catch (_) { /* preserve original error */ }
            }
            throw error;
        } finally {
            mutationInFlight = false;
        }
    }

    // Disable the whole form (not just its submit button) while an
    // external mutation is pending. Re-enable its previous states if it
    // remains mounted, including after a validation or permission error.
    function bindSubmit(form, handler) {
        let pending = false;
        form.addEventListener("submit", async event => {
            event.preventDefault();
            if (pending) return;
            pending = true;
            const controls = Array.from(form.elements, control => [control, control.disabled]);
            controls.forEach(([control]) => { control.disabled = true; });
            form.setAttribute("aria-busy", "true");
            try {
                await handler();
            } catch (error) {
                if (form.isConnected && error?.name !== "AbortError") IC.notify(errorText(error), "error");
            } finally {
                controls.forEach(([control, wasDisabled]) => { control.disabled = wasDisabled; });
                form.removeAttribute("aria-busy");
                pending = false;
            }
        });
    }

    function cellCreateForm(p) {
        const name = slugInput("name", "example-cell");
        const kind = select("kind", [
            ["isolated", "Изолированная"], ["shared", "Общая"], ["stack", "Стек"],
        ]);
        const cpu = numberInput("vcpus", 2, 1, 4294967295);
        // Browser-safe upper bounds; the server enforces actual node budgets.
        const memory = numberInput("memory_mib", 1024, 256);
        const disk = numberInput("disk_gib", 8, 2);
        const submit = el("button", { type: "submit", className: "btn" }, "Создать и запустить микроВМ");
        const form = el("form", { className: "stack", id: "cell-create-form" },
            el("div", { className: "form-grid" },
                field("Имя микроВМ", name), field("Тип микроВМ", kind),
                field("vCPU", cpu), field("Память (МиБ)", memory), field("Диск (ГиБ)", disk)),
            el("div", { className: "toolbar" }, submit));
        if (!p.admission) for (const control of form.elements) control.disabled = true;
        bindSubmit(form, async () => {
            if (!p.admission) return;
            const body = {
                name: identifier(name.value, "Имя микроВМ"), kind: kind.value,
                vcpus: integer(cpu, "vCPU", 1, 4294967295),
                memory_mib: integer(memory, "Память", 256),
                disk_gib: integer(disk, "Диск", 2),
            };
            await mutate("/v1/cells", "POST", body, result => reportedState(body.name, "running", result, "МикроВМ " + body.name + " работает (по данным узла)."));
        });
        return form;
    }

    function pendingNames(cell) {
        return Array.isArray(cell?.pending_deployments)
            ? cell.pending_deployments.filter(name => typeof name === "string" && slugPattern.test(name))
            : [];
    }

    function pendingPanel(cells, p) {
        const rows = cells.flatMap(cell => pendingNames(cell).map(name => [
            cell.name, name, el("div", {},
                el("span", { className: "badge", "data-state": "pending" }, "Требуется восстановление"),
                recoveryRequired(cell) ? el("p", { className: "error" }, recoveryNotice) : null),
            button("Удалить незавершённую нагрузку", () => mutate(containerPath(name), "DELETE", undefined,
                result => deleted(name, result, "Незавершённая нагрузка " + name + " согласована.", true)), {
                danger: true, action: "delete-pending",
                disabled: recoveryRequired(cell) || !p.mutable || cell.state !== "running" || !cell.ip_address,
                title: recoveryRequired(cell) ? recoveryNotice : "Требуются права администратора. Сервер проверяет отсутствие нагрузки.",
                confirm: "Удалить незавершённую гостевую нагрузку " + name + " в " + cell.name +
                    "? Данные контейнера могут быть потеряны. Именованные тома и закрепление владельца, если они есть, сохраняются на диске микроВМ; микроВМ целиком не удаляется.",
            })
        ]));
        const contents = table(["МикроВМ", "Имя нагрузки", "Приём нагрузок", "Действие"], rows,
            "Незавершённых развёртываний нет.");
        return el("section", { className: "card", id: "pending-deployments" },
            el("h2", {}, "Восстановление развёртываний"),
            el("p", { className: "muted" },
                "Неподтверждённая гостевая операция блокирует размещение новых нагрузок в микроВМ. Администратор может явно удалить незавершённую нагрузку. Если исходная микроВМ подтверждённо остановлена (не заблокирована для восстановления), сначала запустите её при открытом приёме. Для микроВМ с прерванным запуском согласование онлайн недоступно. Перезапуск может прервать работу других нагрузок."),
            contents);
    }

    function cellActions(cell, p) {
        const name = cell.name;
        const stopped = cell.state === "stopped" && cell.pid == null && cell.process_identity == null;
        const bootable = ["stopped", "degraded"].includes(cell.state) && cell.pid == null && cell.process_identity == null;
        return el("div", { className: "toolbar", "data-cell-name": name },
            button("Запустить", () => mutate(cellPath(name) + "/start", "POST", undefined,
                result => reportedState(name, "running", result, "МикроВМ " + name + " работает (по данным узла).")), {
                disabled: recoveryRequired(cell) || !p.admission || !bootable, title: recoveryRequired(cell) ? recoveryNotice : "Требуются права оператора", action: "start",
            }),
            button("Остановить", () => mutate(cellPath(name) + "/stop", "POST", undefined,
                result => reportedState(name, "stopped", result, "МикроВМ " + name + " остановлена.")), {
                disabled: !p.mutable || recoveryRequired(cell), action: "stop", confirm: "Остановить " + name + " и отменить автоматический повторный запуск? Работающие нагрузки тоже будут остановлены.",
                title: "Требуются права оператора",
            }),
            button("Удалить", () => mutate(cellPath(name), "DELETE", undefined,
                result => deleted(name, result, "МикроВМ " + name + " удалено.")), {
                danger: true, disabled: !p.mutable || !stopped, action: "delete",
                confirm: "Безвозвратно удалить остановленную микроВМ " + name + ", её контейнеры и диск, включая все сохранённые именованные тома? Снимки не являются полной резервной копией.",
                title: recoveryRequired(cell) ? recoveryNotice : stopped ? "Требуются права администратора" : "Остановите микроВМ перед удалением",
            }));
    }

    function cellVmmPanel(cells, observations) {
        const metrics = new Map();
        if (Array.isArray(observations)) {
            for (const row of observations) {
                if (typeof row?.name !== "string" || metrics.has(row.name)) continue;
                metrics.set(row.name, row.vmm);
            }
        }
        const numeric = value => Number.isSafeInteger(value) && value >= 0;
        const rows = cells.map(cell => {
            const vmm = metrics.get(cell.name);
            const observed = numeric(vmm?.rss_bytes) && numeric(vmm?.cpu_time_ms);
            return [el("span", { "data-vmm-cell": cell.name }, cell.name),
                observed ? (vmm.rss_bytes / 1048576).toFixed(1) + " МиБ" : "Неизвестно",
                observed ? (vmm.cpu_time_ms / 1000).toFixed(3) + " с" : "Неизвестно"];
        });
        return card("Ресурсы процессов VMM на хосте",
            "Разовый снимок резидентной памяти процесса Cloud Hypervisor (RSS) и накопленного процессорного времени с момента его запуска. Это не использование памяти внутри гостя, не загрузка CPU в процентах и не ресурсы отдельных контейнеров. Неизвестные значения не равны нулю.",
            observations === null ? el("p", { className: "muted" }, "Наблюдение процессов VMM недоступно.") : null,
            el("div", { id: "cell-vmm-metrics" }, table(["МикроВМ", "RSS процесса VMM", "Время CPU процесса VMM (накоплено)"], rows, "МикроВМ пока нет.")));
    }

    function exactCellRecord(cells,name,createdAt) {
        if(!Array.isArray(cells)||cells.length>512||!validSlug(name)||!accessTimestamp(createdAt)||/[\r\n]/.test(createdAt))return null;
        const seen=new Set();
        for(const cell of cells){
            if(!cell||!validSlug(cell.name)||seen.has(cell.name))return null;
            seen.add(cell.name);
        }
        const cell=cells.find(c=>c.name===name);
        return cell?.created_at===createdAt&&["shared","stack","isolated"].includes(cell.kind)&&
            ["stopped","starting","running","degraded","recovery_required"].includes(cell.state)&&
            Number.isSafeInteger(cell.container_count)&&cell.container_count>=0&&cell.container_count<=1024?cell:null;
    }

    function cellDrilldown(cells,workloads,target) {
        if(!target||!Array.isArray(workloads)||workloads.length>1024)return null;
        const cell=exactCellRecord(cells,target.cellName,target.cellCreatedAt);
        if(!cell)return null;
        const cellNames=new Set(cells.map(c=>c.name)),seen=new Set(),members=[];
        for(const item of workloads){
            if(!item||!validSlug(item.name)||seen.has(item.name)||!cellNames.has(item.cell_name))return null;
            seen.add(item.name);
            if(item.cell_name===cell.name){
                if(!accessTimestamp(item.created_at)||/[\r\n]/.test(item.created_at)||!accessImage(item.image)||!Array.isArray(item.ports)||
                    item.ports.length>128||!item.ports.every(p=>p&&accessPort(p.host_port)&&accessPort(p.container_port)&&accessProto(p.protocol))||
                    new Set(item.ports.map(accessTuple)).size!==item.ports.length||!accessMode(item)||
                    (item.publication_scope==="guest_only"&&(item.ports.length!==1||item.ports[0].protocol!=="tcp"))||
                    !["running","stopped","exited","starting","degraded","unknown"].includes(item.state)||
                    declaredVolumes(item)===null||(item.stack!=null&&!validSlug(item.stack))||
                    !Number.isSafeInteger(item.memory_mib)||item.memory_mib<=0||
                    (item.vcpus!=null&&(!Number.isSafeInteger(item.vcpus)||item.vcpus<=0)))return null;
                members.push(item);
            }
        }
        const pending=cell.pending_deployments===undefined?[]:cell.pending_deployments;
        if(!Array.isArray(pending)||pending.length>1024||pending.some(n=>!validSlug(n)||seen.has(n))||
            new Set(pending).size!==pending.length||members.length!==cell.container_count)return null;
        return {cell,members,pendingCount:pending.length};
    }

    function cellDrilldownButton(cells,cell,current,role) {
        if(!exactCellRecord(cells,cell?.name,cell?.created_at)||!["viewer","operator","admin"].includes(role))return null;
        return el("button",{type:"button",className:"btn","data-open-cell-workloads":cell.name,
            onClick:()=>{if(current()&&IC.currentRole()===role)void IC.openCellWorkloads(cell.name,cell.created_at);}},
            "Контейнеры этой микроВМ");
    }

    view("cells", "МикроВМ", "Создание, просмотр и управление микроВМ Cloud Hypervisor.", async container => {
        const current=IC.captureScope(),role=IC.currentRole();
        const [cells, p, observations] = await Promise.all([api("/v1/cells"), readPolicy(),
            api("/v1/cell-metrics").catch(error => { if (error?.status === 401) throw error; return null; })]);
        if(!current()||!container.isConnected)return;
        const live=()=>current()&&container.isConnected;
        const rows = cells.map(cell => [
            el("div", {}, el("strong", {}, cell.name),
                recoveryRequired(cell) ? el("p", { className: "error", "data-recovery-cell": cell.name }, recoveryNotice) :
                    cell.last_error ? el("p", { className: "error" }, "Узел сообщает об ошибке. Проверьте диагностику или защищённый журнал аудита.") : null,
                pendingNames(cell).length ? el("p", { className: "error", "data-pending-cell": cell.name },
                    "Требуется восстановление развёртывания: " + pendingNames(cell).join(", ")) : null,
                cellDrilldownButton(cells,cell,live,role)),
            stateLabel(cell.kind), badge(cell.state), cell.ip_address,
            String(cell.vcpus),
            cell.reserved_memory_mib + " / " + cell.memory_mib + " МиБ",
            cell.disk_gib + " ГиБ", String(cell.container_count), volumeOwnerLabel(cell),
            cellActions(cell, p),
        ]);
        container.append(
            admissionPanel(p),
            card("Реестр микроВМ", "Состояние из реестра, а не проверка живого процесса. Запуск и остановка требуют прав оператора. Панель предлагает удаление только полностью остановленной микроВМ; нужны права администратора. Закрепление владельца томов сохраняется даже без зарегистрированной нагрузки.",
                el("div", { id: "cell-list" }, table(["Имя", "Тип", "Состояние", "IP гостя", "vCPU", "Зарезервировано / всего ОЗУ", "Диск", "Нагрузки", "Владелец сохранённых томов", "Действия"],
                      rows, "МикроВМ пока нет."))),
            cellVmmPanel(cells, observations),
            pendingPanel(cells, p),
            card("Создать микроВМ", "Создание и запуск микроВМ. Сервер проверяет лимиты узла, KVM и гостевые диски.",
                cellCreateForm(p)));
    });

    function parsePorts(value) {
        const ports = [];
        const seen = new Set();
        for (const raw of value.split("\n")) {
            const line = raw.trim();
            if (!line) continue;
            const match = /^(\d{1,5}):(\d{1,5})(?:\/(tcp|udp))?$/.exec(line);
            if (!match) throw new Error("Пробросы портов задаются как HOST:CONTAINER или HOST:CONTAINER/tcp|udp, по одному на строку.");
            const host = Number(match[1]);
            const guest = Number(match[2]);
            const protocol = match[3] || "tcp";
            if (host < 1 || host > 65535 || guest < 1 || guest > 65535) {
                throw new Error("Порты должны быть целыми числами от 1 до 65535.");
            }
            if (host === 9443) throw new Error("Порт хоста 9443 зарезервирован IronCell.");
            const key = host + "/" + protocol;
            if (seen.has(key)) throw new Error("Повторяющийся порт хоста и протокол: " + key + ".");
            seen.add(key);
            ports.push({ host_port: host, container_port: guest, protocol });
        }
        return ports;
    }

    function parseEnvironment(value) {
        // Null prototype prevents special field names from setting a
        // JavaScript object's prototype. Do not retain or print these values.
        const environment = Object.create(null);
        for (const line of value.split("\n")) {
            if (line === "") continue;
            const separator = line.indexOf("=");
            if (separator <= 0) throw new Error("Переменные окружения задаются как KEY=VALUE, по одной на строку.");
            const key = line.slice(0, separator);
            const secret = line.slice(separator + 1);
            if (!envKeyPattern.test(key)) throw new Error("Имена переменных должны начинаться с латинской буквы или подчёркивания и содержать только буквы, цифры и подчёркивания.");
            if (Object.hasOwn(environment, key)) throw new Error("Повторяющаяся переменная окружения: " + key + ".");
            if (/[\u0000\r\n]/.test(secret) || new TextEncoder().encode(line).length > 32 * 1024) {
                throw new Error("Записи окружения не должны содержать NUL или переводы строк и превышать 32 КиБ.");
            }
            environment[key] = secret;
        }
        return environment;
    }

    function parseCommand(value) {
        if (!value.trim()) return [];
        let args;
        try { args = JSON.parse(value); } catch (_) {
            throw new Error("Команда контейнера должна быть массивом строк JSON.");
        }
        if (!Array.isArray(args) || args.some(arg => typeof arg !== "string" || arg.includes("\u0000"))) {
            throw new Error("Команда контейнера должна быть массивом строк JSON без NUL.");
        }
        return args;
    }

    function containerDeployForm(cells, p) {
        const name = slugInput("name", "web");
        const image = textInput("image", { placeholder: "docker.io/library/nginx:alpine", maxlength: "256" });
        image.required = true;
        const guestOnly = el("input", {type:"checkbox",name:"guest_only"});
        const placement = select("placement", [
            ["auto", "Автоматически (отдельная микроВМ)"], ["shared", "Общий пул"], ["isolated", "Отдельная изолированная микроВМ"], ["named", "Существующая микроВМ по имени"],
        ]);
        const named = select("named_cell", [["", "Выберите микроВМ"]]);
        const namedField = field("МикроВМ по имени", named, "Показаны предварительные кандидаты. Ячейки с сохранёнными томами доступны только заявленному владельцу; сервер проверяет ресурсы и политику.");
        namedField.hidden = true;
        named.disabled = true;
        function updateNamedCandidates() {
            const previous = named.value;
            const candidates = cells.filter(cell => ["running", "stopped"].includes(cell.state) &&
                !pendingNames(cell).length && (volumeOwner(cell) === null || volumeOwner(cell) === name.value));
            named.replaceChildren(el("option", { value: "" }, "Выберите микроВМ"),
                ...candidates.map(cell => el("option", { value: cell.name },
                    cell.name + " (" + stateLabel(cell.kind) + ", " + stateLabel(cell.state) +
                    (volumeOwner(cell) ? ", закреплена за владельцем томов" : "") + ")")));
            named.value = candidates.some(cell => cell.name === previous) ? previous : "";
        }
        name.addEventListener("input", updateNamedCandidates);
        updateNamedCandidates();
        placement.addEventListener("change", () => {
            const useNamed = placement.value === "named";
            updateNamedCandidates();
            namedField.hidden = !useNamed;
            named.disabled = !useNamed || !p.admission;
        });
        const stack = textInput("stack", { placeholder: "Необязательное имя стека", maxlength: "48" });
        const cpu = numberInput("vcpus", 1, 1, 64);
        const memory = numberInput("memory_mib", 128, 16, 1048576);
        const user = textInput("user", { placeholder: "USER[:GROUP] или числовые UID:GID", maxlength: "129" });
        const identityAck = el("input", { type: "checkbox", id: "container-identity-ack" });
        identityAck.checked = false;
        for (const control of [user, image, placement]) control.addEventListener("input", () => { identityAck.checked = false; });
        const ports = el("textarea", { name: "ports", rows: "3", placeholder: "8080:80/tcp\n5353:53/udp", autocomplete: "off" });
        ports.spellcheck = false;
        const volumes = el("textarea", { id: "container-volume-claims", name: "volumes", rows: "3",
            maxlength: String(8 * (48 + 1 + 256 + 1)), placeholder: "data:/data", autocomplete: "off", autocapitalize: "off" });
        volumes.spellcheck = false;
        const environment = el("textarea", { name: "env", rows: "3", placeholder: "KEY=value", autocomplete: "off" });
        environment.spellcheck = false;
        const command = el("textarea", { name: "command", rows: "2", placeholder: '["/bin/sh", "-c", "echo hello"]', autocomplete: "off" });
        command.spellcheck = false;
        const sensitive = el("input", { type: "checkbox", name: "sensitive" });
        const capabilities = ["CHOWN", "SETUID", "SETGID", "FOWNER", "NET_BIND_SERVICE"].map(cap => {
            const input = el("input", { type: "checkbox", name: "capability", value: cap });
            return [cap, input];
        });
        const capabilityChoices = el("div", { className: "toolbar" }, ...capabilities.map(([cap, input]) =>
            el("label", {}, input, cap)));
        const form = el("form", { className: "stack", id: "container-deploy-form", autocomplete: "off" },
            el("div", { className: "form-grid" },
                field("Имя контейнера", name), field("Ссылка на образ OCI", image),
                field("Размещение", placement), namedField,
                field("Стек", stack, "Необязательное логическое имя стека."),
                field("vCPU", cpu), field("Память (МиБ)", memory),
                field("Пользователь контейнера", user, "Для нового контейнера укажите ненулевые числовые UID:GID или явно подтвердите исключение совместимости. Это не remap."),
                field("Порты гостя", ports, "По одной записи HOST:CONTAINER[/tcp|udp] на строку. Обычный режим использует политику публикации узла."),
                field("Порт гостя без DNAT узла", guestOnly, "Один TCP-порт, отдельная изолированная microVM. Это не авторизация приложения; доверенный хост может обращаться к гостю. Закрепляется за владельцем до удаления микроВМ; автоматической публикации, туннеля и настройки приложения нет."),
                field("Именованные тома гостя", volumes, "Необязательно, до 8 записей NAME:/абсолютный/путь по одной на строку. Требуется явное размещение в отдельной изолированной микроВМ. Без путей хоста или опций."),
                field("Переменные окружения", environment, "Необязательно: по одной записи KEY=VALUE на строку. Панель не хранит значения, но диски и журналы нагрузок могут содержать секреты."),
                field("Аргументы команды", command, "Необязательный массив JSON, не строка shell-команды.")),
            field("Подтверждаю исключение совместимости USER", identityAck, "USER образа, имя пользователя, UID 0 либо SETUID/SETGID могут означать root внутри контейнера. Только отдельная изолированная microVM; это не remap и не гарантия фактической идентичности. Автоматического повышения полномочий нет."),
            el("p", { className: "muted", id: "container-volume-warning" }, retentionNotice),
            el("label", {}, sensitive, " Требовать изоляцию чувствительной нагрузки"),
            el("fieldset", {},
                el("legend", {}, "Необязательные ограниченные полномочия"),
                el("p", { className: "muted" }, "По умолчанию ни одного полномочия; добавляйте только нужные образу. NET_BIND_SERVICE — явное разрешение низких портов при необходимости. Привилегированный режим, сеть хоста, проброс устройств и произвольные монтирования не предоставляются."),
                capabilityChoices),
            el("div", { className: "toolbar" }, el("button", { type: "submit", className: "btn" }, "Развернуть контейнер")));
        if (!p.admission) for (const control of form.elements) control.disabled = true;
        bindSubmit(form, async () => {
            if (!p.admission) return;
            const body = {
                name: identifier(name.value, "Имя контейнера"),
                image: image.value,
                placement: placement.value === "named" ? { named: identifier(named.value, "МикроВМ по имени") } : placement.value,
                vcpus: integer(cpu, "vCPU", 1, 64),
                memory_mib: integer(memory, "Память", 16, 1048576),
                ports: parsePorts(ports.value),
                volumes: validateVolumeClaims(volumes.value.split("\n").filter(value => value !== ""), placement.value),
                command: parseCommand(command.value),
                env: parseEnvironment(environment.value),
                sensitive: sensitive.checked,
                cap_add: capabilities.filter(([, input]) => input.checked).map(([cap]) => cap),
            };
            if (guestOnly.checked) {
                if (placement.value!=="isolated" || body.ports.length!==1 || body.ports[0].protocol!=="tcp") throw new Error("Режим без DNAT требует отдельную изолированную микроВМ и ровно один TCP-порт.");
                body.publication_scope="guest_only";
                if (!(await IC.confirm("Создать порт гостя без DNAT узла? Узел не публикует его через DNAT; туннель настройки не создаётся. Политика закрепляется за микроВМ до её удаления и ограничивает откат ОС."))) return;
            }
            if (!imagePattern.test(body.image)) throw new Error("Введите допустимую ссылку на образ OCI (до 256 символов).");
            if (body.sensitive && ["shared", "named"].includes(placement.value)) {
                throw new Error("Чувствительные нагрузки требуют автоматического или изолированного размещения.");
            }
            if (stack.value) body.stack = identifier(stack.value, "Стек");
            if (user.value) {
                if (!validContainerUser(user.value)) throw new Error("Недопустимый пользователь контейнера.");
                body.user = user.value;
            }
            const numeric = typeof body.user === "string" && /^[1-9][0-9]*:[1-9][0-9]*$/.test(body.user) &&
                body.user.split(":").every(part => Number.isSafeInteger(Number(part)) && Number(part) < 4294967295);
            if (!numeric || body.cap_add.some(cap => cap === "SETUID" || cap === "SETGID")) {
                if (!identityAck.checked || placement.value !== "isolated") throw new Error("Укажите ненулевые числовые UID:GID или подтвердите исключение совместимости USER и отдельную изолированную microVM.");
                body.identity_policy = body.user ? "explicit_user_acknowledged" : "image_user_acknowledged";
            }
            if (body.volumes.length && !(await IC.confirm("Развернуть нагрузку с именованными томами? " + retentionNotice))) return;
            if (!form.isConnected) return;
            await mutate("/v1/containers", "POST", body, result => {
                if (body.publication_scope==="guest_only" && result?.publication_scope!==body.publication_scope) {
                    throw new Error("Узел не подтвердил режим без DNAT. Проверьте реестр; не повторяйте автоматически.");
                }
                if (body.volumes.length && JSON.stringify(declaredVolumes(result ?? {})) !== JSON.stringify(body.volumes)) {
                    throw new Error("Узел не подтвердил точный список заявленных томов. Проверьте обновлённый реестр перед повтором.");
                }
                return reportedState(body.name, "running", result, "Контейнер " + body.name + " работает (по данным узла).");
            });
            environment.value = "";
        });
        return form;
    }

    // A separate read-only batch preview; never shares inputs or handlers
    // with the mutating deployment form. The daemon remains authoritative.
    const PLAN_LIMIT = 256 * 1024;
    const planFields = new Set([
        "name", "image", "command", "env", "ports", "volumes", "stack", "placement", "publication_scope",
        "memory_mib", "vcpus", "privileged", "cap_add", "user", "host_network", "sensitive", "devices", "identity_policy",
    ]);
    const planActions = new Set(["create", "match", "conflict", "unknown"]);
    const planStates = new Set(["running", "stopped", "configured", "exited", "created", "degraded", "unknown"]);
    const isRecord = value => value !== null && typeof value === "object" && !Array.isArray(value);
    const validSlug = value => typeof value === "string" && !/[\r\n]/.test(value) && slugPattern.test(value);
    const whole = (value, min, max) => Number.isSafeInteger(value) && value >= min && value <= max;
    const planEncoder = new TextEncoder();

    function validateStackPlanInput(raw) {
        if (raw.length > PLAN_LIMIT || planEncoder.encode(raw).length > PLAN_LIMIT) {
            throw new Error("Манифест для предварительного просмотра не должен превышать 256 КиБ.");
        }
        if (!raw.trim()) throw new Error("Вставьте JSON-манифест стека для просмотра.");
        let manifest;
        try { manifest = JSON.parse(raw); } catch (_) {
            throw new Error("Используйте корректный JSON с массивом containers. Значения манифеста в ошибках не выводятся.");
        }
        if (!isRecord(manifest) || Object.keys(manifest).length !== 1 ||
            !Object.hasOwn(manifest, "containers") || !Array.isArray(manifest.containers) ||
            manifest.containers.length < 1 || manifest.containers.length > 128) {
            throw new Error("Используйте объект JSON с 1–128 контейнерами без дополнительных полей верхнего уровня.");
        }
        const names = new Set();
        const ports = new Set();
        for (const [index, item] of manifest.containers.entries()) {
            const invalid = (message) => { throw new Error("Запись " + (index + 1) + ": " + message); };
            if (!isRecord(item) || Object.keys(item).some(key => !planFields.has(key))) {
                invalid("неизвестное или недопустимое поле нагрузки.");
            }
            if (!validSlug(item.name) || typeof item.image !== "string" || /[\r\n]/.test(item.image) || !imagePattern.test(item.image)) {
                invalid("требуются допустимое имя нагрузки и ссылка на образ OCI.");
            }
            if (names.has(item.name)) invalid("повторяющееся имя нагрузки.");
            names.add(item.name);
            if (Object.hasOwn(item, "placement")) {
                const placement = item.placement;
                if (!["auto", "shared", "isolated"].includes(placement) &&
                    !(isRecord(placement) && Object.keys(placement).length === 1 &&
                    Object.hasOwn(placement, "named") && validSlug(placement.named))) invalid("недопустимое размещение.");
            }
            for (const key of ["sensitive", "privileged", "host_network"]) {
                if (Object.hasOwn(item, key) && typeof item[key] !== "boolean") invalid("недопустимое логическое поле.");
            }
            if (item.stack !== undefined && item.stack !== null && !validSlug(item.stack)) invalid("недопустимое имя стека.");
            if (item.identity_policy !== undefined && item.identity_policy !== null &&
                !["non_root_numeric", "image_user_acknowledged", "explicit_user_acknowledged"].includes(item.identity_policy)) invalid("недопустимая политика пользователя.");
            if (item.user !== undefined && item.user !== null &&
                !validContainerUser(item.user)) invalid("недопустимое поле пользователя.");
            if (item.vcpus !== undefined && item.vcpus !== null && !whole(item.vcpus, 1, 64)) invalid("недопустимое число vCPU.");
            if (item.memory_mib !== undefined && item.memory_mib !== null && !whole(item.memory_mib, 16, 1048576)) {
                invalid("недопустимый объём памяти.");
            }
            for (const key of ["command", "devices", "cap_add"]) {
                if (Object.hasOwn(item, key) && (!Array.isArray(item[key]) ||
                    item[key].some(value => typeof value !== "string" || value.includes("\u0000")))) {
                    invalid("недопустимый массив.");
                }
            }
            if (Object.hasOwn(item, "volumes")) {
                try { validateVolumeClaims(item.volumes, item.placement); } catch (error) { invalid(error.message); }
            }
            if (item.cap_add?.some(value => !["CHOWN", "SETUID", "SETGID", "FOWNER", "NET_BIND_SERVICE"].includes(value)) || (item.cap_add && new Set(item.cap_add).size !== item.cap_add.length)) {
                invalid("недопустимое полномочие.");
            }
            if (Object.hasOwn(item, "env")) {
                if (!isRecord(item.env)) invalid("недопустимый объект окружения.");
                for (const [key, value] of Object.entries(item.env)) {
                    if (/[\r\n]/.test(key) || !envKeyPattern.test(key) || typeof value !== "string" || /[\u0000\r\n]/.test(value) ||
                        planEncoder.encode(key + "=" + value).length > 32 * 1024) invalid("недопустимая запись окружения.");
                }
            }
            if (item.publication_scope!==undefined && item.publication_scope!==null &&
                (item.publication_scope!=="guest_only" || item.placement!=="isolated" || !Array.isArray(item.ports) ||
                 item.ports.length!==1 || (item.ports[0]?.protocol??"tcp")!=="tcp")) invalid("режим без DNAT требует отдельную микроВМ и один TCP-порт.");
            if (Object.hasOwn(item, "ports")) {
                if (!Array.isArray(item.ports) || item.ports.length > 128) invalid("недопустимый список портов (не более 128).");
                for (const mapping of item.ports) {
                    if (!isRecord(mapping) || Object.keys(mapping).some(key =>
                        !["host_port", "container_port", "protocol"].includes(key)) ||
                        !whole(mapping.host_port, 1, 65535) || !whole(mapping.container_port, 1, 65535) ||
                        (Object.hasOwn(mapping, "protocol") && !["tcp", "udp"].includes(mapping.protocol))) {
                        invalid("недопустимый проброс порта.");
                    }
                    const key = mapping.host_port + "/" + (mapping.protocol ?? "tcp");
                    if (item.publication_scope!=="guest_only") {
                        if (ports.has(key)) invalid("повторяющийся опубликованный порт хоста и протокол.");
                        ports.add(key);
                    }
                }
            }
        }
        // Keep the serialized API request within the same browser-side cap.
        if (planEncoder.encode(JSON.stringify(manifest)).length > PLAN_LIMIT) {
            throw new Error("Запрос предварительного просмотра не должен превышать 256 КиБ.");
        }
        return manifest;
    }

    const planReasonLabels = Object.freeze({
        "invalid identifier": "Недопустимый идентификатор",
        "invalid image reference": "Недопустимая ссылка на образ",
        "invalid environment key": "Недопустимое имя переменной окружения",
        "invalid or reserved port mapping": "Недопустимый или зарезервированный проброс порта",
        "privileged execution requires a future explicit policy profile": "Привилегированное выполнение не поддерживается",
        "host networking is not supported": "Сеть хоста не поддерживается",
        "device passthrough is not supported": "Проброс устройств не поддерживается",
        "volume claims are not implemented": "Гостевой агент или версия узла не поддерживает тома",
        "selected cell retains named-volume data for a different or uncertain workload owner": "МикроВМ закреплена за другим или неподтверждённым владельцем сохранённых томов",
        "named volumes currently require explicit dedicated isolated placement": "Именованные тома требуют явной отдельной изолированной микроВМ",
        "required isolation cannot be overridden by shared or named placement": "Политика требует изоляции; общий пул или явная микроВМ недопустимы",
        "memory_mib must be between 16 and 1048576": "Память должна быть от 16 до 1048576 МиБ",
        "vcpus must be between 1 and 64": "Число vCPU должно быть от 1 до 64",
        "environment values cannot contain NUL, CR or LF": "Значения окружения не должны содержать NUL, CR или LF",
        "environment entry exceeds 32 KiB": "Запись окружения превышает 32 КиБ",
        "guest agent port is reserved": "Порт гостевого агента зарезервирован",
        "duplicate port mapping": "Повторяющийся проброс порта",
        "unfinished deployment reserves this name; explicit reconciliation required": "Имя зарезервировано незавершённым развёртыванием; требуется согласование",
        "duplicate or reserved guest port": "Повторяющийся или зарезервированный гостевой порт",
        "could not compare recorded request": "Не удалось сравнить сохранённый запрос",
        "recorded request digest matches; runtime not checked": "Контрольная сумма сохранённого запроса совпадает; среда выполнения не проверялась",
        "recorded request matches but its cell is missing": "Запрос совпадает, но микроВМ отсутствует",
        "recorded request differs; existing data is preserved": "Сохранённый запрос отличается; существующие данные сохраняются",
        "legacy workload lacks recorded request digest; existing data is preserved": "В старой записи нет контрольной суммы запроса; существующие данные сохраняются",
        "too many port publication intents": "Слишком много запрошенных публикаций портов",
        "invalid selected cell identifier": "Недопустимый идентификатор выбранной микроВМ",
        "selected cell has incompatible type or is not ready": "Выбранная микроВМ имеет несовместимый тип или не готова",
        "no guest IP available under configured network": "Нет свободного IP в настроенной гостевой сети",
        "new workload fits projected registered logical capacity; guest and host readiness not checked": "Новая нагрузка помещается в расчётную логическую ёмкость; готовность гостя и хоста не проверялась",
        "invalid recorded workload reservation": "Недопустимое сохранённое резервирование нагрузки",
        "workload reservation counter overflow": "Переполнение счётчика резервирования",
        "cell reservation counters do not match recorded workloads; reconcile before new admission": "Счётчики микроВМ не совпадают с реестром нагрузок; требуется согласование",
        "cell includes legacy workloads with unknown CPU reservations; cannot admit another workload": "У старых нагрузок неизвестно резервирование CPU; новая нагрузка недопустима",
        "cell reached its configured workload count limit": "Достигнут лимит количества нагрузок микроВМ",
        "cell lacks unreserved workload memory": "Недостаточно незарезервированной памяти микроВМ",
        "cell lacks unreserved workload vCPUs": "Недостаточно незарезервированных vCPU микроВМ",
    });
    function planReason(reason) {
        if (Object.hasOwn(planReasonLabels, reason)) return planReasonLabels[reason];
        const port = /^host port ([0-9]{1,5}\/(?:tcp|udp)) (held by unfinished deployment|already reserved)$/.exec(reason);
        if (port) return "Порт хоста " + port[1] + (port[2] === "already reserved" ? " уже зарезервирован" : " занят незавершённым развёртыванием");
        if (reason.startsWith("node capacity exceeded for ")) return "Превышен логический лимит узла";
        if (reason.startsWith("invalid node allocation inventory: ")) return "Недопустимый реестр резервирований узла";
        if (reason.startsWith("invalid cell allocation: ")) return "Недопустимый размер зарезервированных ресурсов микроВМ";
        if (reason.startsWith("node allocation counter overflow: ")) return "Переполнение счётчика резервирования узла";
        if (/^cell has unfinished deployment '[a-z0-9-]{1,48}'; explicitly reconcile before new admission$/.test(reason)) return "МикроВМ имеет незавершённое развёртывание; требуется согласование";
        return "Неизвестная причина от версии узла; проверьте через CLI.";
    }

    function projectStackPlan(result, manifest) {
        if (!isRecord(result) || result.mode !== "live_registered_preview" ||
            typeof result.maintenance_enabled !== "boolean" || typeof result.persistence_healthy !== "boolean" ||
            result.live_guest_checked !== false || !Array.isArray(result.entries) ||
            result.entries.length !== manifest.containers.length) {
            throw new Error("недопустимый ответ на запрос плана");
        }
        const cell = value => value === null ? null : validSlug(value) ? value : "Неизвестно";
        return result.entries.map((entry, index) => {
            if (!isRecord(entry) || entry.entry !== index + 1 ||
                entry.name !== manifest.containers[index].name || !planActions.has(entry.action) ||
                typeof entry.reason !== "string" || !entry.reason || entry.reason.length > 512 ||
                /[\u0000-\u001f\u007f]/.test(entry.reason) ||
                !(entry.creates_cell === null || typeof entry.creates_cell === "boolean")) {
                throw new Error("недопустимая запись плана");
            }
            return [
                String(entry.entry) + ". " + entry.name,
                badge(entry.action),
                planReason(entry.reason),
                cell(entry.registered_cell),
                entry.registered_state === null ? null : planStates.has(entry.registered_state) ? stateLabel(entry.registered_state) : "Неизвестно",
                cell(entry.pending_cell),
                cell(entry.proposed_cell),
                entry.creates_cell === true ? "Новая микроВМ" : entry.creates_cell === false ? "Существующая микроВМ" : null,
            ];
        });
    }

    function stackPlanPanel() {
        const input = el("textarea", {
            id: "stack-plan-manifest", name: "manifest", rows: "7", maxlength: String(PLAN_LIMIT),
            autocomplete: "off", autocapitalize: "off", spellcheck: "false",
            placeholder: '{"containers":[{"name":"web","image":"alpine"}]}',
            "aria-describedby": "stack-plan-warning stack-plan-status",
        });
        input.spellcheck = false;
        const submit = el("button", {
            type: "submit", className: "btn", "data-action": "preview-stack-plan", disabled: true,
        }, "Предпросмотр стека (без изменений)");
        const clear = el("button", { type: "button", className: "btn", "data-action": "clear-stack-plan" }, "Очистить");
        const status = el("p", { id: "stack-plan-status", className: "muted", role: "status", "aria-live": "polite", "data-status": "idle" },
            "Вставьте JSON-манифест стека для просмотра.");
        const output = el("div", { id: "stack-plan-result", className: "stack", "aria-live": "polite" });
        const form = el("form", { id: "stack-plan-form", className: "stack", autocomplete: "off" },
            el("p", { id: "stack-plan-warning", className: "muted" },
                "Требуются права оператора или администратора. Предпросмотр отправляет весь манифест, включая окружение и команды, по авторизованному HTTPS. Если не хотите передавать эти значения узлу, используйте локальную CLI-проверку --check. Ввод не сохраняется."),
            field("Манифест стека в JSON", input, "1–128 нагрузок, не более 256 КиБ. Преобразование TOML, развёртывание и резервирование не выполняются."),
            el("div", { className: "toolbar" }, submit, clear),
            status, output);
        let busy = false;
        let denied = false;
        let generation = 0;
        function validateCurrent() {
            if (denied) {
                status.textContent = "Для предпросмотра требуются права оператора или администратора. После смены учётных данных обновите страницу.";
                submit.disabled = true;
                return;
            }
            try {
                validateStackPlanInput(input.value);
                status.dataset.status = "ready";
                delete status.dataset.error;
                status.textContent = "Манифест готов. Политики узла и состояние реестра будут проверены только при предпросмотре.";
                submit.disabled = busy;
            } catch (error) {
                status.dataset.status = "invalid";
                status.dataset.error = /duplicate|повторяющ/i.test(error.message) ? "duplicate" : "invalid";
                status.textContent = error.message;
                submit.disabled = true;
            }
        }
        function changed() {
            generation++;
            output.replaceChildren();
            validateCurrent();
        }
        input.addEventListener("input", changed);
        clear.addEventListener("click", () => {
            if (busy) return;
            input.value = "";
            changed();
            input.focus();
        });
        form.addEventListener("submit", async event => {
            event.preventDefault();
            if (busy || denied || submit.disabled) return;
            let manifest;
            try { manifest = validateStackPlanInput(input.value); }
            catch (_) { changed(); return; }
            const captured = ++generation;
            busy = true;
            submit.disabled = true;
            clear.disabled = true;
            input.disabled = true;
            form.setAttribute("aria-busy", "true");
            output.replaceChildren();
            status.dataset.status = "loading";
            status.textContent = "Чтение состояния реестра…";
            try {
                const result = await api("/v1/containers/plan", {
                    method: "POST", body: manifest, responseLimit: 1024 * 1024,
                });
                if (!form.isConnected || captured !== generation) return;
                const rows = projectStackPlan(result, manifest);
                const blockers = [];
                if (result.maintenance_enabled) blockers.push("Обслуживание включено; приём нагрузок приостановлен.");
                if (!result.persistence_healthy) blockers.push("Ошибка постоянного хранилища состояния; приём нагрузок заблокирован.");
                output.replaceChildren(
                    blockers.length ? el("p", { className: "error", role: "alert" }, blockers.join(" ")) :
                        el("p", { className: "muted" }, "Общих блокировок обслуживания или хранилища не обнаружено."),
                    table(["Запись", "Действие", "Причина", "МикроВМ в реестре", "Состояние в реестре", "МикроВМ с незавершённой операцией", "Предлагаемая микроВМ", "Размещение"], rows, "Нет записей предпросмотра."),
                    el("p", { className: "muted" }, "Предварительная оценка по реестру. Совпадение означает совпадение сохранённого запроса, а не состояния гостя. Гостевой реестр, фактические ресурсы и готовность среды не проверяются. Результат может измениться перед применением; ресурсы не резервировались."));
                status.dataset.status = "complete";
                status.textContent = "Предпросмотр завершён.";
            } catch (error) {
                if (!form.isConnected || captured !== generation || error?.name === "AbortError") return;
                output.replaceChildren();
                status.dataset.status = error?.status === 403 ? "denied" : "error";
                if (error?.status === 403) {
                    denied = true;
                    status.textContent = "Недостаточно прав. Для предпросмотра требуются права оператора или администратора.";
                } else if (error?.status === 401) {
                    status.textContent = "Требуется авторизация. Подключитесь с подходящими учётными данными.";
                } else if (error?.status === 400 || error?.status === 413 || error?.status === 422) {
                    status.textContent = "Узел отклонил манифест или его размер. Проверьте манифест и повторите попытку.";
                } else if (error?.status === 404 || error?.status === 405) {
                    status.textContent = "Эта версия демона не поддерживает предпросмотр стека по реестру.";
                } else {
                    status.textContent = "Предпросмотр недоступен. Проверьте подключение к узлу.";
                }
            } finally {
                // No retained parsed manifest or response outside this view.
                manifest = null;
                if (form.isConnected) {
                    busy = false;
                    input.disabled = false;
                    clear.disabled = false;
                    submit.disabled = denied;
                    form.removeAttribute("aria-busy");
                    if (captured !== generation) validateCurrent();
                }
            }
        });
        return card("Предпросмотр стека", "Сравнение предлагаемого пакета с реестром и логическими лимитами размещения без применения.", form);
    }

    const individualStartProfiles = Object.freeze({
        nginx_readonly_v1: Object.freeze({image:"docker.io/nginx/nginx-unprivileged@sha256:eacb615ec4fa54e6b5d0781606f43b015fcee40016a309be63f22b41464d0ec8",port:8080}),
        whoami_readonly_v1: Object.freeze({image:"ghcr.io/traefik/whoami@sha256:4f90b33ddca9c4d4f06527070d6e503b16d71016edea036842be2a84e60c91cb",port:8080}),
        cyberchef_readonly_v1: Object.freeze({image:"ghcr.io/gchq/cyberchef@sha256:5b13e8c8bd766da40d9905987a6dc84059975535aa1f313bc82fe668ce3b9947",port:8080}),
        http_echo_remap_v1: Object.freeze({image:"docker.io/hashicorp/http-echo@sha256:2c213d6c05a0f68adfe9c7fe1a78a314e5c4fee783e2ee8592d49f10d0c4513f",port:5678}),
    });
    function startProfile(workload) {
        const profile = workload?.runtime_profile;
        if (!Object.hasOwn(individualStartProfiles, profile)) return null;
        const spec = individualStartProfiles[profile];
        return workload.image === spec.image && workload.vcpus === 1 && workload.memory_mib === 128 &&
            workload.stack == null && (workload.colocation_verified === undefined || workload.colocation_verified === false) && declaredVolumes(workload)?.length === 0 &&
            Array.isArray(workload.ports) && workload.ports.length <= 1 && workload.ports.every(port =>
                Number.isInteger(port.host_port) && port.host_port > 0 && port.host_port <= 65535 &&
                port.container_port === spec.port && port.protocol === "tcp") ? spec : null;
    }
    function individualStartAllowed(workload, cell, p) {
        const role = IC.currentRole?.();
        const remap = workload.runtime_profile === "http_echo_remap_v1";
        return ["operator","admin"].includes(role) && p.admission && Boolean(startProfile(workload)) &&
            workload.state === "stopped" && validSlug(workload.name) &&
            cell?.name === workload.cell_name && cell.kind === "isolated" &&
            cell.state === "running" && typeof cell.ip_address === "string" && cell.ip_address.length > 0 &&
            Number.isSafeInteger(cell.pid) && cell.pid > 0 &&
            typeof cell.process_identity?.boot_id === "string" && cell.process_identity.boot_id.length > 0 &&
            Number.isSafeInteger(cell.process_identity.start_ticks) && cell.process_identity.start_ticks > 0 &&
            cell.container_count === 1 && (cell.pending_deployments === undefined ||
                (Array.isArray(cell.pending_deployments) && cell.pending_deployments.length === 0)) &&
            volumeOwner(cell) === null && (remap ?
                cell.guest_variant === "workload_root_remap_v1" && cell.remap_owner === workload.name &&
                ["manifest_sha256","kernel_sha256","rootfs_sha256"].every(key =>
                    typeof cell.guest_bundle_pin?.[key] === "string" && /^[0-9a-f]{64}$/.test(cell.guest_bundle_pin[key])) :
                (cell.guest_variant == null || cell.guest_variant === "standard") && cell.remap_owner == null && cell.guest_bundle_pin == null);
    }
    function startReceipt(workload, result) {
        if (!startProfile(result) || result.name !== workload.name || result.cell_name !== workload.cell_name ||
            result.runtime_profile !== workload.runtime_profile || result.state !== "running" || result.last_error ||
            JSON.stringify(result.ports) !== JSON.stringify(workload.ports)) {
            throw new Error("Узел не подтвердил запуск ранее зарегистрированного профиля.");
        }
        return "Узел подтвердил запуск существующего контейнера " + workload.name + ". Доступность приложения по сети отдельно не проверена.";
    }
    function startError(error) {
        if (error?.name === "AbortError") return error;
        const message = error?.status === 403 || error?.status === 401 ? "Недостаточно прав для запуска контейнера." :
            [400,404,405,409].includes(error?.status) ? "Запуск отклонён или не поддерживается для этой записи. Старые контейнеры могут не иметь подтверждаемого профиля. Проверьте обновлённый реестр." :
            error?.status === 429 ? "Слишком много запросов. Проверьте реестр перед новой явной операцией." :
            "Результат запуска не подтверждён: возможны частичные изменения. Проверьте реестр и порты; автоматического повтора или развёртывания нет.";
        return new Error(message);
    }

    // The existing logs response has no source or object identifier. Compare
    // registered fields around the explicit request, without asserting a live
    // object identity or that the guest supplied the text.
    const logDisplayLimit = 200000;
    const logResponseLimit = 1048576;
    function logOwner(workload) {
        if (!volumeSlug(workload?.name) || !volumeSlug(workload.cell_name) ||
            !accessTimestamp(workload.created_at) || !accessImage(workload.image)) return null;
        return JSON.stringify([workload.name,workload.cell_name,workload.created_at,workload.image]);
    }
    function logOwnerMatches(rows,name,binding) {
        if (!binding || !Array.isArray(rows) || rows.length>10000) return false;
        const matching=rows.filter(row=>row?.name===name);
        return matching.length===1 && logOwner(matching[0])===binding;
    }
    function logReceipt(result,name) {
        if (!result || typeof result!=="object" || Array.isArray(result) ||
            Object.keys(result).sort().join(",")!=="logs,name" || result.name!==name ||
            typeof result.logs!=="string" || result.logs.length>logResponseLimit ||
            new TextEncoder().encode(result.logs).byteLength>logResponseLimit) return null;
        // Controls/bidi formatting are visible escapes, not interpreted markup
        // or silently removed. Keep LF and tabs for readable multiline text.
        const raw=result.logs;
        let text=raw.slice(0,logDisplayLimit).replace(/[\x00-\x08\x0b-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]/g,
            char=>"\\u"+char.charCodeAt(0).toString(16).padStart(4,"0"));
        let truncated=raw.length>logDisplayLimit || text.length>logDisplayLimit;
        if (text.length>logDisplayLimit) text=text.slice(0,logDisplayLimit);
        if (truncated && /[\ud800-\udbff]$/.test(text)) text=text.slice(0,-1);
        return {text,truncated,fallback:/^container state: [^\r\n]{1,128}\nlast_error: /.test(raw)};
    }
    function initLogPanel(workloads) {
        const panel=el("section",{id:"workload-log-panel",className:"card stack",hidden:true});
        const title=el("h2",{id:"workload-log-title"},"Журнал нагрузки");
        const close=el("button",{id:"workload-log-close",type:"button",className:"btn"},"Закрыть");
        const refresh=el("button",{id:"workload-log-refresh",type:"button",className:"btn",disabled:true},"Запросить снова");
        const status=el("p",{id:"workload-log-status",role:"status","aria-live":"polite",className:"muted","data-state":"idle"});
        const search=el("input",{id:"workload-log-search",type:"search",maxlength:128,autocomplete:"off",disabled:true,placeholder:"Текст в полученном ответе"});
        const detail=el("p",{id:"workload-log-detail",className:"muted"});
        const count=el("p",{id:"workload-log-matches",className:"muted"});
        const content=el("pre",{id:"workload-log-text",tabindex:0});
        panel.append(el("div",{className:"toolbar"},title,refresh,close),
            el("p",{className:"muted"},"Журнал может содержать секреты. Только явный запрос; нет автоматического обновления, скачивания или отправки. Проверка сверяет запись реестра, а не идентичность работающего объекта."),
            status,detail,el("label",{htmlFor:"workload-log-search"},"Поиск в показанном тексте (с учётом регистра)"),search,count,content);
        const scopeCurrent=IC.captureScope();
        let generation=0, selected=null, receipt=null;
        const role=()=>IC.currentRole();
        const allowed=r=>r==="operator" || r==="admin";
        const mounted=()=>scopeCurrent() && panel.isConnected;
        const current=(id,owner)=>mounted() && !panel.hidden && generation===id && selected===owner;
        function state(value,message) {
            status.setAttribute("data-state",value);
            status.textContent=message;
        }
        function clearText() {
            receipt=null;search.value="";search.disabled=true;
            content.replaceChildren();detail.textContent="";count.textContent="";
        }
        function hide() {
            generation++;selected=null;panel.hidden=true;refresh.disabled=true;
            panel.removeAttribute("aria-busy");clearText();title.textContent="Журнал нагрузки";
            state("idle","");
        }
        close.addEventListener("click",hide);
        function render() {
            if (!mounted() || !selected || panel.hidden || !receipt) return;
            if (role()!==selected.role || !allowed(role())) {hide();return;}
            const query=search.value.slice(0,128);
            const text=receipt.text;
            if (!query) {content.textContent=text || "Текст ответа пуст.";count.textContent="";return;}
            // Bound the number of DOM nodes even for very short repetitive queries.
            let start=0,matches=0,next;
            const parts=[];
            while (matches<512 && (next=text.indexOf(query,start))!==-1) {
                parts.push(text.slice(start,next));
                const mark=el("mark",{});mark.textContent=text.slice(next,next+query.length);parts.push(mark);
                start=next+query.length;matches++;
            }
            parts.push(text.slice(start));content.replaceChildren(...parts);
            count.textContent="Совпадений выделено: "+matches+
                (matches===512 && text.indexOf(query,start)!==-1?" (показаны первые 512)":"")+".";
        }
        search.addEventListener("input",render);
        function unavailable(value,message) {
            clearText();state(value,message);
        }
        async function fetchOwner(owner) {
            const id=++generation;
            clearText();selected=owner;panel.hidden=false;refresh.disabled=true;
            panel.setAttribute("aria-busy","true");title.textContent="Журнал: "+owner.name;
            panel.scrollIntoView?.({block:"nearest"});
            const live=()=>{
                if (!current(id,owner)) return false;
                if (role()!==owner.role || !allowed(role())) {unavailable("denied","Требуются права оператора или администратора.");return false;}
                return true;
            };
            try {
                if (!live()) return;
                if (!logOwnerMatches(workloads,owner.name,owner.binding)) {
                    unavailable("stale","Запись реестра не подтверждена. Обновите раздел.");return;
                }
                state("loading","Проверяем выбранную запись и запрашиваем журнал…");
                const before=await api("/v1/containers",{method:"GET",responseLimit:logResponseLimit});
                if (!live()) return;
                if (!logOwnerMatches(before,owner.name,owner.binding)) {
                    unavailable("stale","Запись изменилась или отсутствует. Обновите раздел.");return;
                }
                const result=await IC.readWorkloadLogs(owner.name);
                if (!live()) return;
                const parsed=logReceipt(result,owner.name);
                if (!parsed) {unavailable("invalid-response","Формат или размер ответа журнала не подтверждён.");return;}
                const after=await api("/v1/containers",{method:"GET",responseLimit:logResponseLimit});
                if (!live()) return;
                if (!logOwnerMatches(after,owner.name,owner.binding)) {
                    unavailable("stale","Запись изменилась во время запроса. Текст скрыт; обновите раздел.");return;
                }
                receipt=parsed;
                state(parsed.fallback?"possible-state":"received",parsed.fallback?
                    "Получен текст, похожий на сводку состояния реестра. Источник не подтверждён.":
                    "Ответ получен по запросу. Источник и время записей не подтверждены.");
                detail.textContent=(parsed.truncated?"Показана только начальная часть ответа (ограничение 200 000 символов). ":"")+
                    "Полнота журнала не гарантируется. Управляющие символы отображаются как \\uXXXX (кроме табуляции и перевода строки).";
                search.disabled=false;render();
            } catch(error) {
                if (!current(id,owner) || error?.name==="AbortError") return;
                if (!live()) return;
                if (error?.name==="WorkloadLogResponseError") unavailable("invalid-response","Формат или размер ответа журнала не подтверждён.");
                else if ([401,403].includes(error?.status)) unavailable("denied","Требуются права оператора или администратора.");
                else if (error?.status===404) unavailable("stale","Нагрузка не найдена. Обновите раздел.");
                else unavailable("unknown","Не удалось получить или проверить ограниченный ответ. Автоматического повтора нет.");
            } finally {
                if (current(id,owner)) {
                    panel.removeAttribute("aria-busy");
                    refresh.disabled=!allowed(role()) || role()!==owner.role || !owner.binding ||
                        status.getAttribute("data-state")==="stale";
                }
            }
        }
        function observe(workload) {
            if (!mounted() || !volumeSlug(workload?.name)) return;
            return fetchOwner({name:workload.name,binding:logOwner(workload),role:role()});
        }
        refresh.addEventListener("click",()=>{if (!refresh.disabled && selected && mounted()) return fetchOwner(selected);});
        return {panel,observe};
    }

    function containerActions(workload, logPanel, cell, p, securityPanel) {
        const name = workload.name;
        const reachable = cell?.state === "running" && Boolean(cell.ip_address);
        const offlineHold = p.frozen && cell?.state === "stopped" && cell.pid == null && cell.process_identity == null;
        return el("div", { className: "toolbar", "data-container-name": name },
            recoveryRequired(cell) ? el("p", { className: "error" }, recoveryNotice) : null,
            button("Наблюдать процесс init", () => securityPanel.observe(name), {
                disabled: !volumeSlug(name), action: "observe-init-security",
                title: "Явное наблюдение главного процесса; доступно наблюдателю, оператору и администратору",
            }),
            button("Журнал / состояние", () => logPanel.observe(workload), {
                disabled: !volumeSlug(name), title: "Требуются права оператора", action: "logs",
            }),
            button("Запустить", async () => {
                if (!individualStartAllowed(workload,cell,p)) return;
                const current = IC.captureScope();
                try {
                    await mutate(containerPath(name) + "/start", "POST", undefined,
                        result => startReceipt(workload,result),64 * 1024);
                } catch (error) {
                    const fixed = startError(error);
                    if (error?.status === 409) {
                        if (!current()) return;
                        IC.notify(fixed.message,"error");
                        try { await IC.refresh(); } catch (_) { /* no retry */ }
                        return;
                    }
                    throw fixed;
                }
            }, {
                disabled: recoveryRequired(cell) || !individualStartAllowed(workload,cell,p), action: "start",
                confirm: "Запустить существующий контейнер " + name + "? Узел проверит сохранённый профиль; старые записи могут не поддерживать отдельный запуск. Образ не загружается, контейнер не пересоздаётся, микроВМ и соседние нагрузки не запускаются. Только ранее зарегистрированные порты могут быть опубликованы после подтверждения. Автоматического повтора нет.",
                title: "Требуются права оператора, остановленный типизированный контейнер и работающая микроВМ; окончательная проверка выполняется узлом",
            }),
            button("Остановить", () => mutate(containerPath(name) + "/stop", "POST", undefined,
                result => reportedState(name, "stopped", result, "Контейнер " + name + " остановлена.")), {
                disabled: recoveryRequired(cell) || !p.mutable || !(reachable || offlineHold), action: "stop",
                confirm: "Остановить контейнер " + name + " и отменить автоматический повторный запуск? Опубликованные сервисы могут стать недоступными.",
                title: "Требуются права оператора",
            }),
            button("Удалить", () => mutate(containerPath(name), "DELETE", undefined,
                result => deleted(name, result, "Контейнер " + name + " удалено.")), {
                danger: true, disabled: recoveryRequired(cell) || !p.mutable || !reachable, action: "delete",
                confirm: "Безвозвратно удалить контейнер " + name + " и его изменяемый слой? " +
                    (volumeOwner(cell) !== null || declaredVolumes(workload)?.length ? "Именованные тома и закрепление владельца останутся на диске микроВМ. " : "") +
                    "Удаление целой микроВМ уничтожает сохранённые тома.",
                title: "Требуются права администратора",
            }));
    }

    view("containers", "Контейнеры", "Развёртывание управляемых нагрузок Podman с автоматическим размещением в микроВМ.", async (container, requestedName = null) => {
        const current = IC.captureScope();
        const cellTarget=requestedName&&typeof requestedName==="object"&&Object.hasOwn(requestedName,"cellName");
        const live=()=>current()&&container.isConnected;
        const clearCell=()=>el("button",{type:"button",id:"cell-drilldown-clear",className:"btn",
            onClick:()=>{if(live())void IC.showAllCellWorkloads();}},"Показать все контейнеры");
        const unknownCell=()=>{
            if(live())container.append(card("Контейнеры выбранной микроВМ",
                "Не удалось согласовать текущую запись микроВМ и список её зарегистрированных нагрузок. Другой экземпляр не выбран.",
                el("p",{id:"cell-drilldown-status",role:"alert","data-state":"unknown"},"Неизвестно"),clearCell()));
        };
        const allowed=()=>["viewer","operator","admin"].includes(IC.currentRole());
        if(cellTarget&&!allowed()){unknownCell();return;}
        let workloads,cells,p;
        try{
            const opts=cellTarget?{responseLimit:1024*1024}:undefined;
            [workloads,cells,p]=await Promise.all([api("/v1/containers",opts),api("/v1/cells",opts),readPolicy()]);
        }catch(error){if(!cellTarget)throw error;unknownCell();return;}
        if(!live())return;
        if(cellTarget&&!allowed()){unknownCell();return;}
        const scoped=cellTarget?cellDrilldown(cells,workloads,requestedName):null;
        if(cellTarget&&!scoped){unknownCell();return;}
        const listedWorkloads=scoped?scoped.members:workloads;
        const logPanel = initLogPanel(workloads);
        const securityPanel = initSecurityPanel();
        const rows = listedWorkloads.map(workload => [
            el("div", {}, el("strong", {}, workload.name),
                workload.last_error ? el("p", { className: "error" }, "Узел сообщает об ошибке. Проверьте диагностику или защищённый журнал аудита.") : null),
            workload.image, workload.cell_name, badge(workload.state),
            Number.isSafeInteger(workload.vcpus) && workload.vcpus > 0 ? String(workload.vcpus) : "Неизвестно (старая запись)",
            workload.memory_mib + " МиБ",
            (workload.ports || []).map(mapping =>
                mapping.host_port + ":" + mapping.container_port + "/" + mapping.protocol +
                (workload.publication_scope==="guest_only" ? " (только внутри гостя; без DNAT узла)" : "")).join(", ") || "—",
            volumeInventory(workload),
            workload.stack || "—",
            workload.placement?.reason ? placementLabel(workload.placement.reason) : "—",
            containerActions(workload, logPanel, cells.find(cell => cell.name === workload.cell_name), p, securityPanel),
        ]);
        if(scoped){
            container.append(admissionPanel(p),
                card("Контейнеры микроВМ: "+scoped.cell.name,
                    "Совпала текущая запись реестра микроВМ. Список — только зарегистрированные нагрузки этой записи, а не наблюдение гостя или доказательство идентичности работающего объекта.",
                    el("p",{id:"cell-drilldown-status",role:"status","aria-live":"polite","data-state":"exact"},
                        "Зарегистрировано: "+scoped.members.length+"."+
                        (scoped.pendingCount?" Незавершённых развёртываний: "+scoped.pendingCount+". Они не входят в этот список.":"")),
                    clearCell(),
                    el("div",{id:"cell-drilldown-results"},table(["Имя","Образ","МикроВМ","Состояние","Зарезервированные vCPU","Память",
                        "Порты (режим публикации)","Заявленные тома","Стек","Причина размещения","Действия"],rows,"Зарегистрированных нагрузок нет."))),
                securityPanel.panel,logPanel.panel);
            return;
        }
        // A navigation target is exact, never a substring. Only an explicit
        // clear action leaves exact mode; a missing/ambiguous record cannot
        // silently select a different container. Ordinary search is local.
        let exactName = requestedName === null ? null : validSlug(requestedName) ? requestedName :
            validSlug(requestedName?.name) ? requestedName.name : "";
        let exactBinding = requestedName && typeof requestedName === "object" ? requestedName.binding : null;
        const filter = el("input",{id:"workload-filter",type:"search",maxlength:48,
            autocomplete:"off",placeholder:"Имя нагрузки, микроВМ или стека",disabled:exactName!==null});
        filter.value=exactName??"";
        const clear = el("button",{id:"workload-filter-clear",type:"button",className:"btn"},"Показать все");
        const filterStatus = el("p",{id:"workload-filter-status",role:"status","aria-live":"polite",className:"muted"});
        const filtered = el("div",{id:"workload-filter-results"});
        const headers = ["Имя", "Образ", "МикроВМ", "Состояние", "Зарезервированные vCPU", "Память", "Порты (режим публикации)", "Заявленные тома", "Стек", "Причина размещения", "Действия"];
        function renderFiltered() {
            if (!current() || !container.isConnected) return;
            let indices=[];
            if (exactName!==null) {
                indices=workloads.flatMap((w,i)=>w.name===exactName?[i]:[]);
                if (!exactName || indices.length!==1 || (exactBinding!==null &&
                    (typeof exactBinding!=="string" || freshAccessBinding(workloads[indices[0]],cells)!==exactBinding))) {
                    filterStatus.dataset.state="missing";
                    filterStatus.textContent="Выбранная нагрузка не найдена однозначно в текущем реестре. Другой экземпляр не выбран.";
                    filtered.replaceChildren(empty("Проверьте имя или явно покажите все нагрузки."));
                    return;
                }
                filterStatus.dataset.state="exact";
                filterStatus.textContent="Выбрана точная запись: "+exactName+"." + (exactBinding!==null ? " Совпали проверяемые поля записи реестра, а не идентичность работающего объекта." : "");
            } else {
                const query = filter.value.trim().slice(0,48).toLowerCase();
                indices=workloads.flatMap((w,i)=>!query || [w.name,w.cell_name,w.stack].some(v=>typeof v==="string"&&v.toLowerCase().includes(query))?[i]:[]);
                filterStatus.dataset.state="filtered";
                filterStatus.textContent="Записей: "+indices.length+" из "+workloads.length+".";
            }
            filtered.replaceChildren(table(headers,indices.map(i=>rows[i]),"Подходящих нагрузок нет."));
        }
        filter.addEventListener("input",()=>{if(exactName===null)renderFiltered();});
        clear.addEventListener("click",()=>{
            if(!current())return;
            exactName=null;exactBinding=null;filter.value="";filter.disabled=false;renderFiltered();filter.focus();
        });
        const filterPanel=el("div",{className:"stack"},
            el("div",{className:"toolbar"},el("label",{htmlFor:"workload-filter"},"Фильтр реестра"),filter,clear),
            filterStatus,filtered);
        container.append(
            admissionPanel(p),
            card("Реестр контейнеров", "Состояние нагрузки и заявленные тома из реестра. Наблюдение выбранного главного процесса (init) доступно наблюдателю, оператору и администратору только по явному нажатию; автоматической проверки нет. Метаданные можно проверить явно для каждой нагрузки с заявками; автоматической проверки нет. Содержимое томов не проверяется. Запуск существующего контейнера доступен только для поддерживаемых типизированных профилей в уже работающей микроВМ; старые записи могут быть отклонены узлом. Проверка метаданных, журнал, запуск и остановка требуют прав оператора; удаление требует прав администратора и доступного гостя.",
                filterPanel),
            pendingPanel(cells, p),
            securityPanel.panel,
            logPanel.panel,
            stackPlanPanel(),
            card("Развернуть нагрузку", "Повторное развёртывание существующего имени возможно только при полном совпадении спецификации. API проверяет приём, ёмкость и изоляцию.",
                containerDeployForm(cells, p)));
        renderFiltered();
    });

    const accessTimestamp = value => typeof value==="string" &&
        /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$/.test(value) && Number.isFinite(Date.parse(value));
    const accessPort = v => Number.isSafeInteger(v) && v>=1 && v<=65535;
    const accessProto = v => v==="tcp" || v==="udp";
    const accessTuple = v => [v.host_port,v.container_port,v.protocol].join(":");
    const accessIp = v => typeof v==="string" && v.split(".").length===4 &&
        v.split(".").every(x=>/^(?:0|[1-9][0-9]{0,2})$/.test(x) && Number(x)<=255);
    const accessMode = w => w.publication_scope==="guest_only" ? "guest_only" :
        w.publication_scope==null ? (w.ports.length ? "host_intent" : "none") : null;
    const accessImage = v => typeof v==="string" && imagePattern.test(v) && !/[\r\n]/.test(v);
    function accessBinding(w,c) {
        if(!w||!c||w.cell_name!==c.name||!accessTimestamp(w.created_at)||!accessTimestamp(c.created_at)
            ||!accessImage(w.image)||!Array.isArray(w.ports)||w.ports.length>128||
            !w.ports.every(p=>p&&accessPort(p.host_port)&&accessPort(p.container_port)&&accessProto(p.protocol)))return null;
        if(!validSlug(w.name)||!validSlug(c.name)||!accessMode(w)||
            (c.ip_address!=null&&!accessIp(c.ip_address))||
            (c.pending_deployments!==undefined&&(!Array.isArray(c.pending_deployments)||c.pending_deployments.length)))return null;
        return JSON.stringify([w.name,w.cell_name,w.created_at,c.created_at,w.image,accessMode(w),c.ip_address??null,
            w.ports.map(accessTuple).sort()]);
    }
    function freshAccessBinding(workload,cells) {
        if(!workload||!Array.isArray(cells))return null;
        const matching=cells.filter(c=>c?.name===workload.cell_name);
        return matching.length===1?accessBinding(workload,matching[0]):null;
    }
    function accessMap(workloads,cells,projects,rules) {
        const bad=()=>{throw new Error("Несогласованная карта доступа");};
        if(!Array.isArray(workloads)||workloads.length>1024||!Array.isArray(cells)||cells.length>512||
            !Array.isArray(rules)||rules.length>4096||projects?.version!==1||!Array.isArray(projects.groups)||
            projects.groups.length>1024||!Array.isArray(projects.pending)||projects.pending.length>1024)bad();
        const unique=(items,key)=>{
            const out=new Map();for(const item of items){if(!item||!validSlug(item[key])||out.has(item[key]))bad();out.set(item[key],item);}return out;
        };
        const ws=unique(workloads,"name"),cs=unique(cells,"name"),ps=new Map(),projectCells=new Map(),pending=new Map(),pendingNames=new Set();
        for(const row of projects.pending){
            if(!row||!validSlug(row.name)||!validSlug(row.cell_name)||ws.has(row.name)||!cs.has(row.cell_name)||pendingNames.has(row.name))bad();
            pendingNames.add(row.name);
            if(!pending.has(row.cell_name))pending.set(row.cell_name,[]);
            pending.get(row.cell_name).push(row.name);
        }
        for(const group of projects.groups){
            if(!group||(!validSlug(group.stack)&&group.stack!==null)||!Array.isArray(group.workloads)||
                group.workloads.length>1024||!Array.isArray(group.cells)||group.cells.length>512)bad();
            const local=new Set(),localCounts=new Map();
            for(const cell of group.cells){
                const current=cs.get(cell?.name);
                if(!current||local.has(cell.name)||cell.kind!==current.kind||cell.state!==current.state)bad();
                if(!Number.isSafeInteger(cell.other_registered_workloads)||cell.other_registered_workloads<0)bad();
                local.add(cell.name);projectCells.set(cell.name,true);
            }
            for(const w of group.workloads){
                if(!w||!validSlug(w.name)||ps.has(w.name)||!local.has(w.cell_name))bad();
                ps.set(w.name,{w,stack:group.stack});
                localCounts.set(w.cell_name,(localCounts.get(w.cell_name)||0)+1);
            }
            if(localCounts.size!==local.size)bad();
            for(const cell of group.cells){
                const total=workloads.filter(w=>w.cell_name===cell.name).length;
                if(total-localCounts.get(cell.name)!==cell.other_registered_workloads)bad();
            }
        }
        if(ps.size!==ws.size)bad();
        const cellIp=new Map(),cellCounts=new Map(),mappings=new Map(),ruleMap=new Map(),hostKeys=new Set();
        for(const c of cells){
            if(c.ip_address!=null){
                if(!accessIp(c.ip_address)||cellIp.has(c.ip_address))bad();
                cellIp.set(c.ip_address,c.name);
            }
        }
        for(const w of workloads){
            const c=cs.get(w.cell_name),p=ps.get(w.name);
            if(!c||!p||!projectCells.has(c.name)||!accessImage(w.image)||!Array.isArray(w.ports)||w.ports.length>128)bad();
            const mode=accessMode(w),state=w.state==="exited"?"stopped":
                ["running","stopped","starting","degraded"].includes(w.state)?w.state:"unknown";
            if(!mode||p.w.cell_name!==w.cell_name||p.w.image!==w.image||p.w.state!==state||
               p.stack!==(w.stack??null)||p.w.publication!==mode||p.w.port_count!==w.ports.length||
               typeof p.w.has_error!=="boolean"||p.w.has_error!==(w.last_error!=null))bad();
            cellCounts.set(c.name,(cellCounts.get(c.name)||0)+1);
            const seen=new Set();
            for(const port of w.ports){
                if(!port||!accessPort(port.host_port)||!accessPort(port.container_port)||!accessProto(port.protocol)||seen.has(accessTuple(port)))bad();
                seen.add(accessTuple(port));mappings.set(w.name+"/"+accessTuple(port),{w,c,port,mode});
            }
            if(mode==="guest_only"&&(c.kind!=="isolated"||!accessIp(c.ip_address)||w.ports.length!==1||w.ports[0].protocol!=="tcp"))bad();
        }
        for(const c of cells){
            if(!Number.isSafeInteger(c.container_count)||c.container_count!==(cellCounts.get(c.name)||0))bad();
            const pendingList=c.pending_deployments===undefined?[]:c.pending_deployments;
            if(!Array.isArray(pendingList)||pendingList.some(n=>!validSlug(n))||
                JSON.stringify([...pendingList].sort())!==JSON.stringify([...(pending.get(c.name)??[])].sort()))bad();
        }
        for(const row of rules){
            if(!row||!validSlug(row.container_name)||!validSlug(row.cell_name)||!accessIp(row.target_ip)||
                !accessPort(row.host_port)||!accessPort(row.container_port)||!accessProto(row.protocol)||typeof row.active!=="boolean")bad();
            const key=row.container_name+"/"+accessTuple(row),item=mappings.get(key);
            const hostKey=row.host_port+":"+row.protocol;
            if(!item||item.mode!=="host_intent"||item.c.name!==row.cell_name||item.c.ip_address!==row.target_ip||
                ruleMap.has(key)||hostKeys.has(hostKey)||
                (row.active&&(item.w.state!=="running"||item.c.state!=="running"||item.w.last_error!=null||
                    item.c.last_error!=null||pending.has(item.c.name))))bad();
            ruleMap.set(key,row);hostKeys.add(hostKey);
        }
        const result=[];
        for(const w of workloads){
            const c=cs.get(w.cell_name),mode=accessMode(w);
            if(mode==="guest_only"&&cellCounts.get(c.name)!==1)bad();
            const binding=accessBinding(w,c);
            if(!w.ports.length){result.push({w,c,port:null,mode,state:"—",binding});continue;}
            for(const port of w.ports){
                const rule=ruleMap.get(w.name+"/"+accessTuple(port));
                if(mode==="host_intent"&&!rule)bad();
                const state=pending.has(c.name)?"Неизвестно (незавершённое развёртывание)":
                    mode==="guest_only"?"DNAT не зарегистрирован":rule.active?"Активное правило в реестре":"Неактивное правило в реестре";
                result.push({w,c,port,mode,state,binding:pending.has(c.name)?null:binding});
            }
        }
        if(result.length>4096)bad();
        return result;
    }

    view("ports", "Карта доступа", "Заявленные порты нагрузок и зарегистрированные правила хоста; не проверка доступности.", async container => {
        const current=IC.captureScope(),role=IC.currentRole();
        const live=()=>current()&&container.isConnected&&IC.currentRole()===role;
        let rows;
        try{
            const [rules,workloads,projects,cells]=await Promise.all([
                api("/v1/ports",{responseLimit:1024*1024}),api("/v1/containers",{responseLimit:1024*1024}),
                api("/v1/projects",{responseLimit:1024*1024}),api("/v1/cells",{responseLimit:1024*1024})]);
            rows=accessMap(workloads,cells,projects,rules);
        }catch(_){
            if(live())container.append(card("Карта доступа","Сведения разных реестров не удалось согласовать. Доступность неизвестна; карта не показывает частичных или предположительных адресов.",
                el("p",{id:"access-map-status",role:"alert","data-state":"unknown"},"Неизвестно")));
            return;
        }
        if(!live())return;
        const filter=el("input",{id:"access-map-filter",type:"search",maxlength:48,autocomplete:"off",placeholder:"Нагрузка, микроВМ или порт"});
        const status=el("p",{id:"access-map-status",role:"status","aria-live":"polite","data-state":"registered",className:"muted"});
        const output=el("div",{id:"access-map-results"});
        const modeText={none:"Нет заявленных портов",guest_only:"Только внутри гостя; внешняя публикация не предусмотрена",host_intent:"Заявлено перенаправление хоста"};
        const render=()=>{
            if(!live())return;
            const q=filter.value.trim().slice(0,48).toLowerCase();
            const selected=rows.filter(({w,c,port})=>!q || [w.name,c.name,port&&String(port.host_port),port&&String(port.container_port)].some(v=>typeof v==="string"&&v.includes(q)));
            status.textContent="Записей: "+selected.length+" из "+rows.length+".";
            output.replaceChildren(table(["Нагрузка","МикроВМ","Режим","Порт узла (заявка)","Порт внутри гостя / контейнера","Правило реестра","Запись"],
                selected.map(({w,c,port,mode,state,binding})=>[
                    w.name,c.name,modeText[mode],mode==="host_intent"?String(port.host_port)+"/"+port.protocol:"—",
                    port?(mode==="guest_only"?String(port.host_port)+" → ":"")+port.container_port+"/"+port.protocol:"—",state,
                    binding&&["viewer","operator","admin"].includes(role)?el("button",{type:"button",className:"btn","data-open-access-workload":w.name,
                        onClick:()=>{if(live())void IC.openWorkload(w.name,binding);}},"Открыть запись"):"—"
                ]),"Нет подходящих записей."));
        };
        filter.addEventListener("input",render);
        container.append(card("Карта доступа нагрузок","Только согласованные записи из отдельных ответов реестра, а не одновременное измерение. Активное правило не подтверждает доступность из сети; гостевой режим не создаёт DNAT узла. IP, URL, протокол приложения и фактическая идентичность контейнера не определяются. Нет проверок сети или изменения режимов.",
            el("label",{htmlFor:"access-map-filter"},"Фильтр карты"),filter,status,output));
        render();
    });

    function snapshotAllowed(cell, workloads, rules, p) {
        // The server also verifies process identity, socket/TAP absence,
        // desired state and disk safety. The inventory cannot prove quiescence.
        return p.mutable && cell?.state === "stopped" && cell.pid == null && cell.process_identity == null
            && !pendingNames(cell).length && !rules.some(rule => rule.cell_name === cell.name && rule.active !== false)
            && !workloads.some(item => item.cell_name === cell.name && item.state !== "stopped");
    }

    const snapshotDigest = value => typeof value === "string" && /^[0-9a-f]{64}$/.test(value) && !/[\r\n]/.test(value);
    const snapshotTimestamp = value => typeof value === "string" &&
        /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$/.test(value) && Number.isFinite(Date.parse(value));
    const exactObjectKeys = (value, names) => value && typeof value === "object" && !Array.isArray(value) &&
        Object.keys(value).sort().join(",") === names.slice().sort().join(",");
    function snapshotImportReceipt(result, cell, id, digest, workloads) {
        const expected = workloads.filter(item => item.cell_name === cell.name).slice().sort((a,b) => a.name < b.name ? -1 : a.name > b.name ? 1 : 0);
        if (!exactObjectKeys(result, ["schema_version","cell_name","snapshot_id","cell_created_at","created_at","disk_bytes","sha256","cell_config_sha256","workloads"]) ||
            result.schema_version !== 1 || result.cell_name !== cell.name || result.snapshot_id !== id ||
            result.cell_created_at !== cell.created_at || !snapshotTimestamp(result.cell_created_at) || !snapshotTimestamp(result.created_at) ||
            !Number.isSafeInteger(result.disk_bytes) || result.disk_bytes < 1 || result.disk_bytes > 1099511627776 ||
            result.sha256 !== digest || !snapshotDigest(result.sha256) || !snapshotDigest(result.cell_config_sha256) ||
            !Array.isArray(result.workloads) || result.workloads.length !== expected.length ||
            !result.workloads.every((item,index) => exactObjectKeys(item,["name","created_at"]) && validSlug(item.name) &&
                item.name === expected[index].name && snapshotTimestamp(item.created_at) && item.created_at === expected[index].created_at &&
                (index === 0 || result.workloads[index-1].name < item.name))) {
            throw new Error("Узел не подтвердил точный зарегистрированный снимок.");
        }
    }
    const snapshotImportAttempts = new Set();
    function snapshotImportForm(cell, workloads, rules, p, snapshots, stillCurrent, verifyTarget=null) {
        if (IC.currentRole?.() !== "admin") return el("p",{className:"muted"},"Импорт подготовленного снимка доступен только подтверждённому администратору.");
        const standard = cell && (cell.guest_variant === undefined || cell.guest_variant === "standard") &&
            cell.guest_bundle_pin == null && cell.remap_owner == null;
        const allowable = standard && snapshotTimestamp(cell.created_at) && snapshotAllowed(cell,workloads,rules,p);
        const id = slugInput("import_snapshot","before-update"); id.id = "snapshot-import-id";
        const digest = name => {
            const input=textInput(name,{maxlength:"64",pattern:"[0-9a-f]{64}",placeholder:"64 строчных шестнадцатеричных символа"});
            input.required=true; input.id="snapshot-import-"+name; return input;
        };
        const disk=digest("disk"), manifest=digest("manifest");
        const submit=el("button",{type:"submit",className:"btn","data-action":"import-snapshot"},"Импортировать снимок");
        const status=el("p",{id:"snapshot-import-status",className:"muted",role:"status","data-state":"ready"},
            allowable ? "Сначала подготовьте копию локальной командой ironcellctl snapshot stage-import от имени root." :
            "Импорт возможен только для существующей полностью остановленной стандартной микроВМ.");
        const form=el("form",{id:"snapshot-import-form",className:"stack"},
            el("p",{className:"muted"},"Перенесите заранее проверенную копию через локального администратора узла. Здесь нет загрузки файлов или выбора путей: импортируется только ранее подготовленный снимок этой же сохранившейся микроВМ."),
            field("Имя подготовленного снимка",id,"Точный идентификатор из команды stage-import."),
            field("SHA-256 диска",disk,"Независимо сохранённая контрольная сумма исходного диска."),
            field("SHA-256 manifest.json",manifest,"Независимо сохранённая контрольная сумма исходного файла метаданных."),
            el("p",{className:"muted"},"Импорт не заменяет текущий диск, не запускает микроВМ и не удаляет подготовленную копию. Восстановление — отдельное действие над опубликованным снимком. Перенос в другую или заново созданную микроВМ не поддерживается."),
            el("div",{className:"toolbar"},submit),status);
        const controls=[id,disk,manifest,submit];
        const setDisabled=value=>controls.forEach(control=>{control.disabled=value;});
        const say=(state,text)=>{status.dataset.state=state;status.textContent=text;status.className=state==="published"?"muted":"error";};
        setDisabled(!allowable);
        let pending=false;
        form.addEventListener("submit",async event=>{
            event.preventDefault();
            if (pending || submit.disabled || !allowable || !stillCurrent() || !form.isConnected ||
                IC.currentRole?.()!=="admin") return;
            const name=id.value, diskHash=disk.value, manifestHash=manifest.value;
            if (!validSlug(name) || !snapshotDigest(diskHash) || !snapshotDigest(manifestHash)) {
                say("invalid","Введите точный идентификатор и обе контрольные суммы из доверенного независимого источника."); return;
            }
            if (snapshots.some(item=>item.snapshot_id===name)) {
                say("conflict","Снимок с таким именем уже зарегистрирован. Импорт не перезаписывает существующие снимки."); return;
            }
            const key=cell.name+"/"+name;
            if (snapshotImportAttempts.has(key)) {
                say("uncertain","Запрос с этим именем уже отправлялся в текущем сеансе. Проверьте реестр и согласуйте результат с локальным администратором; повтор не выполняется."); return;
            }
            if (snapshotImportAttempts.size >= 128) {
                say("uncertain","Достигнут предел запросов импорта в этом сеансе. Проверьте реестр через локального администратора."); return;
            }
            if (mutationInFlight) {say("busy","Уже выполняется другая операция.");return;}
            pending=true;setDisabled(true);form.setAttribute("aria-busy","true");
            let posted=false;
            try {
                const approved=await IC.confirm("Импортировать ранее подготовленный снимок "+name+" в ту же остановленную микроВМ "+cell.name+"? Узел проверит обе контрольные суммы и идентичность. Текущий диск не изменится. Восстановление потребует отдельного подтверждения.");
                if (!approved || !stillCurrent() || !form.isConnected || IC.currentRole?.()!=="admin") return;
                if (verifyTarget && !(await verifyTarget())) return;
                if (!stillCurrent() || !form.isConnected || IC.currentRole?.()!=="admin") return;
                if (mutationInFlight) {say("busy","Уже выполняется другая операция.");return;}
                snapshotImportAttempts.add(key);
                posted=true;mutationInFlight=true;
                say("pending","Проверка и копирование могут занять несколько минут. Не отправляйте запрос повторно.");
                const result=await IC.importSnapshot(cell.name,name,diskHash,manifestHash);
                if (!stillCurrent() || !form.isConnected) return;
                snapshotImportReceipt(result,cell,name,diskHash,workloads);
                say("published","Снимок опубликован. Текущий диск не менялся; восстановление доступно отдельным действием.");
                IC.notify("Снимок "+name+" импортирован. Восстановление не выполнялось.","success");
                try { await IC.refresh(); } catch (_) {
                    if (stillCurrent() && form.isConnected) say("published","Импорт подтверждён. Не удалось обновить список; обновите раздел вручную. Восстановление не выполнялось.");
                }
            } catch (error) {
                if (!stillCurrent() || !form.isConnected) return;
                if (posted) {
                    const statusText=error?.status===403?"Недостаточно прав. ":error?.status===404?"Узел не поддерживает импорт или запись отсутствует. ":"";
                    say("uncertain",statusText+"Публикация не подтверждена. Проверьте обновлённый реестр и подготовленную копию через локального администратора. Повторный импорт не запускается.");
                    IC.notify("Результат импорта не подтверждён. Не повторяйте запрос без проверки реестра.","error");
                } else say("invalid","Импорт не выполнялся.");
            } finally {
                if (posted) {mutationInFlight=false;disk.value="";manifest.value="";}
                if (!posted && form.isConnected) setDisabled(!allowable || IC.currentRole?.()!=="admin");
                form.removeAttribute("aria-busy");pending=false;
            }
        });
        return form;
    }
    let selectedSnapshotCell = null;
    document.addEventListener("ironcell:session-ended", () => { selectedSnapshotCell = null; snapshotImportAttempts.clear(); });
    function exactSnapshotCell(cells, target) {
        if (!Array.isArray(cells) || !target || !validSlug(target.name) || !snapshotTimestamp(target.createdAt)) return null;
        const matches = cells.filter(cell => cell?.name === target.name);
        return matches.length === 1 && matches[0].created_at === target.createdAt ? matches[0] : null;
    }
    view("snapshots", "Снимки", "Создание и восстановление проверенных автономных копий дисков остановленных микроВМ.", async (container, target=null) => {
        const current = IC.captureScope();
        const targetLive = () => current() && container.isConnected && IC.currentRole() === "admin";
        const showAll = () => el("button",{type:"button",className:"btn","data-action":"show-all-snapshot-cells",
            onClick:()=>{if (targetLive()) void IC.showAllSnapshotCells();}},"Показать все микроВМ");
        const unavailable = () => el("section",{className:"card stack","data-snapshot-target":"unavailable"},
            el("p",{className:"error",role:"alert"},"Выбранная микроВМ отсутствует или её экземпляр изменился. Другие микроВМ не выбраны."),showAll());
        if (target && !targetLive()) return;
        const [cells, workloads, rules, p] = await Promise.all([
            api("/v1/cells"), api("/v1/containers"), api("/v1/ports"), readPolicy(),
        ]);
        const exact = target ? exactSnapshotCell(cells,target) : null;
        if (target && !targetLive()) return;
        if (target && !exact) { container.append(unavailable()); return; }
        const manual = "__known_name__";
        const selector = select("cell", target ? [[exact.name,exact.name+" ("+stateLabel(exact.state)+")"]] :
            [...cells.map(cell => [cell.name, cell.name + " (" + stateLabel(cell.state) + ")"]),
            [manual, "Найти снимки по известному имени микроВМ"]]);
        selector.id = "snapshot-cell-select";
        const chosen = cells.find(cell => cell.name === selectedSnapshotCell)
            || cells.find(cell => snapshotAllowed(cell, workloads, rules, p)) || cells[0];
        selector.value = target ? exact.name : selectedSnapshotCell && !cells.some(cell => cell.name === selectedSnapshotCell) ? manual : chosen?.name ?? manual;
        const lookup = slugInput("known_cell", "previous-cell");
        lookup.id = "snapshot-known-cell";
        if (!target && selector.value === manual && selectedSnapshotCell) lookup.value = selectedSnapshotCell;
        const find = button("Найти", async () => renderCellSnapshots());
        const lookupPanel = el("div", { className: "toolbar" }, field("Известное имя микроВМ", lookup, "Снимки удалённых микроВМ доступны по точному имени. API не перечисляет имена удалённых микроВМ."), find);
        lookupPanel.hidden = selector.value !== manual;
        const contents = el("div", { className: "stack" });
        const panel = card("Автономные снимки микроВМ",
            "Только для администратора. Локальные копии дисков могут содержать учётные данные или данные нагрузок. Они не зашифрованы, не вынесены с узла, не создаются на ходу и не являются полной резервной копией узла.",
            field("МикроВМ", selector), target ? showAll() : null, lookupPanel, contents);
        container.append(admissionPanel(p), panel);
        let sequence = 0;
        async function renderCellSnapshots() {
            const generation = ++sequence;
            lookupPanel.hidden = selector.value !== manual;
            const requested = target ? target.name : selector.value === manual ? lookup.value : selector.value;
            if (!validSlug(requested)) {
                contents.replaceChildren(empty("Вставьте известное имя микроВМ для просмотра снимков."));
                return;
            }
            const registered = target ? exact : cells.find(item => item.name === requested);
            const cell = registered || { name: requested };
            if (!target) selectedSnapshotCell = cell.name;
            selector.disabled = true;
            lookup.disabled = true;
            find.disabled = true;
            contents.replaceChildren(empty("Загрузка снимков…"));
            try {
                if (target && !targetLive()) return;
                const snapshots = await api(cellPath(cell.name) + "/snapshots");
                if (generation !== sequence || !panel.isConnected || (target && !targetLive())) return;
                // Recheck the registered incarnation after the snapshot list,
                // before mounting any actions. Never fall back by name.
                if (target) {
                    const fresh = await api("/v1/cells");
                    if (generation !== sequence || !panel.isConnected || !targetLive()) return;
                    if (!exactSnapshotCell(fresh,target)) { contents.replaceChildren(unavailable()); return; }
                }
                if (!Array.isArray(snapshots) || snapshots.some(snapshot => snapshot?.cell_name !== cell.name ||
                    !validSlug(snapshot.snapshot_id) || typeof snapshot.sha256 !== "string" ||
                    !/^[0-9a-f]{64}$/.test(snapshot.sha256) || !Array.isArray(snapshot.workloads))) {
                    throw new Error("Недопустимый ответ реестра снимков.");
                }
                async function verifyTarget() {
                    if (!target) return true;
                    if (!targetLive() || generation !== sequence || !panel.isConnected) return false;
                    const fresh = await api("/v1/cells");
                    if (!targetLive() || generation !== sequence || !panel.isConnected) return false;
                    if (exactSnapshotCell(fresh,target)) return true;
                    contents.replaceChildren(unavailable()); return false;
                }
                async function targetMutate(...args) {
                    if (target && !(await verifyTarget())) return;
                    return mutate(...args);
                }
                const allowable = snapshotAllowed(registered, workloads, rules, p);
                const name = slugInput("snapshot", "before-update");
                name.disabled = !allowable;
                const submit = el("button", { type: "submit", className: "btn" }, "Создать снимок");
                submit.disabled = !allowable;
                const form = el("form", { className: "stack", id: "snapshot-create-form" },
                    field("Идентификатор нового снимка", name, "Существующие снимки не перезаписываются."),
                    el("div", { className: "toolbar" }, submit));
                bindSubmit(form, async () => {
                    if (!allowable) return;
                    const id = identifier(name.value, "Идентификатор снимка");
                    if (snapshots.some(snapshot => snapshot.snapshot_id === id)) throw new Error("Снимок с таким идентификатором уже существует.");
                    if (!(await IC.confirm("Создать автономную копию остановленной микроВМ " + cell.name + " под именем " + id + "? Операция может занять несколько минут и потребовать места на диске."))) return;
                    await targetMutate(snapshotPath(cell.name, id), "POST", undefined, result => {
                        if (result?.cell_name !== cell.name || result?.snapshot_id !== id ||
                            !/^[0-9a-f]{64}$/.test(result.sha256 || "")) throw new Error("Создание снимка не подтверждено.");
                        return "Снимок " + id + " создан и проверен.";
                    });
                });
                const rows = snapshots.map(snapshot => {
                    const sameIncarnation = Boolean(registered?.created_at) && snapshot.cell_created_at === registered.created_at;
                    return [
                        snapshot.snapshot_id, formatDate(snapshot.created_at), formatBytes(snapshot.disk_bytes),
                        el("code", {}, snapshot.sha256),
                        String((snapshot.workloads || []).length),
                        el("div", { className: "toolbar", "data-cell-name": cell.name, "data-snapshot-id": snapshot.snapshot_id },
                            button("Восстановить", () => targetMutate(snapshotPath(cell.name, snapshot.snapshot_id) + "/restore", "POST", undefined,
                                result => {
                                    if (result?.cell_name !== cell.name || result?.snapshot_id !== snapshot.snapshot_id ||
                                        result?.restored_sha256 !== snapshot.sha256 || typeof result.recovery_id !== "string") {
                                        throw new Error("Восстановление снимка не подтверждено.");
                                    }
                                    return "Восстановлен снимок " + snapshot.snapshot_id + ". Предыдущий диск сохранён под идентификатором восстановления " + result.recovery_id + ".";
                                }), {
                                danger: true, disabled: !allowable || !sameIncarnation, action: "restore-snapshot",
                                confirm: "Восстановить снимок " + snapshot.snapshot_id + " в остановленную микроВМ " + cell.name + "? Текущий диск будет заменён, данные после снимка будут отменены. Копия предыдущего диска сохранится.",
                                title: recoveryRequired(registered) ? recoveryNotice : !sameIncarnation ? "Снимок относится к другому экземпляру микроВМ" :
                                    !allowable ? "Полностью остановите микроВМ перед восстановлением" : "Требуются права администратора",
                            }),
                            button("Удалить снимок", () => targetMutate(snapshotPath(cell.name, snapshot.snapshot_id), "DELETE", undefined,
                                "Снимок " + snapshot.snapshot_id + " удалено."), {
                                danger: true, disabled: !p.mutable || recoveryRequired(registered),
                                action: "delete-snapshot",
                                confirm: "Безвозвратно удалить автономный снимок " + snapshot.snapshot_id + " микроВМ " + cell.name +
                                    "? Сохранённая копия диска будет удалена и больше не подлежит восстановлению. Активный диск микроВМ, нагрузки и отдельная копия предыдущего диска не удаляются.",
                                title: recoveryRequired(registered) ? recoveryNotice : "Требуются права администратора. Удаляется только автономный снимок.",
                            })),
                    ];
                });
                const scopeCurrent=IC.captureScope();
                const stillCurrent=()=>scopeCurrent() && generation===sequence && panel.isConnected;
                const importForm=snapshotImportForm(registered,workloads,rules,p,snapshots,stillCurrent,target?verifyTarget:null);
                contents.replaceChildren(
                    !registered ? el("p", { className: "muted" }, "МикроВМ с этим именем отсутствует в реестре. Доступны только просмотр и удаление снимков.") :
                        recoveryRequired(registered) ? el("p", { className: "error" }, recoveryNotice) :
                        allowable ? el("p", { className: "muted" }, "МикроВМ сообщает об остановке. Демон всё равно должен проверить безопасность автономной операции и целостность.") :
                        el("p", { className: "muted" }, "Создание и восстановление требуют исправного хранилища состояния, полностью остановленной микроВМ и нагрузок, отсутствия незавершённых развёртываний и активных публикаций."),
                    table(["Снимок", "Создано", "Логический размер диска", "SHA-256", "Нагрузки", "Действия"],
                        rows, "Снимки для этой микроВМ не зарегистрированы."),
                    el("h3", {}, "Создать снимок"), form,
                    el("h3", {}, "Импорт подготовленной резервной копии"), importForm);
            } catch (error) {
                if (generation !== sequence) return;
                contents.replaceChildren(el("p", { className: "error", role: "alert" }, errorText(error)));
            } finally {
                if (generation === sequence && !target) { selector.disabled = false; lookup.disabled = false; find.disabled = false; }
            }
        }
        if (!target) selector.addEventListener("change", renderCellSnapshots);
        await renderCellSnapshots();
    });
})();
