// SPDX-License-Identifier: AGPL-3.0-only
// Host OS updates use the daemon's fixed, authenticated bootc endpoints.
// No arbitrary image, tag, command, credential, reboot or polling controls.
(() => {
    "use strict";
    const { el, api, view } = window.IC;
    const BASE = "/v1/os-update";
    const LIMIT = 32 * 1024;
    const record = value => value !== null && typeof value === "object" && !Array.isArray(value);
    const digest = value => typeof value === "string" && /^sha256:[a-f0-9]{64}$/.test(value) && !/[\r\n]/.test(value);
    const stateLabels = Object.freeze({
        ready: "Готово к проверке условий",
        unavailable: "Недоступно",
        busy: "Операция выполняется",
        recovery_required: "Требуется локальная проверка",
    });
    const reasonLabels = Object.freeze({
        disabled: "Управление обновлением ОС через API не включено администратором.",
        ok: "Состояние получено от узла. Доступность действий определяется проверками демона.",
        helper_unavailable: "Не найден поддерживаемый локальный механизм обновления ОС.",
        not_bootc: "Узел не подтвердил запуск из поддерживаемого bootc-образа.",
        unsupported_status: "Формат статуса обновления ОС не поддерживается.",
        unsupported_source: "Текущий источник системного образа не входит в разрешённые источники IronCell.",
        untrusted_policy: "Узел не подтвердил требуемую политику проверки подписи.",
        native_updates_enabled: "Действует другой автоматический механизм обновления; требуется локальная настройка.",
        operation_busy: "Узел сообщил, что операция уже выполняется.",
        recovery_required: "Необходимо проверить состояние загрузки локально перед следующей операцией.",
        maintenance_required: "Для изменения системы требуется включить режим обслуживания.",
        workloads_not_stopped: "Не все ячейки и нагрузки безопасно остановлены.",
        persistence_unhealthy: "Узел не подтвердил исправность хранилища состояния.",
        schema_compatibility_unverified: "Состояние узла использует схему v2 или новее. Совместимость с целевым образом ОС не подтверждена: подготовка обновления и откат заблокированы. Проверка обновлений доступна.",
        staged_or_rollback_queued: "Уже подготовлено изменение следующей загрузки.",
        no_rollback: "Предыдущий образ не доступен для выбора.",
        operation_failed: "Операция завершилась ошибкой; требуется проверить фактическое состояние.",
        outcome_unconfirmed: "Результат операции не подтверждён; требуется локальная проверка.",
        no_update: "Узел не сообщил о новом доступном обновлении.",
    });
    function slot(value) {
        if (value === null) return null;
        if (!record(value) || !(value.digest === null || digest(value.digest))) throw new Error("invalid deployment slot");
        const version = typeof value.version === "string" && /^[A-Za-z0-9._+:-]{1,80}$/.test(value.version) && !/[\r\n]/.test(value.version)
            ? value.version : null;
        return { digest: value.digest, version };
    }
    function project(raw) {
        if (!record(raw) || !Object.hasOwn(stateLabels, raw.state) ||
            typeof raw.reason !== "string" || raw.reason.length > 128 ||
            !/^[a-z0-9_-]+$/.test(raw.reason) ||
            !(raw.boot_order === null || ["default", "rollback"].includes(raw.boot_order)) ||
            !(raw.reboot_required === null || typeof raw.reboot_required === "boolean") ||
            !["can_check", "can_stage", "can_rollback", "maintenance_enabled"].every(key => typeof raw[key] === "boolean")) {
            throw new Error("invalid host update status");
        }
        // Optional local observation fields are absent on older API versions.
        // Never reinterpret a cached candidate as verified registry availability.
        const trackedChannel = raw.tracked_channel ?? null;
        const nextBoot = raw.next_boot_state ?? null;
        const evidence = raw.candidate_evidence ?? null;
        if (!(trackedChannel === null || ["home-beta", "latest"].includes(trackedChannel))
            || !(nextBoot === null || ["none", "download_only", "queued_update", "queued_rollback"].includes(nextBoot))
            || !(evidence === null || ["advisory_local_cache", "not_observed"].includes(evidence))
            || (raw.release_signature_verified_here !== undefined && raw.release_signature_verified_here !== false)
            || (trackedChannel !== null || nextBoot !== null || evidence !== null) && raw.booted === null
            || evidence !== null && (evidence === "advisory_local_cache") !== (raw.update_candidate !== null)) {
            throw new Error("invalid local update observation");
        }
        const booted = slot(raw.booted), staged = slot(raw.staged);
        const rollback = slot(raw.rollback), candidate = slot(raw.update_candidate);
        if (nextBoot === "none" && (raw.boot_order !== "default" || staged !== null || raw.reboot_required !== false)
            || nextBoot === "download_only" && (raw.boot_order !== "default" || staged === null || raw.reboot_required !== false)
            || nextBoot === "queued_update" && (raw.boot_order !== "default" || staged === null || raw.reboot_required !== true)
            || nextBoot === "queued_rollback" && (raw.boot_order !== "rollback" || staged !== null || rollback === null || raw.reboot_required !== true)) {
            throw new Error("inconsistent next boot observation");
        }
        // Only project exact fields and digest format. Never reflect a
        // free-form daemon/subprocess error, reason code or image reference.
        return {
            state: raw.state, reason: raw.reason,
            booted, staged, rollback, candidate, trackedChannel, nextBoot, evidence,
            bootOrder: raw.boot_order, reboot: raw.reboot_required,
            check: raw.can_check,
            stage: raw.can_stage && raw.reason !== "schema_compatibility_unverified"
                && (nextBoot === null || nextBoot === "none"),
            revert: raw.can_rollback && raw.reason !== "schema_compatibility_unverified"
                && (nextBoot === null || nextBoot === "none"),
            maintenance: raw.maintenance_enabled,
        };
    }
    function errorMessage(error) {
        if (error?.status === 401) return "Необходима повторная авторизация.";
        if (error?.status === 403) return "Для обновления ОС требуется роль администратора.";
        if (error?.status === 404 || error?.status === 405) return "Эта версия узла не предоставляет API обновления ОС.";
        if (error?.status === 409) return "Узел отклонил операцию из-за текущего состояния или ограничений.";
        if (error?.status === 503) return "Служба обновления ОС недоступна на узле.";
        return "Не удалось получить подтверждённый ответ сервера.";
    }
    function card(title, description, ...content) {
        return el("section", { className: "card stack" },
            el("h2", {}, title), el("p", { className: "muted" }, description), ...content);
    }
    function info(label, value) {
        return el("div", { className: "stack" }, el("strong", {}, label), value);
    }
    function deployment(label, value) {
        return el("div", { className: "card stack" }, el("h3", {}, label),
            value?.version ? el("p", { className: "muted" }, "Версия: " + value.version) : null,
            value?.digest ? el("code", {}, value.digest) :
                el("p", { className: "muted" }, value ? "Хеш не предоставлен." : "Образ не указан узлом."));
    }
    function describe(model) {
        const legacyStagedUnknown = model.staged !== null && model.nextBoot === null;
        const reason = model.reason === "staged_or_rollback_queued" && model.nextBoot === "download_only"
            ? "Образ скачан, но не выбран для следующей загрузки. Действия изменения ОС заблокированы."
            : model.reason === "staged_or_rollback_queued" && legacyStagedUnknown
                ? "Узел сообщил о подготовленном образе, но не уточнил его выбор для следующей загрузки. Проверьте состояние локально."
                : Object.hasOwn(reasonLabels, model.reason) ? reasonLabels[model.reason] : stateLabels[model.state] + ". Дополнительные сведения проверьте на узле.";
        const reboot = model.reboot === true && model.reason === "schema_compatibility_unverified"
            ? (legacyStagedUnknown ? "Выбор подготовленного образа для следующей загрузки не уточнён. " : "Изменение следующей загрузки уже подготовлено. ")
                + "Не перезагружайте узел до локальной проверки совместимости целевого образа с текущей схемой состояния."
            : model.nextBoot === "download_only"
                ? "Образ только скачан и не выбран для следующей загрузки. Панель не активирует такой образ автоматически."
                : legacyStagedUnknown ? "Выбор подготовленного образа не уточнён; до перезагрузки проверьте локальный статус bootc."
                : model.reboot === true ? "Требуется отдельная плановая перезагрузка для применения выбранного образа."
                : model.reboot === false ? "По текущим сведениям перезагрузка для обновления не требуется."
                : "Узел не сообщил, требуется ли перезагрузка.";
        const order = model.bootOrder === "default" ? "Обычная последовательность" : model.bootOrder === "rollback" ? "Выбран предыдущий образ" : "Неизвестно";
        const channel = model.trackedChannel === "home-beta" ? "Домашняя бета (home-beta)"
            : model.trackedChannel === "latest" ? "Основной канал (latest)" : "Узел не указал канал";
        const nextBootText = model.nextBoot === "none" ? "Нет выбранного изменения"
            : model.nextBoot === "download_only" ? "Только скачан, не активирован"
            : model.nextBoot === "queued_update" ? "Выбрано обновление"
            : model.nextBoot === "queued_rollback" ? "Выбран откат" : "Не уточнено узлом";
        const candidateText = model.evidence === "advisory_local_cache"
            ? "Кандидат в локальном кеше bootc. Эти сведения могут устареть."
            : model.evidence === "not_observed" ? "Кандидат в локальном кеше не наблюдается."
            : "Наличие кандидата в локальном кеше не уточнено узлом.";
        return [
            el("div", { className: "toolbar" }, el("span", { className: "badge", "data-update-state": model.state }, stateLabels[model.state])),
            el("p", { className: model.reason === "schema_compatibility_unverified" ? "error" : "muted" }, reason),
            el("div", { className: "grid cols-2" },
                deployment("Загруженный образ", model.booted),
                deployment("Подготовленный образ", model.staged),
                deployment("Предыдущий образ", model.rollback),
                deployment("Кандидат (локальные сведения)", model.candidate)),
            el("div", { className: "grid cols-2" },
                info("Режим обслуживания", el("span", { className: "badge" }, model.maintenance ? "Включён" : "Выключен")),
                info("Очередность загрузки", el("span", {}, order)),
                info("Отслеживаемый канал", el("span", {}, channel)),
                info("Следующая загрузка", el("span", {}, nextBootText))),
            el("p", { className: "muted" }, candidateText
                + " Подпись кандидата не проверена независимо этим статусом; наличие или отсутствие подписанного обновления в реестре не подтверждено."),
            el("p", { className: model.reboot === true ? "error" : "muted" }, reboot),
        ];
    }

    view("host-update", "Обновление ОС", "Проверка и подготовка обновления хостовой системы IronCell без автоматической перезагрузки.", async container => {
        const summary = el("div", { id: "host-update-summary", className: "stack" });
        const status = el("p", { id: "host-update-status", className: "muted", role: "status",
            "aria-live": "polite", "data-state": "loading" }, "Читаем состояние обновления ОС…");
        const refresh = el("button", { id: "host-update-refresh", type: "button", className: "btn" }, "Обновить статус");
        const check = el("button", { id: "host-update-check", type: "button", className: "btn" }, "Проверить обновления");
        const stage = el("button", { id: "host-update-stage", type: "button", className: "btn primary" }, "Подготовить обновление");
        const rollback = el("button", { id: "host-update-rollback", type: "button", className: "btn danger" }, "Выбрать предыдущий образ");
        const panel = card("Хостовая система",
            "Управление только подписанным, отслеживаемым образом IronCell, через механизм обновления узла. Панель не устанавливает произвольные пакеты, образы или каналы.",
            summary,
            el("p", { className: "muted" }, "Подготовка обновления и выбор предыдущего образа требуют включённого режима обслуживания и безопасной остановки всех ячеек и нагрузок. Включение режима обслуживания само по себе нагрузки не останавливает. Демон проверяет эти условия ещё раз; панель не перезагружает узел."),
            el("p", { id: "host-update-backup-warning", className: "error" },
                "До подготовки обновления или выбора предыдущего образа сделайте проверенную резервную копию приложений, данных и важных конфигураций. При загрузке предыдущего развёртывания /etc вернётся к его предыдущему состоянию; /var и данные нагрузок не откатываются и не восстанавливаются из резервной копии."),
            el("p", { className: "muted" },
                "Если соединение прервётся или страницу закроют после отправки запроса, операция на узле может продолжиться. После повторного подключения сначала проверьте текущий статус; при неизвестном результате выполните локальную проверку, не повторяйте запрос вслепую."),
            el("div", { className: "toolbar" }, refresh, check, stage, rollback), status);
        container.append(panel);
        let model = null, busy = false, uncertain = false, denied = false;
        const live = () => panel.isConnected;
        function setState(value, message) {
            status.setAttribute("data-state", value);
            status.textContent = message;
        }
        function controls() {
            if (!live()) return;
            refresh.disabled = busy || denied;
            const enabled = !busy && !uncertain && !denied && model?.state === "ready";
            check.disabled = !enabled || !model?.check;
            stage.disabled = !enabled || !model?.maintenance || !model?.stage;
            rollback.disabled = !enabled || !model?.maintenance || !model?.revert;
        }
        function render(raw, message) {
            const next = project(raw);
            model = next;
            uncertain = false;
            summary.replaceChildren(...describe(next));
            setState(next.state, message ?? (next.state === "ready" ? "Статус получен." : stateLabels[next.state] + "."));
        }
        async function readStatus() {
            if (busy || denied) return;
            busy = true;
            controls();
            setState("loading", "Читаем состояние обновления ОС…");
            try {
                const raw = await api(BASE, { responseLimit: LIMIT });
                if (!live()) return;
                render(raw);
            } catch (error) {
                if (!live() || error?.name === "AbortError") return;
                if (error?.status === 403) denied = true;
                model = null;
                summary.replaceChildren(el("p", { className: "muted" }, "Текущее состояние образов не подтверждено."));
                setState(denied ? "denied" : uncertain ? "uncertain" : [404, 405, 503].includes(error?.status) ? "unavailable" : "error",
                    errorMessage(error) + (uncertain ? " Результат предыдущего действия неизвестен; проверьте узел локально." : ""));
            } finally {
                busy = false;
                controls();
            }
        }
        async function run(action) {
            const control = action === "check" ? check : action === "stage" ? stage : rollback;
            if (busy || control.disabled || !model) return;
            busy = true;
            controls();
            let attempted = false;
            try {
                if (action !== "check") {
                    setState("confirming", "Подтвердите изменение следующей загрузки.");
                    const caution = action === "stage"
                        ? "Подготовить обновление ОС из подписанного отслеживаемого источника? До продолжения сделайте проверенную резервную копию приложений, данных и важных конфигураций. Бинарный образ может измениться между проверкой и запуском; демон разрешает только свой фиксированный источник. Текущий загруженный образ останется активным до отдельной перезагрузки."
                        : "Выбрать предыдущий системный образ для следующей загрузки? До продолжения сделайте проверенную резервную копию приложений, данных и важных конфигураций. После загрузки предыдущего развёртывания /etc вернётся к его предыдущему состоянию; /var и данные нагрузок НЕ откатываются и НЕ восстанавливаются из резервной копии. Текущий загруженный образ не заменяется до отдельной перезагрузки.";
                    if (!(await IC.confirm(caution))) {
                        if (live()) setState(model.state, "Действие отменено.");
                        return;
                    }
                    if (!live()) return;
                }
                attempted = true;
                setState("operating", action === "check" ? "Узел проверяет наличие обновления…" :
                    "Запрос отправлен узлу. Дождитесь ответа. Если связь прервётся, после повторного подключения проверьте статус, не отправляйте запрос повторно.");
                const raw = await api(BASE + "/" + action, {
                    method: "POST", body: action === "check" ? {} : { confirm: true }, responseLimit: LIMIT,
                });
                if (!live()) return;
                render(raw, action === "check" ? "Узел вернул состояние после проверки." :
                    "Узел вернул состояние после запроса. Проверьте подготовленный образ и необходимость отдельной перезагрузки.");
            } catch (error) {
                if (!live() || error?.name === "AbortError") return;
                if (error?.status === 403) denied = true;
                // A failed/lost response may follow a real bootc transition.
                // Discard stale status and disable further operations until
                // the operator explicitly reads the daemon's current state.
                if (attempted) {
                    uncertain = true;
                    model = null;
                    summary.replaceChildren(el("p", { className: "error" }, "Состояние после запроса не подтверждено."));
                }
                setState(denied ? "denied" : attempted ? "uncertain" : "error",
                    errorMessage(error) + (attempted ? " Не повторяйте запрос. При повторном подключении сначала обновите статус вручную; при неизвестном результате проверьте узел локально." : ""));
            } finally {
                busy = false;
                controls();
            }
        }
        refresh.addEventListener("click", readStatus);
        check.addEventListener("click", () => run("check"));
        stage.addEventListener("click", () => run("stage"));
        rollback.addEventListener("click", () => run("rollback"));
        controls();
        await readStatus();
    });
})();
