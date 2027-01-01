// SPDX-License-Identifier: AGPL-3.0-only
// Curated local templates and separate public Docker Hub metadata discovery.
// No direct browser registry calls, external assets, automatic pull or deploy.
(() => {
    "use strict";
    const IC = window.IC;
    const { el, api, view } = IC;
    const slug = value => typeof value === "string" && /^[a-z0-9][a-z0-9-]{0,47}$/.test(value) && !/[\r\n]/.test(value);
    const whole = (value, min, max) => Number.isSafeInteger(value) && value >= min && value <= max;
    const record = value => value !== null && typeof value === "object" && !Array.isArray(value);
    const digest = value => typeof value === "string" && value.length === 64 && /^[0-9a-f]{64}$/.test(value);
    const registeredStates = new Set(["running", "stopped", "configured", "exited", "created", "degraded", "unknown"]);

    // Keep the fixed isolated placement expectation in sync with
    // ironcell_core::placement::sanitize_cell_slug. Long valid names are
    // shortened using the first six SHA-256 bytes of the original string.
    async function expectedCell(name) {
        const raw = "iso-" + name;
        const normalized = raw.replace(/-{2,}/g, "-").replace(/^-+|-+$/g, "");
        if (normalized.length <= 48) return normalized;
        if (!globalThis.crypto?.subtle) throw new Error("cannot check long isolated cell name");
        const hash = new Uint8Array(await globalThis.crypto.subtle.digest("SHA-256", new TextEncoder().encode(raw)));
        const suffix = Array.from(hash.slice(0, 6), byte => byte.toString(16).padStart(2, "0")).join("");
        return normalized.slice(0, 35) + "-" + suffix;
    }

    // Upstream documented image references/HTTP ports for stateless presets;
    // mutable tags and operator-node compatibility are not guaranteed. The
    // separate pinned stateful preset has dedicated KVM acceptance.
    // https://github.com/nginx/docker-nginx-unprivileged
    // https://github.com/CorentinTh/it-tools/blob/main/Dockerfile
    // https://github.com/jgraph/docker-drawio
    // https://github.com/traefik/whoami
    // https://github.com/openspeedtest/Docker-Image
    // https://github.com/gchq/CyberChef
    const catalog = [
        {
            id: "nginx", name: "NGINX", category: "Веб-сервер", mark: "N",
            image: "docker.io/nginx/nginx-unprivileged:stable-alpine", port: 8080, hostPort: 8080,
            cpu: 1, memory: 128, caps: [],
            description: "Непривилегированный NGINX с демонстрационной страницей. Проверка веб-доступа и основа для экспериментов.",
            note: "Загрузка собственного сайта и подключение конфигурации с хоста в этом шаблоне не предусмотрены.",
        },
        {
            id: "nginx-readonly", name: "NGINX Read-only", category: "Веб-сервер · корень только для чтения", mark: "RO",
            image: "docker.io/nginx/nginx-unprivileged@sha256:eacb615ec4fa54e6b5d0781606f43b015fcee40016a309be63f22b41464d0ec8",
            port: 8080, hostPort: 8080, cpu: 1, memory: 128, caps: [], runtimeProfile: "nginx_readonly_v1",
            description: "Закреплённый демонстрационный NGINX linux/amd64 с отдельным профилем корня только для чтения.",
            note: "В отдельном KVM-сценарии проверены HTTP, наблюдаемые ограничения монтирования и сохранение профиля после перезапуска microVM. Проверки подписи издателя, записи в корень и совместимости вашего узла не проводились.",
        },
        {
            id: "it-tools", name: "IT-Tools", category: "Инструменты", mark: "IT",
            image: "docker.io/corentinth/it-tools:latest", port: 80, hostPort: 8081,
            cpu: 1, memory: 128, caps: ["CHOWN", "SETUID", "SETGID", "NET_BIND_SERVICE"],
            description: "Набор браузерных конвертеров, кодировок, форматирования и утилит для разработчика.",
            note: "Образ использует обычный NGINX; предусмотрены ограниченные capabilities для рабочих процессов и прослушивания TCP 80; запуск на конкретном узле не подтверждён. Не вводите секреты в неподтверждённое приложение.",
        },
        {
            id: "drawio", name: "draw.io", category: "Диаграммы", mark: "↗",
            image: "docker.io/jgraph/drawio:latest", port: 8080, hostPort: 8082,
            cpu: 2, memory: 1024, caps: [],
            description: "Редактор схем, архитектуры, блок-схем и сетевых диаграмм в браузере.",
            note: "Сохраняйте документы отдельно на своём устройстве. Серверное хранилище, облачные интеграции и TLS приложения не настраиваются.",
        },
        {
            id: "whoami", name: "Traefik whoami", category: "Диагностика", mark: "?",
            image: "ghcr.io/traefik/whoami:v1.11", port: 80, hostPort: 8083,
            cpu: 1, memory: 64, caps: ["NET_BIND_SERVICE"],
            description: "Лёгкий HTTP-ответчик для проверки маршрутизации и доступности.",
            note: "Прослушивает TCP 80; запрашивается только NET_BIND_SERVICE. Запуск на конкретном узле не подтверждён. Отражает данные HTTP-запроса, включая заголовки: только для закрытой лабораторной сети, не отправляйте токены и пароли.",
        },
        {
            id: "whoami-readonly", name: "Traefik whoami Read-only", category: "Диагностика · корень только для чтения", mark: "RO",
            image: "ghcr.io/traefik/whoami@sha256:4f90b33ddca9c4d4f06527070d6e503b16d71016edea036842be2a84e60c91cb",
            port: 8080, hostPort: 8085, cpu: 1, memory: 128, caps: [], runtimeProfile: "whoami_readonly_v1",
            description: "Закреплённый linux/amd64 HTTP-ответчик для проверки маршрутизации с отдельным профилем корня только для чтения.",
            note: "В отдельном KVM-сценарии проверены HTTP, UID:GID 65534:65534, ограничения монтирования и сохранение профиля после перезапуска microVM. Подпись издателя и совместимость вашего узла не подтверждены. Отражает данные HTTP-запроса, включая заголовки: только для закрытой лабораторной сети, не отправляйте токены и пароли.",
        },
        {
            id: "openspeedtest", name: "OpenSpeedTest", category: "Сеть", mark: "↔",
            image: "docker.io/openspeedtest/latest:latest", port: 3000, hostPort: 3000,
            cpu: 1, memory: 256, caps: [],
            description: "Тест скорости между браузером и локальным узлом. Измеряет путь до приложения, не скорость провайдера.",
            note: "Публикуется только HTTP-порт. Внешняя выдача сертификатов и дополнительные порты не настраиваются. Тест потребляет сетевые ресурсы.",
        },
        {
            id: "cyberchef", name: "CyberChef", category: "Инструменты", mark: "C",
            image: "ghcr.io/gchq/cyberchef:latest", port: 8080, hostPort: 8084,
            cpu: 1, memory: 128, caps: [],
            description: "Инструменты обработки текста, кодировок, хешей и преобразований в браузере.",
            note: "Не используйте неподтверждённый образ для чувствительных данных или как гарантию криптографической защиты.",
        },
        {
            id: "cyberchef-readonly", name: "CyberChef Read-only", category: "Инструменты · корень только для чтения", mark: "RO",
            image: "ghcr.io/gchq/cyberchef@sha256:5b13e8c8bd766da40d9905987a6dc84059975535aa1f313bc82fe668ce3b9947",
            port: 8080, hostPort: 8086, cpu: 1, memory: 128, caps: [], runtimeProfile: "cyberchef_readonly_v1",
            description: "Закреплённый CyberChef 11.7.0 linux/amd64 для преобразований в браузере с отдельным профилем корня только для чтения.",
            note: "Не используйте для чувствительных данных. KVM подтвердил HTTP, ресурсы, UID:GID и ограничения монтирования после перезапуска microVM. Подпись издателя и совместимость вашего узла не подтверждены.",
        },
        {
            id: "uptime-kuma", name: "Uptime Kuma", category: "Мониторинг · постоянные данные", mark: "UK",
            image: "docker.io/louislam/uptime-kuma:2.5.13-slim-rootless@sha256:095cd15bbd8cb5dee65bdfa52456eabbe0e6b8985341250d6632769b08ba30b2",
            port: 3001, hostPort: 3001, cpu: 1, memory: 1024, caps: [], stateful: true,
            description: "Мониторинг HTTP/TCP-сервисов домашней лаборатории с локальной базой SQLite. Закреплённый linux/amd64 образ 2.5.13-slim-rootless.",
            note: "Проверен отдельный сценарий KVM этого образа, включая настройку и сохранение данных. Это не гарантия безопасности или готовности конкретного узла. Только разрешённые лабораторные цели: не направляйте монитор на службы управления IronCell.",
            user: "1000:1000", sensitive: true, volumes: ["data:/app/data"],
        },
        {
            id: "memos-private", name: "Memos (приватный)", category: "Заметки · расширенный режим · администратор", mark: "ME",
            image: "docker.io/neosmemo/memos@sha256:5466b9cc0b652b7f93bba3a3e5f4d77fd8552420c6e98ea07508a04d4bcef86a",
            port: 5230, cpu: 1, memory: 512, caps: [], advancedPrivate: true,
            description: "Закреплённый Memos 26.11.3 linux/amd64, личные заметки и вложения на локальном томе. Только для администратора IronCell с отдельным заранее разрешённым доступом администратора к узлу.",
        },
        {
            id: "vikunja-private", name: "Vikunja (приватный)", category: "Задачи · постоянные данные · администратор", mark: "VI",
            image: "ghcr.io/go-vikunja/vikunja@sha256:9b267e4fa1c8545c95cdd1431168b6eaff8e5227298e4a6d3213b29808136f70",
            port: 3456, cpu: 1, memory: 512, caps: [], advancedPrivate: true,
            description: "Закреплённый Vikunja 2.9.1 linux/amd64, личные проекты, задачи и вложения. Только приватная установка через отдельный доверенный доступ администратора узла; требуется egress InternetOnly.",
        },
    ].map(template => Object.freeze({ ...template, caps: Object.freeze(template.caps),
        ...(template.stateful ? { volumes: Object.freeze(template.volumes) } : {}) }));

    const readonlySchemaNotice = version => "Первая сохранённая заявка необратимо переводит реестр на схему v" + version + " или новее; удаление экземпляра или microVM не отменяет переход. Подготовка обновления и откат ОС через API блокируются до подтверждения совместимости целевого образа. Уже подготовленная загрузка не отменяется автоматически: не перезагружайтесь в неподтверждённый или несовместимый образ.";
    // The catalog contains only reviewed closed descriptors. Never infer
    // policy from a generic image, user-supplied flag, or registry receipt.
    const readonlyProfiles = Object.freeze({
        nginx_readonly_v1: Object.freeze({
            request: Object.freeze({ runtime_profile: "nginx_readonly_v1" }),
            userLabel: "UID 101 закреплённого образа",
            policy: "Корневая файловая система контейнера только для чтения. Ограниченный временный /tmp (16 МиБ, rw,nosuid,nodev,noexec), UID 101 из закреплённого образа. Настраиваемые пользователь, команды, окружение, дополнительные capabilities, тома и подключения к хосту запрещены. Постоянные данные не поддерживаются; временные данные не сохраняются при перезапуске microVM. Это отдельный профиль для данного образа, не общая гарантия безопасности или режим для произвольных приложений.",
            schema: readonlySchemaNotice(3),
        }),
        whoami_readonly_v1: Object.freeze({
            request: Object.freeze({ runtime_profile: "whoami_readonly_v1", identity_policy: "non_root_numeric",
                user: "65534:65534", command: Object.freeze(["--port=8080"]) }),
            userLabel: "Фиксированный UID:GID 65534:65534",
            policy: "Корневая файловая система контейнера только для чтения. Фиксированный UID:GID 65534:65534, аргумент --port=8080, ноль дополнительных capabilities. Пользовательские writable tmpfs, постоянные тома, подключения к хосту, изменения пользователя, argv и окружения запрещены. Сгенерированные файлы и системные псевдомонтирования (/dev, /proc) могут оставаться доступными для записи: это не доступ ко всей файловой системе только для чтения, не EROFS и не rootless/remap. Не гарантия безопасности произвольных приложений.",
            schema: readonlySchemaNotice(6),
        }),
        cyberchef_readonly_v1: Object.freeze({
            request: Object.freeze({ runtime_profile: "cyberchef_readonly_v1", identity_policy: "non_root_numeric", user: "101:101" }),
            userLabel: "Фиксированный UID:GID 101:101",
            policy: "Корень контейнера только для чтения. UID:GID 101:101, штатные entrypoint и команда, ноль дополнительных capabilities. Только временный /tmp (16 МиБ, rw,nosuid,nodev,noexec). Постоянные тома, host mounts, изменения пользователя, argv и окружения запрещены. Сгенерированные файлы и псевдомонтирования (/dev, /proc) могут быть writable: это не EROFS, не rootless/remap и не гарантия безопасности. Требуется guestd с cyberchef_readonly_profile:1; менее ограниченного fallback нет.",
            schema: readonlySchemaNotice(8),
        }),
    });
    function closedReadonlyProfile(id) {
        return typeof id === "string" && Object.hasOwn(readonlyProfiles,id) ? readonlyProfiles[id] : null;
    }
    const statefulRetention = "Том data:/app/data находится на диске изолированной microVM. Остановка и удаление контейнера сохраняют том и закрепление владельца в сохранившейся microVM; удаление microVM уничтожает её данные. Магазин создаёт только новый экземпляр и новую microVM, не восстанавливает удержанные данные. Восстановление того же владельца/тома в сохранившейся microVM — отдельная ручная операция; сделайте независимую резервную копию. Первая сохранённая заявка переводит реестр на схему v2 или новее: установка/откат ОС через API блокируются до подтверждения совместимости целевого образа; уже выбранная загрузка не отменяется автоматически. Не перезагружайтесь в неподтверждённый образ.";
    const privateSetup = "Первичная настройка Uptime Kuma открыта до создания первого администратора приложения. Сначала обеспечьте доступ только из доверенной закрытой сети или через отдельно настроенный HTTPS-прокси; затем немедленно создайте собственную учётную запись в приложении. Магазин не создаёт пароли, не настраивает TLS или ограничения доступа.";
    const kumaEndpoint = "/v1/catalog/uptime-kuma";


    const actionLabels = Object.freeze({
        create: "Создание", match: "Совпадение", conflict: "Конфликт", unknown: "Неизвестно",
    });

    function badge(text) { return el("span", { className: "badge" }, text); }
    function field(label, control, hint) {
        return el("label", {}, el("span", {}, label), control,
            hint ? el("small", { className: "muted" }, hint) : null);
    }
    function num(id, value, min, max) {
        const input = el("input", { id, name: id, type: "number", min: String(min), max: String(max), step: "1", required: true });
        input.value = String(value);
        return input;
    }
    function errorMessage(error) {
        // Never show raw server/process errors; may include runtime details.
        if (error?.status === 403) return "Недостаточно прав: требуется оператор или администратор.";
        if (error?.status === 401) return "Необходима повторная авторизация.";
        if ([400, 409, 413, 422].includes(error?.status)) return "Узел отклонил параметры или обнаружил конфликт. Проверьте конфигурацию и состояние узла.";
        if ([404, 405].includes(error?.status)) return "Эта операция не поддерживается данной версией IronCell.";
        if (error?.status === 429) return "Слишком много запросов. Повторите позже.";
        return "Операция недоступна или её результат не подтверждён. Проверьте состояние узла и список контейнеров перед повторением.";
    }

    function requestedPorts(body) {
        if (!body.ports.length) return "Нет (не опубликован)";
        const p = body.ports[0];
        return p.host_port + ":" + p.container_port + "/" + p.protocol;
    }

    function reviewSummary(body) {
        const profile = closedReadonlyProfile(body.runtime_profile);
        return el("dl", { className: "store-template-meta" },
            el("div", {}, el("dt", {}, "Имя"), el("dd", {}, body.name)),
            el("div", {}, el("dt", {}, "Образ"), el("dd", {}, el("code", {}, body.image))),
            el("div", {}, el("dt", {}, "Размещение"), el("dd", {}, "Изолированная microVM")),
            el("div", {}, el("dt", {}, "Запрос ресурсов"), el("dd", {}, body.vcpus + " vCPU · " + body.memory_mib + " МиБ")),
            el("div", {}, el("dt", {}, "Публикация порта"), el("dd", {}, requestedPorts(body))),
            el("div", {}, el("dt", {}, "Доп. capabilities"), el("dd", {}, body.cap_add.join(", ") || "Нет")),
            el("div", {}, el("dt", {}, "Данные"), el("dd", {}, body.volumes?.length ?
                "Фиксированный локальный том гостя: " + body.volumes.join(", ") : "Без постоянных томов и подключений к хосту")),
            el("div", {}, el("dt", {}, "Пользователь"), el("dd", {}, profile?.userLabel || body.user || "USER образа (может быть UID 0 внутри контейнера)")),
            profile ? el("div", {}, el("dt", {}, "Профиль"), el("dd", {}, profile.request.runtime_profile + " · " + profile.policy)) : null,
            body.volumes?.length ? el("div", {}, el("dt", {}, "Чувствительная нагрузка"), el("dd", {}, "Да; отдельная microVM")) : null);
    }

    function readPlan(result, body, expected) {
        if (!record(result) || result.mode !== "live_registered_preview" || result.live_guest_checked !== false ||
            typeof result.maintenance_enabled !== "boolean" || typeof result.persistence_healthy !== "boolean" ||
            !Array.isArray(result.entries) || result.entries.length !== 1) return null;
        const entry = result.entries[0];
        if (!record(entry) || entry.entry !== 1 || entry.name !== body.name ||
            !Object.hasOwn(actionLabels, entry.action) ||
            typeof entry.reason !== "string" || !entry.reason || entry.reason.length > 512 ||
            /[\u0000-\u001f\u007f]/.test(entry.reason) ||
            !(entry.registered_cell === null || slug(entry.registered_cell)) ||
            !(entry.registered_state === null || registeredStates.has(entry.registered_state)) ||
            !(entry.pending_cell === null || slug(entry.pending_cell)) ||
            !(entry.proposed_cell === null || slug(entry.proposed_cell)) ||
            !(entry.creates_cell === null || typeof entry.creates_cell === "boolean")) return null;
        return {
            entry, maintenance: result.maintenance_enabled, persistence: result.persistence_healthy,
            digest: digest(result.plan_digest) ? result.plan_digest : null,
            allowed: digest(result.plan_digest) && entry.action === "create" &&
                entry.registered_cell === null && entry.registered_state === null && entry.pending_cell === null &&
                entry.proposed_cell === expected && entry.creates_cell === true &&
                !result.maintenance_enabled && result.persistence_healthy,
        };
    }

    function planReason(entry) {
        // Treat the daemon reason as an opaque classification hint, never as
        // display text. A future/unknown reason deliberately gets a fixed
        // fallback; neither arbitrary strings nor interpolated values leak.
        if (entry.action === "create") return "Новый экземпляр укладывается в расчётные логические лимиты.";
        if (entry.action === "match") return "Сохранённый запрос уже существует; магазин не изменяет существующие экземпляры.";
        const reason = entry.reason;
        if (entry.action === "unknown") {
            if (reason.startsWith("legacy workload lacks recorded request digest")) return "Для старого экземпляра нет сохранённой спецификации.";
            if (reason.startsWith("recorded request matches but its cell is missing")) return "Сохранённая ячейка экземпляра отсутствует.";
            return "Зарегистрированное состояние не позволяет подтвердить возможность создания.";
        }
        if (reason.startsWith("unfinished deployment") || reason.startsWith("cell has unfinished deployment") ||
            (reason.startsWith("host port ") && reason.endsWith(" held by unfinished deployment"))) {
            return "Незавершённое развёртывание удерживает имя, ячейку или порт; сначала требуется восстановление состояния.";
        }
        if (reason.startsWith("host port ") && reason.endsWith(" already reserved")) return "Запрошенный порт уже зарезервирован.";
        if (reason.startsWith("node capacity exceeded")) return "Превышен настроенный лимит ресурсов узла.";
        if (reason.startsWith("cell lacks unreserved workload") || reason.startsWith("cell reached its configured workload count")) {
            return "В выбранной ячейке недостаточно свободных логических ресурсов или мест для приложений.";
        }
        if (reason.startsWith("recorded request differs")) return "Имя занято экземпляром с другой сохранённой спецификацией.";
        if (reason === "catalog requires a fresh isolated cell; retained data recovery is manual")
            return "Для установки нужна новая изолированная microVM. Восстановление удержанных данных того же владельца выполняется вручную.";
        if (reason.startsWith("selected cell has incompatible type") || reason.startsWith("invalid selected cell")) {
            return "Выбранная ячейка несовместима или не готова.";
        }
        if (reason.startsWith("no guest IP available")) return "В настроенной сети нет свободного гостевого IP-адреса.";
        if (reason.startsWith("cell reservation counters") || reason.startsWith("cell includes legacy workloads") ||
            reason.startsWith("invalid recorded workload reservation") || reason.startsWith("workload reservation counter")) {
            return "Данные резервирования ячейки требуют проверки администратором.";
        }
        if (reason.includes("reserved port") || reason.includes("reserved guest port") ||
            reason.startsWith("guest agent port is reserved") || reason.startsWith("too many port publication intents")) {
            return "Запрошенный порт недопустим или зарезервирован системой.";
        }
        return "Параметры или текущее состояние узла препятствуют созданию экземпляра.";
    }

    function checkedReceipt(result, body, expected) {
        // The guarded endpoint returns exactly one typed outcome, not
        // ContainerInfo or an asynchronous job. Never reflect free-form
        // server payloads. A match is not a catalog create.
        if (!record(result) || result.mode !== "checked_registered_apply" ||
            typeof result.complete !== "boolean" || result.live_guest_checked !== false ||
            !Array.isArray(result.entries) || result.entries.length !== 1) return null;
        const entry = result.entries[0];
        if (!record(entry) || entry.entry !== 1 || entry.name !== body.name ||
            !(entry.registered_cell === null || slug(entry.registered_cell)) ||
            !(entry.registered_state === null || registeredStates.has(entry.registered_state)) ||
            !(entry.pending_cell === null || slug(entry.pending_cell)) ||
            !(entry.failure_status === null || whole(entry.failure_status, 400, 599))) return null;
        if (result.complete === true) {
            if (entry.action !== "created" || entry.reason !== "registered_deployment_created" ||
                entry.registered_cell !== expected || entry.registered_state !== "running" ||
                entry.pending_cell !== null || entry.failure_status !== null) return null;
            return { complete: true, cell: entry.registered_cell, pending: null };
        }
        // One entry cannot legitimately be skipped; a matched existing
        // workload is disallowed by the reviewed create-only plan.
        if ((entry.action === "failed" && entry.reason === "deployment_failed_or_uncertain" &&
            entry.failure_status !== null) ||
            (entry.action === "drift" && ["registered_plan_changed", "deployment_differed_from_plan"].includes(entry.reason) &&
            entry.failure_status === null)) {
            return { complete: false, cell: entry.registered_cell, pending: entry.pending_cell };
        }
        return null;
    }

    function templateForm(template, setCatalogBusy, isLive) {
        const profile = closedReadonlyProfile(template.runtimeProfile);
        if (template.runtimeProfile && !profile) throw new Error("Неизвестный фиксированный профиль шаблона.");
        const name = el("input", {
            id: "store-instance-name", name: "name", type: "text", required: true,
            maxlength: "48", autocomplete: "off", spellcheck: "false",
            pattern: "[a-z0-9](?:[a-z0-9]|-){0,47}",
        });
        name.value = template.id;
        const cpu = num("store-vcpus", template.cpu, 1, 64);
        const memory = num("store-memory", template.memory, 16, 1048576);
        const publish = el("input", { id: "store-publish", name: "publish", type: "checkbox" });
        publish.checked = false;
        const identityAck = !template.stateful && !template.runtimeProfile ? el("input", { id: "store-image-user-ack", type: "checkbox" }) : null;
        if (identityAck) identityAck.checked = false;
        const privateAck = template.stateful ? el("input", { id: "store-private-setup-ack",
            name: "private_setup_ack", type: "checkbox", disabled: true }) : null;
        if (privateAck) privateAck.checked = false;
        const fixed = Boolean(template.stateful || template.runtimeProfile);
        if (fixed) { cpu.disabled = true; memory.disabled = true; }
        const hostPort = num("store-host-port", template.hostPort, 1, 65535);
        hostPort.disabled = true;
        const review = el("button", { className: "btn primary", type: "submit", "data-action": "review-template" }, "Проверить и подготовить");
        const deploy = el("button", { className: "btn", type: "button", "data-action": "deploy-template", disabled: true }, "Развернуть приложение");
        const status = el("p", { id: "store-status", role: "status", "aria-live": "polite", className: "muted" },
            "Проверьте параметры. Развёртывание начнётся только после отдельного подтверждения.");
        const output = el("div", { id: "store-review", className: "store-review stack", "aria-live": "polite" });
        const form = el("form", { id: "store-deploy-form", className: "stack", autocomplete: "off", "data-state": "idle" },
            el("div", { className: "form-grid" },
                field("Имя экземпляра", name, "1–48 строчных латинских букв, цифр или дефисов."),
                field("vCPU", cpu, fixed ? "Фиксированный запрос проверенного шаблона." : "Запрос приложения, не полный размер microVM."),
                field("Память приложения (МиБ)", memory, fixed ? "Фиксированный запрос проверенного шаблона." : "Логический запрос; реальные требования образа могут быть выше."),
                field("Порт узла (TCP)", hostPort, "Порт контейнера: " + template.port)),
            field("Публиковать HTTP-порт на узле", publish, "По умолчанию выключено. При публикации ограничьте доступ доверенной сетью; HTTPS и авторизация приложения не настраиваются."),
            el("p", { className: "muted" }, template.note),
            identityAck ? field("Подтверждаю использование USER образа", identityAck,
                "Это исключение совместимости: USER может иметь UID 0 внутри контейнера. Только отдельная microVM; не remap. Не гарантируется фактическая идентичность процесса или совместимость образа.") : null,
            profile ? el("p", { className: "muted", id: "store-readonly-policy" }, profile.policy) : null,
            profile ? el("p", { className: "error", id: "store-readonly-schema" }, profile.schema) : null,
            template.stateful ? el("p", { className: "muted", id: "store-stateful-retention" }, statefulRetention) : null,
            template.stateful ? el("p", { className: "error", id: "store-private-setup-warning" }, privateSetup +
                " Без публикации порт приложения не открывается на узле; приватный доступ необходимо организовать отдельно.") : null,
            privateAck ? field("Подтверждаю закрытый доступ до создания первого администратора", privateAck,
                "Обязательно только при публикации порта; это ваше подтверждение, а не настройка сетевых ограничений.") : null,
            el("div", { className: "toolbar" }, review, deploy),
            status, output);

        let generation = 0;
        let busy = false;
        let candidate = null;
        let denied = false;
        const scopeCurrent = IC.captureScope();
        const live = () => form.isConnected && isLive() && scopeCurrent();

        function readInputs() {
            if (!slug(name.value)) throw new Error("Укажите допустимое имя экземпляра.");
            if (identityAck && !identityAck.checked) throw new Error("Подтвердите исключение совместимости USER образа перед проверкой.");
            const vcpus = cpu.valueAsNumber, memoryMib = memory.valueAsNumber;
            if (!whole(vcpus, 1, 64) || !whole(memoryMib, 16, 1048576)) throw new Error("Укажите допустимые целые значения vCPU и памяти.");
            if (fixed && (vcpus !== template.cpu || memoryMib !== template.memory)) throw new Error("Ресурсы этого шаблона фиксированы.");
            let ports = [];
            if (publish.checked) {
                if (privateAck && !privateAck.checked) throw new Error("Подтвердите закрытый доступ до первичной настройки Uptime Kuma.");
                const port = hostPort.valueAsNumber;
                if (!whole(port, 1, 65535) || port === 9443 || port === 9444) {
                    throw new Error("Укажите допустимый TCP-порт, отличный от стандартных портов IronCell.");
                }
                ports = [{ host_port: port, container_port: template.port, protocol: "tcp" }];
            }
            return {
                name: name.value, image: template.image, placement: "isolated",
                vcpus, memory_mib: memoryMib, ports, cap_add: [...template.caps],
                ...(profile ? { ...profile.request } : {}),
                ...(identityAck ? { identity_policy: "image_user_acknowledged" } : {}),
                ...(template.stateful ? { user: template.user, sensitive: template.sensitive, volumes: [...template.volumes] } : {}),
            };
        }

        function catalogInputs(body) {
            // The dedicated server route constructs the fixed tested Kuma
            // payload itself; the only operator inputs transmitted are name
            // and optional host port. No generic fallback.
            return { name: body.name, host_port: body.ports.length ? body.ports[0].host_port : null };
        }

        function state(value, message) {
            form.dataset.state = value;
            status.textContent = message;
        }
        function validate() {
            try {
                readInputs();
                review.disabled = busy || denied;
                return true;
            } catch (error) {
                review.disabled = true;
                if (!busy && !denied) state("idle", error.message);
                return false;
            }
        }
        function setBusy(value) {
            busy = value;
            [name, publish, identityAck].filter(Boolean).forEach(input => { input.disabled = value; });
            cpu.disabled = value || fixed;
            memory.disabled = value || fixed;
            hostPort.disabled = value || !publish.checked;
            if (privateAck) privateAck.disabled = value || !publish.checked;
            setCatalogBusy(value);
            if (value) {
                form.setAttribute("aria-busy", "true");
                review.disabled = true;
                deploy.disabled = true;
            } else {
                form.removeAttribute("aria-busy");
                validate();
                deploy.disabled = candidate === null || denied;
            }
        }
        function changed() {
            generation++;
            candidate = null;
            deploy.disabled = true;
            output.replaceChildren();
            hostPort.disabled = busy || !publish.checked;
            if (privateAck) {
                privateAck.disabled = busy || !publish.checked;
                if (!publish.checked) privateAck.checked = false;
            }
            if (denied) {
                state("denied", "Недостаточно прав: требуется оператор или администратор.");
            } else {
                state("idle", "Параметры изменены. Повторите проверку перед развёртыванием.");
            }
            validate();
        }
        for (const control of [name, cpu, memory, publish, hostPort, privateAck, identityAck].filter(Boolean)) {
            control.addEventListener("input", changed);
            control.addEventListener("change", changed);
        }

        form.addEventListener("submit", async event => {
            event.preventDefault();
            if (busy || denied || review.disabled) return;
            let body;
            try { body = readInputs(); }
            catch (_) { changed(); return; }
            const captured = ++generation;
            candidate = null;
            output.replaceChildren(reviewSummary(body), ...(profile ? [el("p", { className: "error" }, profile.schema)] : []));
            setBusy(true);
            state("checking", "Проверяем зарегистрированное состояние и логические лимиты узла…");
            try {
                const expected = await expectedCell(body.name);
                if (!live() || captured !== generation) return;
                const result = await api(template.stateful ? kumaEndpoint + "/plan" : "/v1/containers/plan", {
                    method: "POST", body: template.stateful ? catalogInputs(body) : { containers: [body] }, responseLimit: 256 * 1024,
                });
                if (!live() || captured !== generation) return;
                const plan = readPlan(result, body, expected);
                if (!plan) throw new Error("invalid plan response");
                const { entry } = plan;
                const notices = [];
                if (plan.maintenance) notices.push("Включён режим обслуживания.");
                if (!plan.persistence) notices.push("Хранилище состояния недоступно.");
                if (plan.digest === null) notices.push("Демон не предоставил защищённый идентификатор плана.");
                if (entry.action === "create" && (entry.proposed_cell !== expected || entry.creates_cell !== true)) notices.push("Магазин создаёт только новую ожидаемую изолированную microVM и не переиспользует существующие ячейки.");
                output.append(
                    el("p", {}, badge(actionLabels[entry.action])),
                    el("p", { className: "muted" }, planReason(entry)),
                    el("p", {}, "Предполагаемая ячейка: " + (entry.proposed_cell || "неизвестно") +
                        (entry.creates_cell === true ? " (новая)" : entry.creates_cell === false ? " (существующая)" : "")),
                    ...(notices.length ? [el("p", { className: "error", role: "alert" }, notices.join(" "))] : []),
                    el("p", { className: "muted" }, "Это предварительная проверка по зарегистрированным данным. Доступность образа, гостя, реального порта и физические ресурсы не проверялись. Резервирования нет."));
                if (plan.allowed) {
                    candidate = { body, generation: captured, digest: plan.digest, cell: expected };
                    state("ready", "План допускает создание новой ячейки. Перепроверьте параметры и отдельно подтвердите применение плана.");
                } else {
                    state("blocked", "План не допускает новое развёртывание. Существующие экземпляры не изменяются магазином.");
                }
            } catch (error) {
                if (!live() || captured !== generation || error?.name === "AbortError") return;
                output.replaceChildren(reviewSummary(body), ...(profile ? [el("p", { className: "error" }, profile.schema)] : []));
                denied = error?.status === 403;
                state(denied ? "denied" : "failed", errorMessage(error));
            } finally {
                if (live()) setBusy(false);
            }
        });

        deploy.addEventListener("click", async () => {
            if (busy || denied || deploy.disabled || !candidate) return;
            const selected = candidate;
            const body = selected.body;
            // Direct DOM edits or a changed reviewed form must never apply a
            // different request from the one explicitly previewed.
            try {
                if (selected.generation !== generation || JSON.stringify(readInputs()) !== JSON.stringify(body)) {
                    changed(); return;
                }
            } catch (_) { changed(); return; }
            let attempted = false;
            setBusy(true);
            state("confirming", "Ожидаем явного подтверждения.");
            try {
                const accepted = await IC.confirm(
                    "Развернуть " + template.name + " как " + body.name + "?\n" +
                    body.image + "\nИзолированная microVM, " + body.vcpus + " vCPU, " + body.memory_mib + " МиБ.\n" +
                    "Публикация: " + requestedPorts(body) + ".\n" +
                    (template.stateful ? "Фиксированный образ linux/amd64 с digest; пользователь 1000:1000, чувствительная нагрузка. " + statefulRetention + " " + privateSetup : profile ? profile.policy + " " + profile.schema + " " + template.note :
                        "Образ не проверен IronCell, тег может измениться. Пользователь определяется OCI-образом и может иметь UID 0 внутри контейнера; это не подтверждение непривилегированного пользователя. Постоянные тома не поддерживаются.") +
                    " Сервер применит только точный проверенный план; существующие экземпляры не перезапускаются и не изменяются.");
                if (!live()) return;
                if (!accepted) {
                    state("ready", "Развёртывание отменено. Ничего не отправлено.");
                    return;
                }
                if (!candidate || selected.generation !== generation ||
                    JSON.stringify(readInputs()) !== JSON.stringify(body)) { changed(); return; }
                candidate = null; // A confirmed attempt consumes its reviewed plan.
                attempted = true;
                state("deploying", "Применяем точный проверенный план. Загрузка образа и запуск могут занять время…");
                const result = await api(template.stateful ? kumaEndpoint + "/apply" : "/v1/containers/apply", {
                    method: "POST", body: template.stateful ? { ...catalogInputs(body), plan_digest: selected.digest } :
                        { plan_digest: selected.digest, containers: [body] }, responseLimit: 256 * 1024,
                });
                if (!live() || selected.generation !== generation) return;
                const receipt = checkedReceipt(result, body, selected.cell);
                if (!receipt) throw new Error("invalid checked deployment receipt");
                if (!receipt.complete) {
                    state("partial", "Создание не подтверждено полностью. Возможны сохранённые изменения или незавершённая операция. Проверьте инвентарь; автоматического повтора или отката нет.");
                    output.replaceChildren(reviewSummary(body),
                        ...(receipt.cell ? [el("p", {}, "Ячейка в реестре: " + receipt.cell)] : []),
                        ...(receipt.pending ? [el("p", { className: "error" }, "Незавершённая операция в ячейке: " + receipt.pending)] : []));
                    return;
                }
                state("complete", "Узел подтвердил создание нового запущенного контейнера. Доступность приложения по сети не проверена.");
                output.replaceChildren(reviewSummary(body),
                    el("p", {}, "Ячейка: " + receipt.cell),
                    el("p", { className: "muted" }, body.ports.length ?
                        "Порт запрошен. Проверьте активное правило в разделе портов; не открывайте приложение в Интернет без настройки безопасности." :
                        "Публикация порта не запрашивалась."),
                    ...(template.stateful ? [el("p", { className: "error" }, privateSetup)] : []));
            } catch (error) {
                if (!live() || selected.generation !== generation || error?.name === "AbortError") return;
                candidate = null;
                denied = error?.status === 403;
                if (!attempted) {
                    state("failed", "Применение не отправлено. Повторите проверку.");
                } else if (error?.status === 409) {
                    state("stale", "План устарел или неприменим. Ни одна запись не выполнялась. Проверьте новый план.");
                } else if ([400, 401, 403, 404, 405, 413, 422, 429].includes(error?.status)) {
                    state(denied ? "denied" : "failed", errorMessage(error) + " Применение отклонено; для новой попытки получите новый план. Обхода нет.");
                } else {
                    state("uncertain", "Результат применения не подтверждён. Изменения могли произойти. Проверьте инвентарь и получите новый план; не повторяйте автоматически.");
                }
            } finally {
                if (live()) setBusy(false);
            }
        });
        validate();
        return form;
    }

    // Advanced private catalog is deliberately separate from ordinary and
    // Uptime Kuma forms: no editable port, image, identity, caps or volumes.
    // These descriptions are fixed presentation; the server constructs the
    // only accepted request from a name and explicit access acknowledgment.
    const isVikunja = template => template.id === "vikunja-private";
    const privateVolumes = template => isVikunja(template) ? ["db:/db","files:/app/vikunja/files"] : ["data:/var/opt/memos"];
    const vikunjaSetup = "Саморегистрация изначально ВКЛЮЧЕНА. Создайте первую учётную запись в приложении через отдельный доверенный путь; это не гарантия роли глобального администратора. Закройте регистрацию вручную контролируемым пересозданием того же владельца с сохранением обоих томов и проверьте отказ анонимной регистрации. См. docs/VIKUNJA-PRIVATE-CANDIDATE.md. IronCell не создаёт аккаунты и не закрывает регистрацию автоматически.";
    const vikunjaRetention = "Два локальных тома db:/db и files:/app/vikunja/files закреплены за владельцем в изолированной microVM. Удаление microVM уничтожает данные. Магазин создаёт только новый экземпляр; храните независимые резервные копии.";
    function exactPrivatePlan(result) {
        const keys=["mode","live_guest_checked","maintenance_enabled","persistence_healthy","note","entries"];
        if (record(result) && Object.hasOwn(result,"plan_digest")) keys.push("plan_digest");
        return exactKeys(result,keys) && typeof result.note==="string" && result.note.length<=512 &&
            Array.isArray(result.entries) && result.entries.length===1 &&
            exactKeys(result.entries[0],["entry","name","action","reason","registered_cell","registered_state","pending_cell","proposed_cell","creates_cell"]);
    }
    const exactPrivateReceipt = result => exactKeys(result,["mode","complete","live_guest_checked","entries"]) &&
        Array.isArray(result.entries) && result.entries.length===1 &&
        exactKeys(result.entries[0],["entry","name","action","reason","registered_cell","registered_state","pending_cell","failure_status"]);
    const memosAccess = "Для первичной настройки требуется уже разрешённый доверенный доступ администратора к самому узлу. Роль администратора IronCell сама по себе не даёт такого доступа. IronCell не создаёт SSH-подключение, туннель, публичный порт или учётную запись приложения.";
    const memosSetup = "Первого администратора создаёт человек в самом приложении через отдельный доверенный путь; самостоятельно отключите дальнейшую саморегистрацию и проверьте отказ второй анонимной регистрации. IronCell не получает пароли, не подтверждает завершение настройки и не отзывает отдельный SSH-доступ. В инструкции docs/PRIVATE-SETUP-TRUSTED-ADMIN.md описана условная ручная процедура для администратора узла; она не гарантирует доступность SSH.";
    const memosRetention = "Один локальный том data:/var/opt/memos закреплён за владельцем в изолированной microVM. Удаление microVM уничтожает данные. Магазин создаёт только новый экземпляр; восстановление удержанного владельца выполняется отдельно, вручную. Храните независимую резервную копию.";
    const memosSchema = readonlySchemaNotice(9);
    const memosArgs = "--data=/var/opt/memos --driver=sqlite --port=5230 --trusted-proxies=none --config-apply=off";

    function privateSummary(template, body) {
        const v=isVikunja(template);
        return el("dl", {className:"store-template-meta"},
            el("div", {}, el("dt", {}, "Имя"), el("dd", {}, body.name)),
            el("div", {}, el("dt", {}, "Образ"), el("dd", {}, el("code", {}, template.image))),
            el("div", {}, el("dt", {}, "Размещение"), el("dd", {}, "Новая изолированная microVM; чувствительная нагрузка")),
            el("div", {}, el("dt", {}, "Ресурсы"), el("dd", {}, "1 vCPU · 512 МиБ")),
            el("div", {}, el("dt", {}, "Пользователь"), el("dd", {}, "Запрошен UID:GID "+(v?"1000:1000":"10001:10001")+"; не утверждение о rootless или фактическом процессе")),
            el("div", {}, el("dt", {}, "Гостевой слушатель"), el("dd", {}, "TCP "+template.port+":"+template.port+" · guest_only; нет DNAT на узле")),
            el("div", {}, el("dt", {}, "Доп. capabilities"), el("dd", {}, "Нет")),
            el("div", {}, el("dt", {}, "Данные"), el("dd", {}, privateVolumes(template).join(", ")+"; без подключений к хосту")),
            el("div", {}, el("dt", {}, "Фиксированные аргументы"), el("dd", {}, el("code", {}, v?"Штатные аргументы образа; SQLite, регистрация включена, локальные файлы":memosArgs))),
            el("div", {}, el("dt", {}, "Доступ"), el("dd", {}, "Отдельный доверенный доступ администратора узла подтверждён вами, не проверен IronCell")));
    }

    function privateForm(template, setCatalogBusy, isLive) {
        const v=isVikunja(template), prefix=v?"vikunja":"memos";
        const path=v?"/v1/catalog/vikunja":"/v1/catalog/memos";
        const setup=v?vikunjaSetup:memosSetup, retention=v?vikunjaRetention:memosRetention;
        const registration = v ? el("input",{id:"vikunja-registration-ack",type:"checkbox",required:true}) : null;
        if (registration) registration.checked=false;
        const name = el("input", {id:prefix+"-instance-name",type:"text",required:true,maxlength:"48",
            autocomplete:"off",spellcheck:"false",pattern:"[a-z0-9](?:[a-z0-9]|-){0,47}"});
        name.value = prefix;
        const ack = el("input", {id:prefix+"-trusted-host-ack",type:"checkbox",required:true});
        ack.checked = false;
        const review = el("button", {id:prefix+"-review-button",className:"btn primary",type:"submit",disabled:true}, "Проверить приватный план");
        const apply = el("button", {id:prefix+"-apply-button",className:"btn",type:"button",disabled:true}, "Развернуть приватный экземпляр");
        const status = el("p", {id:prefix+"-status",role:"status","aria-live":"polite",className:"muted"});
        const output = el("div", {id:prefix+"-review",className:"store-review stack","aria-live":"polite"});
        const form = el("form", {id:prefix+"-deploy-form",className:"stack",autocomplete:"off","data-state":"idle"},
            el("p", {id:prefix+"-access-warning",className:"error"}, memosAccess),
            el("p", {id:prefix+"-private-scope",className:"muted"}, "Приватный гостевой TCP "+template.port+":"+template.port+", без публичного порта, без возможности переключить публикацию. "+(v?"Требуется настроенный на узле режим InternetOnly; магазин не меняет его. ":"")+"Подпись издателя и совместимость вашего узла не подтверждены."),
            el("p", {id:prefix+"-setup-warning",className:"muted"}, setup),
            el("p", {id:prefix+"-retention",className:"muted"}, retention),
            el("p", {id:prefix+"-schema-warning",className:"error"}, memosSchema),
            field("Имя экземпляра", name, "1–48 строчных латинских букв, цифр или дефисов."),
            field("У меня уже есть разрешённый доверенный доступ администратора к узлу", ack,
                "Обязательное явное подтверждение для приватной установки. Оно не предоставляет доступ и не подтверждает безопасность сети."),
            registration ? field("Подтверждаю приватную первичную регистрацию и её последующее ручное закрытие",registration,
                "Первичная регистрация включена; публичный доступ запрещён. Самостоятельно проверьте отказ анонимной регистрации после контролируемого пересоздания.") : null,
            el("div", {className:"toolbar"}, review, apply), status, output);

        const scopeCurrent = IC.captureScope();
        const live = () => form.isConnected && isLive() && scopeCurrent();
        const admin = () => IC.currentRole() === "admin";
        let generation = 0, busy = false, denied = false, candidate = null;
        function state(value, message) { form.dataset.state = value; status.textContent = message; }
        function readInputs() {
            if (!admin() || denied || !slug(name.value) || !ack.checked || (registration && !registration.checked)) return null;
            return {name:name.value,trusted_host_access_acknowledged:true,...(v?{private_registration_setup_acknowledged:true}:{})};
        }
        function sync() {
            const authorized = admin() && !denied;
            name.disabled = busy || !authorized;
            ack.disabled = busy || !authorized;
            if (registration) registration.disabled=busy || !authorized;
            review.disabled = busy || !readInputs();
            apply.disabled = busy || !candidate || !readInputs();
            if (!authorized && !busy) state("denied", "Требуются права администратора IronCell и отдельный доверенный доступ администратора к узлу.");
        }
        function changed() {
            generation++;
            candidate = null;
            output.replaceChildren();
            state("idle", "Для приватной установки подтвердите доверенный доступ к узлу и получите новый план.");
            sync();
        }
        function setBusy(value) {
            busy = value; setCatalogBusy(value); sync();
            if (value) form.setAttribute("aria-busy","true"); else form.removeAttribute("aria-busy");
        }
        for(const control of [name,ack,...(registration?[registration]:[])]) {
            control.addEventListener("input",changed);
            control.addEventListener("change",changed);
        }
        function equal(body) { return JSON.stringify(readInputs()) === JSON.stringify(body); }
        function reviewError(error) {
            if (error?.status === 403) { denied = true; return "Требуются права администратора IronCell."; }
            if (error?.status === 401) return "Необходима повторная авторизация.";
            if ([404,405,501].includes(error?.status)) return "Эта версия IronCell не поддерживает приватный шаблон "+template.name+".";
            if (v && error?.status === 409) return "Приватная установка отклонена. Требуется уже настроенный InternetOnly и новая доступная изолированная ячейка; магазин не меняет политику узла.";
            if (error?.status === 429) return "Слишком много запросов. Повторите позже вручную.";
            return "Проверка приватного плана отклонена или недоступна. Проверьте состояние узла.";
        }

        form.addEventListener("submit", async event => {
            event.preventDefault();
            if (busy || !live() || review.disabled) return;
            const body=readInputs();
            if (!body) return;
            const captured=++generation;
            candidate=null;
            setBusy(true);
            state("checking","Проверяем зарегистрированное состояние; ничего не резервируем и не запускаем.");
            output.replaceChildren(privateSummary(template,body));
            try {
                const expected=await expectedCell(body.name);
                if (!live() || captured!==generation || !equal(body)) return;
                const result=await api(path+"/plan",{method:"POST",body,responseLimit:256*1024});
                if (!live() || captured!==generation || !equal(body)) return;
                const plan=(!v || exactPrivatePlan(result)) ? readPlan(result,body,expected) : null;
                if (!plan) { state("failed","Формат ответа приватного плана не подтверждён."); return; }
                output.append(el("p",{},badge(actionLabels[plan.entry.action])),
                    el("p",{className:"muted"},planReason(plan.entry)),
                    el("p",{},"Предполагаемая ячейка: "+(plan.entry.proposed_cell||"неизвестно")),
                    el("p",{className:"muted"},"Проверка зарегистрированных данных, не подключения к приложению. Резервирования нет."));
                if (plan.allowed) {
                    candidate={body,digest:plan.digest,cell:expected,generation:captured};
                    state("ready","План допускает новую приватную ячейку. Отдельно подтвердите применение.");
                } else state("blocked","План не допускает новую приватную ячейку. Существующие экземпляры и удержанные данные не изменяются.");
            } catch(error) {
                if (!live() || captured!==generation || error?.name==="AbortError") return;
                const message=reviewError(error);
                state(denied?"denied":"failed",message);
            } finally { if (live()) setBusy(false); }
        });
        apply.addEventListener("click", async () => {
            if (!live() || busy || apply.disabled || !candidate) return;
            const selected=candidate, body=selected.body;
            if (selected.generation!==generation || !equal(body)) { changed(); return; }
            let attempted=false;
            setBusy(true);
            state("confirming","Ожидаем явного подтверждения.");
            try {
                const accepted=await IC.confirm(v ? "Развернуть новый приватный Vikunja как "+body.name+"?\n"+template.image+"\n1 vCPU, 512 МиБ; UID:GID 1000:1000; гостевой TCP 3456, без DNAT. Два тома db:/db и files:/app/vikunja/files; удаление microVM уничтожает данные. Требуется InternetOnly и отдельный доверенный доступ администратора узла. Регистрация изначально включена; закройте её вручную контролируемым пересозданием того же владельца, без публичного доступа. "+memosSchema : "Развернуть новый приватный Memos как "+body.name+"?\n"+template.image+
                    "\n1 vCPU, 512 МиБ; UID:GID 10001:10001; гостевой TCP 5230, без DNAT.\n"+memosAccess+"\n"+memosRetention+
                    "\n"+memosSchema+"\nПервого администратора и отключение саморегистрации настраиваете отдельно, в приложении. Применяется только точный проверенный план.");
                if (!live()) return;
                if (!accepted) { state("ready","Развёртывание отменено. Ничего не отправлено."); return; }
                if (!candidate || selected.generation!==generation || !equal(body)) { changed(); return; }
                candidate=null; attempted=true;
                state("deploying","Применяем точный приватный план. Публичный порт не создаётся.");
                const result=await api(path+"/apply",{method:"POST",body:{...body,plan_digest:selected.digest},responseLimit:256*1024});
                if (!live() || selected.generation!==generation) return;
                const receipt=(!v || exactPrivateReceipt(result)) ? checkedReceipt(result,body,selected.cell) : null;
                if (!receipt) throw new Error("invalid checked deployment receipt");
                if (!receipt.complete) {
                    state("partial","Создание не подтверждено полностью. Проверьте инвентарь и незавершённые операции; автоматического повтора или отката нет.");
                    output.replaceChildren(privateSummary(template,body),
                        ...(receipt.pending?[el("p",{className:"error"},"Незавершённая операция в ячейке: "+receipt.pending)]:[]));
                    return;
                }
                state("complete",v?"Узел подтвердил создание приватного контейнера. Доступность, регистрация и её закрытие не проверены.":"Узел подтвердил создание нового запущенного приватного контейнера. Доступность приложения и настройка администратора не проверены.");
                output.replaceChildren(privateSummary(template,body),el("p",{},"Ячейка: "+receipt.cell),
                    el("p",{className:"error"},memosAccess),el("p",{className:"muted"},setup));
            } catch(error) {
                if (!live() || selected.generation!==generation || error?.name==="AbortError") return;
                candidate=null;
                if (!attempted) state("failed","Применение не отправлено. Получите новый план.");
                else if (error?.status===409) state("stale","План устарел или неприменим. Ни одна запись не выполнялась. Получите новый план.");
                else if ([400,401,403,404,405,413,422,429].includes(error?.status)) {
                    const message=reviewError(error);
                    state(denied?"denied":"failed",message+" Применение отклонено; обхода нет.");
                } else state("uncertain","Результат не подтверждён; изменения могли произойти. Проверьте инвентарь, не повторяйте автоматически.");
            } finally { if (live()) setBusy(false); }
        });
        changed();
        return form;
    }

    // Only the node's fixed Docker Hub metadata routes are used here.
    // The browser never follows provider links or contacts registries itself.
    const poolPath = "/v1/catalog/public";
    const canonicalQuery = value => typeof value === "string" && !/[^A-Za-z0-9._/ -]/.test(value) ?
        value.replace(/^ +| +$/g, "").replace(/ +/g, " ").toLowerCase() : "";
    const publicQuery = value => typeof value === "string" && /^[a-z0-9][a-z0-9._/ -]{0,62}[a-z0-9]$/.test(value);
    const repoSegment = value => typeof value === "string" && !/[\r\n]/.test(value) && /^[a-z0-9]+(?:[._-][a-z0-9]+)*$/.test(value);
    function publicRepository(value) {
        if (typeof value !== "string" || value.length > 193) return false;
        const parts = value.split("/");
        return parts.length === 2 && parts[0].length <= 64 && parts[1].length <= 128 && parts.every(repoSegment);
    }
    const publicTag = value => typeof value === "string" && !/[\r\n]/.test(value) && /^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$/.test(value);
    const exactKeys = (value, names) => record(value) && Object.keys(value).length === names.length && names.every(key => Object.hasOwn(value, key));
    const timestamp = value => typeof value === "string" && value.length <= 40 && !/[\r\n]/.test(value) &&
        /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|\+00:00)$/.test(value) && Number.isFinite(Date.parse(value));
    function checkedSearch(payload, query, page) {
        if (!exactKeys(payload, ["registry", "source", "query", "page", "has_more", "results", "observed_at"]) ||
            payload.registry !== "docker.io" || payload.source !== "docker_hub_search" || payload.query !== query ||
            payload.page !== page || typeof payload.has_more !== "boolean" || !timestamp(payload.observed_at) ||
            !Array.isArray(payload.results) || payload.results.length > 20) return null;
        const seen = new Set();
        for (const result of payload.results) {
            if (!exactKeys(result, ["repository", "description", "official", "stars", "pulls"]) ||
                !publicRepository(result.repository) || seen.has(result.repository) ||
                typeof result.description !== "string" || [...result.description].length > 256 ||
                typeof result.official !== "boolean" || !whole(result.stars, 0, Number.MAX_SAFE_INTEGER) ||
                !whole(result.pulls, 0, Number.MAX_SAFE_INTEGER)) return null;
            seen.add(result.repository);
        }
        // Never render upstream descriptions: even bounded text can include
        // links, instructions, or markup unrelated to the operator's query.
        return payload.results.map(item => ({ repository: item.repository, official: item.official,
            stars: item.stars, pulls: item.pulls }));
    }
    function checkedResolution(payload, repository, tag) {
        const keys = ["registry", "source", "repository", "tag", "platform", "manifest_digest",
            "image_reference", "verification", "observed_at"];
        // Metadata-only older resolvers remain copyable, not installable.
        // A new resolver supplies an opaque actor-bound permit. Keep it
        // only in the current selection, never in the displayed reference.
        if (record(payload) && Object.hasOwn(payload, "resolution_ticket")) {
            keys.push("resolution_ticket");
            if (typeof payload.resolution_ticket !== "string" ||
                !/^v1\.[1-9][0-9]{0,18}\.[0-9a-f]{64}$/.test(payload.resolution_ticket) ||
                /[\r\n]/.test(payload.resolution_ticket)) return null;
        }
        if (!exactKeys(payload, keys) ||
            payload.registry !== "docker.io" || payload.source !== "docker_hub_tag_metadata" ||
            payload.repository !== repository || payload.tag !== tag || payload.platform !== "linux/amd64" ||
            payload.verification !== "registry_reported_unverified" || !timestamp(payload.observed_at) ||
            typeof payload.manifest_digest !== "string" || payload.manifest_digest.length !== 71 || !/^sha256:[0-9a-f]{64}$/.test(payload.manifest_digest)) return null;
        const expected = "docker.io/" + repository + "@" + payload.manifest_digest;
        return payload.image_reference === expected ? { image: expected, manifestDigest: payload.manifest_digest,
            ticket: payload.resolution_ticket ?? null } : null;
    }
    function discoveryError(error, resolving) {
        if (error?.status === 401) return ["denied", "Требуется заново авторизоваться."];
        if (error?.status === 403) return ["denied", "Недостаточно прав для поиска публичных образов."];
        if (error?.status === 404) return ["unsupported", resolving ?
            "Тег не найден или эта версия IronCell не поддерживает проверку тега." :
            "Эта версия IronCell не поддерживает публичный поиск."];
        if ([405, 501].includes(error?.status)) return ["unsupported", "Эта версия IronCell не поддерживает публичный поиск образов."];
        if (error?.status === 429) return ["rate-limited", "Слишком много запросов. Повторите позже вручную."];
        if ([400, 413, 422].includes(error?.status)) return ["invalid", "Узел отклонил параметры. Проверьте поисковый запрос, репозиторий и тег."];
        if ([502, 503, 504].includes(error?.status)) return ["unavailable", resolving ?
            "Docker Hub недоступен либо не подтверждён единственный образ linux/amd64 для этого тега." :
            "Публичный поиск Docker Hub сейчас недоступен."];
        return ["unavailable", "Не удалось получить подтверждённый ответ сервера. Повторите запрос вручную."];
    }

    function publicDiscoveryPanel() {
        const scopeCurrent = IC.captureScope();
        const query = el("input", { id: "public-oci-query", type: "search", maxlength: "64",
            placeholder: "nginx", autocomplete: "off", spellcheck: "false" });
        const search = el("button", { id: "public-oci-search", className: "btn primary", type: "submit", disabled: true }, "Найти");
        const previous = el("button", { id: "public-oci-prev", className: "btn", type: "button", disabled: true }, "Предыдущая");
        const next = el("button", { id: "public-oci-next", className: "btn", type: "button", disabled: true }, "Следующая");
        const searchStatus = el("p", { id: "public-oci-search-status", role: "status", "aria-live": "polite",
            "data-state": "idle", className: "muted" }, "Введите запрос; поиск не запускается автоматически.");
        const results = el("div", { id: "public-oci-results", className: "stack" });
        const cancel = el("button", { id: "public-oci-cancel", className: "btn", type: "button", disabled: true }, "Отменить ожидание");
        const searchForm = el("form", { id: "public-oci-search-form", className: "stack", autocomplete: "off" },
            field("Поиск по публичному Docker Hub", query, "2–64 латинских символа, цифры, пробелы или ._-/; не вводите токены и пароли."),
            el("div", { className: "toolbar" }, search, previous, next, cancel),
            searchStatus, results);
        const repository = el("input", { id: "public-oci-repository", type: "text", readonly: true, autocomplete: "off" });
        const tag = el("input", { id: "public-oci-tag", type: "text", maxlength: "128", placeholder: "например, stable-alpine",
            autocomplete: "off", spellcheck: "false", disabled: true });
        const resolve = el("button", { id: "public-oci-resolve", className: "btn primary", type: "submit", disabled: true },
            "Проверить тег linux/amd64");
        const resolveStatus = el("p", { id: "public-oci-resolve-status", role: "status", "aria-live": "polite",
            "data-state": "idle", className: "muted" }, "Выберите репозиторий из результатов поиска.");
        const reference = el("input", { id: "public-oci-reference", type: "text", readonly: true, autocomplete: "off", disabled: true });
        const copy = el("button", { id: "public-oci-copy", type: "button", className: "btn", disabled: true }, "Копировать точную ссылку");
        const copyStatus = el("p", { id: "public-oci-copy-status", role: "status", "aria-live": "polite", className: "muted" });
        const resolveForm = el("form", { id: "public-oci-resolve-form", className: "stack", autocomplete: "off" },
            el("div", { className: "form-grid" }, field("Выбранный репозиторий", repository), field("Тег (обязателен)", tag)),
            el("div", { className: "toolbar" }, resolve), resolveStatus,
            field("Точная ссылка OCI по digest", reference, "Ссылка не является разрешением на запуск; сначала отдельно проверьте образ и требования к изоляции и полномочиям."),
            el("div", { className: "toolbar" }, copy), copyStatus);
        const inspect = el("button", {id: "public-oci-inspect", className: "btn primary", type: "button", disabled: true}, "Проверить OCI config перед установкой");
        const inspectStatus = el("p", {id: "public-oci-inspect-status", role: "status", "aria-live": "polite", className: "muted", "data-state": "idle"}, "Сначала явно разрешите тег.");
        const inspectPanel = el("div", {className: "stack"},
            el("h3", {}, "Отдельная проверка OCI config"),
            el("p", {className: "muted"}, "Узел проверяет digest точного manifest и OCI config, не скачивая слои. Установка разрешается только если OCI config не декларирует VOLUME. Это не проверка издателя, подписи или безопасности образа."),
            inspect, inspectStatus);
        const installName = el("input", { id: "public-install-name", type: "text", maxlength: "48",
            autocomplete: "off", spellcheck: "false", placeholder: "my-app", disabled: true });
        const userMode = el("select", { id: "public-install-user-mode", disabled: true },
            el("option", { value: "non_root_default" }, "1000:1000 (по умолчанию, без root)"),
            el("option", { value: "image_user_acknowledged" }, "USER из образа (может быть UID 0)"));
        userMode.value = "non_root_default";
        const imageUserAck = el("input", { id: "public-install-image-user-ack", type: "checkbox", disabled: true });
        const installPublish = el("input", { id: "public-install-publish", type: "checkbox", disabled: true });
        const installHostPort = el("input", { id: "public-install-host-port", type: "number", min: "1", max: "65535",
            step: "1", placeholder: "8080", disabled: true });
        const installContainerPort = el("input", { id: "public-install-container-port", type: "number", min: "1", max: "65535",
            step: "1", placeholder: "8080", disabled: true });
        const installPublishAck = el("input", { id: "public-install-publish-ack", type: "checkbox", disabled: true });
        const installReview = el("button", { id: "public-install-review", className: "btn primary", type: "submit", disabled: true },
            "Проверить план установки");
        const installApply = el("button", { id: "public-install-apply", className: "btn", type: "button", disabled: true },
            "Подтвердить установку");
        const installStatus = el("p", { id: "public-install-status", role: "status", "aria-live": "polite",
            "data-state": "idle", className: "muted" }, "Сначала явно разрешите тег и отдельно проверьте OCI config.");
        const installOutput = el("div", { id: "public-install-review-output", className: "store-review stack", "aria-live": "polite" });
        const installForm = el("form", { id: "public-install-form", className: "stack", autocomplete: "off" },
            el("h3", {}, "Отдельная установка непроверенного публичного образа"),
            el("p", { className: "error" }, "Только новая изолированная microVM: 1 vCPU, 512 МиБ, чувствительная нагрузка. Без дополнительных capabilities, управляемых именованных томов, секретов, env и произвольных команд. OCI VOLUME должен отсутствовать; это не гарантия сохранности данных. Запуск с 1000:1000 может не поддерживаться образом; автоматического повышения прав нет. Установка доступна оператору или администратору после проверки точного плана."),
            el("div", { className: "form-grid" },
                field("Имя нового экземпляра", installName, "1–48 строчных латинских букв, цифр или дефисов."),
                field("Пользователь OCI", userMode),
                field("Порт узла (TCP)", installHostPort),
                field("Порт контейнера (TCP)", installContainerPort)),
            field("Подтверждаю USER образа, который может оказаться root (UID 0 внутри контейнера)", imageUserAck,
                "Только если вы осознанно выбрали этот режим. Это не добавляет capabilities и не гарантирует безопасность."),
            field("Опубликовать один TCP-порт", installPublish, "По умолчанию выключено."),
            field("Подтверждаю безопасный доступ к публикуемому порту", installPublishAck,
                "IronCell не настраивает TLS или аутентификацию приложения. Убедитесь в ограничении доступа до открытия порта."),
            el("div", { className: "toolbar" }, installReview, installApply), installStatus, installOutput);
        const panel = el("section", { id: "public-oci-panel", className: "card stack" },
            el("h2", {}, "Публичные образы Docker Hub"),
            el("p", { className: "muted" }, "Отдельный поиск публичных репозиториев Docker Hub (docker.io), не всех OCI-реестров. По явному запросу узел обращается к Docker Hub за метаданными. Не вводите приватные данные."),
            el("p", { className: "error" }, "Непроверенные публичные образы. Метка Docker Official Image, число скачиваний и digest из метаданных не доказывают безопасность, подпись, уязвимости, совместимость или непривилегированный запуск. Поиск, выбор и разрешение тега ничего не загружают и не запускают. Установка — отдельная операция после проверенного плана и явного подтверждения."),
            searchForm, resolveForm, inspectPanel, installForm);
        let generation = 0, busy = null, selected = null, pageInfo = null, pinned = null, resultButtons = [];
        let installGeneration = 0, installCandidate = null;
        const live = () => scopeCurrent() && panel.isConnected;
        function setStatus(element, state, message) {
            element.setAttribute("data-state", state);
            element.textContent = message;
        }
        function resetInstaller() {
            installGeneration++;
            installCandidate = null;
            installName.value = "";
            userMode.value = "non_root_default";
            imageUserAck.checked = false;
            installPublish.checked = false;
            installHostPort.value = "";
            installContainerPort.value = "";
            installPublishAck.checked = false;
            installOutput.replaceChildren();
            setStatus(installStatus, "idle", "Сначала явно разрешите тег и отдельно проверьте OCI config.");
        }
        function clearReference() {
            pinned = null;
            reference.value = "";
            copyStatus.textContent = "";
            setStatus(inspectStatus, "idle", "Сначала явно разрешите тег.");
            resetInstaller();
        }
        function hasResolveTicket() {
            return pinned !== null && pinned.ticket !== null && pageInfo !== null &&
                pageInfo.query === canonicalQuery(query.value) && pinned.repo === selected && pinned.tag === tag.value;
        }
        function hasTicket() { return hasResolveTicket() && typeof pinned.installTicket === "string"; }
        function readInstall() {
            if (!hasTicket() || !slug(installName.value)) throw new Error("Укажите допустимое имя нового экземпляра.");
            const mode = userMode.value;
            if (!["non_root_default", "image_user_acknowledged"].includes(mode) ||
                (mode === "image_user_acknowledged" && !imageUserAck.checked))
                throw new Error("Подтвердите выбранный режим пользователя образа.");
            let port = null;
            if (installPublish.checked) {
                if (!installPublishAck.checked) throw new Error("Подтвердите безопасный доступ к порту.");
                const host = installHostPort.valueAsNumber, target = installContainerPort.valueAsNumber;
                if (!whole(host, 1, 65535) || !whole(target, 1, 65535) || host === 9443 || host === 9444)
                    throw new Error("Укажите допустимые TCP-порты; порты управления зарезервированы.");
                port = { host_port: host, container_port: target, protocol: "tcp" };
            }
            return { repository: pinned.repo, tag: pinned.tag, manifest_digest: pinned.manifestDigest,
                resolution_ticket: pinned.installTicket, name: installName.value, user_mode: mode,
                port, publish_acknowledged: port !== null };
        }
        function installValid() {
            try { readInstall(); return true; } catch (_) { return false; }
        }
        function installSummary(body, image) {
            return el("dl", { className: "store-template-meta" },
                el("div", {}, el("dt", {}, "Имя"), el("dd", {}, body.name)),
                el("div", {}, el("dt", {}, "Непроверенный публичный образ"), el("dd", {}, el("code", {}, image))),
                el("div", {}, el("dt", {}, "Размещение"), el("dd", {}, "Новая изолированная microVM, 1 vCPU / 512 МиБ")),
                el("div", {}, el("dt", {}, "Пользователь"), el("dd", {}, body.user_mode === "non_root_default" ?
                    "1000:1000 (без root)" : "USER образа, может быть UID 0")),
                el("div", {}, el("dt", {}, "Публикация порта"), el("dd", {}, body.port ?
                    body.port.host_port + ":" + body.port.container_port + "/tcp" : "Нет (не опубликован)")),
                el("div", {}, el("dt", {}, "Полномочия и данные"), el("dd", {}, "Без дополнительных capabilities, управляемых томов, env и секретов; отсутствие OCI VOLUME проверено; сохранность данных и резервное копирование не гарантируются")));
        }
        function discardInstallPermit() {
            // Copyable digest metadata remains, but another installation
            // attempt must explicitly resolve the tag again.
            if (pinned) pinned = { ...pinned, ticket: null, installTicket: null };
            setStatus(inspectStatus, "stale", "Для новой попытки снова явно проверьте тег и OCI config.");
            installCandidate = null;
            installGeneration++;
        }
        function resetSelection() {
            selected = null;
            repository.value = "";
            tag.value = "";
            clearReference();
            setStatus(resolveStatus, "idle", "Выберите репозиторий из результатов поиска.");
        }
        function syncControls() {
            const validQuery = publicQuery(canonicalQuery(query.value));
            search.disabled = Boolean(busy) || !validQuery;
            previous.disabled = Boolean(busy) || !pageInfo || pageInfo.page <= 1;
            next.disabled = Boolean(busy) || !pageInfo || pageInfo.page >= 5 || !pageInfo.hasMore;
            const installBusy = Boolean(busy?.startsWith("install"));
            cancel.disabled = !busy || installBusy;
            query.disabled = installBusy;
            for (const button of resultButtons) button.disabled = Boolean(busy);
            tag.disabled = !selected || installBusy;
            resolve.disabled = Boolean(busy) || !selected || !publicTag(tag.value);
            reference.disabled = pinned === null;
            copy.disabled = Boolean(busy) || pinned === null;
            inspect.disabled = Boolean(busy) || !hasResolveTicket() || Boolean(pinned?.installTicket);
            const installDisabled = Boolean(busy) || !hasTicket();
            for (const control of [installName, userMode, installPublish]) control.disabled = installDisabled;
            imageUserAck.disabled = installDisabled || userMode.value !== "image_user_acknowledged";
            installHostPort.disabled = installDisabled || !installPublish.checked;
            installContainerPort.disabled = installDisabled || !installPublish.checked;
            installPublishAck.disabled = installDisabled || !installPublish.checked;
            installReview.disabled = installDisabled || !installValid();
            installApply.disabled = installDisabled || installCandidate === null || !installValid();
            panel.setAttribute("aria-busy", String(Boolean(busy)));
        }
        function queryChanged() {
            generation++;
            pageInfo = null;
            resultButtons = [];
            results.replaceChildren();
            resetSelection();
            setStatus(searchStatus, "idle", "Введите допустимый запрос и нажмите «Найти».");
            syncControls();
        }
        query.addEventListener("input", queryChanged);
        tag.addEventListener("input", () => {
            generation++;
            clearReference();
            setStatus(resolveStatus, "idle", "Тег изменён. Нажмите «Проверить тег linux/amd64».");
            syncControls();
        });
        function choose(repo) {
            if (!live() || busy || !pageInfo || pageInfo.query !== canonicalQuery(query.value)) return;
            generation++;
            resetSelection();
            selected = repo;
            repository.value = repo;
            setStatus(resolveStatus, "idle", "Репозиторий выбран. Введите точный тег и отдельно запросите метаданные.");
            syncControls();
        }
        function renderResults(items) {
            resultButtons = [];
            if (!items.length) {
                results.replaceChildren(el("p", { className: "muted" }, "Поиск не вернул репозиториев на этой странице."));
                return;
            }
            const rows = items.map(item => {
                const select = el("button", { className: "btn", type: "button", "data-public-repository": item.repository }, "Выбрать");
                select.addEventListener("click", () => choose(item.repository));
                resultButtons.push(select);
                return el("tr", {},
                    el("td", {}, el("code", {}, "docker.io/" + item.repository),
                        el("p", { className: "muted" }, "Непроверенный публичный образ")),
                    el("td", {}, item.official ? "Метка Official Image от Docker Hub" : "Нет метки Official Image"),
                    el("td", {}, String(item.stars)),
                    el("td", {}, String(item.pulls)), el("td", {}, select));
            });
            results.replaceChildren(el("div", { className: "table-wrap" }, el("table", {},
                el("thead", {}, el("tr", {}, ...["Репозиторий", "Метка реестра", "Звёзды", "Скачивания", ""].map(title =>
                    el("th", { scope: "col" }, title)))),
                el("tbody", {}, ...rows))));
        }
        async function runSearch(page) {
            const term = canonicalQuery(query.value);
            if (!live() || busy || !publicQuery(term) || !whole(page, 1, 5)) return;
            const captured = ++generation;
            busy = "search";
            pageInfo = null;
            resetSelection();
            resultButtons = [];
            results.replaceChildren();
            setStatus(searchStatus, "loading", "Запрашиваем публичные метаданные Docker Hub…");
            syncControls();
            try {
                const payload = await api(poolPath + "/search?q=" + encodeURIComponent(term) + "&page=" + page,
                    { method: "GET", responseLimit: 65536 });
                if (!live() || captured !== generation || canonicalQuery(query.value) !== term) return;
                const items = checkedSearch(payload, term, page);
                if (items === null) {
                    setStatus(searchStatus, "invalid-response", "Не удалось подтвердить формат ответа публичного поиска.");
                    return;
                }
                pageInfo = { query: term, page, hasMore: payload.has_more };
                renderResults(items);
                setStatus(searchStatus, "ready", "Страница " + page + " из доступных не более 5. Результатов: " + items.length +
                    ". Метаданные получены " + payload.observed_at + ".");
            } catch (error) {
                if (live() && captured === generation && error?.name !== "AbortError")
                    setStatus(searchStatus, ...discoveryError(error, false));
            } finally {
                busy = null;
                if (live()) syncControls();
            }
        }
        async function runResolve() {
            const repo = selected, requestedTag = tag.value;
            if (!live() || busy || !pageInfo || pageInfo.query !== canonicalQuery(query.value) || !publicRepository(repo) || !publicTag(requestedTag)) return;
            const captured = ++generation;
            busy = "resolve";
            clearReference();
            setStatus(resolveStatus, "loading", "Запрашиваем digest тега для linux/amd64…");
            syncControls();
            try {
                const payload = await api(poolPath + "/resolve?repository=" + encodeURIComponent(repo) +
                    "&tag=" + encodeURIComponent(requestedTag), { method: "GET", responseLimit: 8192 });
                if (!live() || captured !== generation || !pageInfo || pageInfo.query !== canonicalQuery(query.value) || selected !== repo || tag.value !== requestedTag) return;
                const checked = checkedResolution(payload, repo, requestedTag);
                if (checked === null) {
                    setStatus(resolveStatus, "invalid-response", "Не удалось подтвердить формат ответа или точную ссылку образа.");
                    return;
                }
                pinned = { repo, tag: requestedTag, ...checked, installTicket: null };
                reference.value = checked.image;
                setStatus(resolveStatus, "ready", "Docker Hub сообщил digest для linux/amd64 (" + requestedTag + ") на " +
                    payload.observed_at + ". Это непроверенный публичный образ; подписи, OCI-байты и права запуска не проверялись.");
                setStatus(inspectStatus, checked.ticket ? "idle" : "unsupported", checked.ticket ?
                    "Отдельно проверьте OCI config. Разрешение на проверку ограничено по времени." :
                    "Эта версия узла предоставила только метаданные: доступно копирование ссылки, проверка и установка недоступны.");
                setStatus(installStatus, checked.ticket ? "idle" : "unsupported", "Установка недоступна до успешной проверки OCI config.");
            } catch (error) {
                if (live() && captured === generation && error?.name !== "AbortError")
                    setStatus(resolveStatus, ...discoveryError(error, true));
            } finally {
                busy = null;
                if (live()) syncControls();
            }
        }

        async function runInspect() {
            if (!live() || busy || !hasResolveTicket() || pinned.installTicket) return;
            const snapshot = pinned, captured = ++generation;
            installCandidate = null;
            installGeneration++;
            installOutput.replaceChildren();
            busy = "inspect";
            setStatus(inspectStatus, "loading", "Проверяем байты manifest и OCI config…");
            setStatus(installStatus, "idle", "Установка недоступна до успешной проверки OCI config.");
            syncControls();
            try {
                const payload = await api(poolPath + "/inspect", {method: "POST", responseLimit: 8192,
                    body: {repository: snapshot.repo, tag: snapshot.tag, manifest_digest: snapshot.manifestDigest,
                        resolution_ticket: snapshot.ticket}});
                if (!live() || captured !== generation || pinned !== snapshot || !hasResolveTicket()) return;
                const digest = value => typeof value === "string" && value.length === 71 && /^sha256:[0-9a-f]{64}$/.test(value);
                const ticket = value => typeof value === "string" && !/[\r\n]/.test(value) &&
                    /^v2\.[1-9][0-9]{0,18}\.[0-9a-f]{64}\.[0-9a-f]{64}$/.test(value) &&
                    value.split(".")[2] === payload.config_digest.slice(7) &&
                    BigInt(value.split(".")[1]) <= BigInt(snapshot.ticket.split(".")[1]);
                if (!exactKeys(payload, ["registry","repository","tag","platform","manifest_digest","config_digest","verification","volumes","install_ticket"]) ||
                    payload.registry !== "docker.io" || payload.repository !== snapshot.repo || payload.tag !== snapshot.tag ||
                    payload.platform !== "linux/amd64" || payload.manifest_digest !== snapshot.manifestDigest || !digest(payload.config_digest) ||
                    payload.verification !== "metadata_digest_verified" ||
                    !["none_declared","declared"].includes(payload.volumes) ||
                    (payload.volumes === "none_declared" ? !ticket(payload.install_ticket) : payload.install_ticket !== null)) {
                    setStatus(inspectStatus, "invalid-response", "Не удалось подтвердить формат ответа проверки. Установка недоступна."); return;
                }
                if (payload.volumes === "declared") {
                    pinned = {...snapshot, ticket: null, installTicket: null};
                    setStatus(inspectStatus, "blocked", "OCI config декларирует VOLUME. Установка из публичного каталога заблокирована; точную ссылку можно скопировать.");
                    setStatus(installStatus, "blocked", "Для образов с OCI VOLUME эта установка недоступна.");
                    return;
                }
                pinned = {...snapshot, installTicket: payload.install_ticket};
                setStatus(inspectStatus, "ready", "Узел проверил digest manifest и OCI config; VOLUME не декларируется. Издатель, слои, безопасность и совместимость не проверены.");
                setStatus(installStatus, "idle", "Укажите имя и параметры новой нагрузки. Разрешение на подготовку действует ограниченное время.");
            } catch (error) {
                if (!live() || captured !== generation || pinned !== snapshot || error?.name === "AbortError") return;
                if (error?.status === 409) {
                    pinned = {...snapshot, ticket: null, installTicket: null};
                    setStatus(inspectStatus, "stale", "Разрешение устарело или неприменимо. Явно проверьте тег повторно.");
                } else if ([404,405,501].includes(error?.status)) {
                    setStatus(inspectStatus, "unsupported", "Узел не поддерживает проверку OCI config. Доступно только копирование ссылки.");
                } else if ([401,403].includes(error?.status)) {
                    setStatus(inspectStatus, "denied", "Требуется авторизация с доступом к публичным метаданным.");
                } else if (error?.status === 429) {
                    setStatus(inspectStatus, "rate-limited", "Слишком много запросов. Повторите вручную позже.");
                } else {
                    setStatus(inspectStatus, "unavailable", "OCI config не подтверждён или недоступен. Установка заблокирована; автоматического повтора нет.");
                }
            } finally { busy = null; if (live()) syncControls(); }
        }
        function changedInstall() {
            installGeneration++;
            installCandidate = null;
            installOutput.replaceChildren();
            if (userMode.value !== "image_user_acknowledged") imageUserAck.checked = false;
            if (!installPublish.checked) installPublishAck.checked = false;
            if (hasTicket()) setStatus(installStatus, "idle", "Параметры изменены. Получите новый план перед установкой.");
            syncControls();
        }
        for (const control of [installName, userMode, imageUserAck, installPublish, installHostPort, installContainerPort, installPublishAck]) {
            control.addEventListener("input", changedInstall);
            control.addEventListener("change", changedInstall);
        }
        function sameInstall(captured, local, snapshot) {
            return live() && captured === generation && local === installGeneration && pinned === snapshot;
        }
        async function runInstallPlan() {
            if (!live() || busy || installReview.disabled || !hasTicket()) return;
            let body;
            try { body = readInstall(); } catch (_) { changedInstall(); return; }
            const captured = generation, local = ++installGeneration, snapshot = pinned;
            installCandidate = null;
            busy = "install-plan";
            installOutput.replaceChildren(installSummary(body, snapshot.image));
            setStatus(installStatus, "checking", "Проверяем новый изолированный экземпляр по зарегистрированному состоянию…");
            syncControls();
            try {
                const expected = await expectedCell(body.name);
                if (!sameInstall(captured, local, snapshot)) return;
                const result = await api(poolPath + "/plan", { method: "POST", body, responseLimit: 256 * 1024 });
                if (!sameInstall(captured, local, snapshot)) return;
                const plan = readPlan(result, body, expected);
                if (!plan) throw new Error("invalid public install plan");
                installOutput.append(el("p", {}, badge(actionLabels[plan.entry.action])),
                    el("p", { className: "muted" }, planReason(plan.entry)),
                    el("p", { className: "muted" }, "План не резервирует ресурсы и не подтверждает доступность образа, реальный запуск или состояние приложения."));
                if (!plan.allowed) {
                    const blockers = [];
                    if (plan.maintenance) blockers.push("Включён режим обслуживания.");
                    if (!plan.persistence) blockers.push("Хранилище состояния недоступно.");
                    if (plan.digest === null) blockers.push("Узел не предоставил защищённый идентификатор плана.");
                    setStatus(installStatus, "blocked", "План не допускает создание новой изолированной microVM. Существующие экземпляры и ячейки не переиспользуются. " + blockers.join(" "));
                    return;
                }
                installCandidate = { body, digest: plan.digest, cell: expected, captured, local, snapshot };
                setStatus(installStatus, "ready", "План допускает создание нового экземпляра. Проверьте параметры и отдельно подтвердите установку.");
            } catch (error) {
                if (!sameInstall(captured, local, snapshot) || error?.name === "AbortError") return;
                if (error?.status === 409) {
                    discardInstallPermit();
                    setStatus(installStatus, "stale", "Разрешение устарело или неприменимо. Явно проверьте тег повторно; автоматического повтора нет.");
                } else {
                    setStatus(installStatus, error?.status === 403 ? "denied" : "failed", errorMessage(error));
                }
            } finally {
                busy = null;
                if (live()) syncControls();
            }
        }
        async function runInstallApply() {
            const reviewed = installCandidate;
            if (!live() || busy || installApply.disabled || !reviewed) return;
            const { body, digest: reviewedDigest, cell, captured, local, snapshot } = reviewed;
            try {
                if (!sameInstall(captured, local, snapshot) || JSON.stringify(readInstall()) !== JSON.stringify(body)) {
                    changedInstall(); return;
                }
            } catch (_) { changedInstall(); return; }
            let attempted = false;
            busy = "install-confirm";
            setStatus(installStatus, "confirming", "Ожидаем явного подтверждения.");
            syncControls();
            try {
                const accepted = await IC.confirm("Установить непроверенный публичный образ как " + body.name + "?\n" +
                    snapshot.image + "\nНовая изолированная microVM, 1 vCPU / 512 МиБ. " +
                    (body.user_mode === "non_root_default" ? "Пользователь 1000:1000; запуск может быть несовместим." :
                    "Выбран USER образа: он может иметь UID 0 внутри контейнера.") +
                    "\nПубликация: " + (body.port ? body.port.host_port + ":" + body.port.container_port + "/tcp; доступ ограничиваете вы." : "нет.") +
                    "\nБез дополнительных capabilities, управляемых томов, env, секретов и произвольных команд; отсутствие OCI VOLUME проверено. Сохранность данных и резервное копирование не гарантируются. Подпись, безопасность и готовность приложения не проверены. Установка будет только по точному проверенному плану; автоматического повтора или повышения прав нет.");
                if (!sameInstall(captured, local, snapshot)) return;
                if (!accepted) {
                    setStatus(installStatus, "ready", "Установка отменена. Ничего не отправлено.");
                    return;
                }
                if (installCandidate !== reviewed || JSON.stringify(readInstall()) !== JSON.stringify(body)) {
                    changedInstall(); return;
                }
                installCandidate = null;
                attempted = true;
                busy = "install-apply";
                setStatus(installStatus, "deploying", "Применяем точный проверенный план. Запрос мог начать загрузку и запуск; уход из раздела не отменяет операцию.");
                syncControls();
                const result = await api(poolPath + "/apply", { method: "POST", body: { ...body, plan_digest: reviewedDigest }, responseLimit: 256 * 1024 });
                if (!sameInstall(captured, local, snapshot)) return;
                const receipt = checkedReceipt(result, body, cell);
                if (!receipt) throw new Error("invalid public install receipt");
                discardInstallPermit();
                if (receipt.complete) {
                    setStatus(installStatus, "complete", "Узел подтвердил новый запущенный контейнер. Доступность и безопасность приложения не проверены.");
                    installOutput.replaceChildren(installSummary(body, snapshot.image), el("p", {}, "Ячейка: " + receipt.cell));
                } else {
                    setStatus(installStatus, "partial", "Создание не подтверждено полностью. Проверьте инвентарь и незавершённые операции; автоматического повтора или отката нет.");
                    installOutput.replaceChildren(installSummary(body, snapshot.image),
                        receipt.cell ? el("p", {}, "Ячейка в реестре: " + receipt.cell) : null,
                        receipt.pending ? el("p", { className: "error" }, "Незавершённая операция: " + receipt.pending) : null);
                }
            } catch (error) {
                if (!sameInstall(captured, local, snapshot) || error?.name === "AbortError") return;
                installCandidate = null;
                if (attempted) discardInstallPermit();
                if (!attempted) setStatus(installStatus, "failed", "Установка не отправлена. Получите новый план.");
                else if (error?.status === 409) setStatus(installStatus, "stale",
                    "План или разрешение устарело. Ни одна запись не выполнялась. Явно проверьте тег повторно; автоматического повтора нет.");
                else if ([400, 401, 403, 404, 405, 413, 422, 429].includes(error?.status))
                    setStatus(installStatus, error?.status === 403 ? "denied" : "failed", errorMessage(error) + " Для новой попытки явно проверьте тег.");
                else setStatus(installStatus, "uncertain", "Результат установки не подтверждён. Изменения могли произойти. Проверьте инвентарь; не повторяйте автоматически.");
            } finally {
                busy = null;
                if (live()) syncControls();
            }
        }
        inspect.addEventListener("click", runInspect);
        installForm.addEventListener("submit", async event => { event.preventDefault(); await runInstallPlan(); });
        installApply.addEventListener("click", runInstallApply);
        searchForm.addEventListener("submit", async event => { event.preventDefault(); await runSearch(1); });
        resolveForm.addEventListener("submit", async event => { event.preventDefault(); await runResolve(); });
        previous.addEventListener("click", async () => {
            if (pageInfo && pageInfo.query === canonicalQuery(query.value) && pageInfo.page > 1) await runSearch(pageInfo.page - 1);
        });
        next.addEventListener("click", async () => {
            if (pageInfo && pageInfo.query === canonicalQuery(query.value) && pageInfo.page < 5 && pageInfo.hasMore) await runSearch(pageInfo.page + 1);
        });
        cancel.addEventListener("click", () => {
            if (!live() || !busy || busy.startsWith("install")) return;
            generation++;
            clearReference();
            setStatus(busy === "search" ? searchStatus : busy === "inspect" ? inspectStatus : resolveStatus, "cancelled",
                "Ожидание отменено; ответ будет отброшен. Запрос мог уже уйти. Дождитесь его завершения перед новым запросом.");
            // Do not start overlapping requests while the old one drains.
            syncControls();
        });
        copy.addEventListener("click", async () => {
            const snapshot = pinned;
            if (!live() || busy || !snapshot || !pageInfo || pageInfo.query !== canonicalQuery(query.value) || snapshot.repo !== selected || snapshot.tag !== tag.value) return;
            const captured = generation;
            try {
                if (typeof navigator.clipboard?.writeText !== "function") throw new Error("clipboard unavailable");
                await navigator.clipboard.writeText(snapshot.image);
                if (live() && generation === captured && pinned === snapshot) copyStatus.textContent = "Точная ссылка скопирована; ничего не запущено.";
            } catch (_) {
                if (!live() || generation !== captured || pinned !== snapshot) return;
                reference.focus();
                reference.select();
                copyStatus.textContent = "Буфер обмена недоступен. Скопируйте выделенную ссылку вручную.";
            }
        });
        syncControls();
        return panel;
    }


    // Fixed independent copy-only providers; never derive registry or route
    // from user input or a provider response.
    const copyOnlyProviders = [
        {id: "quay", registry: "quay.io", name: "Quay.io", source: "quay_registry_manifest",
            exampleRepo: "prometheus/prometheus", exampleTag: "v3.5.0"},
        {id: "ghcr", registry: "ghcr.io", name: "GHCR (ghcr.io)", source: "ghcr_registry_manifest",
            exampleRepo: "home-assistant/home-assistant", exampleTag: "stable"},
    ];

    function quaySearchPanel(parentLive, selectRepository) {
        const query = el("input", {id: "quay-search-query", type: "search", maxlength: "64", autocomplete: "off", placeholder: "prometheus"});
        const search = el("button", {id: "quay-search", type: "submit", className: "btn primary", disabled: true}, "Найти");
        const prev = el("button", {id: "quay-search-prev", type: "button", className: "btn", disabled: true}, "Предыдущая");
        const next = el("button", {id: "quay-search-next", type: "button", className: "btn", disabled: true}, "Следующая");
        const cancel = el("button", {id: "quay-search-cancel", type: "button", className: "btn", disabled: true}, "Отменить ожидание");
        const status = el("p", {id: "quay-search-status", role: "status", "aria-live": "polite", "data-state": "idle", className: "muted"}, "Введите поисковый запрос.");
        const results = el("div", {id: "quay-search-results", className: "stack"});
        const form = el("form", {id: "quay-search-form", className: "stack", autocomplete: "off"},
            el("h3", {}, "Поиск публичных репозиториев Quay"),
            el("p", {className: "muted"}, "Непроверенные кандидаты: результаты не доказывают, что репозиторий содержит запускаемый OCI-образ. Выбор только заполнит репозиторий ниже; тег проверяется отдельно."),
            field("Поисковый запрос", query), el("div", {className: "toolbar"}, search, prev, next, cancel), status, results);
        let busy = false, generation = 0, selectedPage = null, buttons = [];
        const live = () => parentLive() && form.isConnected;
        const term = () => query.value.length <= 64 ? canonicalQuery(query.value) : "";
        function state(value, message) { status.setAttribute("data-state", value); status.textContent = message; }
        function sync() {
            if (!live()) return;
            search.disabled = busy || !publicQuery(term());
            prev.disabled = busy || !selectedPage || selectedPage.page <= 1;
            next.disabled = busy || !selectedPage || selectedPage.page >= 5 || !selectedPage.hasMore;
            cancel.disabled = !busy;
            for (const button of buttons) button.disabled = busy;
        }
        function clear() { selectedPage = null; buttons = []; results.replaceChildren(); }
        query.addEventListener("input", () => {
            generation++; clear(); state("idle", "Поиск выполняется только по явному запросу."); sync();
        });
        cancel.addEventListener("click", () => {
            if (!live() || !busy) return;
            generation++; clear(); state("cancelled", "Ожидание отменено; ответ будет отброшен. Новый поиск доступен после завершения запроса."); sync();
        });
        async function run(page) {
            const requested = term();
            if (!live() || busy || !publicQuery(requested) || !whole(page, 1, 5)) return;
            const captured = ++generation;
            busy = true; clear(); state("loading", "Запрашиваем кандидатов Quay…"); sync();
            try {
                const payload = await api("/v1/catalog/quay/search?q=" + encodeURIComponent(requested) + "&page=" + page,
                    {method:"GET", responseLimit:32768});
                if (!live() || captured !== generation || requested !== term()) return;
                const keys = ["registry","source","query","page","has_more","results","verification","observed_at"];
                if (!exactKeys(payload, keys) || payload.registry !== "quay.io" || payload.source !== "quay_repository_search" ||
                    payload.query !== requested || payload.page !== page || typeof payload.has_more !== "boolean" ||
                    (page === 5 && payload.has_more) || payload.verification !== "public_repository_candidates_unverified" ||
                    !timestamp(payload.observed_at) || !Array.isArray(payload.results) || payload.results.length > 10) {
                    state("invalid-response", "Не удалось подтвердить формат ответа поиска Quay."); return;
                }
                const seen = new Set();
                for (const item of payload.results) {
                    if (!exactKeys(item, ["repository","kind","is_public","description"]) || !publicRepository(item.repository) ||
                        item.kind !== "repository" || item.is_public !== true || typeof item.description !== "string" ||
                        [...item.description].length > 256 || seen.has(item.repository)) {
                        state("invalid-response", "Не удалось подтвердить формат ответа поиска Quay."); return;
                    }
                    seen.add(item.repository);
                }
                selectedPage = {query: requested, page, hasMore: payload.has_more};
                const pageSnapshot = selectedPage;
                results.replaceChildren(...payload.results.map(item => {
                    const repo = item.repository;
                    const button = el("button", {type:"button", className:"btn", "data-quay-repository":repo}, "Выбрать");
                    buttons.push(button);
                    button.addEventListener("click", () => {
                        if (!live() || busy || selectedPage !== pageSnapshot || term() !== pageSnapshot.query) return;
                        selectRepository(repo);
                    });
                    return el("div", {className:"toolbar"}, el("code", {}, "quay.io/" + repo),
                        el("span", {className:"muted"}, "Непроверенный кандидат"), button);
                }));
                if (!buttons.length) results.append(el("p", {className:"muted"}, "Репозитории не найдены на этой странице."));
                state("ready", "Страница " + page + " из доступных не более 5. Кандидатов: " + buttons.length + ". Метаданные получены " + payload.observed_at + ".");
            } catch (error) {
                if (!live() || captured !== generation || requested !== term() || error?.name === "AbortError") return;
                if ([401,403].includes(error?.status)) state("denied", "Требуется авторизация с доступом к публичным метаданным.");
                else if ([404,405,501].includes(error?.status)) state("unsupported", "Эта версия IronCell не поддерживает поиск Quay.");
                else if (error?.status === 429) state("rate-limited", "Слишком много запросов. Повторите вручную позже.");
                else if ([400,413,422].includes(error?.status)) state("invalid", "Узел отклонил параметры поиска.");
                else state("unavailable", "Поиск Quay недоступен. Повторите запрос вручную.");
            } finally { busy = false; sync(); }
        }
        form.addEventListener("submit", async event => {event.preventDefault(); await run(1);});
        prev.addEventListener("click", async () => {if (selectedPage && selectedPage.query === term() && selectedPage.page > 1) await run(selectedPage.page - 1);});
        next.addEventListener("click", async () => {if (selectedPage && selectedPage.query === term() && selectedPage.page < 5 && selectedPage.hasMore) await run(selectedPage.page + 1);});
        sync(); return form;
    }


    // Provider-bound permits stay only in this form closure. The selected
    // index, child manifest and config hashes must all match the receipt.
    function providerInstaller(provider, live, selection, onBusy) {
        const id = suffix => provider.id + "-install-" + suffix;
        const inspect = el("button", {id:id("inspect"), type:"button", className:"btn primary", disabled:true}, "Проверить OCI config");
        const inspectStatus = el("p", {id:id("inspect-status"), role:"status", className:"muted", "data-state":"idle"}, "Сначала проверьте тег.");
        const name = el("input", {id:id("name"), type:"text", maxlength:"48", autocomplete:"off", spellcheck:"false", disabled:true, placeholder:"my-app"});
        const mode = el("select", {id:id("user-mode"), disabled:true},
            el("option", {value:"non_root_default"}, "1000:1000 (по умолчанию, без root)"),
            el("option", {value:"image_user_acknowledged"}, "USER образа (может быть UID 0)"));
        mode.value = "non_root_default";
        const userAck = el("input", {id:id("user-ack"), type:"checkbox", disabled:true});
        const publish = el("input", {id:id("publish"), type:"checkbox", disabled:true});
        const host = el("input", {id:id("host-port"), type:"number", min:"1", max:"65535", step:"1", disabled:true});
        const target = el("input", {id:id("container-port"), type:"number", min:"1", max:"65535", step:"1", disabled:true});
        const portAck = el("input", {id:id("publish-ack"), type:"checkbox", disabled:true});
        const review = el("button", {id:id("review"), type:"submit", className:"btn primary", disabled:true}, "Проверить план установки");
        const apply = el("button", {id:id("apply"), type:"button", className:"btn", disabled:true}, "Подтвердить установку");
        const status = el("p", {id:id("status"), role:"status", className:"muted", "data-state":"idle"}, "Установка недоступна до успешной проверки OCI config.");
        const output = el("div", {id:id("output"), className:"store-review stack", "aria-live":"polite"});
        const form = el("form", {id:id("form"), className:"stack", autocomplete:"off"},
            el("h3", {}, "Отдельная установка непроверенного публичного образа " + provider.name),
            el("p", {className:"muted"}, "Узел отдельно проверяет digest точного manifest и OCI config. Если OCI VOLUME объявлен или проверка не удалась, установка заблокирована. Это не проверка издателя, подписи, слоёв или безопасности."),
            inspect, inspectStatus,
            el("p", {className:"error"}, "Только новая изолированная microVM: 1 vCPU, 512 МиБ, чувствительная нагрузка. Без дополнительных capabilities, управляемых томов, env, секретов и произвольных команд. Не гарантируется сохранность данных. Запуск с 1000:1000 может не поддерживаться образом; автоматического повышения прав нет."),
            el("div", {className:"form-grid"}, field("Имя нового экземпляра",name),field("Пользователь OCI",mode),
                field("Порт узла TCP",host),field("Порт контейнера TCP",target)),
            field("Подтверждаю USER образа, который может оказаться UID 0",userAck),
            field("Опубликовать один TCP-порт (по умолчанию выключено)",publish),
            field("Подтверждаю безопасный доступ к порту",portAck,"IronCell не настраивает TLS или аутентификацию приложения."),
            el("div",{className:"toolbar"},review,apply), status, output);
        let busy = false, generation = 0, inspected = null, reviewed = null, consumed = null;
        const route = "/v1/catalog/" + provider.id;
        const digest = value => typeof value === "string" && value.length === 71 && /^sha256:[0-9a-f]{64}$/.test(value);
        function state(element,value,message) {element.setAttribute("data-state",value);element.textContent=message;}
        function validSelection() {const s=selection();return s && s.ticket && s !== consumed ? s : null;}
        function permit() {const s=validSelection();return s && inspected?.snapshot===s ? inspected : null;}
        function read() {
            const p=permit();
            if (!p || !slug(name.value)) throw Error("name or permit");
            if (!["non_root_default","image_user_acknowledged"].includes(mode.value) ||
                (mode.value==="image_user_acknowledged" && !userAck.checked)) throw Error("user");
            let port=null;
            if (publish.checked) {
                if (!portAck.checked || !whole(host.valueAsNumber,1,65535) || !whole(target.valueAsNumber,1,65535) ||
                    [9443,9444].includes(host.valueAsNumber)) throw Error("port");
                port={host_port:host.valueAsNumber,container_port:target.valueAsNumber,protocol:"tcp"};
            }
            return {repository:p.snapshot.repo,tag:p.snapshot.tag,manifest_digest:p.snapshot.manifestDigest,
                resolution_ticket:p.ticket,name:name.value,user_mode:mode.value,port,publish_acknowledged:port!==null};
        }
        function valid() {try {read();return true;} catch (_) {return false;}}
        function sync() {
            if (!live()) return;
            inspect.disabled=busy || !validSelection() || Boolean(permit());
            const disabled=busy || !permit();
            name.disabled=mode.disabled=publish.disabled=disabled;
            userAck.disabled=disabled || mode.value!=="image_user_acknowledged";
            host.disabled=target.disabled=portAck.disabled=disabled || !publish.checked;
            review.disabled=disabled || !valid();
            apply.disabled=disabled || !valid() || !reviewed;
        }
        function reset() {
            generation++; inspected=reviewed=consumed=null;
            name.value="";mode.value="non_root_default";userAck.checked=publish.checked=portAck.checked=false;
            host.value=target.value="";output.replaceChildren();
            const s=selection();
            state(inspectStatus,s && !s.ticket?"unsupported":"idle",s && !s.ticket ?
                "Узел предоставил только digest: доступно копирование ссылки, установка недоступна." :
                s ? "Отдельно проверьте OCI config." : "Сначала проверьте тег.");
            state(status,"idle","Установка недоступна до успешной проверки OCI config.");sync();
        }
        function changed() {
            generation++;reviewed=null;output.replaceChildren();
            if(mode.value!=="image_user_acknowledged")userAck.checked=false;
            if(!publish.checked)portAck.checked=false;
            if(permit())state(status,"idle","Параметры изменены. Получите новый план перед установкой.");
            sync();
        }
        for(const control of [name,mode,userAck,publish,host,target,portAck]){
            control.addEventListener("input",changed);control.addEventListener("change",changed);
        }
        function setBusy(value) {busy=value;sync();onBusy();}
        function current(snapshot,captured) {return live() && selection()===snapshot && generation===captured;}
        function discard(snapshot) {
            consumed=snapshot;inspected=reviewed=null;generation++;
            state(inspectStatus,"stale","Для новой попытки снова явно проверьте тег и OCI config.");
        }
        function textSummary(body,snapshot) {
            return el("div",{className:"stack"},el("code",{},snapshot.image),
                el("p",{},"Имя: "+body.name+" · новая изолированная microVM · 1 vCPU / 512 МиБ"),
                el("p",{},body.user_mode==="non_root_default"?"Пользователь 1000:1000":"USER образа может иметь UID 0"),
                el("p",{},body.port?"Порт TCP "+body.port.host_port+":"+body.port.container_port:"Порт не опубликован"),
                el("p",{className:"muted"},"OCI VOLUME не декларируется; без дополнительных capabilities, управляемых томов, env и секретов."));
        }
        inspect.addEventListener("click",async()=>{
            const snapshot=validSelection();
            if(!live()||busy||!snapshot||permit())return;
            const captured=++generation;reviewed=inspected=null;setBusy(true);
            state(inspectStatus,"loading","Проверяем digest OCI config…");
            try {
                const r=await api(route+"/inspect",{method:"POST",responseLimit:8192,body:{repository:snapshot.repo,
                    tag:snapshot.tag,manifest_digest:snapshot.manifestDigest,resolution_ticket:snapshot.ticket}});
                if(!current(snapshot,captured))return;
                const ticket = value => typeof value==="string" && !/[\r\n]/.test(value) &&
                    /^v2\.[1-9][0-9]{0,18}\.[0-9a-f]{64}\.[0-9a-f]{64}\.[0-9a-f]{64}$/.test(value) &&
                    value.split(".")[2]===snapshot.indexDigest.slice(7) && value.split(".")[3]===r.config_digest.slice(7) &&
                    BigInt(value.split(".")[1])<=BigInt(snapshot.ticket.split(".")[1]);
                if(!exactKeys(r,["registry","repository","tag","platform","index_digest","manifest_digest","config_digest","verification","volumes","install_ticket"]) ||
                    r.registry!==provider.registry || r.repository!==snapshot.repo || r.tag!==snapshot.tag || r.platform!=="linux/amd64" ||
                    r.index_digest!==snapshot.indexDigest || r.manifest_digest!==snapshot.manifestDigest || !digest(r.config_digest) ||
                    r.verification!=="metadata_digest_verified" || !["none_declared","declared"].includes(r.volumes) ||
                    (r.volumes==="none_declared" ? !ticket(r.install_ticket) : r.install_ticket!==null)){
                    state(inspectStatus,"invalid-response","Формат проверки не подтверждён; установка недоступна.");return;
                }
                if(r.volumes==="declared"){
                    discard(snapshot);state(inspectStatus,"blocked","OCI config декларирует VOLUME. Установка заблокирована; ссылка доступна для копирования.");return;
                }
                inspected={snapshot,ticket:r.install_ticket};
                state(inspectStatus,"ready","Digest manifest и OCI config проверен; VOLUME не декларируется. Издатель не проверен.");
                state(status,"idle","Укажите имя и параметры новой нагрузки.");
            } catch(error) {
                if(!current(snapshot,captured)||error?.name==="AbortError")return;
                if(error?.status===409){discard(snapshot);state(inspectStatus,"stale","Разрешение устарело. Явно проверьте тег повторно.");}
                else if([404,405,501].includes(error?.status))state(inspectStatus,"unsupported","Узел не поддерживает проверку OCI config.");
                else if([401,403].includes(error?.status))state(inspectStatus,"denied","Недостаточно прав для проверки.");
                else if(error?.status===429)state(inspectStatus,"rate-limited","Слишком много запросов. Повторите вручную позже.");
                else state(inspectStatus,"unavailable","OCI config не подтверждён. Установка недоступна.");
            } finally {setBusy(false);}
        });
        form.addEventListener("submit",async event=>{
            event.preventDefault();
            if(!live()||busy||review.disabled)return;
            let body;try{body=read();}catch(_){changed();return;}
            const snapshot=selection(),captured=++generation;reviewed=null;setBusy(true);
            output.replaceChildren(textSummary(body,snapshot));state(status,"checking","Проверяем новую изолированную нагрузку…");
            try{
                const expected=await expectedCell(body.name);
                if(!current(snapshot,captured))return;
                const result=await api(route+"/plan",{method:"POST",body,responseLimit:256*1024});
                if(!current(snapshot,captured))return;
                const plan=readPlan(result,body,expected);
                if(!plan)throw Error("invalid plan");
                output.append(el("p",{},badge(actionLabels[plan.entry.action])),el("p",{className:"muted"},planReason(plan.entry)),
                    el("p",{className:"muted"},"План не резервирует ресурсы и не подтверждает запуск образа."));
                if(!plan.allowed){state(status,"blocked","План не допускает новую изолированную microVM. Переиспользования нет.");return;}
                reviewed={body,digest:plan.digest,cell:expected,snapshot,captured};
                state(status,"ready","Проверьте параметры и отдельно подтвердите установку.");
            }catch(error){
                if(!current(snapshot,captured)||error?.name==="AbortError")return;
                if(error?.status===409){discard(snapshot);state(status,"stale","План или разрешение устарело. Повторите проверку тега вручную.");}
                else state(status,error?.status===403?"denied":"failed","План не получен. Проверьте права и состояние узла.");
            }finally{setBusy(false);}
        });
        apply.addEventListener("click",async()=>{
            const r=reviewed;
            if(!live()||busy||apply.disabled||!r)return;
            const {snapshot,captured,body}=r;
            try{if(!current(snapshot,captured)||JSON.stringify(read())!==JSON.stringify(body)){changed();return;}}catch(_){changed();return;}
            let attempted=false;setBusy(true);state(status,"confirming","Ожидаем явного подтверждения.");
            try{
                const accepted=await IC.confirm("Установить непроверенный образ "+body.name+"?\n"+snapshot.image+
                    "\nНовая изолированная microVM, 1 vCPU / 512 МиБ. "+(body.user_mode==="non_root_default"?"Пользователь 1000:1000.":"USER образа может иметь UID 0.")+
                    "\nПорт: "+(body.port?body.port.host_port+":"+body.port.container_port+"/tcp; доступ ограничиваете вы.":"не опубликован.")+
                    "\nOCI VOLUME не декларируется; без дополнительных capabilities, управляемых томов, env и секретов. Безопасность и совместимость не подтверждены. Нет автоматического повторения или повышения прав.");
                if(!current(snapshot,captured))return;
                if(!accepted){state(status,"ready","Установка отменена. Ничего не отправлено.");return;}
                if(reviewed!==r||JSON.stringify(read())!==JSON.stringify(body)){changed();return;}
                reviewed=null;attempted=true;state(status,"deploying","Применяем точный план. Уход из раздела не отменяет отправленную операцию.");
                const result=await api(route+"/apply",{method:"POST",body:{...body,plan_digest:r.digest},responseLimit:256*1024});
                if(!current(snapshot,captured))return;
                const receipt=checkedReceipt(result,body,r.cell);
                if(!receipt)throw Error("invalid receipt");
                discard(snapshot);
                state(status,receipt.complete?"complete":"partial",receipt.complete?
                    "Узел подтвердил новый контейнер. Готовность и безопасность приложения не проверены.":
                    "Создание подтверждено не полностью. Проверьте инвентарь и незавершённые операции; автоматического повтора или отката нет.");
                output.replaceChildren(textSummary(body,snapshot),receipt.cell?el("p",{},"Ячейка: "+receipt.cell):null,
                    receipt.pending?el("p",{className:"error"},"Незавершённая операция: "+receipt.pending):null);
            }catch(error){
                if(!current(snapshot,captured)||error?.name==="AbortError")return;
                reviewed=null;if(attempted)discard(snapshot);
                if(!attempted)state(status,"failed","Установка не отправлена. Получите новый план.");
                else if(error?.status===409)state(status,"stale","План или разрешение устарело. Ни одна запись не выполнялась.");
                else if([400,401,403,404,405,413,422,429].includes(error?.status))state(status,"failed","Запрос отклонён. Для новой попытки снова проверьте тег.");
                else state(status,"uncertain","Результат не подтверждён. Изменения могли произойти; проверьте инвентарь, не повторяйте автоматически.");
            }finally{setBusy(false);}
        });
        return {form,reset,sync,busy:()=>busy};
    }

    function copyOnlyPanel(provider) {
        const scopeCurrent = IC.captureScope();
        const repository = el("input", { id: provider.id + "-repository", type: "text", maxlength: "193", placeholder: provider.exampleRepo, autocomplete: "off" });
        const tag = el("input", { id: provider.id + "-tag", type: "text", maxlength: "128", placeholder: provider.exampleTag, autocomplete: "off" });
        const resolve = el("button", { id: provider.id + "-resolve", className: "btn primary", type: "submit", disabled: true }, "Проверить manifest");
        const cancel = el("button", { id: provider.id + "-cancel", className: "btn", type: "button", disabled: true }, "Отменить ожидание");
        const status = el("p", { id: provider.id + "-status", role: "status", "aria-live": "polite", className: "muted", "data-state": "idle" }, "Укажите известные репозиторий и тег.");
        const reference = el("input", { id: provider.id + "-reference", type: "text", readonly: true, disabled: true, autocomplete: "off" });
        const copy = el("button", { id: provider.id + "-copy", type: "button", className: "btn", disabled: true }, "Копировать точную ссылку");
        const copyStatus = el("p", { id: provider.id + "-copy-status", role: "status", className: "muted" });
        const form = el("form", { id: provider.id + "-form", className: "stack", autocomplete: "off" },
            el("label", {}, "Репозиторий namespace/name", repository), el("label", {}, "Тег", tag),
            el("div", { className: "toolbar" }, resolve, cancel), status,
            el("label", {}, "Точная ссылка linux/amd64", reference), copy, copyStatus);
        const panel = el("section", { id: provider.id + "-panel", className: "card stack" },
            el("h2", {}, "Публичные образы " + provider.name),
            el("p", { className: "muted" }, "Только известные публичные репозиторий и тег. Узел проверяет SHA-256 полученных байтов manifest для единственного linux/amd64. Не вводите учётные или приватные данные."),
            el("p", { className: "error" }, "Издатель и подпись не проверены, безопасность, слои и совместимость образа не подтверждены. Проверка digest и копирование ссылки ничего не загружают и не запускают. Установка требует отдельной проверки OCI config, плана и явного подтверждения."), form);
        let busy = false, generation = 0, pinned = null;
        const live = () => scopeCurrent() && panel.isConnected;
        const valid = () => publicRepository(repository.value) && publicTag(tag.value);
        const same = snapshot => snapshot && snapshot.repo === repository.value && snapshot.tag === tag.value;
        const installer = providerInstaller(provider, live, () => !busy && same(pinned) ? pinned : null, () => sync());
        panel.append(installer.form);
        function state(value, message) { status.setAttribute("data-state", value); status.textContent = message; }
        function sync() {
            if (!live()) return;
            resolve.disabled = busy || installer.busy() || !valid();
            repository.disabled = tag.disabled = installer.busy();
            cancel.disabled = !busy;
            copy.disabled = reference.disabled = busy || installer.busy() || !same(pinned);
            installer.sync();
        }
        function clear() { pinned = null; reference.value = ""; copyStatus.textContent = ""; installer.reset(); }
        function changed() {
            generation++; clear();
            state("idle", "Укажите известные репозиторий и тег. Проверка выполняется по запросу.");
            sync();
        }
        repository.addEventListener("input", changed); tag.addEventListener("input", changed);
        cancel.addEventListener("click", () => {
            if (!live() || !busy) return;
            generation++; clear(); state("cancelled", "Ожидание отменено; ответ будет отброшен. Новый запрос доступен после завершения предыдущего."); sync();
        });
        form.addEventListener("submit", async event => {
            event.preventDefault();
            if (!live() || busy || installer.busy() || !valid()) return;
            const requested = {repo: repository.value, tag: tag.value};
            const captured = ++generation;
            busy = true; clear(); state("loading", "Проверяем байты manifest " + provider.name + "…"); sync();
            try {
                const payload = await api("/v1/catalog/" + provider.id + "/resolve?repository=" + encodeURIComponent(requested.repo) +
                    "&tag=" + encodeURIComponent(requested.tag), {method: "GET", responseLimit: 8192});
                if (!live() || generation !== captured || !same(requested)) return;
                const digest = value => typeof value === "string" && value.length === 71 && /^sha256:[0-9a-f]{64}$/.test(value);
                const keys = ["registry", "source", "repository", "tag", "platform", "index_digest",
                    "manifest_digest", "manifest_bytes", "manifest_media_type", "image_reference", "verification", "observed_at"];
                if (record(payload) && Object.hasOwn(payload,"resolution_ticket")) keys.push("resolution_ticket");
                const ticket = payload?.resolution_ticket;
                const validTicket = !record(payload) || !Object.hasOwn(payload,"resolution_ticket") ||
                    (typeof ticket==="string" && !/[\r\n]/.test(ticket) &&
                        /^v1\.[1-9][0-9]{0,18}\.[0-9a-f]{64}\.[0-9a-f]{64}$/.test(ticket) &&
                        digest(payload.index_digest) && ticket.split(".")[2]===payload.index_digest.slice(7));
                if (!exactKeys(payload, keys) || !validTicket ||
                    payload.registry !== provider.registry || payload.source !== provider.source ||
                    payload.repository !== requested.repo || payload.tag !== requested.tag || payload.platform !== "linux/amd64" ||
                    payload.verification !== "manifest_bytes_verified_publisher_unverified" || !timestamp(payload.observed_at) ||
                    !digest(payload.index_digest) || !digest(payload.manifest_digest) || !whole(payload.manifest_bytes, 1, 131072) ||
                    !["application/vnd.oci.image.manifest.v1+json", "application/vnd.docker.distribution.manifest.v2+json"].includes(payload.manifest_media_type) ||
                    payload.image_reference !== provider.registry + "/" + requested.repo + "@" + payload.manifest_digest) {
                    state("invalid-response", "Не удалось подтвердить формат ответа " + provider.name + " или точную ссылку."); return;
                }
                pinned = {...requested, image: payload.image_reference, indexDigest:payload.index_digest, manifestDigest:payload.manifest_digest, ticket:ticket ?? null};
                reference.value = pinned.image;
                state("ready", "Узел проверил целостность байтов manifest linux/amd64 на " + payload.observed_at + ". Издатель не проверен.");
            } catch (error) {
                if (!live() || generation !== captured || !same(requested) || error?.name === "AbortError") return;
                if ([401,403].includes(error?.status)) state("denied", "Требуется авторизация с доступом к публичным метаданным.");
                else if ([404,405,501].includes(error?.status)) state("unsupported", "Тег не найден или эта версия IronCell не поддерживает проверку " + provider.name + ".");
                else if (error?.status === 429) state("rate-limited", "Слишком много запросов. Повторите позже вручную.");
                else if ([400,413,422].includes(error?.status)) state("invalid", "Узел отклонил параметры. Проверьте репозиторий и тег.");
                else state("unavailable", provider.name + " недоступен либо не подтверждён единственный образ linux/amd64. Повторите вручную.");
            } finally { busy = false; if (pinned) installer.reset(); sync(); }
        });
        copy.addEventListener("click", async () => {
            const snapshot = pinned, captured = generation;
            if (!live() || busy || installer.busy() || !same(snapshot)) return;
            try {
                if (typeof navigator.clipboard?.writeText !== "function") throw new Error("clipboard unavailable");
                await navigator.clipboard.writeText(snapshot.image);
                if (live() && generation === captured && pinned === snapshot) copyStatus.textContent = "Точная ссылка скопирована; ничего не запущено.";
            } catch (_) {
                if (!live() || generation !== captured || pinned !== snapshot) return;
                reference.focus(); reference.select(); copyStatus.textContent = "Буфер обмена недоступен. Скопируйте выделенную ссылку вручную.";
            }
        });
        if (provider.id === "quay") {
            panel.insertBefore(quaySearchPanel(live, repo => {
                if (!live() || installer.busy() || !publicRepository(repo)) return;
                repository.value = repo;
                tag.value = "";
                changed();
                state("idle", "Репозиторий выбран. Введите точный тег и отдельно запросите manifest.");
            }), form);
        }
        sync(); return panel;
    }

    // Explicit, read-only snapshot of the existing workload registry. An
    // image/profile match is not proof of installation through this store,
    // publisher trust, an immutable resolved ID for a tag, or live readiness.
    function matchingCatalogInstances(items) {
        const invalid = () => { throw new Error("invalid registered inventory"); };
        if (!Array.isArray(items) || items.length > 1024) invalid();
        const seen = new Set(), rows = [];
        for (const item of items) {
            if (!record(item) || !slug(item.name) || seen.has(item.name) ||
                !slug(item.cell_name) || typeof item.image !== "string" ||
                item.image.length < 1 || item.image.length > 256) invalid();
            seen.add(item.name);
            const template = catalog.find(t => t.image === item.image &&
                (t.runtimeProfile ?? null) === (item.runtime_profile ?? null));
            if (!template) continue;
            // Only project fields needed to identify an existing candidate.
            // Legacy omitted volumes mean no declared claims in ContainerInfo.
            const volumes = item.volumes === undefined ? [] : item.volumes;
            const scope = item.publication_scope ?? null;
            if (!Array.isArray(volumes) || volumes.length > 8 ||
                !volumes.every(v => typeof v === "string" && v.length <= 384) ||
                !Array.isArray(item.ports) || item.ports.length > 128 ||
                !item.ports.every(p => record(p) && whole(p.host_port,1,65535) &&
                    whole(p.container_port,1,65535) && ["tcp","udp"].includes(p.protocol)) ||
                ![null,"guest_only"].includes(scope)) invalid();
            const required = template.advancedPrivate ? privateVolumes(template) :
                template.stateful ? template.volumes : [];
            const volumesMatch = volumes.length === required.length &&
                volumes.every((v,n) => v === required[n]);
            const portsMatch = template.advancedPrivate ?
                scope === "guest_only" && item.ports.length === 1 &&
                    item.ports[0].host_port === template.port && item.ports[0].container_port === template.port &&
                    item.ports[0].protocol === "tcp" :
                scope === null && item.ports.length <= 1 &&
                    item.ports.every(p => p.container_port === template.port && p.protocol === "tcp");
            // Do not hide a matching reference with different claim/port
            // declarations: distinguish it instead of claiming template match.
            rows.push({template:template.id,name:item.name,cell:item.cell_name,
                state:registeredStates.has(item.state)?item.state:"unknown",
                configurationMatches:volumesMatch && portsMatch,
                portMode:item.ports.length===0?"none":scope==="guest_only"?"guest_only":"host_intent",
                portCount:item.ports.length,volumeCount:volumes.length});
        }
        return rows.sort((a,b)=>a.template.localeCompare(b.template)||a.name.localeCompare(b.name));
    }

    function catalogInstancesPanel() {
        const stateLabels=Object.freeze({running:"Работает",stopped:"Остановлен",configured:"Настроен",
            exited:"Завершён",created:"Создан",degraded:"Нарушена работа",unknown:"Неизвестно"});
        const portLabels=Object.freeze({none:"Нет заявленных портов",guest_only:"Только внутри гостя",
            host_intent:"Заявлена публикация на хосте"});
        const refresh=el("button",{id:"store-instances-refresh",type:"button",className:"btn"},"Найти экземпляры");
        const select=el("select",{id:"store-instances-filter",disabled:true},
            el("option",{value:""},"Все шаблоны"),...catalog.map(t=>el("option",{value:t.id},t.name)));
        const status=el("p",{id:"store-instances-status",className:"muted",role:"status","aria-live":"polite","data-state":"idle"},
            "По запросу можно найти зарегистрированные экземпляры с совпадающими ссылками на образы и профилями.");
        const output=el("div",{id:"store-instances-result",className:"stack","aria-live":"polite"});
        const panel=el("section",{id:"store-instances",className:"card stack"},
            el("h2",{},"Развёрнутые экземпляры"),
            el("p",{className:"muted"},"Совпадение ссылки на образ и профиля не подтверждает происхождение из магазина, установленный digest изменяемого тега, безопасность или доступность приложения. Отдельные ручные развёртывания также могут совпадать. Управление нагрузками доступно на страницах «Контейнеры» и «Проекты». Незавершённые развёртывания и удерживаемые владельцы данных проверяйте отдельно в «Проекты»: отсутствие совпадений не разрешает повторное развёртывание."),
            el("div",{className:"toolbar"},refresh,field("Фильтр по шаблону",select)),status,output);
        const scopeCurrent=IC.captureScope();
        const live=()=>scopeCurrent()&&panel.isConnected;
        let snapshot=null, busy=false;
        function state(value,message) { status.dataset.state=value; status.textContent=message; }
        function render() {
            if (!snapshot) { output.replaceChildren(); return; }
            const rows=snapshot.filter(row=>!select.value||row.template===select.value);
            if (!rows.length) {
                state("empty","В последнем снимке реестра нет экземпляров с выбранной точной ссылкой и профилем.");
                output.replaceChildren();
                return;
            }
            state("ready","Совпадений: "+rows.length+". Снимок реестра на момент последнего ручного запроса; не обновляется автоматически.");
            output.replaceChildren(el("div",{className:"table-wrap"},el("table",{},
                el("thead",{},el("tr",{},...["Шаблон / ссылка","Нагрузка","МикроВМ","Состояние реестра","Заявки","Порты","Сравнение заявок","Реестр"].map(h=>el("th",{scope:"col"},h)))),
                el("tbody",{},...rows.map(row=>el("tr",{"data-store-instance":row.name},
                    el("td",{},catalog.find(t=>t.id===row.template).name),el("td",{},row.name),
                    el("td",{},row.cell),el("td",{},stateLabels[row.state]),el("td",{},String(row.volumeCount)),
                    el("td",{},portLabels[row.portMode]+" ("+row.portCount+")"),
                    el("td",{},row.configurationMatches?"Тома и режим портов соответствуют шаблону":"Заявки отличаются от шаблона"),
                    el("td",{},el("button",{type:"button",className:"btn","data-open-workload":row.name,onClick:()=>{if(live())void IC.openWorkload(row.name);}},"Открыть в контейнерах"))))))));
        }
        select.addEventListener("change",()=>{if(live())render();});
        refresh.addEventListener("click",async()=>{
            if(busy||!live())return;
            busy=true;refresh.disabled=true;select.disabled=true;snapshot=null;
            output.replaceChildren();state("loading","Читаем реестр нагрузок…");
            try {
                const rows=matchingCatalogInstances(await api("/v1/containers",{responseLimit:1024*1024}));
                if(!live())return;
                snapshot=rows;select.disabled=false;render();
            } catch(error) {
                if(!live()||error?.name==="AbortError")return;
                state("error","Реестр недоступен или ответ не подтверждён. Существование экземпляров неизвестно; повторите чтение вручную.");
                output.replaceChildren();
            } finally {
                if(live()){busy=false;refresh.disabled=false;}
            }
        });
        return panel;
    }

    view("store", "Магазин приложений", "Публичные метаданные Docker Hub и Quay, проверка manifest Quay/GHCR и отдельный каталог подготовленных шаблонов.", async container => {
        const list = el("div", { id: "store-catalog", className: "store-catalog" });
        const panel = el("section", { id: "store-config", className: "card stack" },
            el("h2", {}, "Настройка приложения"),
            el("p", { className: "muted" }, "Выберите шаблон в каталоге."));
        let selected = null;
        let busy = false;
        const choices = [];
        function setBusy(value) {
            busy = value;
            choices.forEach(button => { button.disabled = value; });
        }
        for (const template of catalog) {
            const select = el("button", {
                className: "btn", type: "button", "data-action": "select-template",
                "data-template": template.id, "aria-pressed": "false",
            }, "Настроить");
            choices.push(select);
            select.addEventListener("click", () => {
                if (busy || !panel.isConnected) return;
                const token = {};
                selected = token;
                for (const choice of choices) choice.setAttribute("aria-pressed", String(choice === select));
                panel.replaceChildren(el("h2", {}, "Настройка: " + template.name),
                    el("p", { className: "muted" }, template.description),
                    el("code", {}, template.image),
                    template.advancedPrivate ? privateForm(template, setBusy, () => selected === token) :
                        templateForm(template, setBusy, () => selected === token));
            });
            list.append(el("article", { className: "card stack store-card", "data-template": template.id },
                el("div", { className: "toolbar" },
                    el("span", { className: "store-template-mark", "aria-hidden": "true" }, template.mark),
                    badge(template.category)),
                el("h2", {}, template.name),
                el("p", {}, template.description),
                el("code", {}, template.image),
                el("p", { className: "muted" }, template.cpu + " vCPU · " + template.memory + " МиБ · TCP " + template.port),
                select));
        }
        container.append(publicDiscoveryPanel(), ...copyOnlyProviders.map(copyOnlyPanel), el("section", { className: "card stack" },
            el("h2", {}, "Локальный каталог шаблонов"),
            el("p", {}, "Шаблоны со стандартными образами и параметрами из документации проектов. IronCell не проверяет их подписи, происхождение и уязвимости; теги могут измениться. Совместимость с конкретной версией гостя не гарантируется: эти образы не проверены на вашем узле."),
            el("p", { id: "store-persistence-notice", className: "muted" },
                "Постоянные тома не поддерживаются в шести обычных шаблонах и в отдельных профилях Read-only. Uptime Kuma и приватный Memos используют по одному фиксированному именованному тому гостя, приватный Vikunja — два; удаление microVM уничтожает данные. Произвольные подключения к хосту, устройства и сокеты не поддерживаются. Для важных данных храните отдельную резервную копию. Каталог ничего не загружает и не запускает при просмотре. Создание требует точного проверенного плана, без переиспользования существующих ячеек."),
            el("p", { className: "muted" }, "Все приложения запрашивают изолированную microVM. У обычных шаблонов пользователь определяется OCI-образом и может иметь UID 0 внутри контейнера; только явно указанные capabilities запрашиваются дополнительно. Для обычных шаблонов нужны права оператора или администратора. Приватные Memos и Vikunja требуют администратора IronCell и отдельно разрешённого доступа администратора узла. Без публикации порт не открывается на узле.")),
            catalogInstancesPanel(), list, panel);
    });
})();
