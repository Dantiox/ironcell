// SPDX-License-Identifier: AGPL-3.0-only
// Administrative views. All server values are rendered as text; bearer
// credentials are never written to browser storage, logs, URLs or markup.
(() => {
  "use strict";
  const IC = window.IC;
  const el = (...args) => IC.el(...args);
  const api = (...args) => IC.api(...args);
  const notify = (...args) => IC.notify(...args);
  const confirm = (...args) => IC.confirm(...args);
  const refresh = () => IC.refresh();
  const view = (...args) => IC.view(...args);
  const credentialsPath = "/v1/auth/credentials";
  const maintenancePath = "/v1/maintenance";
  const maxTTL = 2592000;

  const txt = (value) => value === null || value === undefined || value === "" ? "—" : String(value);
  // Translate only display values from the fixed wire schema. Raw values
  // stay untouched for API requests, filtering and JSON exports.
  const roleLabels = Object.freeze({ viewer: "Наблюдатель", operator: "Оператор", admin: "Администратор" });
  const actorLabels = Object.freeze({
    system: "Система", anonymous: "Анонимный пользователь", "local-unix": "Локальный Unix",
    "bearer-admin": "Администратор по токену", unknown: "Неизвестно",
  });
  const sourceLabels = Object.freeze({ local: "Локальный", unix: "Unix", tcp: "TCP", unknown: "Неизвестно" });
  const outcomeLabels = Object.freeze({ success: "Успех", denied: "Отказано", failure: "Ошибка" });
  const detailLabels = Object.freeze({
    "rate limit exceeded": "Превышено ограничение частоты запросов",
    "insufficient role": "Недостаточно прав",
    "missing or invalid bearer token": "Токен доступа отсутствует или недействителен",
    "previous token invalidated": "Предыдущий токен аннулирован",
    "maintenance admission freeze": "Допуск заблокирован режимом обслуживания",
    "details omitted": "Подробности скрыты",
  });
  const actionLabels = Object.freeze({
    "auth.rotate_token": "Смена токена доступа",
    "auth.credential.issue": "Выпуск токена",
    "auth.credential.revoke": "Отзыв токена",
    "cell.create": "Создание ячейки",
    "cell.delete": "Удаление ячейки",
    "cell.restore": "Восстановление ячейки",
    "cell.start": "Запуск ячейки",
    "cell.stop": "Остановка ячейки",
    "cell.snapshot.create": "Создание снимка",
    "cell.snapshot.delete": "Удаление снимка",
    "cell.snapshot.restore": "Восстановление снимка",
    "container.delete": "Удаление контейнера",
    "container.deploy": "Развёртывание контейнера",
    "container.pending_delete": "Отмена незавершённого развёртывания",
    "container.reapply": "Повторное применение конфигурации контейнера",
    "container.stop": "Остановка контейнера",
    "daemon.start": "Запуск службы",
    "maintenance.defer_recovery": "Отложенное восстановление",
    "maintenance.enter": "Включение режима обслуживания",
    "maintenance.exit": "Выключение режима обслуживания",
    unknown: "Неизвестное действие",
  });
  function localizedLabel(labels, value) {
    return typeof value === "string" && Object.hasOwn(labels, value) ? labels[value] : txt(value);
  }
  function roleLabel(value) { return localizedLabel(roleLabels, value); }
  function auditAction(value) {
    // Preserve the original operation code for administrators, even when
    // the operation has a known Russian display label.
    return typeof value === "string" && Object.hasOwn(actionLabels, value)
      ? actionLabels[value] + " (" + value + ")" : txt(value);
  }


  function time(value) {
    if (!value) return "—";
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? txt(value) : date.toLocaleString("ru-RU");
  }
  function button(label, danger = false) {
    return el("button", { type: "button", className: danger ? "btn danger" : "btn" }, label);
  }
  function badge(label) {
    return el("span", { className: "badge" }, txt(label));
  }
  function card(title, description) {
    return el("section", { className: "card" },
      el("h2", {}, title),
      description ? el("p", { className: "muted" }, description) : "");
  }
  function messageFor(error, action, admin = false) {
    if (error?.name === "AbortError") return error.message;
    const status = Number(error && error.status);
    if (status === 401) return "Сеанс истёк или токен недействителен. Войдите снова.";
    if (status === 403) return admin
      ? "Для этой операции нужен токен администратора."
      : "Недостаточно прав для этой операции.";
    if (status === 404) return action + ": ресурс больше не существует. Обновите данные и повторите попытку.";
    if (status === 409) return action + ": операция отклонена из-за текущего состояния или ограничения. Обновите данные и повторите попытку.";
    if (status === 503) return action + ": служба недоступна или требуется проверить сохранение и восстановление состояния.";
    if (status === 400) return action + ": узел отклонил введённые данные.";
    return action + ": запрос не выполнен. Проверьте подключение к узлу и повторите попытку.";
  }
  function uncertainMutation(error) {
    return error?.status === 0 || error?.status >= 500 || (error?.status >= 200 && error?.status < 300);
  }
  function errorCard(container, error, action, admin = false) {
    const unavailable = card(action, messageFor(error, action, admin));
    unavailable.dataset.status = error?.status === 403 ? "denied" : "unavailable";
    container.replaceChildren(unavailable);
  }
  function table(headers) {
    const wrapper = el("div", { className: "table-wrap" });
    const body = el("tbody", {});
    wrapper.append(el("table", {},
      el("thead", {}, el("tr", {}, ...headers.map((header) => el("th", { scope: "col" }, header)))),
      body));
    return { wrapper, body };
  }
  function tableCell(value) { return el("td", {}, txt(value)); }
  function metadata(record) {
    if (!record || typeof record.id !== "string" ||
        !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(record.id) ||
        typeof record.label !== "string" || !["viewer", "operator", "admin"].includes(record.role)) {
      throw new Error("недопустимые метаданные токена");
    }
    return {
      id: record.id, label: record.label, role: record.role,
      issued_at: record.issued_at, expires_at: record.expires_at
    };
  }

  function emptyRow(tbody, columns, label) {
    const cell = el("td", { className: "muted" }, label);
    cell.colSpan = columns;
    tbody.replaceChildren(el("tr", {}, cell));
  }

  // Allocation is a logical persisted reservation, never a measurement of
  // physical CPU, memory, or disk utilization. Reject imprecise JS numbers
  // instead of displaying rounded u64 quota values as exact counts.
  const operationalNumber = new Intl.NumberFormat("ru-RU");
  const validCount = (value) => Number.isSafeInteger(value) && value >= 0;
  const count = (value) => validCount(value) ? operationalNumber.format(value) : "—";

  function quota(resource, label, unit, pair) {
    const used = pair?.used;
    const limit = pair?.limit;
    const valid = validCount(used) && validCount(limit);
    let status = "unknown", labelText = "Неизвестно", kind = "warning";
    let balance = "Узел не предоставил точные данные о резервировании и квоте.";
    const suffix = unit ? " " + unit : "";
    if (valid) {
      if (used > limit) {
        status = "over";
        labelText = "Квота превышена";
        kind = "danger";
        balance = "Превышение квоты: " + count(used - limit) + suffix + ".";
      } else if (limit === 0) {
        status = "zero";
        labelText = "Нулевая квота";
        balance = "Конфигурация не разрешает резервирование этого ресурса.";
      } else if (used === limit) {
        status = "full";
        labelText = "Квота исчерпана";
        balance = "Не осталось ресурсов, доступных для резервирования.";
      } else {
        status = "available";
        labelText = "В пределах квоты";
        kind = "success";
        balance = count(limit - used) + suffix + " доступно в пределах установленной квоты.";
      }
    }
    const panel = el("article", {
      className: "card quota-card", "data-resource": resource, "data-quota-state": status,
    },
      el("div", { className: "quota-heading" }, el("h3", {}, label),
        el("span", { className: "badge " + kind }, labelText)),
      el("div", { className: "quota-values" },
        el("div", {}, el("span", { className: "muted mono quota-caption" }, "Зарезервировано"),
          el("strong", { "data-value": "used" }, count(used) + (validCount(used) ? suffix : ""))),
        el("div", {}, el("span", { className: "muted mono quota-caption" }, "Установленная квота"),
          el("strong", { "data-value": "limit" }, count(limit) + (validCount(limit) ? suffix : "")))),
      el("p", { className: "muted quota-balance" }, balance));
    return panel;
  }

  function countGroup(id, title, source, fields) {
    const panel = card(title, "");
    panel.id = id;
    panel.append(el("dl", { className: "operation-counts" },
      fields.map(([field, label]) => el("div", {},
        el("dt", {}, label), el("dd", { "data-counter": field }, count(source?.[field]))))));
    return panel;
  }

  function runtimeUptime(seconds) {
    if (!validCount(seconds)) return "—";
    const days = Math.floor(seconds / 86400);
    const hours = Math.floor(seconds / 3600) % 24;
    const minutes = Math.floor(seconds / 60) % 60;
    if (days) return days + " д " + hours + " ч " + minutes + " мин";
    if (hours) return hours + " ч " + minutes + " мин";
    if (minutes) return minutes + " мин " + seconds % 60 + " с";
    return seconds + " с";
  }

  function runtimeState(id, label, value, yes, no, whenTrue, whenFalse) {
    const state = value === true ? yes : value === false ? no : "Неизвестно";
    const kind = value === true ? whenTrue : value === false ? whenFalse : "warning";
    return el("div", {}, el("dt", {}, label), el("dd", {},
      el("span", { id, className: "badge " + kind }, state)));
  }

  const measuredNumber = new Intl.NumberFormat("ru-RU", { minimumFractionDigits: 2, maximumFractionDigits: 2 });
  function measuredValue(value, unit, scale = 1) {
    return typeof value === "number" && Number.isFinite(value) && value >= 0
      && (scale === 1 || Number.isSafeInteger(value))
      ? measuredNumber.format(value / scale) + (unit ? " " + unit : "") : "Неизвестно";
  }

  function measuredHost(host) {
    const panel = card("Измерения хоста Linux", "Средняя нагрузка ядра, доступная память и файловая система с состоянием IronCell. Это показатели всего хоста, а не отдельных ячеек. Недоступные данные помечены как неизвестные.");
    panel.id = "metrics-host";
    panel.append(el("dl", { className: "operation-counts" },
      ...[
        ["load_1m", "Нагрузка (1 минута)", "", 1],
        ["load_5m", "Нагрузка (5 минут)", "", 1],
        ["load_15m", "Нагрузка (15 минут)", "", 1],
        ["memory_total_bytes", "Всего памяти", "ГиБ", 1073741824],
        ["memory_available_bytes", "Доступно памяти", "ГиБ", 1073741824],
        ["state_filesystem_total_bytes", "Всего места на ФС состояния", "ГиБ", 1073741824],
        ["state_filesystem_available_bytes", "Доступно места на ФС состояния", "ГиБ", 1073741824],
      ].map(([key, label, unit, scale]) => el("div", {},
        el("dt", {}, label), el("dd", { "data-host-metric": key }, measuredValue(host?.[key], unit, scale))))));
    return panel;
  }

  function requestTelemetry(source) {
    const panel = card("Запросы к API управления",
      "Сводка ответов, отменённых запросов и задержек с момента запуска службы. Включает отказы API и запросы мониторинга; не отражает полное время запуска виртуальных машин или развёртывания.");
    panel.id = "metrics-api-requests";
    if (!source || typeof source !== "object" || Array.isArray(source)) {
      panel.append(el("p", { className: "muted", id: "metrics-api-unavailable" }, "На этом узле нет телеметрии запросов API."));
      return panel;
    }
    const fields = [
      ["started", "Начато", source.started],
      ["completed", "Завершено", source.completed],
      ["aborted", "Прервано", source.aborted],
      ["in_flight", "В обработке", source.in_flight],
      ["success", "Ответы 2xx", source.responses?.success],
      ["client_error", "Ответы 4xx", source.responses?.client_error],
      ["server_error", "Ответы 5xx", source.responses?.server_error],
      ["unauthorized", "Ответы 401", source.selected_status?.unauthorized],
      ["forbidden", "Ответы 403", source.selected_status?.forbidden],
      ["rate_limited", "Ответы 429", source.selected_status?.rate_limited],
    ];
    panel.append(el("dl", { className: "operation-counts" },
      ...fields.map(([key, label, value]) => el("div", {},
        el("dt", {}, label), el("dd", { "data-api-counter": key }, count(value))))));
    const latency = source.latency;
    let valid = validCount(latency?.count) && Number.isFinite(latency?.sum_seconds) &&
      latency.sum_seconds >= 0 && Array.isArray(latency?.buckets) && latency.buckets.length > 0 &&
      latency.buckets.length <= 32;
    let previous = 0, lastCount = 0;
    if (valid) for (const bucket of latency.buckets) {
      if (!Number.isFinite(bucket?.le_seconds) || bucket.le_seconds <= previous ||
          !validCount(bucket?.count) || bucket.count < lastCount || bucket.count > latency.count) {
        valid = false; break;
      }
      previous = bucket.le_seconds;
      lastCount = bucket.count;
    }
    function bucketBound(fraction) {
      if (!valid || latencyEmpty()) return "Неизвестно";
      const rank = Math.ceil(latency.count * fraction);
      const bucket = latency.buckets.find(item => item.count >= rank);
      return bucket ? "≤ " + (bucket.le_seconds * 1000).toLocaleString("ru-RU") + " мс"
        : "> " + (previous * 1000).toLocaleString("ru-RU") + " мс";
    }
    function latencyEmpty() { return latency.count === 0; }
    const mean = valid && !latencyEmpty()
      ? measuredValue((latency.sum_seconds / latency.count) * 1000, "мс") : "Неизвестно";
    panel.append(el("p", { className: "muted" },
      "Процентили показаны как границы интервалов накопительной гистограммы, а не точные измеренные квантили."),
      el("dl", { className: "operation-counts" },
        el("div", {}, el("dt", {}, "Среднее"), el("dd", { "data-api-latency": "mean" }, mean)),
        el("div", {}, el("dt", {}, "Граница p50"), el("dd", { "data-api-latency": "p50" }, bucketBound(.50))),
        el("div", {}, el("dt", {}, "Граница p95"), el("dd", { "data-api-latency": "p95" }, bucketBound(.95))),
        el("div", {}, el("dt", {}, "Граница p99"), el("dd", { "data-api-latency": "p99" }, bucketBound(.99)))));
    return panel;
  }

  view("metrics", "Ресурсы и метрики", "Логическое резервирование, измеряемые ресурсы хоста, состояние объектов и службы.", async (container) => {
    const metrics = await api("/v1/metrics");
    if (!metrics || typeof metrics !== "object" || Array.isArray(metrics)) {
      container.replaceChildren(card("Данные о ресурсах недоступны", "Узел не вернул данные метрик. Обновите раздел и повторите попытку."));
      return;
    }
    const allocation = metrics.allocation;
    const allocationPanel = el("section", { className: "stack", id: "metrics-allocation" },
      el("section", { className: "card stack" },
        el("h2", {}, "Логическое резервирование и квоты"),
        el("p", { className: "muted" },
          "Резервирование учитывает сохранённые остановленные, неисправные и запускающиеся ячейки до подтверждённого удаления. Это квоты допуска, а не измерения физической загрузки CPU, ОЗУ или диска.")),
      el("div", { className: "grid cols-2" },
        quota("cells", "Ячейки microVM", "", allocation?.cells),
        quota("vcpus", "Виртуальные CPU", "vCPU", allocation?.vcpus),
        quota("memory_mib", "Память гостевых систем", "МиБ", allocation?.memory_mib),
        quota("disk_gib", "Логический объём виртуальных дисков", "ГиБ", allocation?.disk_gib)));
    const runtime = card("Допуск и сохранение состояния", "Состояние по данным API управления.");
    runtime.id = "metrics-runtime";
    runtime.append(el("dl", { className: "operation-counts" },
      el("div", {}, el("dt", {}, "Время работы службы"), el("dd", { id: "metrics-uptime" }, runtimeUptime(metrics.uptime_secs))),
      runtimeState("metrics-persistence", "Сохранённое состояние", metrics.persistence_healthy, "Исправно", "Неисправно", "success", "danger"),
      runtimeState("metrics-maintenance", "Обслуживание", metrics.maintenance_enabled, "Допуск заморожен", "Допуск открыт", "warning", "success")));
    const cells = countGroup("metrics-cells", "Ячейки", metrics.cells, [
      ["total", "Всего"], ["running", "Запущено"], ["stopped", "Остановлено"],
      ["degraded", "Сбой / требуется восстановление"], ["starting", "Запускается"], ["other", "Другие"],
    ]);
    const workloads = countGroup("metrics-containers", "Контейнеры", metrics.containers, [
      ["total", "Всего"], ["running", "Запущено"], ["stopped", "Остановлено"], ["other", "Другие"],
    ]);
    const ports = countGroup("metrics-ports", "Опубликованные порты", metrics.ports, [
      ["total", "Зарегистрировано"], ["active", "Активно"],
    ]);
    container.replaceChildren(allocationPanel, measuredHost(metrics.host), requestTelemetry(metrics.api_requests), runtime, el("div", { className: "grid cols-3" }, cells, workloads, ports));
  });

  const diagnosticStates = Object.freeze({
    pass: { label: "Пройдено", kind: "success", action: "Проверка не указала необходимых действий." },
    warn: { label: "Предупреждение", kind: "warning", action: "Проверьте это состояние перед допуском нагрузок." },
    fail: { label: "Ошибка", kind: "danger", action: "Устраните проблему и обновите диагностику." },
    unknown: { label: "Неизвестно", kind: "warning", action: "Узел не смог проверить это состояние. Разберитесь в причине, прежде чем полагаться на него." },
  });
  const diagnosticLabels = Object.freeze({
    kvm: "KVM",
    cloud_hypervisor: "Cloud Hypervisor",
    guest_kernel: "Ядро гостевой системы",
    guest_rootfs: "Корневая ФС гостевой системы",
    guest_asset_policy: "Целостность гостевых компонентов",
    firmware: "Прошивка гостевой системы",
    nftables: "nftables",
    qemu_absence: "Отсутствие запрещённых файлов QEMU",
    default_disk: "Конфигурация гостевого диска",
    state_filesystem: "Файловая система состояния",
    selinux: "Принудительный режим SELinux",
    bootc: "Bootc",
    artifact_signature: "Подпись артефакта",
    logical_capacity: "Логические ресурсы",
    persistence: "Сохранение состояния",
    maintenance: "Обслуживание",
  });

  // The daemon emits fixed explanatory English strings. Translate known
  // messages and the two bounded numeric formats; preserve unknown future
  // server text as data rather than guessing its meaning.
  const diagnosticSummaries = Object.freeze({
    "KVM device opened and API version 12 confirmed; no VM was created": "Устройство KVM открыто, подтверждена версия API 12. Виртуальная машина не создавалась.",
    "KVM device not found": "Устройство KVM не найдено.",
    "KVM device is unusable, inaccessible or has an unsupported API version": "Устройство KVM непригодно, недоступно или использует неподдерживаемую версию API.",
    "KVM availability could not be established": "Не удалось определить доступность KVM.",
    "Cloud Hypervisor executable is present; not executed": "Исполняемый файл Cloud Hypervisor присутствует; запуск не выполнялся.",
    "Guest kernel is a nonempty readable file": "Ядро гостевой системы — непустой доступный для чтения файл.",
    "Guest root filesystem is a nonempty readable file": "Корневая ФС гостевой системы — непустой доступный для чтения файл.",
    "Current packaged guest bundle passed the VM spawn integrity and supported-build policy; not a signature check": "Текущий комплект гостевых компонентов прошёл проверку целостности и поддерживаемой сборки для запуска ВМ. Подпись не проверялась.",
    "Packaged guest bundle is missing, invalid, or rejected by the integrity policy; restore and verify the supported guest bundle": "Комплект гостевых компонентов отсутствует, недействителен или отклонён политикой целостности. Восстановите и проверьте поддерживаемый комплект.",
    "Guest evidence has not yet been fully verified for the current bundle; spawn performs bounded verification before boot": "Данные о текущем комплекте гостевых компонентов ещё не полностью проверены. Перед загрузкой выполняется ограниченная проверка.",
    "Firmware file is readable; direct kernel boot does not require it": "Файл прошивки доступен для чтения. Для прямой загрузки ядра он не нужен.",
    "nft executable is available; live firewall policy was not tested": "Исполняемый файл nft доступен; действующая политика межсетевого экрана не тестировалась.",
    "A prohibited named QEMU artifact was found in the daemon PATH": "В PATH службы обнаружен запрещённый артефакт QEMU.",
    "No named QEMU artifacts found in the inspected absolute PATH entries; not a full package audit": "В проверенных абсолютных путях PATH не обнаружены артефакты QEMU. Полный аудит пакетов не проводился.",
    "QEMU absence could not be established from the bounded PATH scan": "Ограниченная проверка PATH не подтвердила отсутствие QEMU.",
    "Default logical guest disk allocation is invalid": "Некорректный логический размер гостевого диска по умолчанию.",
    "Default logical guest disk is smaller than the base filesystem image": "Логический размер гостевого диска по умолчанию меньше базового образа файловой системы.",
    "Default logical guest disk can contain the base image; physical allocation is checked separately": "Логический размер гостевого диска по умолчанию достаточен для базового образа. Физическое резервирование проверяется отдельно.",
    "Default disk compatibility with the base image is not established": "Совместимость диска по умолчанию с базовым образом не подтверждена.",
    "State filesystem is read-only": "Файловая система состояния доступна только для чтения.",
    "State filesystem location is not a directory": "Путь к файловой системе состояния не является каталогом.",
    "Default disk plus headroom threshold cannot be established": "Не удалось определить требуемое место для диска по умолчанию с резервом.",
    "Available state filesystem bytes could not be measured": "Не удалось измерить доступное место на файловой системе состояния.",
    "SELinux reports enforcing; individual policy rules were not audited": "SELinux работает в принудительном режиме. Отдельные правила политики не проверялись.",
    "SELinux reports permissive, not enforcing": "SELinux работает в разрешительном, а не принудительном режиме.",
    "SELinux enforcement could not be confirmed": "Не удалось подтвердить принудительный режим SELinux.",
    "bootc executable found; upgrade readiness was not tested": "Исполняемый файл bootc найден. Готовность к обновлению не тестировалась.",
    "Image signatures, boot trust and guest asset integrity are not verified by this preflight": "Эта предпусковая проверка не подтверждает подписи образов, доверенную загрузку и целостность гостевых компонентов.",
    "Logical capacity exceeds configured limits": "Логическое резервирование превышает установленные квоты",
    "At a logical allocation limit; new-cell admission may be denied": "Достигнута квота логического резервирования; допуск новой ячейки может быть отклонён",
    "Logical reservations are below configured limits": "Логическое резервирование ниже установленных квот",
    "Persisted logical reservations are invalid or cannot be represented": "Сохранённые логические резервирования недействительны или не могут быть представлены.",
    "Logical reservations could not be checked within the preflight bound": "Не удалось проверить логические резервирования в пределах предпусковой проверки.",
    "Durable-state failure latched; mutations disabled until operator recovery": "Зафиксирован сбой сохранения состояния. Изменения заблокированы до восстановления оператором.",
    "No durable-state failure latched; no test write performed": "Сбоев сохранения состояния не зафиксировано. Пробная запись не выполнялась.",
    "Maintenance admission freeze enabled": "Допуск нагрузок заблокирован режимом обслуживания.",
    "Maintenance admission freeze disabled": "Допуск нагрузок не заблокирован режимом обслуживания.",
    "Maintenance status temporarily unavailable": "Состояние обслуживания временно недоступно.",
  });
  const diagnosticFiles = Object.freeze({
    "Cloud Hypervisor executable": "исполняемый файл Cloud Hypervisor",
    "Guest kernel": "ядро гостевой системы",
    "Guest root filesystem": "корневая ФС гостевой системы",
    "Optional firmware": "необязательная прошивка",
    "nft executable": "исполняемый файл nft",
    "bootc executable": "исполняемый файл bootc",
  });
  function localizedDiagnosticSummary(value) {
    if (typeof value !== "string" || !value.trim()) return "Дополнительные сведения не предоставлены.";
    const text = value.slice(0, 1000);
    if (Object.hasOwn(diagnosticSummaries, text)) return diagnosticSummaries[text];
    const file = text.match(/^(Cloud Hypervisor executable|Guest kernel|Guest root filesystem|Optional firmware|nft executable|bootc executable) (not found|is not usable by the daemon|could not be verified)$/);
    if (file) {
      const prefix = file[2] === "not found" ? "Не обнаружено" : file[2] === "is not usable by the daemon"
        ? "Недоступно для службы" : "Не удалось проверить";
      return prefix + ": " + diagnosticFiles[file[1]] + ".";
    }
    const space = text.match(/^(\d{1,20}) bytes available; conservative floor (\d{1,20}) bytes \(one default logical disk plus 1 GiB\)\. Not a reservation or write test\.$/);
    if (space) {
      return "Доступно " + space[1] + " байт; консервативный порог " + space[2] +
        " байт (один логический диск по умолчанию и 1 ГиБ резерва). Это не резервирование и не пробная запись.";
    }
    const logical = text.match(/^(Logical capacity exceeds configured limits|At a logical allocation limit; new-cell admission may be denied|Logical reservations are below configured limits); (\d{1,20}) of (\d{1,20}) GiB reserved\. Includes stopped cells; not physical usage or a placement guarantee\.$/);
    if (logical) {
      return diagnosticSummaries[logical[1]] + "; зарезервировано " + logical[2] + " из " + logical[3] +
        " ГиБ. Учитываются остановленные ячейки; это не физическое использование диска и не гарантия размещения.";
    }
    return text;
  }


  function diagnosticRow(check, index) {
    const id = typeof check?.id === "string" && /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,80}$/.test(check.id)
      ? check.id : "unknown-" + index;
    const state = typeof check?.status === "string" && Object.hasOwn(diagnosticStates, check.status)
      ? check.status : "unknown";
    const appearance = diagnosticStates[state];
    const label = Object.hasOwn(diagnosticLabels, id) ? diagnosticLabels[id] : "Неизвестная проверка";
    const summary = localizedDiagnosticSummary(check?.summary);
    return el("tr", { "data-check-id": id, "data-status": state },
      el("td", {}, el("strong", {}, label), el("div", { className: "muted mono" }, id)),
      el("td", {}, el("span", { className: "badge " + appearance.kind }, appearance.label)),
      el("td", {}, el("p", {}, summary), el("p", { className: "muted" }, appearance.action)));
  }

  // Canonical exported schema values; do not localize JSON artifact fields.
  const supportOmissions = Object.freeze([
    "node and workload identifiers, addresses, ports and paths",
    "credentials, tokens, certificates and keys",
    "raw diagnostic summaries, unknown diagnostic identifiers and error bodies",
    "configuration files, environment, commands, logs and audit history",
    "container images, volumes, filesystem contents and snapshots",
  ]);

  function supportReport(metrics, diagnostics) {
    // Whitelist the schema explicitly. Never serialize the raw API result,
    // free-form diagnostics summaries, future fields, resource names or logs.
    // Reject malformed numeric values rather than encoding them as fake zeros.
    function integer(value) {
      if (!validCount(value)) throw new Error("недопустимый счётчик отчёта");
      return value;
    }
    function boolean(value) {
      if (typeof value !== "boolean") throw new Error("недопустимый флаг отчёта");
      return value;
    }
    const group = (value, fields) => Object.fromEntries(fields.map(key => [key, integer(value?.[key])]));
    const allocation = Object.fromEntries(["cells", "vcpus", "memory_mib", "disk_gib"]
      .map(key => [key, group(metrics?.allocation?.[key], ["used", "limit"])]));
    function telemetry(value, preciseInteger) {
      if (value === undefined || value === null) return null;
      if (preciseInteger) return integer(value);
      if (typeof value !== "number" || !Number.isFinite(value) || value < 0) throw new Error("недопустимое измерение отчёта");
      return value;
    }
    if (metrics?.host !== undefined && (!metrics.host || typeof metrics.host !== "object" || Array.isArray(metrics.host))) throw new Error("недопустимая телеметрия хоста");
    const host = Object.fromEntries([
      ["load_1m", false], ["load_5m", false], ["load_15m", false],
      ["memory_total_bytes", true], ["memory_available_bytes", true],
      ["state_filesystem_total_bytes", true], ["state_filesystem_available_bytes", true],
    ].map(([key, whole]) => [key, telemetry(metrics?.host?.[key], whole)]));
    const known = Object.keys(diagnosticLabels);
    const statuses = new Map();
    if (!Array.isArray(diagnostics?.checks) || diagnostics.checks.length > 128) {
      throw new Error("недопустимый ответ диагностики");
    }
    for (const check of diagnostics.checks) {
      if (!check || !known.includes(check.id)) continue;
      if (statuses.has(check.id)) throw new Error("повторяющаяся проверка диагностики");
      if (!Object.hasOwn(diagnosticStates, check.status)) throw new Error("недопустимый статус диагностики");
      statuses.set(check.id, check.status);
    }
    return {
      schema: 1,
      captured_at_utc: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
      metrics: {
        allocation,
        cells: group(metrics?.cells, ["total", "running", "stopped", "degraded", "starting", "other"]),
        containers: group(metrics?.containers, ["total", "running", "stopped", "other"]),
        ports: group(metrics?.ports, ["total", "active"]),
        uptime_secs: integer(metrics?.uptime_secs),
        persistence_healthy: boolean(metrics?.persistence_healthy),
        maintenance_enabled: boolean(metrics?.maintenance_enabled),
        host,
      },
      diagnostics: {
        reported_ready_for_workloads: boolean(diagnostics.ready_for_workloads),
        checks: known.map(id => ({ id, status: statuses.get(id) || "unknown" })),
      },
      omissions: supportOmissions,
    };
  }

  function supportPanel() {
    const panel = card("Обезличенный отчёт поддержки",
      "Подготовьте небольшой отчёт JSON только с разрешёнными сводными метриками и кодами предпусковых проверок. Журналы, токены, имена ресурсов, адреса и пути конфигурации не сохраняются. Проверьте отчёт перед передачей.");
    panel.id = "support-bundle";
    const prepare = button("Подготовить отчёт");
    prepare.id = "support-prepare";
    const download = button("Скачать отчёт JSON");
    download.id = "support-download";
    download.disabled = true;
    const status = el("p", { className: "muted", "aria-live": "polite", id: "support-status", "data-status": "idle" }, "Отчёт ещё не подготовлен.");
    let report = null;
    panel.append(el("div", { className: "toolbar" }, prepare, download), status);
    prepare.addEventListener("click", async () => {
      if (prepare.disabled) return;
      prepare.disabled = true;
      download.disabled = true;
      report = null;
      status.dataset.status = "loading";
      status.textContent = "Получение метрик и предпусковых проверок…";
      try {
        const metrics = await api("/v1/metrics", { responseLimit: 32768 });
        const diagnostics = await api("/v1/diagnostics", { responseLimit: 32768 });
        if (!panel.isConnected) return;
        const candidate = supportReport(metrics, diagnostics);
        if (new TextEncoder().encode(JSON.stringify(candidate, null, 2) + "\n").byteLength > 16384) {
          throw new Error("слишком большой отчёт поддержки");
        }
        report = candidate;
        status.dataset.status = "ready";
        status.textContent = "Отчёт подготовлен: " + report.captured_at_utc + ". Проверьте его перед передачей.";
        download.disabled = false;
      } catch (error) {
        if (panel.isConnected) {
          status.dataset.status = "error";
          status.textContent = messageFor(error, "Отчёт поддержки");
        }
      } finally {
        prepare.disabled = false;
      }
    });
    download.addEventListener("click", () => {
      if (!panel.isConnected || !report) return;
      let url;
      try {
        url = URL.createObjectURL(new Blob([JSON.stringify(report, null, 2) + "\n"], { type: "application/json" }));
        const link = document.createElement("a");
        link.href = url;
        link.download = "ironcell-support.json";
        panel.append(link);
        try { link.click(); } finally { link.remove(); }
      } catch (_error) {
        notify("Не удалось скачать отчёт. Повторите попытку или воспользуйтесь командой support-bundle в CLI с аутентификацией.", "error");
      } finally {
        if (url) setTimeout(() => URL.revokeObjectURL(url), 1000);
      }
    });
    return panel;
  }

  // The filters describe the already received check list only. They neither
  // request fresh diagnostics nor derive node readiness from local counts.
  function diagnosticInventory(report) {
    if (!Array.isArray(report?.checks) || report.checks.length > 128) return null;
    const ids = new Set(), counts = { pass: 0, warn: 0, fail: 0, unknown: 0 };
    const rows = [];
    for (const check of report.checks) {
      if (!check || typeof check !== "object" || Array.isArray(check) ||
          typeof check.id !== "string" || !/^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,80}$/.test(check.id) ||
          /[\r\n]/.test(check.id) || ids.has(check.id) ||
          typeof check.status !== "string" || check.status.length > 64 ||
          typeof check.summary !== "string") return null;
      ids.add(check.id);
      const status = Object.hasOwn(diagnosticStates, check.status) ? check.status : "unknown";
      counts[status]++;
      rows.push({ id: check.id, status, summary: check.summary });
    }
    return { rows, counts };
  }

  view("diagnostics", "Диагностика", "Готовность узла к запуску нагрузок и результаты отдельных проверок.", async (container) => {
    const current = IC.captureScope();
    const diagnostic = await api("/v1/diagnostics", { responseLimit: 32768 });
    if (!current() || !container.isConnected) return;
    const inventory = diagnosticInventory(diagnostic);
    const checks = inventory?.rows || [];
    const readiness = diagnostic?.ready_for_workloads;
    const ready = readiness === true && inventory !== null && checks.length > 0;
    const knownNotReady = readiness === false;
    const title = ready ? "Готов к нагрузкам по отчёту" : knownNotReady ? "Не готов к нагрузкам" : "Готовность неизвестна";
    const kind = ready ? "success" : knownNotReady ? "danger" : "warning";
    const summary = card("Готовность узла к нагрузкам",
      "Результаты предпусковых проверок узла в режиме чтения. Они не подтверждают готовность к обновлению или успешное развёртывание нагрузки и не заменяют проверки допуска на сервере.");
    summary.id = "diagnostics-readiness";
    summary.append(el("div", { className: "toolbar" }, el("span", {
      className: "badge " + kind, "data-ready": ready ? "true" : knownNotReady ? "false" : "unknown",
    }, title)));
    const panel = card("Предпусковые проверки", "Изучите результаты всех проверок. Устраните ошибки и проверьте предупреждения, прежде чем использовать узел.");
    panel.id = "diagnostics-checks";
    if (inventory === null) {
      panel.append(el("p", { className: "error", id: "diagnostics-filter-status", "data-state": "invalid" },
        "Список проверок не подтверждён: формат или количество нарушены. Итоги не вычислены."));
    } else if (checks.length === 0) {
      panel.append(el("p", { className: "empty", id: "diagnostics-filter-status", "data-state": "empty" },
        "Узел не вернул подробные результаты проверок."));
    } else {
      const filter = el("select", { id: "diagnostics-filter" },
        el("option", { value: "all" }, "Все проверки (" + checks.length + ")"),
        ...["fail","warn","unknown","pass"].map(state =>
          el("option", { value: state }, diagnosticStates[state].label + " (" + inventory.counts[state] + ")")));
      const status = el("p", { id: "diagnostics-filter-status", className: "muted", role: "status", "aria-live": "polite" });
      const { wrapper, body } = table(["Проверка", "Статус", "Результат и дальнейшие действия"]);
      body.id = "diagnostics-check-rows";
      const none = el("p", { className: "empty", id: "diagnostics-no-matches", hidden: true }, "Нет проверок с выбранным статусом.");
      const controls = el("div", { className: "toolbar" }, el("label", { htmlFor: "diagnostics-filter" }, "Фильтр по статусу"), filter);
      function render() {
        if (!current() || !container.isConnected || !panel.isConnected) return;
        const state = filter.value;
        const selected = Object.hasOwn(diagnosticStates, state) ? checks.filter(check => check.status === state) : checks;
        status.textContent = "Показано " + selected.length + " из " + checks.length +
          ". Всего: ошибок " + inventory.counts.fail + ", предупреждений " + inventory.counts.warn +
          ", неизвестных " + inventory.counts.unknown + ", пройденных " + inventory.counts.pass +
          ". Фильтр не меняет готовность по отчёту.";
        status.dataset.state = selected.length ? "filtered" : "no-matches";
        body.replaceChildren(...selected.map(diagnosticRow));
        wrapper.hidden = !selected.length;
        none.hidden = Boolean(selected.length);
      }
      filter.addEventListener("change", render);
      panel.append(controls, status, wrapper, none);
      container.replaceChildren(summary, panel, supportPanel());
      render();
      return;
    }
    container.replaceChildren(summary, panel, supportPanel());
  });

  view("maintenance", "Обслуживание", "Просмотр и управление сохраняемым режимом блокировки допуска нагрузок.", async (container) => {
    const loading = card("Обслуживание", "Загрузка состояния обслуживания узла…");
    container.replaceChildren(loading);
    let status;
    try {
      status = await api(maintenancePath);
    } catch (error) {
      if (loading.parentNode === container) errorCard(container, error, "Состояние обслуживания");
      return;
    }
    if (loading.parentNode !== container) return;
    const panel = card("Блокировка допуска нагрузок", "Режим обслуживания блокирует допуск новых нагрузок, не останавливая исправные работающие нагрузки.");
    panel.id = "maintenance-panel";
    if (!status || typeof status.enabled !== "boolean" ||
        typeof status.persistence_healthy !== "boolean" || typeof status.recovery_deferred !== "boolean") {
      container.replaceChildren(card("Состояние обслуживания недоступно", "Ответ не позволяет определить, заблокирован ли допуск. Изменение режима недоступно."));
      return;
    }
    const enabled = status.enabled;
    const healthy = status.persistence_healthy;
    const deferred = status.recovery_deferred;
    panel.append(
      el("div", { className: "grid" },
        el("div", {}, el("h3", {}, "Допуск нагрузок"), badge(enabled ? "Заморожен" : "Открыт")),
        el("div", {}, el("h3", {}, "Сохранение состояния"), badge(healthy ? "Исправно" : "Неисправно")),
        el("div", {}, el("h3", {}, "Восстановление при запуске"), badge(deferred ? "Отложено" : "Не отложено"))),
      el("p", { className: "muted" }, "Последнее изменение: " + time(status.changed_at) + " · " + localizedLabel(actorLabels, status.changed_by)));
    if (!healthy) {
      panel.append(el("p", {}, "Изменения заблокированы из-за неисправности хранилища состояния. Согласуйте состояние узла перед повторной попыткой."));
    }
    if (deferred) {
      panel.append(el("p", {}, "Восстановление при запуске было отложено из-за обслуживания. Выключение режима может запустить восстановление запланированных нагрузок."));
    }
    const change = button(enabled ? "Выключить режим обслуживания" : "Включить режим обслуживания", !enabled);
    change.id = "maintenance-toggle";
    change.dataset.enabled = String(enabled);
    change.disabled = !healthy;
    panel.append(el("div", { className: "toolbar" }, change,
      el("span", { className: "muted" }, "Для изменения режима обслуживания нужен токен администратора.")));
    container.replaceChildren(panel);

    change.addEventListener("click", async () => {
      if (change.disabled) return;
      change.disabled = true;
      let attempted = false;
      try {
        const accepted = await confirm(enabled
          ? "Выключить режим обслуживания? Допуск новых нагрузок возобновится; может запуститься отложенное восстановление."
          : "Включить режим обслуживания? Допуск новых ячеек и нагрузок, а также операции запуска будут заблокированы, пока администратор не выключит режим. Работающие нагрузки не остановятся.");
        if (!accepted || !panel.isConnected) return;
        attempted = true;
        const result = await api(maintenancePath, { method: "POST", body: { enabled: !enabled } });
        if (!panel.isConnected) return;
        if (result?.enabled !== !enabled || typeof result.persistence_healthy !== "boolean" ||
            typeof result.recovery_deferred !== "boolean") {
          notify("Изменение режима обслуживания не подтверждено. Проверьте обновлённое состояние перед повторной попыткой.", "error");
        } else {
          notify(enabled ? "Режим обслуживания выключен." : "Режим обслуживания включён.", "success");
        }
      } catch (error) {
        if (panel.isConnected && error?.name !== "AbortError") {
          notify(uncertainMutation(error)
            ? "Режим обслуживания мог измениться. Проверьте обновлённое состояние перед повторной попыткой."
            : messageFor(error, "Изменение режима обслуживания", true), "error");
        }
      } finally {
        if (attempted && panel.isConnected) {
          // A failed deferred recovery can leave maintenance disabled. Read
          // authoritative state instead of guessing whether the change stuck.
          try {
            await refresh();
          } catch (_error) {
            notify("Не удалось обновить состояние обслуживания. Обновите раздел перед повторной попыткой.", "error");
          }
        }
        change.disabled = !healthy;
      }
    });
  });

  view("credentials", "Токены доступа", "Управление токенами доступа к узлу с ограниченным сроком действия.", async (container) => {
    const loading = card("Токены с ограниченными правами", "Загрузка сведений о токенах…");
    container.replaceChildren(loading);
    let records;
    try {
      records = await api(credentialsPath);
      if (!Array.isArray(records)) throw new Error("недопустимый список токенов");
      records = records.map(metadata);
    } catch (error) {
      if (loading.parentNode === container) errorCard(container, error, "Токены с ограниченными правами", true);
      return;
    }
    if (loading.parentNode !== container) return;

    const issuePanel = card("Выпустить токен доступа", "Выберите минимально необходимые права. Токен показывается один раз; его нельзя получить из списка выданных токенов.");
    const listPanel = card("Выданные токены", "Только метаданные сервера. Просроченные записи могут быть удалены при выпуске новых токенов.");
    issuePanel.id = "credential-issue-panel";
    listPanel.id = "credential-list";
    const revealSlot = el("div", {});
    revealSlot.id = "credential-reveal-slot";
    const label = el("input", { name: "label", type: "text", placeholder: "Например: monitoring-readonly" });
    label.id = "credential-label";
    label.required = true;
    label.maxLength = 64;
    label.pattern = "[A-Za-z0-9._\\-]{1,64}";
    label.autocomplete = "off";
    const role = el("select", { name: "role" },
      el("option", { value: "viewer" }, "Наблюдатель — состояние и ресурсы"),
      el("option", { value: "operator" }, "Оператор — жизненный цикл нагрузок"),
      el("option", { value: "admin" }, "Администратор — токены и управление узлом"));
    role.id = "credential-role";
    const ttl = el("input", { name: "ttl_seconds", type: "number" });
    ttl.id = "credential-ttl";
    ttl.min = "1";
    ttl.max = String(maxTTL);
    ttl.step = "1";
    ttl.value = "3600";
    ttl.required = true;
    const issue = el("button", { type: "submit", className: "btn" }, "Выпустить токен");
    issue.id = "credential-issue";
    const form = el("form", { className: "form-grid" },
      el("label", {}, "Метка", label),
      el("label", {}, "Роль", role),
      el("label", {}, "Срок действия, с (1–2 592 000)", ttl),
      el("div", { className: "toolbar" }, issue));
    form.id = "credential-issue-form";
    const { wrapper, body } = table(["Метка / ID", "Роль", "Выдан", "Истекает", "Состояние", "Действие"]);
    body.id = "credential-list-body";
    issuePanel.append(form, revealSlot);
    listPanel.append(wrapper);
    container.replaceChildren(issuePanel, listPanel);

    let busy = false;
    let activeReveal = false;
    let reconciliationRequired = false;
    async function reconcileCredentials() {
      if (!listPanel.isConnected) return;
      try {
        const updated = await api(credentialsPath);
        if (!Array.isArray(updated)) throw new Error("недопустимый список токенов");
        if (!listPanel.isConnected) return;
        records = updated.map(metadata);
        reconciliationRequired = false;
        renderList();
      } catch (error) {
        if (listPanel.isConnected && error?.name !== "AbortError") {
          reconciliationRequired = true;
          notify("Не удалось обновить сведения о токенах. Обновите раздел перед повторной попыткой изменения.", "error");
        }
      }
    }
    let revokeButtons = [];
    function syncControls() {
      const disabled = busy || activeReveal || reconciliationRequired;
      issue.disabled = disabled;
      label.disabled = disabled;
      role.disabled = disabled;
      ttl.disabled = disabled;
      for (const control of revokeButtons) control.disabled = disabled;
    }
    function renderList() {
      body.replaceChildren();
      revokeButtons = [];
      if (records.length === 0) {
        emptyRow(body, 6, "Узел не вернул токены с ограниченными правами.");
      }
      for (const record of records) {
        const expiry = Date.parse(record.expires_at);
        const expiryState = Number.isNaN(expiry) ? "Неизвестно" : expiry <= Date.now() ? "Просрочен" : "Активно";
        const revoke = button("Отозвать", true);
        revokeButtons.push(revoke);
        const id = txt(record.id);
        revoke.dataset.credentialId = id;
        const labelText = txt(record.label);
        const row = el("tr", {},
          el("td", {}, el("strong", {}, labelText), el("div", { className: "muted" }, id)),
          tableCell(roleLabel(record.role)), tableCell(time(record.issued_at)), tableCell(time(record.expires_at)),
          el("td", {}, badge(expiryState)), el("td", {}, revoke));
        row.dataset.credentialId = id;
        body.append(row);
        revoke.addEventListener("click", async () => {
          if (busy || activeReveal || reconciliationRequired) return;
          busy = true;
          syncControls();
          try {
            if (!await confirm("Отозвать токен «" + labelText + "» (" + id + ")? Он перестанет действовать немедленно. Если вы вошли с этим токеном, то потеряете доступ.")) return;
            if (!listPanel.isConnected) return;
            await api(credentialsPath + "/" + encodeURIComponent(id), { method: "DELETE" });
            if (!listPanel.isConnected) return;
            records = records.filter((candidate) => candidate.id !== record.id);
            renderList();
            notify("Токен отозван.", "success");
            // Revalidate the bearer immediately. Revoking the current
            // credential must not leave the UI pretending it is signed in.
            await reconcileCredentials();
          } catch (error) {
            if (!listPanel.isConnected || error?.name === "AbortError") return;
            if (uncertainMutation(error) || error?.status === 404) {
              notify("Результат отзыва не подтверждён. Проверьте обновлённый список токенов перед повторной попыткой.", "error");
              await reconcileCredentials();
            } else {
              notify(messageFor(error, "Отзыв токена", true), "error");
            }
          } finally {
            busy = false;
            syncControls();
          }
        });
      }
      syncControls();
    }

    function showIssuedToken(tokenValue) {
      if (typeof tokenValue !== "string" || tokenValue.length === 0) {
        notify("Ответ на выпуск не содержит действительного токена. Проверьте список токенов перед повторной попыткой.", "error");
        return;
      }
      const reveal = card("Сохраните токен сейчас", "Токен предоставляется только сейчас. Скопируйте его в защищённое хранилище, затем закройте окно. Страница не сохраняет токен.");
      reveal.id = "credential-reveal";
      const tokenText = el("code", {}, tokenValue);
      tokenValue = "";
      tokenText.id = "issued-token";
      const copy = button("Скопировать токен");
      copy.id = "credential-copy";
      const dismiss = button("Скрыть токен");
      dismiss.id = "credential-dismiss";
      reveal.append(el("p", {}, tokenText), el("div", { className: "toolbar" }, copy, dismiss));
      revealSlot.replaceChildren(reveal);
      activeReveal = true;
      syncControls();

      // Retain the secret only in the visible local DOM. Dismissal, page
      // navigation (including browser back/forward cache), or view teardown
      // removes the text and all references owned by this reveal.
      let observer;
      const dispose = () => {
        tokenText.textContent = "";
        reveal.remove();
        if (observer) observer.disconnect();
        window.removeEventListener("pagehide", dispose);
        activeReveal = false;
        syncControls();
      };
      observer = new MutationObserver(() => {
        if (!reveal.isConnected) dispose();
      });
      observer.observe(document.documentElement, { childList: true, subtree: true });
      window.addEventListener("pagehide", dispose, { once: true });
      dismiss.addEventListener("click", dispose);
      copy.addEventListener("click", async () => {
        copy.disabled = true;
        try {
          if (!tokenText.textContent) return;
          if (!navigator.clipboard || typeof navigator.clipboard.writeText !== "function") throw new Error("буфер обмена недоступен");
          await navigator.clipboard.writeText(tokenText.textContent);
          notify("Токен скопирован. Не раскрывайте содержимое буфера обмена.", "success");
        } catch (_error) {
          // Explicit user copy action, never an automatic copy. If the
          // browser lacks clipboard access, select the token for manual copy.
          if (tokenText.isConnected && tokenText.textContent) {
            const selection = window.getSelection();
            if (selection) {
              const range = document.createRange();
              range.selectNodeContents(tokenText);
              selection.removeAllRanges();
              selection.addRange(range);
            }
            notify("Буфер обмена недоступен. Скопируйте выделенный токен вручную.", "info");
          }
        } finally {
          copy.disabled = false;
        }
      });
      // Do not retain the issued token in records, API requests, notifications,
      // storage, or a long-lived application object.
    }

    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      if (busy || activeReveal || reconciliationRequired) return;
      const name = label.value.trim();
      const selectedRole = role.value;
      const seconds = Number(ttl.value);
      if (!/^[A-Za-z0-9._-]{1,64}$/.test(name) ||
          !["viewer", "operator", "admin"].includes(selectedRole) ||
          !Number.isSafeInteger(seconds) || seconds < 1 || seconds > maxTTL) {
        notify("Для метки используйте 1–64 латинские буквы, цифры или ._-, выберите допустимую роль и срок от 1 до 2 592 000 целых секунд.", "error");
        return;
      }
      busy = true;
      syncControls();
      try {
        if (!await confirm("Выпустить токен «" + name + "» с ролью «" + roleLabel(selectedRole) + "» на " + seconds + " с? " +
          (selectedRole === "admin" ? "Токен предоставляет административные права на весь узел. " : "") +
          "Сохраните одноразово отображаемый токен в защищённом месте.")) return;
        if (!issuePanel.isConnected) return;
        let response = await api(credentialsPath, { method: "POST", body: {
          label: name, role: selectedRole, ttl_seconds: seconds
        }});
        if (!issuePanel.isConnected) return;
        let issuedToken = response?.token;
        const issued = metadata(response?.credential);
        response = null;
        if (issued.label !== name || issued.role !== selectedRole ||
            typeof issuedToken !== "string" || !/^ic_[0-9a-f]{64}$/.test(issuedToken)) {
          issuedToken = "";
          throw new Error("недопустимый ответ выпуска токена");
        }
        records = records.filter((record) => record.id !== issued.id);
        records.push(issued);
        renderList();
        showIssuedToken(issuedToken);
        issuedToken = "";
        label.value = "";
        notify("Токен выпущен.", "success");
        // The server prunes expired credentials during issuance. Refresh just
        // the metadata while preserving the explicit one-time reveal.
        await reconcileCredentials();
      } catch (error) {
        if (!issuePanel.isConnected || error?.name === "AbortError") return;
        if (uncertainMutation(error) || !error?.status) {
          notify("Результат выпуска не подтверждён. Проверьте обновлённый список и отзовите непригодный токен перед повторной попыткой.", "error");
          await reconcileCredentials();
        } else {
          notify(messageFor(error, "Выпуск токена", true), "error");
        }
      } finally {
        busy = false;
        syncControls();
      }
    });
    renderList();
  });

  view("audit", "Журнал аудита", "Просмотр и экспорт событий аудита узла через API с аутентификацией.", async (container) => {
    const scopeCurrent = IC.captureScope();
    const panel = card("События аудита", "Сначала последние сохранённые события. Размер каждой страницы ограничен; старые страницы могут стать недоступны при ротации журнала. Этот локальный журнал не имеет независимой защиты от подделки.");
    panel.id = "audit-panel";
    const pageSizes = [10, 50, 100, 200];
    const limit = el("select", { name: "limit" },
      ...pageSizes.map((number) => el("option", { value: String(number) }, String(number))));
    limit.id = "audit-limit";
    limit.value = "100";
    const outcome = el("select", { name: "outcome" },
      el("option", { value: "" }, "Все результаты"),
      el("option", { value: "success" }, "Успех"),
      el("option", { value: "denied" }, "Отказано"),
      el("option", { value: "failure" }, "Ошибка"));
    outcome.id = "audit-outcome";
    // Only fixed localized actions become options; other/unknown wire values
    // share one group and are never copied into new controls.
    const knownAction = value => typeof value === "string" && value !== "unknown" && Object.hasOwn(actionLabels,value);
    const action = el("select", { id: "audit-action", name: "action" },
      el("option", { value: "" }, "Все действия"),
      ...Object.keys(actionLabels).filter(knownAction).map(key =>
        el("option", { value: key }, actionLabels[key])),
      el("option", { value: "__other__" }, "Другие / неизвестные"));
    const clear = el("button", { id: "audit-clear-filters", className: "btn", type: "button" }, "Сбросить фильтры");
    const search = el("input", { name: "search", type: "search", maxlength: 128, placeholder: "Участник, действие, цель, ID запроса…" });
    search.id = "audit-search";
    search.autocomplete = "off";
    const newest = button("Последние");
    newest.id = "audit-reload";
    const older = button("Более ранние");
    older.id = "audit-older";
    const download = button("Скачать страницу JSON");
    download.id = "audit-download";
    const summary = el("p", { className: "muted", "aria-live": "polite" }, "Загрузка событий аудита…");
    summary.id = "audit-summary";
    const { wrapper, body } = table(["Время", "Результат", "Участник / источник", "Действие / цель", "ID запроса", "Подробности"]);
    body.id = "audit-events";
    panel.append(
      el("div", { className: "toolbar" },
        el("label", {}, "Размер страницы ", limit),
        el("label", {}, "Результат ", outcome),
        el("label", {}, "Действие ", action),
        el("label", {}, "Поиск ", search), clear, newest, older, download),
      summary, wrapper,
      el("p", { className: "muted" }, "Скачивается вся полученная страница, а не только результаты фильтра. События аудита содержат конфиденциальную информацию об операциях; храните экспорт в защищённом месте."));
    container.replaceChildren(panel);

    let events = [];
    let cursor = null;
    let page = 1;
    let loaded = false;
    let pending = false;
    const current = () => scopeCurrent() && panel.isConnected;
    function syncControls() {
      newest.disabled = pending;
      limit.disabled = pending;
      older.disabled = pending || !loaded || cursor === null;
      download.disabled = pending || !loaded;
      outcome.disabled = action.disabled = search.disabled = clear.disabled = pending || !loaded;
    }
    function applyFilters() {
      if (!loaded || !current()) return;
      const needle = search.value.slice(0,128).trim().toLowerCase();
      const filtered = events.filter((entry) => {
        if (outcome.value && entry.outcome !== outcome.value) return false;
        if (action.value === "__other__" ? knownAction(entry.action) :
            action.value && (!knownAction(action.value) || entry.action !== action.value)) return false;
        return !needle || [entry.ts, entry.outcome, entry.actor, entry.source, entry.action, entry.target, entry.request_id, entry.detail,
          localizedLabel(outcomeLabels, entry.outcome), localizedLabel(actorLabels, entry.actor),
          localizedLabel(sourceLabels, entry.source), auditAction(entry.action), localizedLabel(detailLabels, entry.detail)]
          .some((value) => txt(value).toLowerCase().includes(needle));
      });
      summary.dataset.status = "ready";
      summary.dataset.page = String(page);
      summary.dataset.count = String(events.length);
      summary.dataset.filtered = String(filtered.length);
      summary.textContent = "Страница " + page + ": показано " + filtered.length + " из " + events.length +
        " полученных событий. Фильтры действуют только на этой странице." + (cursor === null ? " Более ранних сохранённых событий нет." : "");
      body.replaceChildren();
      if (!filtered.length) {
        emptyRow(body, 6, events.length ? "Нет событий, соответствующих фильтрам." : "API аудита не вернул событий.");
      }
      for (const entry of filtered) {
        body.append(el("tr", {},
          tableCell(time(entry.ts)),
          el("td", {}, badge(localizedLabel(outcomeLabels, entry.outcome))),
          el("td", {}, el("strong", {}, localizedLabel(actorLabels, entry.actor)), el("div", { className: "muted" }, localizedLabel(sourceLabels, entry.source))),
          el("td", {}, el("strong", {}, auditAction(entry.action)), el("div", { className: "muted" }, txt(entry.target))),
          tableCell(entry.request_id), tableCell(localizedLabel(detailLabels, entry.detail))));
      }
    }
    async function loadEvents(before = null, number = 1) {
      if (pending || !current()) return;
      pending = true;
      loaded = false;
      events = [];
      cursor = null;
      body.replaceChildren();
      syncControls();
      summary.dataset.status = "loading";
      delete summary.dataset.page;
      delete summary.dataset.count;
      delete summary.dataset.filtered;
      summary.textContent = "Загрузка событий аудита…";
      try {
        const selected = Number(limit.value);
        const count = pageSizes.includes(selected) ? selected : 100;
        const params = new URLSearchParams({ limit: String(count) });
        if (before !== null) params.set("before", before);
        const result = await api("/v1/audit/page?" + params.toString());
        if (!result || !Array.isArray(result.events) || result.events.length > count ||
            result.events.some((entry) => !entry || typeof entry !== "object" || Array.isArray(entry)) ||
            !(result.next_cursor === null || (typeof result.next_cursor === "string" &&
              result.next_cursor.length > 0 && result.next_cursor.length <= 2048))) {
          throw new Error("недопустимая страница аудита");
        }
        if (!current()) return;
        events = result.events;
        cursor = result.next_cursor;
        page = number;
        loaded = true;
        applyFilters();
      } catch (error) {
        if (!current()) return;
        summary.dataset.status = error?.status === 403 ? "denied" : error?.status === 410 ? "expired" : "error";
        summary.textContent = error?.status === 410
          ? "Эта страница журнала устарела. Нажмите «Последние», чтобы начать заново с сохранённых записей."
          : messageFor(error, "Журнал аудита", true);
      } finally {
        pending = false;
        if (current()) syncControls();
      }
    }
    newest.addEventListener("click", () => loadEvents());
    older.addEventListener("click", () => { if (loaded && cursor !== null) loadEvents(cursor, page + 1); });
    limit.addEventListener("change", () => loadEvents());
    outcome.addEventListener("change", applyFilters);
    search.addEventListener("input", applyFilters);
    action.addEventListener("change", applyFilters);
    clear.addEventListener("click", () => {
      if (!loaded || pending || !current()) return;
      outcome.value = action.value = search.value = "";
      applyFilters();
    });
    download.addEventListener("click", () => {
      if (!loaded || pending || !current()) return;
      // Only a locally generated blob, never a server-controlled href or
      // external destination. The operator explicitly chooses to persist
      // this bounded page; no audit data goes into browser storage.
      let url;
      try {
        const blob = new Blob([JSON.stringify({events, next_cursor: cursor}, null, 2) + "\n"], { type: "application/json" });
        url = URL.createObjectURL(blob);
        const link = document.createElement("a");
        link.href = url;
        link.download = "ironcell-audit-page.json";
        panel.append(link);
        try { link.click(); } finally { link.remove(); }
      } catch (_error) {
        notify("Не удалось скачать страницу. Повторите попытку или воспользуйтесь экспортом через CLI с аутентификацией.", "error");
      } finally {
        if (url) setTimeout(() => URL.revokeObjectURL(url), 1000);
      }
    });
    syncControls();
    await loadEvents();
  });
})();
