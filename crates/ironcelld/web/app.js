/* SPDX-License-Identifier: AGPL-3.0-only */
/* Local console shell. All data is rendered as text; bearer credentials live
 * only in this closure and are never placed in URLs or browser storage. */
(() => {
  "use strict";

  const views = new Map();
  const numberFormat = new Intl.NumberFormat("ru-RU");
  const CANCELLED = "Раздел изменён; запрос прерван.";
  const validMethods = new Set(["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"]);
  const safeAttributes = new Set([
    "id", "class", "name", "type", "placeholder", "value", "title", "role",
    "for", "scope", "colspan", "rowspan", "min", "max", "step", "maxlength",
    "minlength", "rows", "cols", "size", "autocomplete", "autocapitalize",
    "spellcheck", "inputmode", "pattern", "tabindex", "disabled", "required",
    "readonly", "checked", "selected", "multiple", "hidden", "open",
  ]);
  const blockedTags = new Set(["script", "iframe", "object", "embed", "base", "meta", "link", "style"]);
  let token = "";
  let signedIn = false;
  let initialized = false;
  let loginBusy = false;
  let sessionVersion = 0;
  let viewVersion = 0;
  let activeView = "dashboard";
  let snapshotTarget = null;
  let cellTarget = null;
  let scope = new AbortController();
  let pendingConfirm = null;
  let sessionIdentity = null;
  let dom = null;
  const notificationTimers = new Set();

  function appendChild(element, child) {
    if (child === null || child === undefined || child === false) return;
    if (Array.isArray(child)) {
      for (const item of child) appendChild(element, item);
    } else if (child instanceof Node) {
      element.appendChild(child);
    } else {
      element.appendChild(document.createTextNode(String(child)));
    }
  }

  function el(tag, attrs = {}, ...children) {
    const name = String(tag).toLowerCase();
    if (!/^[a-z][a-z0-9-]*$/.test(name) || blockedTags.has(name)) throw new Error("Неподдерживаемый элемент");
    const element = document.createElement(name);
    for (const [rawKey, value] of Object.entries(attrs || {})) {
      if (value === undefined || value === null || (value === false && !rawKey.startsWith("aria-"))) continue;
      if (rawKey === "className") {
        element.className = String(value);
      } else if (rawKey === "textContent") {
        element.textContent = String(value);
      } else if (rawKey === "dataset" && typeof value === "object") {
        for (const [dataKey, dataValue] of Object.entries(value)) {
          if (!/^[a-z][a-zA-Z0-9]*$/.test(dataKey)) throw new Error("Неподдерживаемый атрибут данных");
          const attr = "data-" + dataKey.replace(/[A-Z]/g, c => "-" + c.toLowerCase());
          element.setAttribute(attr, String(dataValue));
        }
      } else if (/^on[A-Z][A-Za-z]*$/.test(rawKey) && typeof value === "function") {
        element.addEventListener(rawKey.slice(2).toLowerCase(), value);
      } else {
        const key = rawKey === "htmlFor" ? "for" : rawKey.toLowerCase();
        if (!safeAttributes.has(key) && !/^(data|aria)-[a-z0-9-]+$/.test(key)) {
          throw new Error("Неподдерживаемый атрибут элемента");
        }
        // ARIA false is data, not a boolean HTML attribute.
        if (typeof value === "boolean" && !key.startsWith("aria-")) {
          if (value) element.setAttribute(key, "");
        } else {
          element.setAttribute(key, String(value));
        }
      }
    }
    for (const child of children) appendChild(element, child);
    return element;
  }

  function format(value) {
    if (value === null || value === undefined || value === "") return "—";
    if (typeof value === "boolean") return value ? "Да" : "Нет";
    if (typeof value === "number") return Number.isFinite(value) ? numberFormat.format(value) : "—";
    if (typeof value === "string") return value;
    return "—";
  }

  class ApiError extends Error {
    constructor(status, message, requestId = "") {
      super(message);
      this.name = "ApiError";
      this.status = status;
      this.requestId = requestId;
    }
  }

  function interrupted() {
    const error = new ApiError(0, CANCELLED);
    error.name = "AbortError";
    return error;
  }

  function statusMessage(status) {
    const messages = {
      400: "Узел отклонил запрос. Проверьте введённые данные.",
      401: "Токен доступа недействителен, отозван или просрочен.",
      403: "Недостаточно прав для этого действия.",
      404: "Запрошенный ресурс недоступен на этом узле.",
      405: "Узел не поддерживает эту операцию.",
      409: "Запрошенное изменение несовместимо с текущим состоянием узла.",
      413: "Размер запроса превышает допустимый предел.",
      422: "Узел не смог проверить указанную конфигурацию.",
      429: "Узел ограничивает частоту запросов. Повторите попытку чуть позже.",
      500: "На узле произошла внутренняя ошибка.",
      502: "Внешний сервис вернул некорректный ответ.",
      503: "Узел не готов выполнить эту операцию.",
      504: "На узле истекло время ожидания операции.",
    };
    return messages[status] || "API управления вернул HTTP " + status + ".";
  }

  function validBearer(value) {
    return typeof value === "string" && value.length > 0 && value.length <= 1024
      && !/[\s\u0000-\u001f\u007f]/.test(value);
  }

  function resetScope() {
    scope.abort();
    scope = new AbortController();
  }

  function replaceToken(value) {
    token = value;
    snapshotTarget = null;
    cellTarget = null;
    displayIdentity(null);
    sessionVersion++;
    resetScope();
  }

  // Private policy used only by the selected-init observation method.
  // JSON.parse alone collapses duplicate object keys (including escaped
  // equivalents). This bounded scanner accepts only the two object
  // levels and primitive JSON values of the closed observation receipt.
  const INIT_OBSERVATION_POLICY = Symbol("init observation");
  const INIT_OBSERVATION_DEADLINE_MS = 7000;
  function observationResponseError() {
    const error = new ApiError(0, "Не удалось подтвердить формат ответа наблюдения.");
    error.name = "ObservationResponseError";
    return error;
  }
  function parseInitObservation(raw) {
    const result = JSON.parse(raw);
    const stringToken = /"(?:[^"\\\u0000-\u001f]|\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4}))*"/y;
    const primitiveToken = /(?:true|false|null|-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?)/y;
    let offset = 0;
    function space() { while (/[ \t\r\n]/.test(raw[offset] || "") && offset < raw.length) offset++; }
    function take(char) {
      space();
      if (raw[offset] !== char) throw observationResponseError();
      offset++;
    }
    function readToken(pattern) {
      space(); pattern.lastIndex = offset;
      const match = pattern.exec(raw);
      if (!match) throw observationResponseError();
      offset = pattern.lastIndex;
      return match[0];
    }
    function object(depth) {
      if (depth > 1) throw observationResponseError();
      take("{");
      const keys = new Set();
      space();
      if (raw[offset] === "}") { offset++; return; }
      while (true) {
        const name = JSON.parse(readToken(stringToken));
        if (keys.has(name)) throw observationResponseError();
        keys.add(name);
        take(":"); space();
        // Keep version's raw numeric token identical to the Rust u64
        // receipt. JSON.parse would round some fractions to Number(1).
        if (depth === 1 && name === "version") {
          if (readToken(primitiveToken) !== "1") throw observationResponseError();
        } else if (raw[offset] === "{") object(depth + 1);
        else if (raw[offset] === '"') readToken(stringToken);
        else readToken(primitiveToken);
        space();
        if (raw[offset] === "}") { offset++; return; }
        take(",");
      }
    }
    object(0); space();
    if (offset !== raw.length) throw observationResponseError();
    return result;
  }

  const SNAPSHOT_IMPORT_POLICY = Symbol("snapshot import");
  const SNAPSHOT_IMPORT_DEADLINE_MS = 240000;
  function snapshotImportResponseError() {
    const error = new ApiError(0, "Результат импорта не подтверждён. Проверьте реестр; не повторяйте запрос автоматически.");
    error.name = "SnapshotImportResponseError";
    return error;
  }
  // Exact bounded JSON receipt, including duplicate (escaped-equivalent)
  // keys and raw numeric framing. Only root object + workloads array of
  // objects is allowed; deeper arbitrary data is never accepted.
  function parseSnapshotImport(raw) {
    const result = JSON.parse(raw);
    const stringToken = /"(?:[^"\\\u0000-\u001f]|\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4}))*"/y;
    const integerToken = /(?:0|[1-9]\d*)/y;
    let offset = 0;
    function space() { while (offset < raw.length && /[ \t\r\n]/.test(raw[offset])) offset++; }
    function take(char) {
      space(); if (raw[offset] !== char) throw snapshotImportResponseError(); offset++;
    }
    function token(pattern) {
      space(); pattern.lastIndex = offset;
      const match = pattern.exec(raw); if (!match) throw snapshotImportResponseError();
      offset = pattern.lastIndex; return match[0];
    }
    function object(workload) {
      take("{"); const keys = new Set(); space();
      if (raw[offset] === "}") { offset++; return; }
      while (true) {
        const name = JSON.parse(token(stringToken));
        if (keys.has(name)) throw snapshotImportResponseError();
        keys.add(name); take(":"); space();
        if (!workload && name === "workloads") {
          take("["); space();
          if (raw[offset] !== "]") {
            while (true) {
              object(true); space();
              if (raw[offset] === "]") break;
              take(",");
            }
          }
          take("]");
        } else if (!workload && name === "schema_version") {
          if (token(integerToken) !== "1") throw snapshotImportResponseError();
        } else if (!workload && name === "disk_bytes") {
          const value = Number(token(integerToken));
          if (!Number.isSafeInteger(value) || value < 1 || value > 1099511627776) throw snapshotImportResponseError();
        } else token(stringToken);
        space(); if (raw[offset] === "}") { offset++; return; } take(",");
      }
    }
    object(false); space();
    if (offset !== raw.length) throw snapshotImportResponseError();
    return result;
  }

  const BACKUP_INVENTORY_POLICY = Symbol("backup inventory");
  const BACKUP_INVENTORY_DEADLINE_MS = 10000;
  function backupInventoryResponseError() {
    const error = new ApiError(0, "Инвентаризация снимков не подтверждена. Нет достоверных итогов.");
    error.name = "BackupInventoryResponseError";
    return error;
  }
  // Reject duplicate decoded keys and unsafe/non-canonical integers prior to
  // closed schema validation. Bound the depth and collection sizes.
  function parseBackupInventory(raw) {
    const stringToken = /"(?:[^"\\\u0000-\u001f]|\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4}))*"/y;
    const integerToken = /(?:0|[1-9]\d*)/y;
    let offset = 0;
    function space() { while (offset < raw.length && /[ \t\r\n]/.test(raw[offset])) offset++; }
    function take(char) {
      space(); if (raw[offset] !== char) throw backupInventoryResponseError(); offset++;
    }
    function token(pattern) {
      space(); pattern.lastIndex = offset;
      const match = pattern.exec(raw); if (!match) throw backupInventoryResponseError();
      offset = pattern.lastIndex; return match[0];
    }
    function value(depth) {
      if (depth > 5) throw backupInventoryResponseError();
      space();
      if (raw[offset] === "{") {
        take("{"); const keys = new Set(); space();
        if (raw[offset] === "}") { offset++; return; }
        while (true) {
          const key = JSON.parse(token(stringToken));
          if (keys.has(key) || keys.size >= 7) throw backupInventoryResponseError();
          keys.add(key); take(":"); value(depth+1); space();
          if (raw[offset] === "}") { offset++; return; } take(",");
        }
      } else if (raw[offset] === "[") {
        take("["); space();
        if (raw[offset] === "]") { offset++; return; }
        let count = 0;
        while (true) {
          if (++count > 1024) throw backupInventoryResponseError();
          value(depth+1); space();
          if (raw[offset] === "]") { offset++; return; } take(",");
        }
      } else if (raw[offset] === '"') token(stringToken);
      else if (raw.startsWith("true", offset)) offset += 4;
      else if (raw.startsWith("false", offset)) offset += 5;
      else if (raw.startsWith("null", offset)) offset += 4;
      else if (!Number.isSafeInteger(Number(token(integerToken)))) throw backupInventoryResponseError();
    }
    value(0); space();
    if (offset !== raw.length) throw backupInventoryResponseError();
    return JSON.parse(raw);
  }

  const WORKLOAD_LOG_POLICY = Symbol("workload logs");
  function workloadLogResponseError() {
    const error = new ApiError(0, "Формат или размер ответа журнала не подтверждён.");
    error.name = "WorkloadLogResponseError";
    return error;
  }
  // The log wire is one closed object of two strings. Scan bounded tokens
  // before accepting them; JSON.parse of an entire object drops duplicate
  // decoded names. A linear string scan avoids recursion on long log text.
  function parseWorkloadLogs(raw, expectedName) {
    if (typeof raw !== "string" || raw.length > 1048576) throw workloadLogResponseError();
    let offset = 0;
    function space() { while (offset < raw.length && /[ \t\r\n]/.test(raw[offset])) offset++; }
    function take(char) {
      space(); if (raw[offset] !== char) throw workloadLogResponseError(); offset++;
    }
    function string() {
      space();
      const start = offset;
      if (raw[offset++] !== '"') throw workloadLogResponseError();
      while (offset < raw.length) {
        const c = raw[offset++];
        if (c === '"') return JSON.parse(raw.slice(start, offset));
        if (c === "\\") offset++;
      }
      throw workloadLogResponseError();
    }
    const result = {};
    take("{");
    for (let i=0; i<2; i++) {
      if (i) take(",");
      const key = string();
      if (!["name","logs"].includes(key) || Object.hasOwn(result,key)) throw workloadLogResponseError();
      take(":"); result[key] = string();
    }
    take("}"); space();
    if (offset !== raw.length || result.name !== expectedName || typeof result.logs !== "string") throw workloadLogResponseError();
    return result;
  }

  async function api(path, { method = "GET", body, responseLimit } = {}, observationPolicy = null) {
    const initObservation = observationPolicy?.marker === INIT_OBSERVATION_POLICY;
    const snapshotImport = observationPolicy?.marker === SNAPSHOT_IMPORT_POLICY;
    const backupInventory = observationPolicy?.marker === BACKUP_INVENTORY_POLICY;
    const workloadLog = observationPolicy?.marker === WORKLOAD_LOG_POLICY;
    const strictReceipt = initObservation || snapshotImport || backupInventory || workloadLog;
    const strictError = initObservation ? observationResponseError : backupInventory ? backupInventoryResponseError :
      workloadLog ? workloadLogResponseError : snapshotImportResponseError;
    if (!token) throw new ApiError(401, "Подключитесь к узлу, прежде чем отправлять запрос.");
    if (typeof path !== "string" || !path.startsWith("/v1/") || /[\\\u0000-\u001f\u007f]/.test(path)) {
      throw new ApiError(0, "Недопустимый путь API управления.");
    }
    let url;
    try {
      url = new URL(path, window.location.origin);
    } catch {
      throw new ApiError(0, "Недопустимый путь API управления.");
    }
    if (url.origin !== window.location.origin || !url.pathname.startsWith("/v1/")
        || url.hash || url.username || url.password) {
      throw new ApiError(0, "Недопустимый путь API управления.");
    }
    // Never use a query parameter or resource path to carry the session bearer.
    for (const key of url.searchParams.keys()) {
      if (/^(token|access_token|authorization|password|secret|bearer)$/i.test(key)) {
        throw new ApiError(0, "Токены доступа запрещено передавать в URL API.");
      }
    }
    if (token.length >= 16) {
      let decoded;
      try { decoded = decodeURIComponent(url.pathname + url.search); } catch {
        throw new ApiError(0, "Недопустимый путь API управления.");
      }
      if (decoded.includes(token)) throw new ApiError(0, "Токены доступа запрещено передавать в URL API.");
    }
    const verb = typeof method === "string" ? method.toUpperCase() : "";
    if (!validMethods.has(verb) || (body !== undefined && (verb === "GET" || verb === "HEAD"))) {
      throw new ApiError(0, "Недопустимый метод API управления.");
    }

    const capturedSession = sessionVersion;
    const capturedView = viewVersion;
    const signal = strictReceipt ? observationPolicy.signal : scope.signal;
    const live = () => !signal.aborted && capturedSession === sessionVersion && capturedView === viewVersion;
    const headers = { "Accept": "application/json", "Authorization": "Bearer " + token };
    const options = {
      method: verb, headers, signal, credentials: "omit", redirect: "error",
      cache: "no-store", mode: "same-origin", referrerPolicy: "no-referrer",
    };
    if (body !== undefined) {
      headers["Content-Type"] = "application/json";
      try { options.body = JSON.stringify(body); } catch {
        throw new ApiError(0, "Не удалось сформировать запрос.");
      }
    }
    if (responseLimit !== undefined && (!Number.isSafeInteger(responseLimit) || responseLimit < 1 || responseLimit > 1048576)) {
      throw new ApiError(0, "Недопустимый предел размера ответа API управления.");
    }
    let response, raw;
    try {
      response = await fetch(url.pathname + url.search, options);
      if (strictReceipt && response.ok && (response.status !== (snapshotImport ? 201 : 200) ||
          ((snapshotImport || backupInventory || workloadLog) && response.headers.get("content-type") !== "application/json"))) {
        // Never accept another successful-looking status (e.g. partial 206).
        void response.body?.cancel().catch(() => {});
        throw strictError();
      }
      if (response.status === 204 || response.status === 205 || verb === "HEAD") {
        raw = "";
      } else if (responseLimit !== undefined && response.body) {
        const reader = response.body.getReader();
        // Observation wire is canonical UTF-8 JSON: preserve an initial BOM
        // for the JSON parser to reject. Other endpoint behavior is unchanged.
        const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: strictReceipt });
        let received = 0;
        raw = "";
        try {
          while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            received += value.byteLength;
            if (received > responseLimit) {
              if (strictReceipt) {
                void reader.cancel().catch(() => {});
                throw strictError();
              }
              await reader.cancel();
              throw new ApiError(0, "Размер ответа API управления превысил допустимый предел.");
            }
            try { raw += decoder.decode(value, { stream: true }); }
            catch (error) {
              if (strictReceipt) {
                void reader.cancel().catch(() => {});
                throw strictError();
              }
              throw error;
            }
          }
          try { raw += decoder.decode(); }
          catch (error) {
            if (strictReceipt) {
              void reader.cancel().catch(() => {});
              throw strictError();
            }
            throw error;
          }
        } finally { reader.releaseLock(); }
      } else {
        raw = strictReceipt ? "" : await response.text();
      }
    } catch (error) {
      if (!live()) throw interrupted();
      if ((initObservation && error?.name === "ObservationResponseError") ||
          (snapshotImport && error?.name === "SnapshotImportResponseError") ||
          (backupInventory && error?.name === "BackupInventoryResponseError") ||
          (workloadLog && error?.name === "WorkloadLogResponseError")) throw error;
      setConnection(false);
      throw new ApiError(0, "Не удалось связаться с API управления. Проверьте подключение к узлу.");
    }
    if (!live()) throw interrupted();

    let data = null;
    if (initObservation && response.status === 200) {
      try { data = parseInitObservation(raw); } catch { throw observationResponseError(); }
    } else if (backupInventory && response.status === 200) {
      try { data = parseBackupInventory(raw); } catch { throw backupInventoryResponseError(); }
    } else if (workloadLog && response.status === 200) {
      try { data = parseWorkloadLogs(raw, observationPolicy.expectedName); } catch { throw workloadLogResponseError(); }
    } else if (snapshotImport && response.status === 201) {
      try { data = parseSnapshotImport(raw); } catch { throw snapshotImportResponseError(); }
    } else if (raw) {
      try { data = JSON.parse(raw); } catch {
        if (response.ok) throw new ApiError(response.status, "Узел вернул неожиданный ответ.");
      }
    }
    if (!response.ok) {
      // Only a UUID-shaped request ID is copied from error responses; raw
      // daemon/subprocess error details may contain workload secrets.
      const id = typeof data?.request_id === "string" && /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(data.request_id)
        ? data.request_id : "";
      const error = new ApiError(response.status, statusMessage(response.status), id);
      if (response.status === 401 && signedIn) endSession(error.message);
      throw error;
    }
    if (!live()) throw interrupted();
    if (signedIn) setConnection(true);
    return data;
  }

  // Only this fixed GET gets the additional explicit deadline, receipt
  // constraints and selected-operation cancellation. Keep the existing API
  // auth, same-origin headers, error handling and view/session scope.
  async function observeInitSecurity(name, cancelSignal) {
    if (typeof name !== "string" || !/^[a-z0-9][a-z0-9-]{0,47}$/.test(name) ||
        /[\r\n]/.test(name) || !(cancelSignal instanceof AbortSignal)) throw observationResponseError();
    const deadline = new AbortController();
    const viewSignal = scope.signal;
    const signal = AbortSignal.any([viewSignal, cancelSignal, deadline.signal]);
    if (signal.aborted) throw interrupted();
    const timer = setTimeout(() => deadline.abort(), INIT_OBSERVATION_DEADLINE_MS);
    let cancelWait;
    const interruptedWait = new Promise((_, reject) => {
      cancelWait = () => {
        if (deadline.signal.aborted && !cancelSignal.aborted && !viewSignal.aborted) {
          const error = new ApiError(0, "Истёк срок ожидания наблюдения.");
          error.name = "ObservationTimeout";
          reject(error);
        } else reject(interrupted());
      };
      signal.addEventListener("abort", cancelWait, { once: true });
    });
    try {
      // Racing the cancellation also bounds UI wait if a transport
      // implementation resolves late or ignores the abort signal.
      return await Promise.race([
        api("/v1/containers/" + encodeURIComponent(name) + "/security", {method:"GET",responseLimit:4096},
            {marker:INIT_OBSERVATION_POLICY,signal}),
        interruptedWait,
      ]);
    } finally {
      clearTimeout(timer);
      signal.removeEventListener("abort",cancelWait);
    }
  }

  // Fixed import route only. Timeout/cancellation does not establish that
  // the daemon stopped an already-posted mutation; caller must reconcile.
  async function importSnapshot(cell, id, disk, manifest) {
    const slug = value => typeof value === "string" && /^[a-z0-9][a-z0-9-]{0,47}$/.test(value) && !/[\r\n]/.test(value);
    const digest = value => typeof value === "string" && /^[0-9a-f]{64}$/.test(value) && !/[\r\n]/.test(value);
    if (!slug(cell) || !slug(id) || !digest(disk) || !digest(manifest)) throw snapshotImportResponseError();
    if (sessionIdentity?.role !== "admin" || (sessionIdentity.expires_at && Date.parse(sessionIdentity.expires_at) <= Date.now())) {
      throw new ApiError(403, statusMessage(403));
    }
    const deadline = new AbortController();
    const viewSignal = scope.signal;
    const signal = AbortSignal.any([viewSignal, deadline.signal]);
    if (signal.aborted) throw interrupted();
    const timer = setTimeout(() => deadline.abort(), SNAPSHOT_IMPORT_DEADLINE_MS);
    let cancelWait;
    const interruptedWait = new Promise((_, reject) => {
      cancelWait = () => reject(viewSignal.aborted ? interrupted() : snapshotImportResponseError());
      signal.addEventListener("abort", cancelWait, {once:true});
    });
    try {
      return await Promise.race([
        api("/v1/cells/" + encodeURIComponent(cell) + "/snapshots/" + encodeURIComponent(id) + "/import",
          {method:"POST",body:{expected_sha256:disk,expected_manifest_sha256:manifest},responseLimit:262144},
          {marker:SNAPSHOT_IMPORT_POLICY,signal}),
        interruptedWait,
      ]);
    } finally { clearTimeout(timer); signal.removeEventListener("abort",cancelWait); }
  }

  async function readBackupInventory() {
    if (sessionIdentity?.role !== "admin" || (sessionIdentity.expires_at && Date.parse(sessionIdentity.expires_at) <= Date.now())) {
      throw new ApiError(403, statusMessage(403));
    }
    const deadline = new AbortController();
    const viewSignal = scope.signal;
    const signal = AbortSignal.any([viewSignal, deadline.signal]);
    if (signal.aborted) throw interrupted();
    const timer = setTimeout(() => deadline.abort(), BACKUP_INVENTORY_DEADLINE_MS);
    let cancelWait;
    const interruptedWait = new Promise((_, reject) => {
      cancelWait = () => reject(viewSignal.aborted ? interrupted() : backupInventoryResponseError());
      signal.addEventListener("abort", cancelWait, {once:true});
    });
    try {
      return await Promise.race([
        api("/v1/snapshots/inventory?schema=2", {method:"GET",responseLimit:262144},
          {marker:BACKUP_INVENTORY_POLICY,signal}),
        interruptedWait,
      ]);
    } finally { clearTimeout(timer); signal.removeEventListener("abort",cancelWait); }
  }

  // Private policy for the fixed log GET only; ordinary API responses retain
  // their existing behavior. The caller still rechecks the owner and scope.
  async function readWorkloadLogs(name) {
    if (typeof name !== "string" || !/^[a-z0-9][a-z0-9-]{0,47}$/.test(name) ||
        /[\r\n]/.test(name)) throw workloadLogResponseError();
    if (!["operator","admin"].includes(sessionIdentity?.role) ||
        (sessionIdentity.expires_at && Date.parse(sessionIdentity.expires_at) <= Date.now())) {
      throw new ApiError(403, statusMessage(403));
    }
    return api("/v1/containers/" + encodeURIComponent(name) + "/logs", {method:"GET",responseLimit:1048576},
      {marker:WORKLOAD_LOG_POLICY,signal:scope.signal,expectedName:name});
  }

  function routeGroup(id) {
    if (id === "dashboard" || id === "status" || id === "metrics") return "Обзор";
    if (id === "store" || id === "stacks" || id === "projects" || /^(cell|container|workload|port|network|snapshot)/.test(id)) return "Вычисления";
    return "Администрирование";
  }

  function routeIcon(id) {
    if (id === "dashboard" || id === "status") return "◫";
    if (id === "metrics") return "▥";
    if (id === "diagnostics") return "◉";
    if (id === "store") return "▧";
    if (id === "stacks" || id === "projects") return "▤";
    if (id.startsWith("cell")) return "▦";
    if (id.startsWith("container") || id.startsWith("workload")) return "◇";
    if (id.startsWith("port") || id.startsWith("network")) return "↔";
    if (id.startsWith("audit")) return "≡";
    if (id.startsWith("credential") || id.startsWith("auth")) return "◆";
    if (id.startsWith("maintenance")) return "◈";
    if (id.startsWith("backup") || id.startsWith("snapshot")) return "▣";
    return "⚙";
  }

  function view(id, title, description, renderFn) {
    if (typeof id !== "string" || !/^[a-z][a-z0-9-]*$/.test(id) || views.has(id)
        || typeof title !== "string" || !title || typeof description !== "string"
        || typeof renderFn !== "function") {
      throw new Error("Недопустимый или повторяющийся раздел управления");
    }
    views.set(id, { id, title, description, renderFn });
    if (initialized && signedIn) renderNav();
  }

  function navTitle(entry) {
    return ({store: "Магазин", ports: "Порты", metrics: "Метрики"})[entry.id] || entry.title;
  }

  function renderNav() {
    const groups = new Map();
    for (const entry of views.values()) {
      const group = routeGroup(entry.id);
      if (!groups.has(group)) groups.set(group, []);
      groups.get(group).push(entry);
    }
    const result = [];
    for (const [label, entries] of groups) {
      result.push(el("div", { className: "nav-group" },
        el("p", { className: "nav-group-label" }, label),
        entries.map(entry => el("button", {
          className: "nav-button", type: "button", "data-view": entry.id,
          "aria-current": activeView === entry.id ? "page" : null,
          onClick: () => { if (entry.id !== activeView) void renderView(entry.id, true); },
        }, el("span", { className: "nav-icon", "aria-hidden": "true" }, routeIcon(entry.id)), navTitle(entry)))));
    }
    dom.navigation.replaceChildren(...result);
  }

  function setConnection(connected) {
    if (!dom || !signedIn) return;
    dom.connection.classList.toggle("offline", !connected);
    dom.connection.replaceChildren(
      el("span", { className: "small-dot", "aria-hidden": "true" }),
      document.createTextNode(connected ? "Подключено" : "Нет подключения")
    );
  }

  const roleLabels = Object.freeze({ viewer: "Наблюдатель", operator: "Оператор", admin: "Администратор" });
  function readIdentity(value) {
    if (!value || typeof value !== "object" || Array.isArray(value) ||
        !Object.hasOwn(roleLabels, value.role) ||
        !["scoped", "bootstrap", "local_unix"].includes(value.kind)) return null;
    if (value.kind === "scoped") {
      if (typeof value.expires_at !== "string" || value.expires_at.length > 40 ||
          !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|\+00:00)$/.test(value.expires_at) ||
          !Number.isFinite(Date.parse(value.expires_at))) return null;
    } else if (value.role !== "admin" || value.expires_at !== null) return null;
    return { role: value.role, kind: value.kind, expires_at: value.expires_at };
  }

  function identityExpiry(identity) {
    return identity?.expires_at ? new Date(identity.expires_at).toISOString() : identity ? "Без указанного срока" : "Неизвестен";
  }

  function displayIdentity(identity) {
    sessionIdentity = identity;
    if (!dom?.role) return;
    dom.role.dataset.role = identity?.role || "unknown";
    dom.role.textContent = signedIn ? "Роль: " + (identity ? roleLabels[identity.role] : "неизвестна") : "";
    dom.role.title = identity ? "Роль получена от узла; права проверяются для каждого запроса." : "";
    const role = dom.content?.querySelector("#session-role");
    const expiry = dom.content?.querySelector("#session-expiry");
    if (role) {
      role.dataset.role = identity?.role || "unknown";
      role.textContent = identity ? roleLabels[identity.role] : "Неизвестна";
    }
    if (expiry) {
      expiry.dataset.kind = identity?.kind || "unknown";
      expiry.textContent = identityExpiry(identity);
    }
  }

  async function refreshIdentity() {
    const session = sessionVersion, version = viewVersion;
    try {
      const identity = readIdentity(await api("/v1/auth/whoami", { responseLimit: 4096 }));
      if (signedIn && session === sessionVersion && version === viewVersion) displayIdentity(identity);
    } catch (error) {
      // Older nodes may not provide the endpoint. The API remains authoritative
      // and its normal 401 handler clears the session. Never infer a role.
      if (signedIn && session === sessionVersion && version === viewVersion && error?.name !== "AbortError") {
        displayIdentity(null);
      }
    }
    return session === sessionVersion && version === viewVersion && signedIn ? sessionIdentity : null;
  }

  function showNode(status) {
    if (!dom || !signedIn) return;
    dom.node.textContent = format(status?.node_name);
    dom.version.textContent = status?.version ? "v" + status.version : "Вход выполнен";
    setConnection(true);
  }

  function clearNotifications() {
    for (const timer of notificationTimers) clearTimeout(timer);
    notificationTimers.clear();
    dom?.notifications.replaceChildren();
  }

  function notify(message, kind = "info") {
    if (!initialized || !signedIn || message === CANCELLED) return;
    const label = ["info", "success", "warning", "error"].includes(kind) ? kind : "info";
    let safe = typeof message === "string" ? message : "Операция завершена.";
    if (token && token.length >= 8) safe = safe.split(token).join("[токен скрыт]");
    // Bound UI messages and retain only a small number of transient toasts.
    safe = safe.slice(0, 1000);
    const item = el("div", { className: "toast " + label },
      el("span", {}, safe),
      el("button", { type: "button", "aria-label": "Закрыть уведомление" }, "×"));
    let timer;
    function remove() {
      if (timer !== undefined) {
        clearTimeout(timer);
        notificationTimers.delete(timer);
      }
      item.remove();
    }
    item.querySelector("button").addEventListener("click", remove);
    while (dom.notifications.children.length >= 5) dom.notifications.firstElementChild.remove();
    dom.notifications.appendChild(item);
    timer = setTimeout(remove, 5500);
    notificationTimers.add(timer);
  }

  function closeConfirm(answer) {
    if (!pendingConfirm) return;
    const pending = pendingConfirm;
    pendingConfirm = null;
    if (dom.confirm.open && typeof dom.confirm.close === "function") dom.confirm.close();
    dom.confirmMessage.textContent = "";
    pending.resolve(Boolean(answer) && pending.session === sessionVersion && pending.view === viewVersion && signedIn);
  }

  function confirmAction(message) {
    if (!signedIn || !dom) return Promise.resolve(false);
    closeConfirm(false);
    let safe = typeof message === "string" ? message : "Продолжить выполнение этой операции?";
    if (token && token.length >= 8) safe = safe.split(token).join("[токен скрыт]");
    safe = safe.slice(0, 1500);
    if (typeof dom.confirm.showModal !== "function") {
      return Promise.resolve(window.confirm(safe));
    }
    return new Promise(resolve => {
      pendingConfirm = { resolve, session: sessionVersion, view: viewVersion };
      dom.confirmMessage.textContent = safe;
      dom.confirm.showModal();
      dom.confirmCancel.focus();
    });
  }

  function clearView() {
    // Drop visible/retained form values and one-time credential reveal content
    // before detaching the previous view. Old async work receives only its
    // detached container and cannot render into the new view.
    for (const control of dom.content.querySelectorAll("input, textarea")) control.value = "";
    for (const oldView of Array.from(dom.content.children)) oldView.replaceChildren();
    dom.content.replaceChildren();
  }

  async function renderView(id, focus = false, target = null) {
    if (!signedIn || !initialized || !views.has(id)) return;
    closeConfirm(false);
    resetScope();
    const version = ++viewVersion;
    const session = sessionVersion;
    activeView = id;
    snapshotTarget = id === "snapshots" ? target : null;
    cellTarget = id === "containers" && target && typeof target === "object" &&
      Object.hasOwn(target, "cellName") ? target : null;
    const entry = views.get(id);

    // Every render owns a new detached-on-navigation node. A slow component
    // can never put old results into the active page after logout or navigation.
    const host = el("div", { className: "view-render", "data-render-view": id, "aria-busy": "true" },
      el("div", { className: "loading", role: "status" }, "Загрузка данных узла…"));
    dom.title.textContent = entry.title;
    dom.breadcrumb.textContent = entry.title;
    dom.description.textContent = entry.description;
    dom.lastRefresh.textContent = "";
    clearView();
    dom.content.appendChild(host);
    renderNav();
    if (focus) dom.title.focus();

    try {
      // Exact snapshot/cell targets stay inside their active view; no URL or saved intent.
      await entry.renderFn(host, id === "containers" || id === "snapshots" ? target : null);
      if (!signedIn || version !== viewVersion || session !== sessionVersion || !host.isConnected) return;
      const loading = host.querySelector(":scope > .loading");
      if (loading) loading.remove();
      if (!host.hasChildNodes()) host.replaceChildren(el("p", { className: "empty" }, "Нет данных для этого раздела."));
      host.setAttribute("aria-busy", "false");
      dom.lastRefresh.textContent = "Обновлено: " + new Intl.DateTimeFormat("ru-RU", { hour: "2-digit", minute: "2-digit" }).format(new Date());
    } catch (error) {
      if (!signedIn || version !== viewVersion || session !== sessionVersion || !host.isConnected || error?.name === "AbortError") return;
      const message = error instanceof ApiError ? error.message : "Не удалось отобразить этот раздел управления.";
      host.replaceChildren(el("section", { className: "card stack" },
        el("h2", {}, error?.status === 403 ? "Недостаточно прав" : "Раздел недоступен"),
        el("p", { className: "error", role: "alert" }, message),
        error instanceof ApiError && error.requestId ? el("p", { className: "muted mono" }, "ID запроса: " + error.requestId) : null,
        el("div", { className: "toolbar" }, el("button", { className: "btn primary", type: "button", onClick: refresh }, "Повторить попытку"))));
      host.setAttribute("aria-busy", "false");
    }
  }

  function refresh() {
    return renderView(activeView, false, activeView === "snapshots" ? snapshotTarget :
      activeView === "containers" ? cellTarget : null);
  }

  function openWorkload(name, binding = null) {
    if (!signedIn || !initialized || typeof name !== "string" ||
        name.length < 1 || name.length > 48 || !/^[a-z0-9][a-z0-9-]*$/.test(name) ||
        /[^a-z0-9-]/.test(name)) return Promise.resolve();
    if (binding !== null && (typeof binding !== "string" || binding.length > 32768)) return Promise.resolve();
    return renderView("containers", true, binding === null ? name : {name, binding});
  }

  function openCellWorkloads(name, createdAt) {
    if (!signedIn || !initialized || activeView !== "cells" ||
        !["viewer", "operator", "admin"].includes(window.IC.currentRole()) ||
        typeof name !== "string" || !/^[a-z0-9][a-z0-9-]{0,47}$/.test(name) || /[^a-z0-9-]/.test(name) ||
        typeof createdAt !== "string" || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$/.test(createdAt) ||
        /[\r\n]/.test(createdAt) || !Number.isFinite(Date.parse(createdAt))) return Promise.resolve();
    return renderView("containers", true, Object.freeze({cellName:name, cellCreatedAt:createdAt}));
  }

  function showAllCellWorkloads() {
    if (signedIn && initialized && activeView === "containers" && cellTarget &&
        ["viewer", "operator", "admin"].includes(window.IC.currentRole()))
      return renderView("containers", true);
    return Promise.resolve();
  }

  function openSnapshotCell(name, createdAt) {
    if (!signedIn || !initialized || window.IC.currentRole() !== "admin" || activeView !== "backup-center" ||
        typeof name !== "string" || !/^[a-z0-9][a-z0-9-]{0,47}$/.test(name) || /[^a-z0-9-]/.test(name) ||
        typeof createdAt !== "string" || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$/.test(createdAt) ||
        /[\r\n]/.test(createdAt) || !Number.isFinite(Date.parse(createdAt))) return Promise.resolve();
    return renderView("snapshots", true, Object.freeze({name, createdAt}));
  }

  function showAllSnapshotCells() {
    if (signedIn && initialized && activeView === "snapshots" && window.IC.currentRole() === "admin")
      return renderView("snapshots", true);
    return Promise.resolve();
  }

  function loginError(message) {
    dom.loginError.textContent = message || "";
    dom.loginError.hidden = !message;
  }

  function endSession(message = "", focus = true) {
    closeConfirm(false);
    replaceToken("");
    ++viewVersion;
    signedIn = false;
    displayIdentity(null);
    loginBusy = false;
    activeView = "dashboard";
    snapshotTarget = null;
    cellTarget = null;
    clearNotifications();
    document.dispatchEvent(new Event("ironcell:session-ended"));
    if (!dom) return;
    dom.shell.hidden = true;
    clearView();
    dom.navigation.replaceChildren();
    dom.node.textContent = "Узел IronCell";
    dom.version.textContent = "Вход выполнен";
    dom.lastRefresh.textContent = "";
    dom.loginToken.value = "";
    dom.loginToken.disabled = false;
    dom.loginSubmit.disabled = false;
    dom.loginSubmit.replaceChildren(document.createTextNode("Подключиться "), el("span", { "aria-hidden": "true" }, "→"));
    dom.login.hidden = false;
    loginError(message);
    if (focus) dom.loginToken.focus();
  }

  async function connect(event) {
    event.preventDefault();
    if (loginBusy || signedIn) return;
    const candidate = dom.loginToken.value.trim();
    dom.loginToken.value = "";
    if (!validBearer(candidate)) {
      loginError("Введите непустой токен доступа без пробелов.");
      dom.loginToken.focus();
      return;
    }
    loginBusy = true;
    loginError("");
    dom.loginToken.disabled = true;
    dom.loginSubmit.disabled = true;
    dom.loginSubmit.textContent = "Подключение…";
    replaceToken(candidate);
    const session = sessionVersion;
    try {
      const status = await api("/v1/status");
      if (session !== sessionVersion) return;
      if (!status || typeof status.node_name !== "string") throw new ApiError(0, "Узел вернул неожиданный ответ о состоянии.");
      signedIn = true;
      displayIdentity(null);
      dom.login.hidden = true;
      dom.shell.hidden = false;
      showNode(status);
      await renderView("dashboard", true);
    } catch (error) {
      if (session !== sessionVersion) return;
      endSession(error instanceof ApiError ? error.message : "Не удалось пройти аутентификацию на узле.");
    }
  }

  function uptime(seconds) {
    if (!Number.isFinite(seconds) || seconds < 0) return "—";
    const n = Math.floor(seconds);
    const days = Math.floor(n / 86400), hours = Math.floor(n / 3600) % 24, minutes = Math.floor(n / 60) % 60;
    if (days) return days + " д " + hours + " ч";
    if (hours) return hours + " ч " + minutes + " мин";
    if (minutes) return minutes + " мин";
    return n + " с";
  }

  function metric(label, icon, value, note) {
    return el("article", { className: "card metric-card" },
      el("div", { className: "metric-label" }, label, el("span", { className: "metric-icon", "aria-hidden": "true" }, icon)),
      el("div", { className: "metric-value" }, format(value)),
      el("p", { className: "metric-note" }, note));
  }

  function checkRow(label, state) {
    const text = state === true ? "Готово" : state === false ? "Не готово" : "Неизвестно";
    const kind = state === true ? "success" : state === false ? "warning" : "";
    return el("div", { className: "check-row" },
      el("span", { className: "check-label" }, label),
      el("span", { className: "badge " + kind }, text));
  }

  function definition(label, value, attrs = {}) {
    return el("div", {}, el("dt", {}, label), el("dd", attrs, format(value)));
  }

  async function dashboard(container) {
    const status = await api("/v1/status");
    if (!status || typeof status.node_name !== "string") throw new ApiError(0, "Узел вернул неожиданный ответ о состоянии.");
    showNode(status);
    const identity = await refreshIdentity();
    if (!signedIn || !container.isConnected) return;
    const checks = status.checks || {};
    const readiness = [
      ["Доступность KVM", checks.kvm_available],
      ["Cloud Hypervisor", checks.cloud_hypervisor_present],
      ["Ядро гостевой системы", checks.guest_kernel_present],
      ["Корневая ФС гостевой системы", checks.guest_rootfs_present],
      ["Прошивка гостевой системы", checks.firmware_present],
      ["Утилита nftables", checks.nftables_present],
      ["Отсутствие запрещённых файлов QEMU", checks.qemu_absent],
    ];
    const readyCount = readiness.filter(([,state]) => state === true).length;
    const preferred = ["store", "metrics", "diagnostics", "cells", "containers"];
    const quickViews = preferred.map(id => views.get(id)).filter(Boolean).slice(0, 4);
    for (const entry of views.values()) {
      if (quickViews.length >= 4) break;
      if (entry.id !== "dashboard" && !quickViews.includes(entry)) quickViews.push(entry);
    }
    container.replaceChildren(...[
      el("section", { className: "grid metrics-grid", "aria-label": "Сводка ресурсов узла" },
        metric("Ячейки microVM", "▦", status.cells_total, "Все зарегистрированные ячейки"),
        metric("Запущенные ячейки", "◎", status.cells_running, "Работают в данный момент"),
        metric("Контейнеры", "◇", status.containers_total, "Развёрнутые нагрузки"),
        metric("Опубликованные порты", "↔", status.port_forwards_total, "Зарегистрированные правила перенаправления")),
      el("div", { className: "dashboard-grid" },
        el("section", { className: "card" },
          el("div", { className: "card-title" },
            el("div", {}, el("h2", {}, "Готовность узла"), el("p", { className: "muted" }, "Результаты проверки наличия компонентов")),
            el("span", { className: "badge " + (readyCount === readiness.length ? "success" : "warning") }, readyCount + " / " + readiness.length + " пройдено")),
          el("div", { className: "checks-list" }, readiness.map(([label, state]) => checkRow(label, state)))),
        el("section", { className: "card" },
          el("div", { className: "card-title" }, el("h2", {}, "Сведения об узле"), el("span", { className: "badge success" }, "Доступен")),
          el("dl", { className: "definition-list" },
            definition("Имя узла", status.node_name, { id: "status-node" }),
            definition("Версия IronCell", status.version),
            definition("Роль (получена от узла)", identity ? roleLabels[identity.role] : "Неизвестна", { id: "session-role", "data-role": identity?.role || "unknown" }),
            definition("Срок действия токена (UTC)", identityExpiry(identity), { id: "session-expiry", "data-kind": identity?.kind || "unknown" }),
            definition("Время работы службы", uptime(status.uptime_secs)),
            definition("Адрес TCP API управления", status.api_tcp_addr || "Отключён", { className: "mono" }),
            definition("Сокет Unix", status.api_unix_socket, { className: "mono" }),
            definition("Отпечаток SHA-256 TLS-сертификата", status.tls_fingerprint_sha256 || "Не указан", { className: "mono" })))),
      quickViews.length ? el("section", { className: "card stack" },
        el("div", {}, el("h2", {}, "Управление узлом"), el("p", { className: "muted" }, "Откройте нужный раздел. Узел проверяет права доступа ко всем операциям.")),
        el("div", { className: "quick-actions" }, quickViews.map(entry => el("button", {
          type: "button", className: "btn", onClick: () => void renderView(entry.id, true),
        }, entry.title, el("span", { "aria-hidden": "true" }, "→"))))) : null].filter(Boolean));
  }

  function initialize() {
    dom = {
      login: document.getElementById("login-screen"),
      loginForm: document.getElementById("login-form"),
      loginToken: document.getElementById("login-token"),
      loginSubmit: document.getElementById("login-submit"),
      loginError: document.getElementById("login-error"),
      shell: document.getElementById("console-shell"),
      navigation: document.getElementById("view-navigation"),
      node: document.getElementById("sidebar-node"),
      version: document.getElementById("sidebar-version"),
      role: document.getElementById("sidebar-role"),
      connection: document.getElementById("connection-status"),
      content: document.getElementById("view-content"),
      title: document.getElementById("page-title"),
      breadcrumb: document.getElementById("breadcrumb-current"),
      description: document.getElementById("page-description"),
      lastRefresh: document.getElementById("last-refresh"),
      notifications: document.getElementById("notifications"),
      confirm: document.getElementById("confirm-dialog"),
      confirmMessage: document.getElementById("confirm-message"),
      confirmCancel: document.getElementById("confirm-cancel"),
    };
    initialized = true;
    document.getElementById("login-endpoint").textContent = window.location.host || "Текущий узел";
    dom.loginForm.addEventListener("submit", event => void connect(event));
    document.getElementById("logout").addEventListener("click", () => endSession());
    document.getElementById("refresh-view").addEventListener("click", () => void refresh());
    dom.confirmCancel.addEventListener("click", () => closeConfirm(false));
    document.getElementById("confirm-accept").addEventListener("click", () => closeConfirm(true));
    dom.confirm.addEventListener("cancel", event => { event.preventDefault(); closeConfirm(false); });
    dom.confirm.addEventListener("close", () => { if (!dom.confirm.open) closeConfirm(false); });
    // Clear session data even if the browser keeps a back/forward-cache page.
    window.addEventListener("pagehide", () => endSession("", false));
    endSession("", false);
  }

  // A component may use this opaque guard to reject a completed API result
  // if its view/session changed before the component's await continuation.
  function captureScope() {
    const session = sessionVersion, view = viewVersion, signal = scope.signal;
    return () => signedIn && !signal.aborted && session === sessionVersion && view === viewVersion;
  }

  window.IC = Object.freeze({
    api, observeInitSecurity, importSnapshot, readBackupInventory, readWorkloadLogs, el, view, notify, confirm: confirmAction, refresh, format, captureScope, openWorkload, openCellWorkloads, showAllCellWorkloads, openSnapshotCell, showAllSnapshotCells,
    // Presentation hint only: server authorizes every request.
    currentRole: () => signedIn && sessionIdentity &&
      (!sessionIdentity.expires_at || Date.parse(sessionIdentity.expires_at) > Date.now()) ? sessionIdentity.role : null,
    tokenPresent: () => signedIn && Boolean(token),
    setToken: value => {
      if (!signedIn || !validBearer(value)) throw new ApiError(0, "Недопустимый новый токен доступа.");
      closeConfirm(false);
      replaceToken(value);
      void refreshIdentity();
    },
  });
  view("dashboard", "Обзор", "Состояние узла, список microVM и готовность к работе.", dashboard);
  document.addEventListener("DOMContentLoaded", initialize, { once: true });
})();
