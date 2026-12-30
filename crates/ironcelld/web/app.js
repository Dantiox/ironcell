/* SPDX-License-Identifier: AGPL-3.0-only */
/* Local console shell. All data is rendered as text; bearer credentials live
 * only in this closure and are never placed in URLs or browser storage. */
(() => {
  "use strict";

  const views = new Map();
  const numberFormat = new Intl.NumberFormat();
  const CANCELLED = "View changed; request interrupted.";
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
  let scope = new AbortController();
  let pendingConfirm = null;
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
    if (!/^[a-z][a-z0-9-]*$/.test(name) || blockedTags.has(name)) throw new Error("Unsupported element");
    const element = document.createElement(name);
    for (const [rawKey, value] of Object.entries(attrs || {})) {
      if (value === undefined || value === null || (value === false && !rawKey.startsWith("aria-"))) continue;
      if (rawKey === "className") {
        element.className = String(value);
      } else if (rawKey === "textContent") {
        element.textContent = String(value);
      } else if (rawKey === "dataset" && typeof value === "object") {
        for (const [dataKey, dataValue] of Object.entries(value)) {
          if (!/^[a-z][a-zA-Z0-9]*$/.test(dataKey)) throw new Error("Unsupported data attribute");
          const attr = "data-" + dataKey.replace(/[A-Z]/g, c => "-" + c.toLowerCase());
          element.setAttribute(attr, String(dataValue));
        }
      } else if (/^on[A-Z][A-Za-z]*$/.test(rawKey) && typeof value === "function") {
        element.addEventListener(rawKey.slice(2).toLowerCase(), value);
      } else {
        const key = rawKey === "htmlFor" ? "for" : rawKey.toLowerCase();
        if (!safeAttributes.has(key) && !/^(data|aria)-[a-z0-9-]+$/.test(key)) {
          throw new Error("Unsupported element attribute");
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
    if (typeof value === "boolean") return value ? "Yes" : "No";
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
      400: "The node rejected this request. Check the supplied fields.",
      401: "The bearer credential is invalid, revoked, or expired.",
      403: "Your credential does not have permission for this action.",
      404: "The requested resource is not available on this node.",
      405: "This operation is not supported by the node.",
      409: "The requested change conflicts with the node's current state.",
      413: "The request exceeds the node's allowed size.",
      422: "The node could not validate the supplied configuration.",
      429: "The node is rate-limiting requests. Try again shortly.",
      500: "The node encountered an internal error.",
      502: "An upstream service did not respond correctly.",
      503: "The node is not ready to perform this operation.",
      504: "The operation timed out on the node.",
    };
    return messages[status] || "The management API returned HTTP " + status + ".";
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
    sessionVersion++;
    resetScope();
  }

  async function api(path, { method = "GET", body, responseLimit } = {}) {
    if (!token) throw new ApiError(401, "Connect to the node before making a request.");
    if (typeof path !== "string" || !path.startsWith("/v1/") || /[\\\u0000-\u001f\u007f]/.test(path)) {
      throw new ApiError(0, "Invalid management API path.");
    }
    let url;
    try {
      url = new URL(path, window.location.origin);
    } catch {
      throw new ApiError(0, "Invalid management API path.");
    }
    if (url.origin !== window.location.origin || !url.pathname.startsWith("/v1/")
        || url.hash || url.username || url.password) {
      throw new ApiError(0, "Invalid management API path.");
    }
    // Never use a query parameter or resource path to carry the session bearer.
    for (const key of url.searchParams.keys()) {
      if (/^(token|access_token|authorization|password|secret|bearer)$/i.test(key)) {
        throw new ApiError(0, "Credentials are not allowed in API URLs.");
      }
    }
    if (token.length >= 16) {
      let decoded;
      try { decoded = decodeURIComponent(url.pathname + url.search); } catch {
        throw new ApiError(0, "Invalid management API path.");
      }
      if (decoded.includes(token)) throw new ApiError(0, "Credentials are not allowed in API URLs.");
    }
    const verb = typeof method === "string" ? method.toUpperCase() : "";
    if (!validMethods.has(verb) || (body !== undefined && (verb === "GET" || verb === "HEAD"))) {
      throw new ApiError(0, "Invalid management API method.");
    }

    const capturedSession = sessionVersion;
    const capturedView = viewVersion;
    const signal = scope.signal;
    const live = () => !signal.aborted && capturedSession === sessionVersion && capturedView === viewVersion;
    const headers = { "Accept": "application/json", "Authorization": "Bearer " + token };
    const options = {
      method: verb, headers, signal, credentials: "omit", redirect: "error",
      cache: "no-store", mode: "same-origin", referrerPolicy: "no-referrer",
    };
    if (body !== undefined) {
      headers["Content-Type"] = "application/json";
      try { options.body = JSON.stringify(body); } catch {
        throw new ApiError(0, "Could not encode the supplied request.");
      }
    }
    if (responseLimit !== undefined && (!Number.isSafeInteger(responseLimit) || responseLimit < 1 || responseLimit > 1048576)) {
      throw new ApiError(0, "Invalid management API response limit.");
    }
    let response, raw;
    try {
      response = await fetch(url.pathname + url.search, options);
      if (response.status === 204 || response.status === 205 || verb === "HEAD") {
        raw = "";
      } else if (responseLimit !== undefined && response.body) {
        const reader = response.body.getReader();
        const decoder = new TextDecoder("utf-8", { fatal: true });
        let received = 0;
        raw = "";
        try {
          while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            received += value.byteLength;
            if (received > responseLimit) {
              await reader.cancel();
              throw new ApiError(0, "Management API response exceeded the size limit.");
            }
            raw += decoder.decode(value, { stream: true });
          }
          raw += decoder.decode();
        } finally { reader.releaseLock(); }
      } else {
        raw = await response.text();
      }
    } catch {
      if (!live()) throw interrupted();
      setConnection(false);
      throw new ApiError(0, "Unable to reach the management API. Check the node connection.");
    }
    if (!live()) throw interrupted();

    let data = null;
    if (raw) {
      try { data = JSON.parse(raw); } catch {
        if (response.ok) throw new ApiError(response.status, "The node returned an unexpected response.");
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

  function routeGroup(id) {
    if (id === "dashboard" || id === "status" || id === "metrics") return "Overview";
    if (/^(cell|container|workload|port|network|snapshot)/.test(id)) return "Compute";
    return "Administration";
  }

  function routeIcon(id) {
    if (id === "dashboard" || id === "status") return "◫";
    if (id === "metrics") return "▥";
    if (id === "diagnostics") return "◉";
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
      throw new Error("Invalid or duplicate management view");
    }
    views.set(id, { id, title, description, renderFn });
    if (initialized && signedIn) renderNav();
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
        }, el("span", { className: "nav-icon", "aria-hidden": "true" }, routeIcon(entry.id)), entry.title))));
    }
    dom.navigation.replaceChildren(...result);
  }

  function setConnection(connected) {
    if (!dom || !signedIn) return;
    dom.connection.classList.toggle("offline", !connected);
    dom.connection.replaceChildren(
      el("span", { className: "small-dot", "aria-hidden": "true" }),
      document.createTextNode(connected ? "Connected" : "Connection unavailable")
    );
  }

  function showNode(status) {
    if (!dom || !signedIn) return;
    dom.node.textContent = format(status?.node_name);
    dom.version.textContent = status?.version ? "v" + status.version : "Authenticated";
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
    let safe = typeof message === "string" ? message : "Operation completed.";
    if (token && token.length >= 8) safe = safe.split(token).join("[credential omitted]");
    // Bound UI messages and retain only a small number of transient toasts.
    safe = safe.slice(0, 1000);
    const item = el("div", { className: "toast " + label },
      el("span", {}, safe),
      el("button", { type: "button", "aria-label": "Dismiss notification" }, "×"));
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
    let safe = typeof message === "string" ? message : "Continue with this management action?";
    if (token && token.length >= 8) safe = safe.split(token).join("[credential omitted]");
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

  async function renderView(id, focus = false) {
    if (!signedIn || !initialized || !views.has(id)) return;
    closeConfirm(false);
    resetScope();
    const version = ++viewVersion;
    const session = sessionVersion;
    activeView = id;
    const entry = views.get(id);

    // Every render owns a new detached-on-navigation node. A slow component
    // can never put old results into the active page after logout or navigation.
    const host = el("div", { className: "view-render", "data-render-view": id, "aria-busy": "true" },
      el("div", { className: "loading", role: "status" }, "Loading node data…"));
    dom.title.textContent = entry.title;
    dom.breadcrumb.textContent = entry.title;
    dom.description.textContent = entry.description;
    dom.lastRefresh.textContent = "";
    clearView();
    dom.content.appendChild(host);
    renderNav();
    if (focus) dom.title.focus();

    try {
      await entry.renderFn(host);
      if (!signedIn || version !== viewVersion || session !== sessionVersion || !host.isConnected) return;
      const loading = host.querySelector(":scope > .loading");
      if (loading) loading.remove();
      if (!host.hasChildNodes()) host.replaceChildren(el("p", { className: "empty" }, "No data returned for this view."));
      host.setAttribute("aria-busy", "false");
      dom.lastRefresh.textContent = "Updated " + new Intl.DateTimeFormat(undefined, { hour: "2-digit", minute: "2-digit" }).format(new Date());
    } catch (error) {
      if (!signedIn || version !== viewVersion || session !== sessionVersion || !host.isConnected || error?.name === "AbortError") return;
      const message = error instanceof ApiError ? error.message : "Unable to render this management view.";
      host.replaceChildren(el("section", { className: "card stack" },
        el("h2", {}, error?.status === 403 ? "Permission required" : "View unavailable"),
        el("p", { className: "error", role: "alert" }, message),
        error instanceof ApiError && error.requestId ? el("p", { className: "muted mono" }, "Request ID: " + error.requestId) : null,
        el("div", { className: "toolbar" }, el("button", { className: "btn primary", type: "button", onClick: refresh }, "Try again"))));
      host.setAttribute("aria-busy", "false");
    }
  }

  function refresh() { return renderView(activeView); }

  function loginError(message) {
    dom.loginError.textContent = message || "";
    dom.loginError.hidden = !message;
  }

  function endSession(message = "", focus = true) {
    closeConfirm(false);
    replaceToken("");
    ++viewVersion;
    signedIn = false;
    loginBusy = false;
    activeView = "dashboard";
    clearNotifications();
    document.dispatchEvent(new Event("ironcell:session-ended"));
    if (!dom) return;
    dom.shell.hidden = true;
    clearView();
    dom.navigation.replaceChildren();
    dom.node.textContent = "IronCell node";
    dom.version.textContent = "Authenticated";
    dom.lastRefresh.textContent = "";
    dom.loginToken.value = "";
    dom.loginToken.disabled = false;
    dom.loginSubmit.disabled = false;
    dom.loginSubmit.replaceChildren(document.createTextNode("Connect "), el("span", { "aria-hidden": "true" }, "→"));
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
      loginError("Enter a non-empty bearer credential without spaces.");
      dom.loginToken.focus();
      return;
    }
    loginBusy = true;
    loginError("");
    dom.loginToken.disabled = true;
    dom.loginSubmit.disabled = true;
    dom.loginSubmit.textContent = "Connecting…";
    replaceToken(candidate);
    const session = sessionVersion;
    try {
      const status = await api("/v1/status");
      if (session !== sessionVersion) return;
      if (!status || typeof status.node_name !== "string") throw new ApiError(0, "Unexpected node status response.");
      signedIn = true;
      dom.login.hidden = true;
      dom.shell.hidden = false;
      showNode(status);
      await renderView("dashboard", true);
    } catch (error) {
      if (session !== sessionVersion) return;
      endSession(error instanceof ApiError ? error.message : "Unable to authenticate with the node.");
    }
  }

  function uptime(seconds) {
    if (!Number.isFinite(seconds) || seconds < 0) return "—";
    const n = Math.floor(seconds);
    const days = Math.floor(n / 86400), hours = Math.floor(n / 3600) % 24, minutes = Math.floor(n / 60) % 60;
    if (days) return days + "d " + hours + "h";
    if (hours) return hours + "h " + minutes + "m";
    if (minutes) return minutes + "m";
    return n + "s";
  }

  function metric(label, icon, value, note) {
    return el("article", { className: "card metric-card" },
      el("div", { className: "metric-label" }, label, el("span", { className: "metric-icon", "aria-hidden": "true" }, icon)),
      el("div", { className: "metric-value" }, format(value)),
      el("p", { className: "metric-note" }, note));
  }

  function checkRow(label, state) {
    const text = state === true ? "Ready" : state === false ? "Not ready" : "Unknown";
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
    if (!status || typeof status.node_name !== "string") throw new ApiError(0, "Unexpected node status response.");
    showNode(status);
    const checks = status.checks || {};
    const readiness = [
      ["KVM available", checks.kvm_available],
      ["Cloud Hypervisor binary", checks.cloud_hypervisor_present],
      ["Guest kernel", checks.guest_kernel_present],
      ["Guest root filesystem", checks.guest_rootfs_present],
      ["Guest firmware", checks.firmware_present],
      ["nftables utility", checks.nftables_present],
      ["Forbidden QEMU binaries absent", checks.qemu_absent],
    ];
    const readyCount = readiness.filter(([,state]) => state === true).length;
    const preferred = ["metrics", "diagnostics", "cells", "containers"];
    const quickViews = preferred.map(id => views.get(id)).filter(Boolean);
    for (const entry of views.values()) {
      if (quickViews.length >= 4) break;
      if (entry.id !== "dashboard" && !quickViews.includes(entry)) quickViews.push(entry);
    }
    container.replaceChildren(...[
      el("section", { className: "grid metrics-grid", "aria-label": "Node resource counts" },
        metric("MicroVM cells", "▦", status.cells_total, "All registered cells"),
        metric("Running cells", "◎", status.cells_running, "Currently running"),
        metric("Containers", "◇", status.containers_total, "Deployed workloads"),
        metric("Published ports", "↔", status.port_forwards_total, "Recorded forwarding rules")),
      el("div", { className: "dashboard-grid" },
        el("section", { className: "card" },
          el("div", { className: "card-title" },
            el("div", {}, el("h2", {}, "Host readiness"), el("p", { className: "muted" }, "Presence indicators from the node")),
            el("span", { className: "badge " + (readyCount === readiness.length ? "success" : "warning") }, readyCount + " / " + readiness.length + " ready")),
          el("div", { className: "checks-list" }, readiness.map(([label, state]) => checkRow(label, state)))),
        el("section", { className: "card" },
          el("div", { className: "card-title" }, el("h2", {}, "Node information"), el("span", { className: "badge success" }, "Reachable")),
          el("dl", { className: "definition-list" },
            definition("Node name", status.node_name, { id: "status-node" }),
            definition("IronCell version", status.version),
            definition("Daemon uptime", uptime(status.uptime_secs)),
            definition("Management TCP listener", status.api_tcp_addr || "Disabled", { className: "mono" }),
            definition("Unix socket", status.api_unix_socket, { className: "mono" }),
            definition("TLS certificate SHA-256 fingerprint", status.tls_fingerprint_sha256 || "Not advertised", { className: "mono" })))),
      quickViews.length ? el("section", { className: "card stack" },
        el("div", {}, el("h2", {}, "Manage this node"), el("p", { className: "muted" }, "Open a management view. The node enforces all permissions.")),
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
    document.getElementById("login-endpoint").textContent = window.location.host || "Same origin";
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

  window.IC = Object.freeze({
    api, el, view, notify, confirm: confirmAction, refresh, format,
    tokenPresent: () => signedIn && Boolean(token),
    setToken: value => {
      if (!signedIn || !validBearer(value)) throw new ApiError(0, "Invalid replacement credential.");
      closeConfirm(false);
      replaceToken(value);
    },
  });
  view("dashboard", "Overview", "Inspect your node, microVM inventory, and host readiness.", dashboard);
  document.addEventListener("DOMContentLoaded", initialize, { once: true });
})();
