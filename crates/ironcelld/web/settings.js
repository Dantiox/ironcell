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
  function time(value) {
    if (!value) return "—";
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? txt(value) : date.toLocaleString();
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
    if (status === 401) return "Authentication expired or invalid. Sign in again.";
    if (status === 403) return admin
      ? "This operation requires an administrator credential."
      : "Your credential does not permit this operation.";
    if (status === 404) return action + ": resource no longer exists. Refresh and retry.";
    if (status === 409) return action + ": the server rejected the current state or limit. Refresh and retry.";
    if (status === 503) return action + ": service unavailable or persistence/recovery needs attention.";
    if (status === 400) return action + ": the server rejected the input.";
    return action + ": request failed. Check node connectivity and retry.";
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
      throw new Error("invalid credential metadata");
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
  const operationalNumber = new Intl.NumberFormat();
  const validCount = (value) => Number.isSafeInteger(value) && value >= 0;
  const count = (value) => validCount(value) ? operationalNumber.format(value) : "—";

  function quota(resource, label, unit, pair) {
    const used = pair?.used;
    const limit = pair?.limit;
    const valid = validCount(used) && validCount(limit);
    let status = "unknown", labelText = "Unknown", kind = "warning";
    let balance = "The node did not report an exact allocation and quota.";
    const suffix = unit ? " " + unit : "";
    if (valid) {
      if (used > limit) {
        status = "over";
        labelText = "Over limit";
        kind = "danger";
        balance = "Exceeds quota by " + count(used - limit) + suffix + ".";
      } else if (limit === 0) {
        status = "zero";
        labelText = "Zero capacity";
        balance = "Configuration permits no allocation in this dimension.";
      } else if (used === limit) {
        status = "full";
        labelText = "At limit";
        balance = "No reservation headroom remains.";
      } else {
        status = "available";
        labelText = "Within quota";
        kind = "success";
        balance = count(limit - used) + suffix + " remaining under the configured quota.";
      }
    }
    const panel = el("article", {
      className: "card quota-card", "data-resource": resource, "data-quota-state": status,
    },
      el("div", { className: "quota-heading" }, el("h3", {}, label),
        el("span", { className: "badge " + kind }, labelText)),
      el("div", { className: "quota-values" },
        el("div", {}, el("span", { className: "muted mono quota-caption" }, "Reserved"),
          el("strong", { "data-value": "used" }, count(used) + (validCount(used) ? suffix : ""))),
        el("div", {}, el("span", { className: "muted mono quota-caption" }, "Configured quota"),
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
    if (days) return days + "d " + hours + "h " + minutes + "m";
    if (hours) return hours + "h " + minutes + "m";
    if (minutes) return minutes + "m " + seconds % 60 + "s";
    return seconds + "s";
  }

  function runtimeState(id, label, value, yes, no, whenTrue, whenFalse) {
    const state = value === true ? yes : value === false ? no : "Unknown";
    const kind = value === true ? whenTrue : value === false ? whenFalse : "warning";
    return el("div", {}, el("dt", {}, label), el("dd", {},
      el("span", { id, className: "badge " + kind }, state)));
  }

  function measuredValue(value, unit, scale = 1) {
    return typeof value === "number" && Number.isFinite(value) && value >= 0
      && (scale === 1 || Number.isSafeInteger(value))
      ? (value / scale).toFixed(2) + (unit ? " " + unit : "") : "Unknown";
  }

  function measuredHost(host) {
    const panel = card("Measured Linux host", "Kernel load averages and memory availability, plus the filesystem containing IronCell state. Values are host-wide, not per-cell measurements; unavailable samples are shown as Unknown.");
    panel.id = "metrics-host";
    panel.append(el("dl", { className: "operation-counts" },
      ...[
        ["load_1m", "Load (1 minute)", "", 1],
        ["load_5m", "Load (5 minutes)", "", 1],
        ["load_15m", "Load (15 minutes)", "", 1],
        ["memory_total_bytes", "Memory total", "GiB", 1073741824],
        ["memory_available_bytes", "Memory available", "GiB", 1073741824],
        ["state_filesystem_total_bytes", "State filesystem total", "GiB", 1073741824],
        ["state_filesystem_available_bytes", "State filesystem available", "GiB", 1073741824],
      ].map(([key, label, unit, scale]) => el("div", {},
        el("dt", {}, label), el("dd", { "data-host-metric": key }, measuredValue(host?.[key], unit, scale))))));
    return panel;
  }

  function requestTelemetry(source) {
    const panel = card("Management API requests",
      "Aggregate completed responses, cancellations and latency since daemon start. Includes authenticated API denials and scrape traffic; not end-to-end VM boot/deploy timing.");
    panel.id = "metrics-api-requests";
    if (!source || typeof source !== "object" || Array.isArray(source)) {
      panel.append(el("p", { className: "muted", id: "metrics-api-unavailable" }, "API request telemetry unavailable on this node."));
      return panel;
    }
    const fields = [
      ["started", "Started", source.started],
      ["completed", "Completed", source.completed],
      ["aborted", "Aborted", source.aborted],
      ["in_flight", "In flight", source.in_flight],
      ["success", "2xx responses", source.responses?.success],
      ["client_error", "4xx responses", source.responses?.client_error],
      ["server_error", "5xx responses", source.responses?.server_error],
      ["unauthorized", "401 responses", source.selected_status?.unauthorized],
      ["forbidden", "403 responses", source.selected_status?.forbidden],
      ["rate_limited", "429 responses", source.selected_status?.rate_limited],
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
      if (!valid || latencyEmpty()) return "Unknown";
      const rank = Math.ceil(latency.count * fraction);
      const bucket = latency.buckets.find(item => item.count >= rank);
      return bucket ? "≤ " + (bucket.le_seconds * 1000).toLocaleString() + " ms"
        : "> " + (previous * 1000).toLocaleString() + " ms";
    }
    function latencyEmpty() { return latency.count === 0; }
    const mean = valid && !latencyEmpty()
      ? measuredValue((latency.sum_seconds / latency.count) * 1000, "ms") : "Unknown";
    panel.append(el("p", { className: "muted" },
      "Percentile values are cumulative histogram bucket bounds, not exact measured quantiles."),
      el("dl", { className: "operation-counts" },
        el("div", {}, el("dt", {}, "Mean"), el("dd", { "data-api-latency": "mean" }, mean)),
        el("div", {}, el("dt", {}, "p50 bound"), el("dd", { "data-api-latency": "p50" }, bucketBound(.50))),
        el("div", {}, el("dt", {}, "p95 bound"), el("dd", { "data-api-latency": "p95" }, bucketBound(.95))),
        el("div", {}, el("dt", {}, "p99 bound"), el("dd", { "data-api-latency": "p99" }, bucketBound(.99)))));
    return panel;
  }

  view("metrics", "Capacity and metrics", "Inspect logical allocations, measured host resources, inventory states, and daemon health.", async (container) => {
    const metrics = await api("/v1/metrics");
    if (!metrics || typeof metrics !== "object" || Array.isArray(metrics)) {
      container.replaceChildren(card("Capacity unavailable", "The node did not return a metrics object. Refresh and retry."));
      return;
    }
    const allocation = metrics.allocation;
    const allocationPanel = el("section", { className: "stack", id: "metrics-allocation" },
      el("section", { className: "card stack" },
        el("h2", {}, "Logical allocation vs configured quotas"),
        el("p", { className: "muted" },
          "Reservations include persisted stopped, degraded, and starting cells until confirmed deletion. These are admission-control limits, not measured physical CPU, RAM, or disk utilization.")),
      el("div", { className: "grid cols-2" },
        quota("cells", "MicroVM cells", "", allocation?.cells),
        quota("vcpus", "Virtual CPUs", "vCPU", allocation?.vcpus),
        quota("memory_mib", "Guest memory", "MiB", allocation?.memory_mib),
        quota("disk_gib", "Logical virtual disk", "GiB", allocation?.disk_gib)));
    const runtime = card("Admission and persistence", "State reported by the management API.");
    runtime.id = "metrics-runtime";
    runtime.append(el("dl", { className: "operation-counts" },
      el("div", {}, el("dt", {}, "Daemon uptime"), el("dd", { id: "metrics-uptime" }, runtimeUptime(metrics.uptime_secs))),
      runtimeState("metrics-persistence", "Persistent state", metrics.persistence_healthy, "Healthy", "Unhealthy", "success", "danger"),
      runtimeState("metrics-maintenance", "Maintenance", metrics.maintenance_enabled, "Admission frozen", "Admission open", "warning", "success")));
    const cells = countGroup("metrics-cells", "Cell inventory", metrics.cells, [
      ["total", "Total"], ["running", "Running"], ["stopped", "Stopped"],
      ["degraded", "Degraded"], ["starting", "Starting"], ["other", "Other"],
    ]);
    const workloads = countGroup("metrics-containers", "Container inventory", metrics.containers, [
      ["total", "Total"], ["running", "Running"], ["stopped", "Stopped"], ["other", "Other"],
    ]);
    const ports = countGroup("metrics-ports", "Port publication", metrics.ports, [
      ["total", "Recorded"], ["active", "Active"],
    ]);
    container.replaceChildren(allocationPanel, measuredHost(metrics.host), requestTelemetry(metrics.api_requests), runtime, el("div", { className: "grid cols-3" }, cells, workloads, ports));
  });

  const diagnosticStates = Object.freeze({
    pass: { label: "Pass", kind: "success", action: "No action reported by this check." },
    warn: { label: "Warning", kind: "warning", action: "Review this condition before admitting workloads." },
    fail: { label: "Fail", kind: "danger", action: "Resolve this condition, then refresh diagnostics." },
    unknown: { label: "Unknown", kind: "warning", action: "The node could not verify this condition. Investigate before relying on it." },
  });
  const diagnosticLabels = Object.freeze({
    kvm: "KVM",
    cloud_hypervisor: "Cloud Hypervisor",
    guest_kernel: "Guest kernel",
    guest_rootfs: "Guest root filesystem",
    guest_asset_policy: "Guest asset integrity",
    firmware: "Guest firmware",
    nftables: "nftables",
    qemu_absence: "Forbidden QEMU binaries absent",
    default_disk: "Guest disk configuration",
    state_filesystem: "State filesystem",
    selinux: "SELinux enforcement",
    bootc: "Bootc",
    artifact_signature: "Artifact signature",
    logical_capacity: "Logical capacity",
    persistence: "Persistence",
    maintenance: "Maintenance",
  });

  function diagnosticRow(check, index) {
    const id = typeof check?.id === "string" && /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,80}$/.test(check.id)
      ? check.id : "unknown-" + index;
    const state = typeof check?.status === "string" && Object.hasOwn(diagnosticStates, check.status)
      ? check.status : "unknown";
    const appearance = diagnosticStates[state];
    const label = Object.hasOwn(diagnosticLabels, id) ? diagnosticLabels[id] : id.replace(/[._-]/g, " ");
    const summary = typeof check?.summary === "string" && check.summary.trim()
      ? check.summary.slice(0, 1000) : "No additional summary was reported.";
    return el("tr", { "data-check-id": id, "data-status": state },
      el("td", {}, el("strong", {}, label), el("div", { className: "muted mono" }, id)),
      el("td", {}, el("span", { className: "badge " + appearance.kind }, appearance.label)),
      el("td", {}, el("p", {}, summary), el("p", { className: "muted" }, appearance.action)));
  }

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
      if (!validCount(value)) throw new Error("invalid support counter");
      return value;
    }
    function boolean(value) {
      if (typeof value !== "boolean") throw new Error("invalid support flag");
      return value;
    }
    const group = (value, fields) => Object.fromEntries(fields.map(key => [key, integer(value?.[key])]));
    const allocation = Object.fromEntries(["cells", "vcpus", "memory_mib", "disk_gib"]
      .map(key => [key, group(metrics?.allocation?.[key], ["used", "limit"])]));
    function telemetry(value, preciseInteger) {
      if (value === undefined || value === null) return null;
      if (preciseInteger) return integer(value);
      if (typeof value !== "number" || !Number.isFinite(value) || value < 0) throw new Error("invalid support sample");
      return value;
    }
    if (metrics?.host !== undefined && (!metrics.host || typeof metrics.host !== "object" || Array.isArray(metrics.host))) throw new Error("invalid host telemetry");
    const host = Object.fromEntries([
      ["load_1m", false], ["load_5m", false], ["load_15m", false],
      ["memory_total_bytes", true], ["memory_available_bytes", true],
      ["state_filesystem_total_bytes", true], ["state_filesystem_available_bytes", true],
    ].map(([key, whole]) => [key, telemetry(metrics?.host?.[key], whole)]));
    const known = Object.keys(diagnosticLabels);
    const statuses = new Map();
    if (!Array.isArray(diagnostics?.checks) || diagnostics.checks.length > 128) {
      throw new Error("invalid diagnostics response");
    }
    for (const check of diagnostics.checks) {
      if (!check || !known.includes(check.id)) continue;
      if (statuses.has(check.id)) throw new Error("duplicate known diagnostic");
      if (!Object.hasOwn(diagnosticStates, check.status)) throw new Error("invalid diagnostic status");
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
    const panel = card("Redacted support report",
      "Prepare a small JSON report containing only allowlisted aggregate metrics and preflight status codes. No logs, credentials, resource identities, addresses or configured paths are saved. Review the report before sharing it.");
    panel.id = "support-bundle";
    const prepare = button("Prepare report");
    prepare.id = "support-prepare";
    const download = button("Download support JSON");
    download.id = "support-download";
    download.disabled = true;
    const status = el("p", { className: "muted", "aria-live": "polite", id: "support-status", "data-status": "idle" }, "No report prepared.");
    let report = null;
    panel.append(el("div", { className: "toolbar" }, prepare, download), status);
    prepare.addEventListener("click", async () => {
      if (prepare.disabled) return;
      prepare.disabled = true;
      download.disabled = true;
      report = null;
      status.dataset.status = "loading";
      status.textContent = "Reading node metrics and preflight…";
      try {
        const metrics = await api("/v1/metrics", { responseLimit: 32768 });
        const diagnostics = await api("/v1/diagnostics", { responseLimit: 32768 });
        if (!panel.isConnected) return;
        const candidate = supportReport(metrics, diagnostics);
        if (new TextEncoder().encode(JSON.stringify(candidate, null, 2) + "\n").byteLength > 16384) {
          throw new Error("support report too large");
        }
        report = candidate;
        status.dataset.status = "ready";
        status.textContent = "Report prepared at " + report.captured_at_utc + ". Review before sharing.";
        download.disabled = false;
      } catch (error) {
        if (panel.isConnected) {
          status.dataset.status = "error";
          status.textContent = messageFor(error, "Support report");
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
        notify("Download failed. Retry or use the authenticated CLI support-bundle command.", "error");
      } finally {
        if (url) setTimeout(() => URL.revokeObjectURL(url), 1000);
      }
    });
    return panel;
  }

  view("diagnostics", "Diagnostics", "Read node workload readiness and individual preflight checks.", async (container) => {
    const diagnostic = await api("/v1/diagnostics");
    const checks = Array.isArray(diagnostic?.checks) ? diagnostic.checks : [];
    const readiness = diagnostic?.ready_for_workloads;
    const ready = readiness === true && checks.length > 0;
    const knownNotReady = readiness === false;
    const title = ready ? "Reported ready for workloads" : knownNotReady ? "Not ready for workloads" : "Readiness unknown";
    const kind = ready ? "success" : knownNotReady ? "danger" : "warning";
    const summary = card("Node workload readiness",
      "Read-only preflight results from this node. They are not an upgrade certification, a workload deployment test, or a substitute for server-side admission checks.");
    summary.id = "diagnostics-readiness";
    summary.append(el("div", { className: "toolbar" }, el("span", {
      className: "badge " + kind, "data-ready": ready ? "true" : knownNotReady ? "false" : "unknown",
    }, title)));
    const panel = card("Preflight checks", "Inspect each reported check. Fix failed conditions and review warnings before relying on the node.");
    panel.id = "diagnostics-checks";
    if (checks.length === 0) {
      panel.append(el("p", { className: "empty" }, "No detailed preflight checks were returned."));
    } else {
      const { wrapper, body } = table(["Check", "Status", "Summary and next step"]);
      body.append(...checks.map(diagnosticRow));
      panel.append(wrapper);
    }
    container.replaceChildren(summary, panel, supportPanel());
  });

  view("maintenance", "Maintenance", "Inspect or control the durable node admission freeze.", async (container) => {
    const loading = card("Maintenance", "Loading node maintenance status…");
    container.replaceChildren(loading);
    let status;
    try {
      status = await api(maintenancePath);
    } catch (error) {
      if (loading.parentNode === container) errorCard(container, error, "Maintenance status");
      return;
    }
    if (loading.parentNode !== container) return;
    const panel = card("Admission freeze", "Maintenance prevents new workload admission; entering it does not stop healthy workloads.");
    panel.id = "maintenance-panel";
    if (!status || typeof status.enabled !== "boolean" ||
        typeof status.persistence_healthy !== "boolean" || typeof status.recovery_deferred !== "boolean") {
      container.replaceChildren(card("Maintenance status unavailable", "The response did not establish whether admission is frozen. No change controls are available."));
      return;
    }
    const enabled = status.enabled;
    const healthy = status.persistence_healthy;
    const deferred = status.recovery_deferred;
    panel.append(
      el("div", { className: "grid" },
        el("div", {}, el("h3", {}, "Admission"), badge(enabled ? "Frozen" : "Open")),
        el("div", {}, el("h3", {}, "Persistence"), badge(healthy ? "Healthy" : "Unhealthy")),
        el("div", {}, el("h3", {}, "Startup recovery"), badge(deferred ? "Deferred" : "Not deferred"))),
      el("p", { className: "muted" }, "Last changed: " + time(status.changed_at) + " · " + txt(status.changed_by)));
    if (!healthy) {
      panel.append(el("p", {}, "Changes are disabled because persistent state is unhealthy. Reconcile the node before retrying."));
    }
    if (deferred) {
      panel.append(el("p", {}, "Startup recovery was deferred by maintenance. Disabling maintenance can trigger restoration of desired workloads."));
    }
    const change = button(enabled ? "Disable maintenance" : "Enable maintenance", !enabled);
    change.id = "maintenance-toggle";
    change.dataset.enabled = String(enabled);
    change.disabled = !healthy;
    panel.append(el("div", { className: "toolbar" }, change,
      el("span", { className: "muted" }, "Changing maintenance requires an administrator credential.")));
    container.replaceChildren(panel);

    change.addEventListener("click", async () => {
      if (change.disabled) return;
      change.disabled = true;
      let attempted = false;
      try {
        const accepted = await confirm(enabled
          ? "Disable maintenance? New workload admission will resume, and any deferred startup recovery may run."
          : "Enable maintenance? New cell/workload admission and start operations will be frozen until an administrator disables it. Running workloads are not stopped.");
        if (!accepted || !panel.isConnected) return;
        attempted = true;
        const result = await api(maintenancePath, { method: "POST", body: { enabled: !enabled } });
        if (!panel.isConnected) return;
        if (result?.enabled !== !enabled || typeof result.persistence_healthy !== "boolean" ||
            typeof result.recovery_deferred !== "boolean") {
          notify("Maintenance change was not confirmed. Inspect the refreshed state before retrying.", "error");
        } else {
          notify(enabled ? "Maintenance disabled." : "Maintenance enabled.", "success");
        }
      } catch (error) {
        if (panel.isConnected && error?.name !== "AbortError") {
          notify(uncertainMutation(error)
            ? "Maintenance change may have taken effect. Inspect the refreshed state before retrying."
            : messageFor(error, "Maintenance change", true), "error");
        }
      } finally {
        if (attempted && panel.isConnected) {
          // A failed deferred recovery can leave maintenance disabled. Read
          // authoritative state instead of guessing whether the change stuck.
          try {
            await refresh();
          } catch (_error) {
            notify("Could not reload maintenance status. Refresh the view before retrying.", "error");
          }
        }
        change.disabled = !healthy;
      }
    });
  });

  view("credentials", "Credentials", "Manage finite-lifetime, node-scoped bearer credentials.", async (container) => {
    const loading = card("Scoped credentials", "Loading credential metadata…");
    container.replaceChildren(loading);
    let records;
    try {
      records = await api(credentialsPath);
      if (!Array.isArray(records)) throw new Error("invalid credential list");
      records = records.map(metadata);
    } catch (error) {
      if (loading.parentNode === container) errorCard(container, error, "Scoped credentials", true);
      return;
    }
    if (loading.parentNode !== container) return;

    const issuePanel = card("Issue a scoped credential", "Choose the least privilege needed. The token is returned once and cannot be retrieved from the credential list.");
    const listPanel = card("Issued credentials", "Server metadata only. Expired entries may be pruned when new credentials are issued.");
    issuePanel.id = "credential-issue-panel";
    listPanel.id = "credential-list";
    const revealSlot = el("div", {});
    revealSlot.id = "credential-reveal-slot";
    const label = el("input", { name: "label", type: "text", placeholder: "e.g. monitoring-readonly" });
    label.id = "credential-label";
    label.required = true;
    label.maxLength = 64;
    label.pattern = "[A-Za-z0-9._\\-]{1,64}";
    label.autocomplete = "off";
    const role = el("select", { name: "role" },
      el("option", { value: "viewer" }, "Viewer — status and inventory"),
      el("option", { value: "operator" }, "Operator — workload lifecycle"),
      el("option", { value: "admin" }, "Admin — credential and node management"));
    role.id = "credential-role";
    const ttl = el("input", { name: "ttl_seconds", type: "number" });
    ttl.id = "credential-ttl";
    ttl.min = "1";
    ttl.max = String(maxTTL);
    ttl.step = "1";
    ttl.value = "3600";
    ttl.required = true;
    const issue = el("button", { type: "submit", className: "btn" }, "Issue credential");
    issue.id = "credential-issue";
    const form = el("form", { className: "form-grid" },
      el("label", {}, "Label", label),
      el("label", {}, "Role", role),
      el("label", {}, "Lifetime in seconds (1–2,592,000)", ttl),
      el("div", { className: "toolbar" }, issue));
    form.id = "credential-issue-form";
    const { wrapper, body } = table(["Label / ID", "Role", "Issued", "Expires", "State", "Action"]);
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
        if (!Array.isArray(updated)) throw new Error("invalid credential list");
        if (!listPanel.isConnected) return;
        records = updated.map(metadata);
        reconciliationRequired = false;
        renderList();
      } catch (error) {
        if (listPanel.isConnected && error?.name !== "AbortError") {
          reconciliationRequired = true;
          notify("Credential metadata could not be refreshed. Reload the view before retrying any change.", "error");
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
        emptyRow(body, 6, "No scoped credentials returned.");
      }
      for (const record of records) {
        const expiry = Date.parse(record.expires_at);
        const expiryState = Number.isNaN(expiry) ? "Unknown" : expiry <= Date.now() ? "Expired" : "Active";
        const revoke = button("Revoke", true);
        revokeButtons.push(revoke);
        const id = txt(record.id);
        revoke.dataset.credentialId = id;
        const labelText = txt(record.label);
        const row = el("tr", {},
          el("td", {}, el("strong", {}, labelText), el("div", { className: "muted" }, id)),
          tableCell(record.role), tableCell(time(record.issued_at)), tableCell(time(record.expires_at)),
          el("td", {}, badge(expiryState)), el("td", {}, revoke));
        row.dataset.credentialId = id;
        body.append(row);
        revoke.addEventListener("click", async () => {
          if (busy || activeReveal || reconciliationRequired) return;
          busy = true;
          syncControls();
          try {
            if (!await confirm("Revoke credential '" + labelText + "' (" + id + ")? It will stop authenticating immediately. If you are signed in with this credential, you will lose access.")) return;
            if (!listPanel.isConnected) return;
            await api(credentialsPath + "/" + encodeURIComponent(id), { method: "DELETE" });
            if (!listPanel.isConnected) return;
            records = records.filter((candidate) => candidate.id !== record.id);
            renderList();
            notify("Credential revoked.", "success");
            // Revalidate the bearer immediately. Revoking the current
            // credential must not leave the UI pretending it is signed in.
            await reconcileCredentials();
          } catch (error) {
            if (!listPanel.isConnected || error?.name === "AbortError") return;
            if (uncertainMutation(error) || error?.status === 404) {
              notify("Revocation outcome is not confirmed. Inspect the refreshed credential list before retrying.", "error");
              await reconcileCredentials();
            } else {
              notify(messageFor(error, "Credential revocation", true), "error");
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
        notify("The issuance response did not contain a usable token. Review the credential list before trying again.", "error");
        return;
      }
      const reveal = card("Save this token now", "This is the only time the token is returned. Copy it to an approved secure location, then dismiss this reveal. It is not stored by this page.");
      reveal.id = "credential-reveal";
      const tokenText = el("code", {}, tokenValue);
      tokenValue = "";
      tokenText.id = "issued-token";
      const copy = button("Copy token");
      copy.id = "credential-copy";
      const dismiss = button("Dismiss token");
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
          if (!navigator.clipboard || typeof navigator.clipboard.writeText !== "function") throw new Error("clipboard unavailable");
          await navigator.clipboard.writeText(tokenText.textContent);
          notify("Token copied. Keep your clipboard private.", "success");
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
            notify("Clipboard access unavailable. Copy the selected token manually.", "info");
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
        notify("Use 1–64 letters, digits or ._- for the label, a valid role and a lifetime of 1–2,592,000 whole seconds.", "error");
        return;
      }
      busy = true;
      syncControls();
      try {
        if (!await confirm("Issue a " + selectedRole + " credential named '" + name + "' for " + seconds + " seconds? " +
          (selectedRole === "admin" ? "This grants node-wide administrative privileges. " : "") +
          "You will need to save the one-time token securely.")) return;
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
          throw new Error("invalid issuance response");
        }
        records = records.filter((record) => record.id !== issued.id);
        records.push(issued);
        renderList();
        showIssuedToken(issuedToken);
        issuedToken = "";
        label.value = "";
        notify("Credential issued.", "success");
        // The server prunes expired credentials during issuance. Refresh just
        // the metadata while preserving the explicit one-time reveal.
        await reconcileCredentials();
      } catch (error) {
        if (!issuePanel.isConnected || error?.name === "AbortError") return;
        if (uncertainMutation(error) || !error?.status) {
          notify("Issuance outcome is not confirmed. Review the refreshed credential list and revoke any unusable credential before retrying.", "error");
          await reconcileCredentials();
        } else {
          notify(messageFor(error, "Credential issuance", true), "error");
        }
      } finally {
        busy = false;
        syncControls();
      }
    });
    renderList();
  });

  view("audit", "Audit log", "Review and export bounded node audit events using the authenticated API.", async (container) => {
    const panel = card("Audit events", "Newest retained events first. Each page is bounded; older pages can expire as logs rotate. This local audit log is not independently tamper-proof.");
    panel.id = "audit-panel";
    const pageSizes = [10, 50, 100, 200];
    const limit = el("select", { name: "limit" },
      ...pageSizes.map((number) => el("option", { value: String(number) }, String(number))));
    limit.id = "audit-limit";
    limit.value = "100";
    const outcome = el("select", { name: "outcome" },
      el("option", { value: "" }, "All outcomes"),
      el("option", { value: "success" }, "Success"),
      el("option", { value: "denied" }, "Denied"),
      el("option", { value: "failure" }, "Failure"));
    outcome.id = "audit-outcome";
    const search = el("input", { name: "search", type: "search", placeholder: "Actor, action, target, request ID…" });
    search.id = "audit-search";
    search.autocomplete = "off";
    const newest = button("Newest");
    newest.id = "audit-reload";
    const older = button("Older");
    older.id = "audit-older";
    const download = button("Download page JSON");
    download.id = "audit-download";
    const summary = el("p", { className: "muted", "aria-live": "polite" }, "Loading audit events…");
    summary.id = "audit-summary";
    const { wrapper, body } = table(["Time", "Outcome", "Actor / source", "Action / target", "Request ID", "Detail"]);
    body.id = "audit-events";
    panel.append(
      el("div", { className: "toolbar" },
        el("label", {}, "Page size ", limit),
        el("label", {}, "Filter ", outcome),
        el("label", {}, "Search ", search), newest, older, download),
      summary, wrapper,
      el("p", { className: "muted" }, "Download contains the entire fetched page, not just displayed matches. Audit events contain private operational information; store exports in an approved protected location."));
    container.replaceChildren(panel);

    let events = [];
    let cursor = null;
    let page = 1;
    let loaded = false;
    let pending = false;
    function syncControls() {
      newest.disabled = pending;
      limit.disabled = pending;
      older.disabled = pending || !loaded || cursor === null;
      download.disabled = pending || !loaded;
    }
    function applyFilters() {
      if (!loaded) return;
      const needle = search.value.trim().toLowerCase();
      const filtered = events.filter((entry) => {
        if (outcome.value && entry.outcome !== outcome.value) return false;
        return !needle || [entry.ts, entry.outcome, entry.actor, entry.source, entry.action, entry.target, entry.request_id, entry.detail]
          .some((value) => txt(value).toLowerCase().includes(needle));
      });
      summary.dataset.status = "ready";
      summary.dataset.page = String(page);
      summary.dataset.count = String(events.length);
      summary.dataset.filtered = String(filtered.length);
      summary.textContent = "Page " + page + ": showing " + filtered.length + " of " + events.length +
        " fetched events. Filters apply only to this page." + (cursor === null ? " No older retained events reported." : "");
      body.replaceChildren();
      if (!filtered.length) {
        emptyRow(body, 6, events.length ? "No events match these filters." : "No events were returned by the audit API.");
      }
      for (const entry of filtered) {
        body.append(el("tr", {},
          tableCell(time(entry.ts)),
          el("td", {}, badge(entry.outcome)),
          el("td", {}, el("strong", {}, txt(entry.actor)), el("div", { className: "muted" }, txt(entry.source))),
          el("td", {}, el("strong", {}, txt(entry.action)), el("div", { className: "muted" }, txt(entry.target))),
          tableCell(entry.request_id), tableCell(entry.detail)));
      }
    }
    async function loadEvents(before = null, number = 1) {
      if (pending) return;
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
      summary.textContent = "Loading audit events…";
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
          throw new Error("invalid audit page");
        }
        if (!panel.isConnected) return;
        events = result.events;
        cursor = result.next_cursor;
        page = number;
        loaded = true;
        applyFilters();
      } catch (error) {
        if (!panel.isConnected) return;
        summary.dataset.status = error?.status === 403 ? "denied" : error?.status === 410 ? "expired" : "error";
        summary.textContent = error?.status === 410
          ? "This audit page has expired. Select Newest to restart from retained records."
          : messageFor(error, "Audit log", true);
      } finally {
        pending = false;
        syncControls();
      }
    }
    newest.addEventListener("click", () => loadEvents());
    older.addEventListener("click", () => { if (loaded && cursor !== null) loadEvents(cursor, page + 1); });
    limit.addEventListener("change", () => loadEvents());
    outcome.addEventListener("change", applyFilters);
    search.addEventListener("input", applyFilters);
    download.addEventListener("click", () => {
      if (!loaded || pending || !panel.isConnected) return;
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
        notify("Download failed. Retry or use the authenticated CLI export.", "error");
      } finally {
        if (url) setTimeout(() => URL.revokeObjectURL(url), 1000);
      }
    });
    syncControls();
    await loadEvents();
  });
})();
