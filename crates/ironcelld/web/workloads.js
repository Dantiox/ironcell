// SPDX-License-Identifier: AGPL-3.0-only
// Workload management uses the same authenticated API as the CLI. Keep
// backend-derived content in text nodes and never persist request inputs.
(() => {
    "use strict";
    const { el, api, view } = window.IC;
    const slugPattern = /^[a-z0-9][a-z0-9-]{0,47}$/;
    const imagePattern = /^(?!-)[a-zA-Z0-9._/:@-]{1,256}$/;
    const envKeyPattern = /^[a-zA-Z_][a-zA-Z0-9_]{0,127}$/;
    const segment = value => encodeURIComponent(value);
    const cellPath = name => "/v1/cells/" + segment(name);
    const containerPath = name => "/v1/containers/" + segment(name);
    const snapshotPath = (name, id) => cellPath(name) + "/snapshots/" + segment(id);

    function identifier(value, label) {
        if (!slugPattern.test(value)) {
            throw new Error(label + " must contain 1–48 lowercase letters, digits or hyphens, beginning with a letter or digit.");
        }
        return value;
    }

    function integer(input, label, min, max = Number.MAX_SAFE_INTEGER) {
        const value = input.valueAsNumber;
        if (!Number.isSafeInteger(value) || value < min || value > max) {
            throw new Error(label + " must be a whole number between " + min + " and " + max + ".");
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
        if (value >= 1024 ** 3) return (value / 1024 ** 3).toFixed(2) + " GiB";
        if (value >= 1024 ** 2) return (value / 1024 ** 2).toFixed(1) + " MiB";
        return value.toLocaleString() + " B";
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
        const message = error && error.message ? error.message : "The request failed.";
        if (error && error.status === 403) return "Permission denied. " + message;
        if (error && error.status === 401) return "Authentication required. " + message;
        return message;
    }

    function badge(value) {
        return el("span", { className: "badge" }, String(value ?? "unknown"));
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
                await handler();
            } catch (error) {
                IC.notify(errorText(error), "error");
            } finally {
                control.disabled = Boolean(options.disabled);
                control.removeAttribute("aria-busy");
            }
        });
        return control;
    }

    async function mutate(path, method, body, success) {
        let result;
        try {
            result = await api(path, { method, body });
        } catch (error) {
            // Some server failures can follow a persisted but degraded
            // operation. Re-read inventory rather than guessing its state.
            if (error && error.status >= 500) {
                try { await IC.refresh(); } catch (_) { /* preserve original error */ }
            }
            throw error;
        }
        IC.notify(typeof success === "function" ? success(result) : success, "success");
        await IC.refresh();
        return result;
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
                IC.notify(errorText(error), "error");
            } finally {
                controls.forEach(([control, wasDisabled]) => { control.disabled = wasDisabled; });
                form.removeAttribute("aria-busy");
                pending = false;
            }
        });
    }

    function cellCreateForm() {
        const name = slugInput("name", "example-cell");
        const kind = select("kind", [
            ["isolated", "Isolated"], ["shared", "Shared"], ["stack", "Stack"],
        ]);
        const cpu = numberInput("vcpus", 2, 1, 4294967295);
        // Browser-safe upper bounds; the server enforces actual node budgets.
        const memory = numberInput("memory_mib", 1024, 256);
        const disk = numberInput("disk_gib", 8, 2);
        const submit = el("button", { type: "submit", className: "btn" }, "Create and start cell");
        const form = el("form", { className: "stack", id: "cell-create-form" },
            el("div", { className: "form-grid" },
                field("Cell name", name), field("Cell kind", kind),
                field("vCPU", cpu), field("Memory (MiB)", memory), field("Disk (GiB)", disk)),
            el("div", { className: "toolbar" }, submit));
        bindSubmit(form, async () => {
            const body = {
                name: identifier(name.value, "Cell name"), kind: kind.value,
                vcpus: integer(cpu, "vCPU", 1, 4294967295),
                memory_mib: integer(memory, "Memory", 256),
                disk_gib: integer(disk, "Disk", 2),
            };
            await mutate("/v1/cells", "POST", body, "Cell " + body.name + " created.");
        });
        return form;
    }

    function pendingNames(cell) {
        return Array.isArray(cell?.pending_deployments)
            ? cell.pending_deployments.filter(name => typeof name === "string" && slugPattern.test(name))
            : [];
    }

    function pendingPanel(cells) {
        const rows = cells.flatMap(cell => pendingNames(cell).map(name => [
            cell.name, name, badge("recovery required"),
            button("Delete pending workload", () => mutate(containerPath(name), "DELETE", undefined,
                "Pending workload " + name + " reconciled."), {
                danger: true, action: "delete-pending",
                disabled: cell.state !== "running",
                title: "Requires administrator permission. The server verifies workload absence.",
                confirm: "Delete the pending guest workload " + name + " in " + cell.name +
                    "? Any existing writable container data may be lost. This does not delete the whole cell.",
            })
        ]));
        const contents = table(["Cell", "Pending name", "Admission", "Action"], rows,
            "No pending deployments reported.");
        return el("section", { className: "card", id: "pending-deployments" },
            el("h2", {}, "Deployment recovery"),
            el("p", { className: "muted" },
                "An ambiguous guest operation blocks new admission into its cell. An administrator may explicitly delete the pending workload; if absence cannot be verified on the original VM, use a planned stop/start before retrying. Do not restart a valuable workload without preparing for downtime."),
            contents);
    }

    function cellActions(cell) {
        const name = cell.name;
        const stopped = cell.state === "stopped" && cell.pid == null;
        const bootable = ["stopped", "degraded"].includes(cell.state) && cell.pid == null;
        return el("div", { className: "toolbar", "data-cell-name": name },
            button("Start", () => mutate(cellPath(name) + "/start", "POST", undefined,
                "Cell " + name + " started."), {
                disabled: !bootable, title: "Requires operator permission", action: "start",
            }),
            button("Stop", () => mutate(cellPath(name) + "/stop", "POST", undefined,
                "Cell " + name + " stopped."), {
                disabled: stopped, action: "stop", confirm: "Stop " + name + " and its running workloads?",
                title: "Requires operator permission",
            }),
            button("Delete", () => mutate(cellPath(name), "DELETE", undefined,
                "Cell " + name + " deleted."), {
                danger: true, disabled: !stopped, action: "delete",
                confirm: "Permanently delete stopped cell " + name + ", its containers and disk? Named snapshot copies are not a full backup.",
                title: stopped ? "Requires administrator permission" : "Stop this cell before deleting",
            }));
    }

    view("cells", "Cells", "Create, inspect and control Cloud Hypervisor cells.", async container => {
        const cells = await api("/v1/cells");
        const rows = cells.map(cell => [
            el("div", {}, el("strong", {}, cell.name),
                cell.last_error ? el("p", { className: "error" }, cell.last_error) : null,
                pendingNames(cell).length ? el("p", { className: "error", "data-pending-cell": cell.name },
                    "Deployment recovery required: " + pendingNames(cell).join(", ")) : null),
            cell.kind, badge(cell.state), cell.ip_address,
            String(cell.vcpus),
            cell.reserved_memory_mib + " / " + cell.memory_mib + " MiB",
            cell.disk_gib + " GiB", String(cell.container_count),
            cellActions(cell),
        ]);
        container.append(
            card("Cell inventory", "Start and stop require operator access. Deletion requires administrator access and a stopped cell.",
                el("div", { id: "cell-list" }, table(["Name", "Kind", "State", "Guest IP", "vCPU", "Reserved / total RAM", "Disk", "Workloads", "Actions"],
                      rows, "No cells exist yet."))),
            pendingPanel(cells),
            card("Create cell", "Create and boot a cell. Node limits, KVM and guest storage are checked by the server.",
                cellCreateForm()));
    });

    function parsePorts(value) {
        const ports = [];
        const seen = new Set();
        for (const raw of value.split("\n")) {
            const line = raw.trim();
            if (!line) continue;
            const match = /^(\d{1,5}):(\d{1,5})(?:\/(tcp|udp))?$/.exec(line);
            if (!match) throw new Error("Port mappings must use HOST:CONTAINER or HOST:CONTAINER/tcp|udp, one per line.");
            const host = Number(match[1]);
            const guest = Number(match[2]);
            const protocol = match[3] || "tcp";
            if (host < 1 || host > 65535 || guest < 1 || guest > 65535) {
                throw new Error("Ports must be integers between 1 and 65535.");
            }
            if (host === 9443) throw new Error("Host port 9443 is reserved by IronCell.");
            const key = host + "/" + protocol;
            if (seen.has(key)) throw new Error("Duplicate host port/protocol mapping: " + key + ".");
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
            if (separator <= 0) throw new Error("Environment entries must use KEY=VALUE, one per line.");
            const key = line.slice(0, separator);
            const secret = line.slice(separator + 1);
            if (!envKeyPattern.test(key)) throw new Error("Environment keys must begin with a letter or underscore and contain only letters, digits and underscores.");
            if (Object.hasOwn(environment, key)) throw new Error("Duplicate environment variable key: " + key + ".");
            if (/[\u0000\r\n]/.test(secret) || new TextEncoder().encode(line).length > 32 * 1024) {
                throw new Error("Environment entries must not contain NUL or line breaks and must not exceed 32 KiB.");
            }
            environment[key] = secret;
        }
        return environment;
    }

    function parseCommand(value) {
        if (!value.trim()) return [];
        let args;
        try { args = JSON.parse(value); } catch (_) {
            throw new Error("Container command must be a JSON array of strings.");
        }
        if (!Array.isArray(args) || args.some(arg => typeof arg !== "string" || arg.includes("\u0000"))) {
            throw new Error("Container command must be a JSON array of strings without NUL characters.");
        }
        return args;
    }

    function containerDeployForm(cells) {
        const name = slugInput("name", "web");
        const image = textInput("image", { placeholder: "docker.io/library/nginx:alpine", maxlength: "256" });
        image.required = true;
        const placement = select("placement", [
            ["auto", "Automatic"], ["shared", "Shared pool"], ["isolated", "Dedicated isolated cell"], ["named", "Existing named cell"],
        ]);
        const named = select("named_cell", [["", "Choose a cell"], ...cells
            .filter(cell => ["running", "stopped"].includes(cell.state))
            .map(cell => [cell.name, cell.name + " (" + cell.kind + ", " + cell.state +
                (pendingNames(cell).length ? ", recovery required" : "") + ")"])]);
        const namedField = field("Named cell", named, "Only eligible existing cells are shown.");
        namedField.hidden = true;
        named.disabled = true;
        placement.addEventListener("change", () => {
            const useNamed = placement.value === "named";
            namedField.hidden = !useNamed;
            named.disabled = !useNamed;
        });
        const stack = textInput("stack", { placeholder: "Optional stack slug", maxlength: "48" });
        const cpu = numberInput("vcpus", 1, 1, 64);
        const memory = numberInput("memory_mib", 128, 16, 1048576);
        const user = textInput("user", { placeholder: "Optional UID or user" });
        const ports = el("textarea", { name: "ports", rows: "3", placeholder: "8080:80/tcp\n5353:53/udp", autocomplete: "off" });
        ports.spellcheck = false;
        const environment = el("textarea", { name: "env", rows: "3", placeholder: "KEY=value", autocomplete: "off" });
        environment.spellcheck = false;
        const command = el("textarea", { name: "command", rows: "2", placeholder: '["/bin/sh", "-c", "echo hello"]', autocomplete: "off" });
        command.spellcheck = false;
        const sensitive = el("input", { type: "checkbox", name: "sensitive" });
        const capabilities = ["CHOWN", "SETUID", "SETGID", "FOWNER"].map(cap => {
            const input = el("input", { type: "checkbox", name: "capability", value: cap });
            return [cap, input];
        });
        const capabilityChoices = el("div", { className: "toolbar" }, ...capabilities.map(([cap, input]) =>
            el("label", {}, input, cap)));
        const form = el("form", { className: "stack", id: "container-deploy-form", autocomplete: "off" },
            el("div", { className: "form-grid" },
                field("Container name", name), field("OCI image reference", image),
                field("Placement", placement), namedField,
                field("Stack", stack, "Optional logical stack name."),
                field("vCPU", cpu), field("Memory (MiB)", memory),
                field("Container user", user, "Optional; passed to the container runtime."),
                field("Published ports", ports, "One HOST:CONTAINER[/tcp|udp] entry per line; management ports and conflicts are rejected."),
                field("Environment variables", environment, "Optional, one KEY=VALUE per line. Values are not saved by this panel; workload disks and logs can still contain secrets."),
                field("Command arguments", command, "Optional JSON array, not a shell command string.")),
            el("label", {}, sensitive, " Require isolation for sensitive workload"),
            el("fieldset", {},
                el("legend", {}, "Optional restricted capabilities"),
                el("p", { className: "muted" }, "Only these explicit capabilities are supported. Privileged, host-network, device and volume-claim modes are not exposed."),
                capabilityChoices),
            el("div", { className: "toolbar" }, el("button", { type: "submit", className: "btn" }, "Deploy container")));
        bindSubmit(form, async () => {
            const body = {
                name: identifier(name.value, "Container name"),
                image: image.value,
                placement: placement.value === "named" ? { named: identifier(named.value, "Named cell") } : placement.value,
                vcpus: integer(cpu, "vCPU", 1, 64),
                memory_mib: integer(memory, "Memory", 16, 1048576),
                ports: parsePorts(ports.value),
                command: parseCommand(command.value),
                env: parseEnvironment(environment.value),
                sensitive: sensitive.checked,
                cap_add: capabilities.filter(([, input]) => input.checked).map(([cap]) => cap),
            };
            if (!imagePattern.test(body.image)) throw new Error("Use a valid OCI image reference (up to 256 characters).");
            if (body.sensitive && ["shared", "named"].includes(placement.value)) {
                throw new Error("Sensitive workloads require automatic or isolated placement.");
            }
            if (stack.value) body.stack = identifier(stack.value, "Stack");
            if (user.value) {
                if (user.value.includes("\u0000") || /[\r\n]/.test(user.value)) throw new Error("Invalid container user.");
                body.user = user.value;
            }
            await mutate("/v1/containers", "POST", body, "Container " + body.name + " deployed.");
            environment.value = "";
        });
        return form;
    }

    // A separate read-only batch preview; never shares inputs or handlers
    // with the mutating deployment form. The daemon remains authoritative.
    const PLAN_LIMIT = 256 * 1024;
    const planFields = new Set([
        "name", "image", "command", "env", "ports", "volumes", "stack", "placement",
        "memory_mib", "vcpus", "privileged", "cap_add", "user", "host_network", "sensitive", "devices",
    ]);
    const planActions = new Set(["create", "match", "conflict", "unknown"]);
    const planStates = new Set(["running", "stopped", "configured", "exited", "created", "degraded", "unknown"]);
    const isRecord = value => value !== null && typeof value === "object" && !Array.isArray(value);
    const validSlug = value => typeof value === "string" && !/[\r\n]/.test(value) && slugPattern.test(value);
    const whole = (value, min, max) => Number.isSafeInteger(value) && value >= min && value <= max;
    const planEncoder = new TextEncoder();

    function validateStackPlanInput(raw) {
        if (raw.length > PLAN_LIMIT || planEncoder.encode(raw).length > PLAN_LIMIT) {
            throw new Error("Stack preview input must not exceed 256 KiB.");
        }
        if (!raw.trim()) throw new Error("Paste a JSON stack manifest to preview.");
        let manifest;
        try { manifest = JSON.parse(raw); } catch (_) {
            throw new Error("Use valid JSON with a containers array. Manifest values are not shown in errors.");
        }
        if (!isRecord(manifest) || Object.keys(manifest).length !== 1 ||
            !Object.hasOwn(manifest, "containers") || !Array.isArray(manifest.containers) ||
            manifest.containers.length < 1 || manifest.containers.length > 128) {
            throw new Error("Use a JSON object with 1–128 containers and no additional top-level fields.");
        }
        const names = new Set();
        const ports = new Set();
        for (const [index, item] of manifest.containers.entries()) {
            const invalid = (message) => { throw new Error("Entry " + (index + 1) + ": " + message); };
            if (!isRecord(item) || Object.keys(item).some(key => !planFields.has(key))) {
                invalid("unknown or invalid workload field.");
            }
            if (!validSlug(item.name) || typeof item.image !== "string" || /[\r\n]/.test(item.image) || !imagePattern.test(item.image)) {
                invalid("valid workload name and OCI image reference required.");
            }
            if (names.has(item.name)) invalid("duplicate workload name.");
            names.add(item.name);
            if (Object.hasOwn(item, "placement")) {
                const placement = item.placement;
                if (!["auto", "shared", "isolated"].includes(placement) &&
                    !(isRecord(placement) && Object.keys(placement).length === 1 &&
                    Object.hasOwn(placement, "named") && validSlug(placement.named))) invalid("invalid placement.");
            }
            for (const key of ["sensitive", "privileged", "host_network"]) {
                if (Object.hasOwn(item, key) && typeof item[key] !== "boolean") invalid("invalid boolean field.");
            }
            if (item.stack !== undefined && item.stack !== null && !validSlug(item.stack)) invalid("invalid stack name.");
            if (item.user !== undefined && item.user !== null &&
                (typeof item.user !== "string" || /[\u0000\r\n]/.test(item.user))) invalid("invalid user field.");
            if (item.vcpus !== undefined && item.vcpus !== null && !whole(item.vcpus, 1, 64)) invalid("invalid vCPU request.");
            if (item.memory_mib !== undefined && item.memory_mib !== null && !whole(item.memory_mib, 16, 1048576)) {
                invalid("invalid memory request.");
            }
            for (const key of ["command", "volumes", "devices", "cap_add"]) {
                if (Object.hasOwn(item, key) && (!Array.isArray(item[key]) ||
                    item[key].some(value => typeof value !== "string" || value.includes("\u0000")))) {
                    invalid("invalid array field.");
                }
            }
            if (item.cap_add?.some(value => !["CHOWN", "SETUID", "SETGID", "FOWNER"].includes(value))) {
                invalid("invalid capability.");
            }
            if (Object.hasOwn(item, "env")) {
                if (!isRecord(item.env)) invalid("invalid environment object.");
                for (const [key, value] of Object.entries(item.env)) {
                    if (/[\r\n]/.test(key) || !envKeyPattern.test(key) || typeof value !== "string" || /[\u0000\r\n]/.test(value) ||
                        planEncoder.encode(key + "=" + value).length > 32 * 1024) invalid("invalid environment entry.");
                }
            }
            if (Object.hasOwn(item, "ports")) {
                if (!Array.isArray(item.ports) || item.ports.length > 128) invalid("invalid port list (maximum 128).");
                for (const mapping of item.ports) {
                    if (!isRecord(mapping) || Object.keys(mapping).some(key =>
                        !["host_port", "container_port", "protocol"].includes(key)) ||
                        !whole(mapping.host_port, 1, 65535) || !whole(mapping.container_port, 1, 65535) ||
                        (Object.hasOwn(mapping, "protocol") && !["tcp", "udp"].includes(mapping.protocol))) {
                        invalid("invalid port mapping.");
                    }
                    const key = mapping.host_port + "/" + (mapping.protocol ?? "tcp");
                    if (ports.has(key)) invalid("duplicate published host port/protocol.");
                    ports.add(key);
                }
            }
        }
        // Keep the serialized API request within the same browser-side cap.
        if (planEncoder.encode(JSON.stringify(manifest)).length > PLAN_LIMIT) {
            throw new Error("Stack preview request must not exceed 256 KiB.");
        }
        return manifest;
    }

    function projectStackPlan(result, manifest) {
        if (!isRecord(result) || result.mode !== "live_registered_preview" ||
            typeof result.maintenance_enabled !== "boolean" || typeof result.persistence_healthy !== "boolean" ||
            result.live_guest_checked !== false || !Array.isArray(result.entries) ||
            result.entries.length !== manifest.containers.length) {
            throw new Error("invalid plan response");
        }
        const cell = value => value === null ? null : validSlug(value) ? value : "Unknown";
        return result.entries.map((entry, index) => {
            if (!isRecord(entry) || entry.entry !== index + 1 ||
                entry.name !== manifest.containers[index].name || !planActions.has(entry.action) ||
                typeof entry.reason !== "string" || !entry.reason || entry.reason.length > 512 ||
                /[\u0000-\u001f\u007f]/.test(entry.reason) ||
                !(entry.creates_cell === null || typeof entry.creates_cell === "boolean")) {
                throw new Error("invalid plan entry");
            }
            return [
                String(entry.entry) + ". " + entry.name,
                badge(entry.action),
                entry.reason,
                cell(entry.registered_cell),
                entry.registered_state === null ? null : planStates.has(entry.registered_state) ? entry.registered_state : "Unknown",
                cell(entry.pending_cell),
                cell(entry.proposed_cell),
                entry.creates_cell === true ? "New cell" : entry.creates_cell === false ? "Reuse cell" : null,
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
        }, "Preview stack (read-only)");
        const clear = el("button", { type: "button", className: "btn", "data-action": "clear-stack-plan" }, "Clear");
        const status = el("p", { id: "stack-plan-status", className: "muted", role: "status", "aria-live": "polite" },
            "Paste a JSON stack manifest to preview.");
        const output = el("div", { id: "stack-plan-result", className: "stack", "aria-live": "polite" });
        const form = el("form", { id: "stack-plan-form", className: "stack", autocomplete: "off" },
            el("p", { id: "stack-plan-warning", className: "muted" },
                "Operator or administrator access is required. Preview sends the entire typed manifest, including environment and command values, over this authenticated HTTPS connection. Use the CLI offline --check instead if you do not want those values sent to the node. Inputs are not saved by this console."),
            field("Typed JSON stack manifest", input, "1–128 workloads, maximum 256 KiB. No TOML conversion, deployment or reservation is performed."),
            el("div", { className: "toolbar" }, submit, clear),
            status, output);
        let busy = false;
        let denied = false;
        let generation = 0;
        function validateCurrent() {
            if (denied) {
                status.textContent = "Operator or administrator permission is required for stack preview. Refresh after changing credentials.";
                submit.disabled = true;
                return;
            }
            try {
                validateStackPlanInput(input.value);
                status.textContent = "Input is ready. Node policy and registered-state checks run only when you preview.";
                submit.disabled = busy;
            } catch (error) {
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
            status.textContent = "Reading registered state…";
            try {
                const result = await api("/v1/containers/plan", {
                    method: "POST", body: manifest, responseLimit: 1024 * 1024,
                });
                if (!form.isConnected || captured !== generation) return;
                const rows = projectStackPlan(result, manifest);
                const blockers = [];
                if (result.maintenance_enabled) blockers.push("Maintenance is enabled; admission is frozen.");
                if (!result.persistence_healthy) blockers.push("Persistent state is unhealthy; admission is blocked.");
                output.replaceChildren(
                    blockers.length ? el("p", { className: "error", role: "alert" }, blockers.join(" ")) :
                        el("p", { className: "muted" }, "No global maintenance or persistence blocker reported."),
                    table(["Entry", "Action", "Reason", "Registered cell", "Recorded state", "Pending cell", "Proposed cell", "Cell allocation"], rows, "No preview entries."),
                    el("p", { className: "muted" }, "Advisory registered-state preview only. Match compares the saved request, not the live guest. Guest inventory, actual host resources and runtime readiness are not checked. Results can change before apply. No resources were reserved or deployed."));
                status.textContent = "Preview complete.";
            } catch (error) {
                if (!form.isConnected || captured !== generation || error?.name === "AbortError") return;
                output.replaceChildren();
                if (error?.status === 403) {
                    denied = true;
                    status.textContent = "Permission denied. Operator or administrator access is required for stack preview.";
                } else if (error?.status === 401) {
                    status.textContent = "Authentication required. Reconnect with an authorized credential.";
                } else if (error?.status === 400 || error?.status === 413 || error?.status === 422) {
                    status.textContent = "The node rejected the stack preview input or its size. Check the manifest and try again.";
                } else if (error?.status === 404 || error?.status === 405) {
                    status.textContent = "This daemon does not support live stack preview.";
                } else {
                    status.textContent = "The stack preview is unavailable. Check node connectivity and try again.";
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
        return card("Read-only stack preview", "Compare a proposed batch to registered workloads and logical admission limits without applying it.", form);
    }

    function containerActions(workload, logPanel) {
        const name = workload.name;
        return el("div", { className: "toolbar", "data-container-name": name },
            button("Logs", async () => {
                const result = await api(containerPath(name) + "/logs");
                const logs = String(result.logs ?? "");
                const visible = logs.length > 200000 ? logs.slice(0, 200000) + "\n[Display truncated]" : logs;
                logPanel.replaceChildren(
                    el("div", { className: "toolbar" },
                        el("h2", {}, "Logs: " + name),
                        button("Close logs", () => { logPanel.hidden = true; logPanel.replaceChildren(); })),
                    el("p", { className: "muted" }, "Workload logs may contain sensitive application data; unavailable guest logs are returned as status by the API."),
                    el("pre", {}, visible || "No log output."));
                logPanel.hidden = false;
                logPanel.scrollIntoView({ block: "nearest" });
            }, { title: "Requires operator permission", action: "logs" }),
            button("Stop", () => mutate(containerPath(name) + "/stop", "POST", undefined,
                "Container " + name + " stopped."), {
                disabled: workload.state !== "running", action: "stop",
                confirm: "Stop container " + name + "? Its published services may become unavailable.",
                title: "Requires operator permission",
            }),
            button("Delete", () => mutate(containerPath(name), "DELETE", undefined,
                "Container " + name + " deleted."), {
                danger: true, action: "delete",
                confirm: "Permanently delete container " + name + " and its writable container data?",
                title: "Requires administrator permission",
            }));
    }

    view("containers", "Containers", "Deploy managed Podman workloads in automatically placed cells.", async container => {
        const [workloads, cells] = await Promise.all([api("/v1/containers"), api("/v1/cells")]);
        const logPanel = el("section", { className: "card stack" });
        logPanel.hidden = true;
        const rows = workloads.map(workload => [
            el("div", {}, el("strong", {}, workload.name),
                workload.last_error ? el("p", { className: "error" }, workload.last_error) : null),
            workload.image, workload.cell_name, badge(workload.state),
            Number.isSafeInteger(workload.vcpus) && workload.vcpus > 0 ? String(workload.vcpus) : "Unknown (legacy)",
            workload.memory_mib + " MiB",
            (workload.ports || []).map(mapping =>
                mapping.host_port + ":" + mapping.container_port + "/" + mapping.protocol).join(", ") || "—",
            workload.stack || "—",
            workload.placement && workload.placement.reason ? workload.placement.reason.replaceAll("_", " ") : "—",
            containerActions(workload, logPanel),
        ]);
        container.append(
            card("Container inventory", "Logs and stop require operator permission; deletion requires administrator permission.",
                table(["Name", "Image", "Cell", "State", "Reserved vCPU", "Memory", "Port mappings", "Stack", "Placement reason", "Actions"],
                    rows, "No workloads have been deployed.")),
            pendingPanel(cells),
            logPanel,
            stackPlanPanel(),
            card("Deploy workload", "Existing names can be replayed only with matching deployment specifications. The API enforces admission, capacity and isolation.",
                containerDeployForm(cells)));
    });

    view("ports", "Published ports", "Inspect host-to-cell published port rules.", async container => {
        const rules = await api("/v1/ports");
        const rows = rules.map(rule => [
            String(rule.host_port), String(rule.container_port), rule.protocol,
            rule.container_name, rule.cell_name, rule.target_ip,
            badge(rule.active ? "active" : "inactive"),
        ]);
        container.append(card("Port forwarding rules",
            "This is the daemon's publication inventory, not a standalone firewall editor. Mappings are requested when deploying workloads; inactive rules may represent stopped workloads.",
            table(["Host port", "Container port", "Protocol", "Workload", "Cell", "Guest IP", "Rule state"],
                rows, "No published port rules.")));
    });

    function snapshotAllowed(cell) {
        // The server also verifies process identity, socket/TAP absence,
        // desired state and active port rules before touching any disk.
        return cell.state === "stopped" && cell.pid == null && cell.process_identity == null;
    }

    let selectedSnapshotCell = null;
    document.addEventListener("ironcell:session-ended", () => { selectedSnapshotCell = null; });
    view("snapshots", "Snapshots", "Create and restore verified offline copies of a stopped cell's disk.", async container => {
        const cells = await api("/v1/cells");
        if (!cells.length) {
            container.append(card("Offline cell snapshots", "Administrator access is required.",
                empty("Create a cell and stop it before taking a snapshot.")));
            return;
        }
        const selector = select("cell", cells.map(cell => [cell.name, cell.name + " (" + cell.state + ")"]));
        selector.id = "snapshot-cell-select";
        selector.value = (cells.find(cell => cell.name === selectedSnapshotCell) || cells.find(snapshotAllowed) || cells[0]).name;
        const contents = el("div", { className: "stack" });
        const panel = card("Offline cell snapshots",
            "Administrator access only. Local disk copies may contain credentials or workload data. They are not encrypted, off-node, live or full-appliance backups.",
            field("Cell", selector), contents);
        container.append(panel);
        let sequence = 0;
        async function renderCellSnapshots() {
            const generation = ++sequence;
            const cell = cells.find(item => item.name === selector.value);
            if (!cell) return;
            selectedSnapshotCell = cell.name;
            selector.disabled = true;
            contents.replaceChildren(empty("Loading snapshots…"));
            try {
                const snapshots = await api(cellPath(cell.name) + "/snapshots");
                if (generation !== sequence) return;
                const allowable = snapshotAllowed(cell);
                const name = slugInput("snapshot", "before-update");
                name.disabled = !allowable;
                const submit = el("button", { type: "submit", className: "btn" }, "Create snapshot");
                submit.disabled = !allowable;
                const form = el("form", { className: "stack", id: "snapshot-create-form" },
                    field("New snapshot ID", name, "Existing snapshot names are never overwritten."),
                    el("div", { className: "toolbar" }, submit));
                bindSubmit(form, async () => {
                    const id = identifier(name.value, "Snapshot ID");
                    if (snapshots.some(snapshot => snapshot.snapshot_id === id)) throw new Error("Snapshot ID already exists.");
                    if (!(await IC.confirm("Create an offline copy of the stopped cell " + cell.name + " as " + id + "? It may take minutes and consume disk space."))) return;
                    await mutate(snapshotPath(cell.name, id), "POST", undefined, "Snapshot " + id + " created and verified.");
                });
                const rows = snapshots.map(snapshot => {
                    const sameIncarnation = !cell.created_at || snapshot.cell_created_at === cell.created_at;
                    return [
                        snapshot.snapshot_id, formatDate(snapshot.created_at), formatBytes(snapshot.disk_bytes),
                        el("code", {}, snapshot.sha256),
                        String((snapshot.workloads || []).length),
                        el("div", { className: "toolbar", "data-cell-name": cell.name, "data-snapshot-id": snapshot.snapshot_id },
                            button("Restore", () => mutate(snapshotPath(cell.name, snapshot.snapshot_id) + "/restore", "POST", undefined,
                                result => "Restored " + snapshot.snapshot_id + ". Previous disk retained under recovery ID " + result.recovery_id + "."), {
                                danger: true, disabled: !allowable || !sameIncarnation, action: "restore-snapshot",
                                confirm: "Restore snapshot " + snapshot.snapshot_id + " to stopped cell " + cell.name + "? The cell's current disk will be replaced; data written after the snapshot is rolled back. A prior-disk recovery copy is retained.",
                                title: !sameIncarnation ? "Snapshot belongs to another cell incarnation" :
                                    !allowable ? "Stop the cell fully before restoring" : "Requires administrator access",
                            }),
                            button("Delete snapshot", () => mutate(snapshotPath(cell.name, snapshot.snapshot_id), "DELETE", undefined,
                                "Snapshot " + snapshot.snapshot_id + " deleted."), {
                                danger: true, disabled: typeof snapshot.snapshot_id !== "string" || !slugPattern.test(snapshot.snapshot_id),
                                action: "delete-snapshot",
                                confirm: "Permanently delete offline snapshot " + snapshot.snapshot_id + " from cell " + cell.name +
                                    "? Its stored disk copy will be removed and can no longer be restored. This does not delete the cell's active disk, workloads, or any separate prior-disk recovery copy.",
                                title: "Requires administrator access. Deletes only this offline snapshot.",
                            })),
                    ];
                });
                contents.replaceChildren(
                    allowable ? el("p", { className: "muted" }, "The cell reports stopped. The daemon must still verify offline safety and integrity.") :
                        el("p", { className: "muted" }, "Stop the cell and all its workloads before creating or restoring a snapshot."),
                    table(["Snapshot", "Created", "Logical disk size", "SHA-256", "Workloads", "Actions"],
                        rows, "No snapshots are recorded for this cell."),
                    el("h3", {}, "Create snapshot"), form);
            } catch (error) {
                if (generation !== sequence) return;
                contents.replaceChildren(el("p", { className: "error", role: "alert" }, errorText(error)));
            } finally {
                if (generation === sequence) selector.disabled = false;
            }
        }
        selector.addEventListener("change", renderCellSnapshots);
        await renderCellSnapshots();
    });
})();
