// SPDX-License-Identifier: AGPL-3.0-only
// No DOM/network dependencies and no real host operations. Exercise the
// classic-script view with a minimal event/DOM and an explicit mock API.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const source = readFileSync(new URL("../crates/ironcelld/web/updater.js", import.meta.url), "utf8");
class Element {
    constructor(tag, attrs, children) {
        this.tag = tag;
        this.attrs = { ...attrs };
        this.children = children;
        this.handlers = {};
        this.disabled = Boolean(attrs.disabled);
        this.isConnected = true;
        this.textContent = "";
    }
    append(...children) { this.children.push(...children); }
    replaceChildren(...children) { this.children = children; }
    setAttribute(key, value) { this.attrs[key] = value; }
    addEventListener(key, callback) { this.handlers[key] = callback; }
    async click() { return this.handlers.click?.(); }
}
function find(el, id) {
    if (!(el instanceof Element)) return null;
    if (el.attrs.id === id) return el;
    for (const child of el.children) {
        const found = find(child, id);
        if (found) return found;
    }
    return null;
}
function text(el) {
    if (!(el instanceof Element)) return String(el ?? "");
    return el.textContent + el.children.map(text).join(" ");
}
const digest = value => "sha256:" + value.repeat(64);
function ready() {
    return {
        state: "ready", reason: "ok", booted: { digest: digest("a") }, staged: null,
        rollback: { digest: digest("b") }, update_candidate: { digest: digest("c") },
        boot_order: "default", reboot_required: false, can_check: true, can_stage: true,
        can_rollback: true, maintenance_enabled: true,
    };
}
async function render(model, error = null) {
    const scenario = { calls: [], confirms: [], confirmationTexts: [], statusResponse: model, actionResponse: model, error };
    let renderer;
    const IC = {
        el: (tag, attrs = {}, ...children) => new Element(tag, attrs, children),
        view: (id, _t, _d, fn) => { assert.equal(id, "host-update"); renderer = fn; },
        confirm: async message => { scenario.confirmationTexts.push(message); return scenario.confirms.shift() ?? true; },
        api: async (path, opts) => {
            scenario.calls.push({ path, opts: structuredClone(opts) });
            if (scenario.error) throw scenario.error;
            return structuredClone(path === "/v1/os-update" ? scenario.statusResponse : scenario.actionResponse);
        },
    };
    new Function("window", "IC", source)({ IC }, IC);
    const root = new Element("main", {}, []);
    await renderer(root);
    for (const key of ["status", "summary", "refresh", "check", "stage", "rollback"]) {
        scenario[key] = find(root, "host-update-" + key);
        assert.ok(scenario[key], key);
    }
    return { ...scenario, root, scenario };
}

test("unavailable status is read-only and viewer denial is redacted", async () => {
    let v = await render({
        ...ready(), state: "unavailable", reason: "not_bootc", can_check: false,
        can_stage: false, can_rollback: false, booted: null, rollback: null,
        update_candidate: null, reboot_required: null, boot_order: null,
    });
    assert.equal(v.status.attrs["data-state"], "unavailable");
    assert.ok(v.check.disabled && v.stage.disabled && v.rollback.disabled && !v.refresh.disabled);
    await v.refresh.click();
    assert.ok(v.calls.every(call => call.path === "/v1/os-update"));
    v = await render(ready(), { status: 403, message: "DO_NOT_SHOW" });
    assert.equal(v.status.attrs["data-state"], "denied");
    assert.ok(v.check.disabled && v.refresh.disabled);
    assert.ok(!text(v.root).includes("DO_NOT_SHOW"));
});

test("maintenance gates mutations; cancel sends nothing; stage and rollback are confirmed", async () => {
    let v = await render({ ...ready(), maintenance_enabled: false });
    assert.ok(v.stage.disabled && v.rollback.disabled && !v.check.disabled);
    v = await render(ready());
    v.confirms.push(false);
    await v.stage.click();
    assert.equal(v.calls.length, 1);
    assert.ok(!v.stage.disabled);
    assert.match(v.scenario.confirmationTexts[0], /резервную копию приложений/);
    assert.match(text(v.root), /\/etc вернётся/);
    assert.match(text(v.root), /\/var и данные нагрузок не откатываются/);
    v.scenario.actionResponse = {
        ...ready(), staged: { digest: digest("d"), version: "0.1.1" },
        can_stage: false, can_rollback: false, reboot_required: true,
    };
    await v.stage.click();
    assert.deepEqual(v.calls[1], { path: "/v1/os-update/stage", opts: { method: "POST", body: { confirm: true }, responseLimit: 32768 } });
    assert.ok(v.stage.disabled && v.rollback.disabled && text(v.summary).includes(digest("d")));
    assert.ok(text(v.summary).includes("0.1.1"));
    await v.check.click();
    assert.equal(v.calls[2].path, "/v1/os-update/check");
    assert.deepEqual(v.calls[2].opts.body, {});
    v = await render(ready());
    v.scenario.actionResponse = {
        ...ready(), boot_order: "rollback", reboot_required: true, can_stage: false, can_rollback: false,
    };
    await v.rollback.click();
    assert.equal(v.calls[1].path, "/v1/os-update/rollback");
    assert.match(v.scenario.confirmationTexts[0], /резервную копию приложений/);
    assert.match(v.scenario.confirmationTexts[0], /\/etc вернётся/);
    assert.match(v.scenario.confirmationTexts[0], /\/var и данные нагрузок НЕ откатываются/);
    assert.deepEqual(v.calls[1].opts.body, { confirm: true });
    assert.ok(v.rollback.disabled);
});

test("lost mutation outcome disables actions until explicit status; recovery latch still blocks", async () => {
    const v = await render(ready());
    v.scenario.error = { status: 503, message: "DO_NOT_SHOW" };
    await v.stage.click();
    assert.equal(v.status.attrs["data-state"], "uncertain");
    assert.ok(v.stage.disabled && v.rollback.disabled && v.check.disabled && !v.refresh.disabled);
    assert.ok(!text(v.root).includes("DO_NOT_SHOW"));
    await v.stage.click(); // even a programmatic click cannot repeat the mutation
    assert.equal(v.calls.length, 2);
    v.scenario.error = null;
    v.scenario.statusResponse = { ...ready(), state: "recovery_required", reason: "outcome_unconfirmed" };
    await v.refresh.click();
    assert.equal(v.status.attrs["data-state"], "recovery_required");
    assert.ok(v.stage.disabled);
});

test("malformed fields fail closed; unknown reason and unsafe version are never reflected", async () => {
    let v = await render({ ...ready(), booted: { digest: "DO_NOT_SHOW" } });
    assert.equal(v.status.attrs["data-state"], "error");
    assert.ok(v.stage.disabled && !text(v.root).includes("DO_NOT_SHOW"));
    v = await render({ ...ready(), reason: "unknown_secret", booted: { digest: digest("a"), version: "<DO_NOT_SHOW>" } });
    assert.ok(!text(v.root).includes("unknown_secret") && !text(v.root).includes("DO_NOT_SHOW"));
});

test("schema v2 compatibility fence keeps status/check and blocks boot changes including queued image", async () => {
    const v = await render({
        ...ready(), reason: "schema_compatibility_unverified", can_stage: false, can_rollback: false,
        staged: { digest: digest("d") }, reboot_required: true,
    });
    assert.ok(!v.refresh.disabled && !v.check.disabled && v.stage.disabled && v.rollback.disabled);
    assert.match(text(v.summary), /схему v2/);
    assert.match(text(v.summary), /Совместимость с целевым образом ОС не подтверждена/);
    assert.match(text(v.summary), /Не перезагружайте узел/);
    await v.stage.click(); await v.rollback.click();
    assert.equal(v.calls.length, 1);
    // Defensive UI behavior even if a contradictory server response
    // advertised mutation flags alongside the compatibility fence.
    v.scenario.actionResponse = {...ready(), reason: "schema_compatibility_unverified"};
    await v.check.click();
    assert.equal(v.calls[1].path, "/v1/os-update/check");
    assert.ok(!v.check.disabled && v.stage.disabled && v.rollback.disabled);
});

test("local observation distinguishes download-only from signed availability; old API is explicit unknown", async () => {
    let v = await render(ready());
    assert.match(text(v.summary), /Узел не указал канал/);
    assert.match(text(v.summary), /Наличие кандидата в локальном кеше не уточнено/);
    assert.match(text(v.summary), /наличие или отсутствие подписанного обновления в реестре не подтверждено/);
    v = await render({
        ...ready(), tracked_channel: "home-beta", next_boot_state: "download_only",
        candidate_evidence: "advisory_local_cache", release_signature_verified_here: false,
        staged: { digest: digest("d") }, can_stage: false, can_rollback: false,
    });
    assert.match(text(v.summary), /Домашняя бета \(home-beta\)/);
    assert.match(text(v.summary), /Образ только скачан и не выбран для следующей загрузки/);
    assert.match(text(v.summary), /Кандидат в локальном кеше bootc/);
    assert.match(text(v.summary), /Подпись кандидата не проверена независимо/);
    assert.ok(v.stage.disabled && v.rollback.disabled && !v.check.disabled);
    assert.equal(v.calls.length, 1);
    v = await render({
        ...ready(), tracked_channel: "latest", next_boot_state: "none", update_candidate: null,
        candidate_evidence: "not_observed", release_signature_verified_here: false,
    });
    assert.match(text(v.summary), /Основной канал \(latest\)/);
    assert.match(text(v.summary), /Кандидат в локальном кеше не наблюдается/);
    assert.match(text(v.summary), /наличие или отсутствие подписанного обновления в реестре не подтверждено/);
    for (const fields of [
        { tracked_channel: "DO_NOT_SHOW" },
        { next_boot_state: "queued_update" },
        { candidate_evidence: "not_observed" },
        { release_signature_verified_here: true },
    ]) {
        v = await render({ ...ready(), ...fields });
        assert.equal(v.status.attrs["data-state"], "error");
        assert.ok(v.stage.disabled && v.rollback.disabled);
        assert.ok(!text(v.root).includes("DO_NOT_SHOW"));
    }
});

test("download-only and legacy staged status never promise a queued boot", async () => {
    const staged = { digest: digest("d") };
    let v = await render({
        ...ready(), reason: "staged_or_rollback_queued", staged,
        tracked_channel: "home-beta", next_boot_state: "download_only",
        candidate_evidence: "advisory_local_cache", release_signature_verified_here: false,
        can_stage: false, can_rollback: false,
    });
    assert.match(text(v.summary), /Образ скачан, но не выбран для следующей загрузки/);
    assert.ok(!text(v.summary).includes("Уже подготовлено изменение следующей загрузки"));
    assert.ok(!text(v.summary).includes("Требуется отдельная плановая перезагрузка"));
    assert.ok(v.stage.disabled && v.rollback.disabled);

    v = await render({
        ...ready(), reason: "staged_or_rollback_queued", staged, reboot_required: true,
        can_stage: false, can_rollback: false,
    });
    assert.match(text(v.summary), /не уточнил его выбор для следующей загрузки/);
    assert.match(text(v.summary), /до перезагрузки проверьте локальный статус bootc/);
    assert.ok(!text(v.summary).includes("Уже подготовлено изменение следующей загрузки"));
    assert.ok(!text(v.summary).includes("Требуется отдельная плановая перезагрузка"));
    assert.ok(v.stage.disabled && v.rollback.disabled);

    v = await render({
        ...ready(), reason: "schema_compatibility_unverified", staged, reboot_required: true,
        can_stage: false, can_rollback: false,
    });
    assert.match(text(v.summary), /Выбор подготовленного образа для следующей загрузки не уточнён/);
    assert.match(text(v.summary), /Не перезагружайте узел/);
    assert.ok(v.stage.disabled && v.rollback.disabled);
});
