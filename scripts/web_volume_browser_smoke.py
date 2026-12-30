# SPDX-License-Identifier: AGPL-3.0-only
"""Actual-browser extension for the disposable web_browser_smoke fixture.

Call exercise_named_volume_panel(cdp, navigate, click, mark, writes_since,
wait_http) in its authenticated Admin/open-maintenance section. Uses real
bundled scripts and read-only registered planning. Never creates a cell,
deploys a workload, or advances inventory schema.
"""
import json


def exercise_named_volume_panel(cdp, navigate, click, mark, writes_since, wait_http):
    def exists(selector):
        return "!!document.querySelector(" + json.dumps(selector) + ")"

    def set_value(selector, value):
        cdp.evaluate("(()=>{const e=document.querySelector(" + json.dumps(selector) +
                     ");e.value=" + json.dumps(value) +
                     ";e.dispatchEvent(new Event('input',{bubbles:true}));"
                     "e.dispatchEvent(new Event('change',{bubbles:true}));})()")

    def inventory():
        return cdp.evaluate("Promise.all([IC.api('/v1/cells'),IC.api('/v1/containers')])"
                            ".then(xs=>xs.map(rows=>rows.map(r=>r.name).sort()))")

    baseline = inventory()
    navigate("containers", "#container-deploy-form")
    cdp.wait(exists("#container-volume-claims"), "named volume input")
    assert cdp.evaluate("document.querySelector('#container-volume-warning').innerText.includes('схему v2')")
    form = "#container-deploy-form"
    set_value(form + " [name=name]", "web-volume-preview")
    set_value(form + " [name=image]", "alpine")
    set_value(form + " [name=placement]", "isolated")
    set_value("#container-volume-claims", "data:/data")
    start = mark()
    click(form + " button[type=submit]")
    cdp.wait("document.querySelector('#confirm-dialog')?.open === true", "volume retention confirmation")
    assert cdp.evaluate("document.querySelector('#confirm-dialog').innerText.includes('схему v2')")
    click("#confirm-cancel")
    cdp.wait("document.querySelector('#confirm-dialog')?.open === false", "volume deployment cancelled")
    assert writes_since(start) == [], "cancel must not POST a deployment"
    assert inventory() == baseline

    navigate("stacks", "#stack-batch-manifest")
    assert cdp.evaluate("document.querySelector('#stack-volume-warning').innerText.includes('схему v2')")
    manifest = {"containers": [{"name": "web-volume-preview", "image": "alpine",
                                "placement": "auto", "volumes": ["data:/data"]}]}
    set_value("#stack-batch-manifest", json.dumps(manifest))
    assert cdp.evaluate("document.querySelector('#stack-batch-preview').disabled")
    manifest["containers"][0]["placement"] = "isolated"
    set_value("#stack-batch-manifest", json.dumps(manifest))
    cdp.wait("!document.querySelector('#stack-batch-preview').disabled", "valid isolated volume plan")
    start = mark()
    click("#stack-batch-preview")
    cdp.wait("document.querySelector('#confirm-dialog')?.open === true", "preview confirmation")
    click("#confirm-accept")
    wait_http(start, "POST", "/v1/containers/plan", 200)
    cdp.wait("!document.querySelector('#stack-batch-apply').disabled", "checked volume plan ready")
    click("#stack-batch-apply")
    cdp.wait("document.querySelector('#confirm-dialog')?.open === true", "checked volume apply confirmation")
    assert cdp.evaluate("document.querySelector('#confirm-dialog').innerText.includes('схему v2')")
    click("#confirm-cancel")
    cdp.wait("document.querySelector('#confirm-dialog')?.open === false", "volume apply cancelled")
    cdp.wait("!document.querySelector('#stack-batch-apply').disabled", "checked plan remains ready")
    observed = writes_since(start)
    assert len(observed) == 1 and observed[0]["path"] == "/v1/containers/plan"
    assert inventory() == baseline
