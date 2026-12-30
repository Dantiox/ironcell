#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Explicit dual-provider, exact public metadata and KVM runtime acceptance."""
import datetime
import http.client
import importlib.util
import os
import re
import socket
import subprocess
import time
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "public_candidate", Path(__file__).with_name("kvm-public-catalog-candidate.py"))
shared = importlib.util.module_from_spec(spec)
spec.loader.exec_module(shared)
require = shared.require
api = shared.api
REPO = "nginx/nginx-unprivileged"
TAG = "1.28.0-alpine"
INDEX = "sha256:c97ff0bf7cbae369953c6da1232ec14ad9f971d66360c5698db0856a4cd657a0"
DIGEST = "sha256:a6bd0e0995ab4723fb65068665f8016decb67dc6a6a32eddc415c7d1229cada6"
CONFIG = "sha256:4a0915357175dbe21d4a8a05fd0438580f6dbb950011b8f3e6495551ab22408f"
PROVIDERS = ("quay", "ghcr")
PORTS = {"quay": 23003, "ghcr": 23004}
STAGE = "preflight"


def guarded():
    require(os.environ.get("GITHUB_ACTIONS") == "true")
    require(os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted")
    require(os.environ.get("GITHUB_EVENT_NAME") == "workflow_dispatch")
    require(os.environ.get("IRONCELL_KVM_PROVIDER_ACCEPTANCE") == "nginx-dual")
    require(os.geteuid() == 0 and os.uname().machine == "x86_64")
    require(os.readlink("/proc/self/ns/net") != os.readlink("/proc/1/ns/net"))
    result = subprocess.run(["ip", "netns", "identify"], capture_output=True,
                            timeout=5, check=True, text=True)
    require(result.stdout.strip() == "client")
    for key in ("DEBUG", "PYTHONFAULTHANDLER", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
        require(not os.environ.get(key))


def host(provider):
    require(provider in PROVIDERS)
    return provider + ".io"


def name(provider):
    return "public-" + provider + "-nginx"


def cell(provider):
    return "iso-" + name(provider)


def route(provider, action):
    require(provider in PROVIDERS and action in ("resolve", "inspect", "plan", "apply"))
    path = "/v1/catalog/" + provider + "/" + action
    return path + "?repository=nginx%2Fnginx-unprivileged&tag=" + TAG if action == "resolve" else path


def image(provider):
    return f"{host(provider)}/{REPO}@{DIGEST}"


def resolve_ticket(provider, receipt):
    require(set(receipt) == {"registry", "source", "repository", "tag", "platform",
                             "index_digest", "manifest_digest", "manifest_bytes",
                             "manifest_media_type", "image_reference", "verification",
                             "observed_at", "resolution_ticket"})
    require(receipt["registry"] == host(provider) and receipt["source"] == provider + "_registry_manifest")
    require(receipt["repository"] == REPO and receipt["tag"] == TAG and receipt["platform"] == "linux/amd64")
    require(receipt["index_digest"] == INDEX and receipt["manifest_digest"] == DIGEST)
    require(receipt["manifest_bytes"] == 2614 and receipt["image_reference"] == image(provider))
    require(receipt["manifest_media_type"] in ("application/vnd.oci.image.manifest.v1+json",
                                               "application/vnd.docker.distribution.manifest.v2+json"))
    require(receipt["verification"] == "manifest_bytes_verified_publisher_unverified")
    observed = datetime.datetime.fromisoformat(receipt["observed_at"])
    require(observed.tzinfo is not None and observed.utcoffset() == datetime.timedelta(0))
    ticket = receipt["resolution_ticket"]
    require(isinstance(ticket, str) and re.fullmatch(r"v1\.[0-9]{1,12}\.[a-f0-9]{64}\.[a-f0-9]{64}", ticket))
    require(ticket.split(".")[2] == INDEX.removeprefix("sha256:"))
    return ticket


def inspect_body(ticket):
    return {"repository": REPO, "tag": TAG, "manifest_digest": DIGEST, "resolution_ticket": ticket}


def install_ticket(provider, receipt, resolution):
    require(set(receipt) == {"registry", "repository", "tag", "platform", "index_digest",
                             "manifest_digest", "config_digest", "verification", "volumes", "install_ticket"})
    require(receipt["registry"] == host(provider) and receipt["repository"] == REPO
            and receipt["tag"] == TAG and receipt["platform"] == "linux/amd64")
    require(receipt["index_digest"] == INDEX and receipt["manifest_digest"] == DIGEST
            and receipt["config_digest"] == CONFIG and receipt["verification"] == "metadata_digest_verified"
            and receipt["volumes"] == "none_declared")
    ticket = receipt["install_ticket"]
    require(isinstance(ticket, str) and re.fullmatch(r"v2\.[0-9]{1,12}\.[a-f0-9]{64}\.[a-f0-9]{64}\.[a-f0-9]{64}", ticket))
    _, expiry, index, config, _ = ticket.split(".")
    require(index == INDEX.removeprefix("sha256:") and config == CONFIG.removeprefix("sha256:")
            and 0 < int(expiry) <= int(resolution.split(".")[1]))
    return ticket


def descriptor(provider, ticket, publish=True):
    return {**inspect_body(ticket), "name": name(provider), "user_mode": "non_root_default",
            "port": {"host_port": PORTS[provider], "container_port": 8080, "protocol": "tcp"} if publish else None,
            "publish_acknowledged": publish}


def plan_digest(provider, plan):
    require(plan["mode"] == "live_registered_preview" and plan["live_guest_checked"] is False
            and plan["persistence_healthy"] is True and plan["maintenance_enabled"] is False)
    digest = plan["plan_digest"]
    require(isinstance(digest, str) and re.fullmatch(r"[a-f0-9]{64}", digest))
    require(len(plan["entries"]) == 1)
    entry = plan["entries"][0]
    require(entry["entry"] == 1 and entry["name"] == name(provider) and entry["action"] == "create"
            and entry["registered_cell"] is None and entry["registered_state"] is None
            and entry["pending_cell"] is None and entry["proposed_cell"] == cell(provider)
            and entry["creates_cell"] is True)
    return digest


def checked_created(provider, result):
    require(result["mode"] == "checked_registered_apply" and result["live_guest_checked"] is False
            and result["complete"] is True and len(result["entries"]) == 1)
    entry = result["entries"][0]
    require(entry["entry"] == 1 and entry["name"] == name(provider) and entry["action"] == "created"
            and entry["reason"] == "registered_deployment_created" and entry["registered_cell"] == cell(provider)
            and entry["registered_state"] == "running" and entry["pending_cell"] is None
            and entry["failure_status"] is None)


def cross_provider_review(admin, operator, call=api, fingerprint=shared.state_fingerprint):
    before = fingerprint()
    resolutions = {p: resolve_ticket(p, call(operator, "GET", route(p, "resolve"))) for p in PROVIDERS}
    require(resolutions["quay"] != resolutions["ghcr"])
    for p, other in (("quay", "ghcr"), ("ghcr", "quay")):
        call(operator, "POST", route(p, "inspect"), inspect_body(resolutions[other]), statuses=(409,))
        call(admin, "POST", route(p, "inspect"), inspect_body(resolutions[p]), statuses=(409,))
        call(operator, "POST", route(p, "plan"), descriptor(p, resolutions[p]), statuses=(409,))
    tickets = {p: install_ticket(p, call(operator, "POST", route(p, "inspect"),
                                        inspect_body(resolutions[p])), resolutions[p]) for p in PROVIDERS}
    require(tickets["quay"] != tickets["ghcr"])
    plans = {}
    for p, other in (("quay", "ghcr"), ("ghcr", "quay")):
        call(operator, "POST", route(p, "plan"), descriptor(p, tickets[other]), statuses=(409,))
        call(admin, "POST", route(p, "plan"), descriptor(p, tickets[p]), statuses=(409,))
        call(operator, "POST", "/v1/catalog/public/plan", descriptor(p, tickets[p]), statuses=(409,))
        default = plan_digest(p, call(operator, "POST", route(p, "plan"), descriptor(p, tickets[p], False)))
        plans[p] = plan_digest(p, call(operator, "POST", route(p, "plan"), descriptor(p, tickets[p])))
        require(plans[p] != default)
    require(plans["quay"] != plans["ghcr"])
    # Repeat with the same name, resources and port on each route; only
    # the fixed provider and its actor-bound ticket change.
    same_request = {**descriptor("quay", tickets["quay"]), "resolution_ticket": tickets["ghcr"]}
    alias = plan_digest("quay", call(operator, "POST", route("ghcr", "plan"), same_request))
    require(alias != plans["quay"])
    call(operator, "POST", route("ghcr", "apply"),
         {**same_request, "plan_digest": plans["quay"]}, statuses=(409,))
    call(operator, "POST", route("quay", "apply"),
         {**descriptor("quay", tickets["quay"]), "plan_digest": alias}, statuses=(409,))
    for p, other in (("quay", "ghcr"), ("ghcr", "quay")):
        call(operator, "POST", route(p, "apply"), {**descriptor(p, tickets[other]), "plan_digest": plans[p]}, statuses=(409,))
        call(operator, "POST", route(p, "apply"), {**descriptor(p, tickets[p]), "plan_digest": plans[other]}, statuses=(409,))
        call(admin, "POST", route(p, "apply"), {**descriptor(p, tickets[p]), "plan_digest": plans[p]}, statuses=(409,))
    require(fingerprint() == before)
    return {p: {**descriptor(p, tickets[p]), "plan_digest": plans[p]} for p in PROVIDERS}


def fresh_review(provider, operator, call=api, fingerprint=shared.state_fingerprint):
    # This is a separate provider installation after complete teardown of
    # the first; not a retry or fallback. Re-resolve the exact original pin
    # to avoid relying on an expired ticket or obsolete mutation epoch.
    before = fingerprint()
    resolution = resolve_ticket(provider, call(operator, "GET", route(provider, "resolve")))
    ticket = install_ticket(provider, call(operator, "POST", route(provider, "inspect"),
                                           inspect_body(resolution)), resolution)
    body = descriptor(provider, ticket)
    digest = plan_digest(provider, call(operator, "POST", route(provider, "plan"), body))
    require(fingerprint() == before)
    return {**body, "plan_digest": digest}


def checked_install(provider, operator, reviewed, call=api, fingerprint=shared.state_fingerprint):
    checked_created(provider, call(operator, "POST", route(provider, "apply"), reviewed))
    created = fingerprint()
    call(operator, "POST", route(provider, "apply"), reviewed, statuses=(409,))
    require(fingerprint() == created)


def inventory(provider, token, call=api):
    containers = call(token, "GET", "/v1/containers")
    require(len(containers) == 1)
    c = containers[0]
    require(c["name"] == name(provider) and c["image"] == image(provider) and c["cell_name"] == cell(provider)
            and c["state"] == "running" and c.get("last_error") is None
            and c["memory_mib"] == 512 and c["vcpus"] == 1
            and c["placement"]["cell_kind"] == "isolated" and not c.get("volumes", []))
    require(c["ports"] == [{"host_port": PORTS[provider], "container_port": 8080, "protocol": "tcp"}])
    cells = call(token, "GET", "/v1/cells")
    require(len(cells) == 1 and cells[0]["name"] == cell(provider) and cells[0]["kind"] == "isolated"
            and cells[0]["state"] == "running" and cells[0]["container_count"] == 1)
    ports = call(token, "GET", "/v1/ports")
    require(len(ports) == 1 and ports[0]["container_name"] == name(provider) and ports[0]["cell_name"] == cell(provider)
            and ports[0]["host_port"] == PORTS[provider] and ports[0]["container_port"] == 8080
            and ports[0]["protocol"] == "tcp" and ports[0]["active"] is True)


def http_read(provider):
    conn = http.client.HTTPConnection(shared.APP_HOST, PORTS[provider], timeout=5)
    try:
        conn.request("GET", "/")
        response = conn.getresponse()
        data = response.read(8193)
        require(response.status == 200 and len(data) <= 8192)
        return data
    finally:
        conn.close()


def probe(provider):
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        try:
            require(b"Welcome to nginx!" in http_read(provider))
            return
        except (OSError, http.client.HTTPException):
            time.sleep(1)
    require(False)


def unreachable(provider):
    try:
        conn = socket.create_connection((shared.APP_HOST, PORTS[provider]), timeout=3)
    except OSError:
        return
    else:
        conn.close()
        require(False)


def absent(provider):
    require(not Path(f"/var/lib/ironcell/vms/{cell(provider)}").exists())
    require(not Path(f"/run/ironcell/vms/{cell(provider)}.sock").exists())
    require(not Path(f"/var/lib/ironcell/snapshots/{cell(provider)}").exists())
    unreachable(provider)


def teardown(provider, admin, operator, call=api):
    call(operator, "POST", f"/v1/containers/{name(provider)}/stop")
    unreachable(provider)
    call(admin, "DELETE", f"/v1/containers/{name(provider)}")
    call(admin, "DELETE", f"/v1/cells/{cell(provider)}")
    shared.empty_inventory(admin, call)
    absent(provider)


def main():
    global STAGE
    guarded()
    admin = shared.load_bootstrap()
    shared.empty_inventory(admin)
    for p in PROVIDERS:
        absent(p)
    issued = api(admin, "POST", "/v1/auth/credentials", {
        "label": "provider-catalog-fixture", "role": "operator", "ttl_seconds": 1200}, statuses=(201,))
    operator, credential_id = issued["token"], issued["credential"]["id"]
    require(re.fullmatch(r"ic_[a-f0-9]{64}", operator))
    require(re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", credential_id))
    STAGE = "dual immutable metadata and replay rejection"
    reviews = cross_provider_review(admin, operator)
    STAGE = "Quay checked install and HTTP"
    checked_install("quay", operator, reviews["quay"])
    inventory("quay", operator)
    probe("quay")
    absent("ghcr")
    teardown("quay", admin, operator)
    STAGE = "GHCR checked install and HTTP"
    # The first lifecycle invalidates the previously reviewed epoch.
    before = shared.state_fingerprint()
    api(operator, "POST", route("ghcr", "apply"), reviews["ghcr"], statuses=(409,))
    require(shared.state_fingerprint() == before)
    reviewed = fresh_review("ghcr", operator)
    checked_install("ghcr", operator, reviewed)
    inventory("ghcr", operator)
    probe("ghcr")
    absent("quay")
    teardown("ghcr", admin, operator)
    STAGE = "disposable teardown"
    shared.empty_inventory(admin)
    for p in PROVIDERS:
        absent(p)
    api(admin, "DELETE", f"/v1/auth/credentials/{credential_id}", statuses=(204,))
    api(operator, "GET", "/v1/status", statuses=(401,))
    print("Provider catalog dual KVM acceptance completed")


if __name__ == "__main__":
    try:
        main()
    except Exception:
        print("Provider catalog dual KVM acceptance failed at " + STAGE)
        raise SystemExit(1)
