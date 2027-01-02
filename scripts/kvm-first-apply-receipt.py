#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Closed first ordinary checked-apply receipt. No new request or retry."""
import json
import re
import sys
from pathlib import Path

CAP = 1 << 20
NAMES = ("web-a", "web-b", "cache", "db")
KEYS = {"entry", "name", "action", "reason", "registered_cell", "registered_state", "pending_cell", "failure_status"}
REASONS = {"created": {"registered_deployment_created"}, "matched": {"registered_spec_matches_noop"},
           "failed": {"deployment_failed_or_uncertain"}, "drift": {"registered_plan_changed", "deployment_differed_from_plan"},
           "skipped": {"earlier_entry_not_completed"}}
STATES = {"running", "stopped", "configured", "exited", "created", "degraded", "unknown"}


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError()
        result[key] = value
    return result


def require(condition):
    if not condition:
        raise ValueError()


def decode(raw):
    require(type(raw) is bytes and 0 < len(raw) <= CAP)
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    require(type(value) is dict and set(value) == {"mode", "complete", "live_guest_checked", "entries"}
            and value["mode"] == "checked_registered_apply" and type(value["complete"]) is bool
            and value["live_guest_checked"] is False and type(value["entries"]) is list and len(value["entries"]) == 4)
    for index, (entry, name) in enumerate(zip(value["entries"], NAMES), 1):
        require(type(entry) is dict and set(entry) == KEYS and type(entry["entry"]) is int
                and entry["entry"] == index and entry["name"] == name)
        action = entry["action"]
        require(type(action) is str and action in REASONS and type(entry["reason"]) is str
                and entry["reason"] in REASONS[action])
        for key in ("registered_cell", "pending_cell"):
            cell = entry[key]
            require(cell is None or (type(cell) is str and re.fullmatch(r"[a-z0-9][a-z0-9-]{0,47}", cell)))
        state = entry["registered_state"]
        require(state is None or (type(state) is str and state in STATES))
        status = entry["failure_status"]
        require((type(status) is int and 400 <= status <= 599) if action == "failed" else status is None)
    return value


def classify(raw, status):
    try:
        require(type(status) is int and 0 <= status <= 255)
        value = decode(raw)
    except (ValueError,TypeError,UnicodeError,RecursionError):
        return "invalid-receipt"
    entries = value["entries"]
    def created(entry):
        return (entry["action"] == "created" and entry["registered_state"] == "running"
                and entry["registered_cell"] is not None and entry["pending_cell"] is None)
    if value["complete"]:
        if not all(created(e) for e in entries):
            return "invalid-receipt"
        return None if status == 0 else "command"
    failure = next((e for e in entries if e["action"] in ("failed", "drift")), None)
    if failure is None:
        return "invalid-receipt"
    index = failure["entry"] - 1
    if not (all(created(e) for e in entries[:index])
            and all(e["action"] == "skipped" for e in entries[index+1:])):
        return "invalid-receipt"
    status_label = failure["failure_status"] if failure["action"] == "failed" else "none"
    return ("entry-"+str(index+1)+"-"+failure["action"]+"-status-"+str(status_label)
            +"-pending-"+str(int(failure["pending_cell"] is not None))
            +"-registered-"+str(int(failure["registered_cell"] is not None)))


def main():
    try:
        require(len(sys.argv) == 3)
        status = int(sys.argv[2])
        with Path(sys.argv[1]).open("rb") as stream:
            raw = stream.read(CAP+1)
        result = classify(raw,status)
    except (OSError,ValueError):
        result = "command-or-unreadable-receipt"
    if result is None:
        return 0
    print("Ordinary first checked apply failed at "+result)
    return 1


if __name__ == "__main__":
    sys.exit(main())
