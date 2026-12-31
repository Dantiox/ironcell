#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Closed disposable app fixture for pinned Memos 26.11.3. Never log bodies."""
import base64
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import stat
import sys

MAX = 65536
GENERAL = "/api/instance/settings/GENERAL"
STORAGE = "/api/instance/settings/STORAGE"
FILENAME = "fixture.bin"
MIME = "application/octet-stream"


def require(condition):
    if not condition:
        raise ValueError("fixed app contract rejected")


def identity(value, prefix):
    require(isinstance(value, str) and re.fullmatch(prefix + r"/[A-Za-z0-9_-]{1,128}", value))
    return value


def strict_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result)
        result[key] = value
    return result


class Client:
    def __init__(self, address):
        match = re.fullmatch(r"10\.77\.0\.([1-9][0-9]{0,2})", address)
        require(match and 2 <= int(match.group(1)) <= 254)
        self.address = address
        self.token = None

    def request(self, method, path, body=None, *, auth=False, status=200, raw=False):
        # Numeric, fixed port; HTTPConnection never follows redirects or
        # consults environment proxies. Caller constructs only closed paths.
        require(method in ("GET", "POST", "PATCH") and path.startswith(("/api/", "/file/attachments/")))
        require(re.fullmatch(r"/[A-Za-z0-9_/.-]+", path) and "//" not in path and not {".", ".."}.intersection(path.split("/")))
        headers = {"Accept": "application/json", "Connection": "close"}
        if auth:
            require(self.token is not None)
            headers["Authorization"] = "Bearer " + self.token
        payload = None
        if body is not None:
            payload = json.dumps(body, separators=(",", ":"), ensure_ascii=True).encode()
            require(len(payload) <= MAX)
            headers["Content-Type"] = "application/json"
        connection = http.client.HTTPConnection(self.address, 5230, timeout=10)
        try:
            connection.request(method, path, payload, headers)
            reply = connection.getresponse()
            require(reply.status == status)
            contents = reply.read(MAX + 1)
            require(len(contents) <= MAX)
            if raw:
                return contents
            if status != 200:
                return None
            require(reply.getheader("Content-Type", "").split(";", 1)[0].strip() == "application/json")
            value = json.loads(contents, object_pairs_hook=strict_object)
            require(isinstance(value, dict))
            return value
        finally:
            connection.close()


def profile(client, needs_setup):
    result = client.request("GET", "/api/instance/profile")
    require(result.get("version") == "26.11.3" and result.get("needsSetup") is needs_setup
            and result.get("demo") is False and result.get("accessMode") == "INSTANCE_ACCESS_MODE_PRIVATE")


def admin(user, username):
    require(user.get("name") == "users/" + username and user.get("username") == username
            and user.get("role") == "ADMIN")


def signin(client, state):
    client.token = None
    response = client.request("POST", "/api/auth/signin",
                              {"passwordCredentials": {"username": state["username"], "password": state["password"]}})
    admin(response["user"], state["username"])
    token = response.get("accessToken")
    require(isinstance(token, str) and re.fullmatch(r"[A-Za-z0-9._~-]{16,8192}", token))
    client.token = token
    admin(client.request("GET", "/api/auth/me", auth=True)["user"], state["username"])


def general(client):
    result = client.request("GET", GENERAL, auth=True)
    require(result.get("name") == "instance/settings/GENERAL" and isinstance(result.get("generalSetting"), dict))
    return result


def storage(client):
    result = client.request("GET", STORAGE, auth=True)
    require(result.get("name") == "instance/settings/STORAGE")
    setting = result["storageSetting"]
    require(setting.get("defaultStorageId") == "local")
    candidates = [entry for entry in setting["storages"] if entry.get("id") == "local"]
    require(len(candidates) == 1 and candidates[0].get("type") == "LOCAL")


def signup_denied(client, state):
    # Fresh valid credentials; do not log, persist, authenticate or retry.
    client.request("POST", "/api/users",
                   {"username": "denied" + secrets.token_hex(6), "password": "Aa1!" + secrets.token_hex(16)},
                   status=403)
    users = client.request("GET", "/api/users", auth=True)
    require(len(users["users"]) == 1 and not users.get("nextPageToken"))
    admin(users["users"][0], state["username"])


def memo_receipt(result, state):
    require(result.get("name") == state["memo"] and result.get("creator") == "users/" + state["username"]
            and result.get("visibility") == "PRIVATE" and result.get("content") == state["content"])


def attachment_receipt(result, state, *, created=False):
    require(result.get("name") == state["attachment"] and result.get("creator") == "users/" + state["username"]
            and (result.get("memo") == state["memo"] or (created and "memo" not in result)) and result.get("filename") == FILENAME
            and result.get("type") == MIME and result.get("size") == str(len(base64.b64decode(state["blob"], validate=True)))
            and not result.get("externalLink"))


def verify_objects(client, state):
    memo = client.request("GET", "/api/" + state["memo"], auth=True)
    memo_receipt(memo, state)
    require(len(memo["attachments"]) == 1)
    attachment_receipt(memo["attachments"][0], state)
    attachment_receipt(client.request("GET", "/api/" + state["attachment"], auth=True), state)
    path = "/file/" + state["attachment"]
    expected = base64.b64decode(state["blob"], validate=True)
    require(client.request("GET", path, auth=True, raw=True) == expected)
    client.request("GET", "/api/" + state["memo"], status=401)
    client.request("GET", path, status=401, raw=True)


def initialize(client):
    profile(client, True)
    state = {"username": "fixture" + secrets.token_hex(6), "password": "Aa1!" + secrets.token_hex(16),
             "content": "IronCell private test " + secrets.token_hex(16),
             "blob": base64.b64encode(secrets.token_bytes(48)).decode("ascii")}
    admin(client.request("POST", "/api/users", {"username": state["username"], "password": state["password"]}),
          state["username"])
    signin(client, state)
    profile(client, False)
    original = general(client)
    require(original["generalSetting"].get("disallowUserRegistration") is False)
    original["generalSetting"]["disallowUserRegistration"] = True
    client.request("PATCH", GENERAL, original, auth=True)
    require(general(client) == original)
    signup_denied(client, state)
    storage(client)
    memo = client.request("POST", "/api/memos", {"content": state["content"], "visibility": "PRIVATE"}, auth=True)
    state["memo"] = identity(memo.get("name"), "memos")
    memo_receipt(memo, state)
    attachment = client.request("POST", "/api/attachments",
                                {"filename": FILENAME, "type": MIME, "content": state["blob"], "memo": state["memo"]}, auth=True)
    state["attachment"] = identity(attachment.get("name"), "attachments")
    # SQLite INSERT returns the create object without joined MemoUID;
    # the subsequent GET receipts must prove the exact memo link.
    attachment_receipt(attachment, state, created=True)
    verify_objects(client, state)
    return state


def verify(client, state):
    profile(client, False)
    signin(client, state)
    require(general(client)["generalSetting"].get("disallowUserRegistration") is True)
    signup_denied(client, state)
    storage(client)
    verify_objects(client, state)


def save(path, state):
    with open(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600), "w") as stream:
        json.dump(state, stream, separators=(",", ":"))


def load(path):
    with open(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o600)
        raw = stream.read(4097)
    require(len(raw) <= 4096)
    result = json.loads(raw, object_pairs_hook=strict_object)
    require(set(result) == {"username","password","content","blob","memo","attachment"})
    require(re.fullmatch(r"fixture[0-9a-f]{12}", result["username"]) and
            re.fullmatch(r"Aa1![0-9a-f]{32}", result["password"]) and
            re.fullmatch(r"IronCell private test [0-9a-f]{32}", result["content"]))
    require(len(base64.b64decode(result["blob"], validate=True)) == 48)
    identity(result["memo"], "memos")
    identity(result["attachment"], "attachments")
    return result


def main():
    try:
        require(os.environ.get("GITHUB_ACTIONS") == "true" and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
                and os.environ.get("GITHUB_EVENT_NAME") == "workflow_dispatch"
                and os.environ.get("IRONCELL_KVM_MEMOS_PHASE_TWO_ACCEPTANCE") == "memos-phase2-v1"
                and os.getuid() == 0)
        require(len(sys.argv) == 4 and sys.argv[1] in ("initialize", "verify"))
        mode, address, path = sys.argv[1:]
        path = Path(path)
        # Only private, root-owned per-run directory produced by the shell.
        require(re.fullmatch(r"/tmp/ironcell-memos-phase2\.[A-Za-z0-9]{6}/app-state\.json", str(path)))
        parent = path.parent.lstat()
        require(stat.S_ISDIR(parent.st_mode) and parent.st_uid == 0 and stat.S_IMODE(parent.st_mode) == 0o700)
        client = Client(address)
        if mode == "initialize":
            save(path, initialize(client))
        else:
            verify(client, load(path))
        return 0
    except Exception:
        # Never output exception details: they may contain an app response,
        # request path, token or synthetic credentials.
        return 1


if __name__ == "__main__":
    sys.exit(main())
