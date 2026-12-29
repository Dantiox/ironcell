"""Add trust for signed IronCell images, preserving the inherited deny rules."""
import json
import sys
from pathlib import Path

policy = json.loads(Path(sys.argv[1]).read_text())
docker = policy["transports"]["docker"]
if docker.get("", policy["default"]) != [{"type": "reject"}]:
    raise SystemExit("Expected secureblue's default-deny container policy")
docker["ghcr.io/dantiox/ironcell"] = [{
    "type": "sigstoreSigned",
    "keyPath": "/usr/share/pki/containers/ironcell-home.pub",
    "signedIdentity": {"type": "matchRepository"},
}]
print(json.dumps(policy, indent=2))
