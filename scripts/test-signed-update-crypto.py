#!/usr/bin/env python3
"""Real Skopeo/Sigstore verification against a disposable loopback TLS registry."""
import base64
import gzip
import importlib.util
import io
import json
from pathlib import Path
import ssl
import subprocess
import tarfile
import tempfile
import threading
import unittest
from unittest.mock import patch
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SPEC = importlib.util.spec_from_file_location(
    "verify_signed_update", Path(__file__).with_name("verify-signed-update.py")
)
verify = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(verify)


def blob(value):
    return json.dumps(value, separators=(",", ":")).encode()


def descriptor(data, kind):
    return {"mediaType": kind, "size": len(data), "digest": verify.sha256(data)}


def openssl(*args, input=None):
    return subprocess.run(
        ["/usr/bin/openssl", *map(str, args)], input=input, capture_output=True,
        check=True, timeout=15,
    ).stdout


class Registry(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def serve(self, head=False):
        result = self.server.assets.get(self.path.split("?", 1)[0])
        if self.path == "/v2/":
            result = b"{}", "application/json"
        if result is None:
            self.send_error(404)
            return
        data, content_type = result
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Docker-Content-Digest", verify.sha256(data))
        self.send_header("Docker-Distribution-Api-Version", "registry/2.0")
        self.end_headers()
        if not head:
            self.wfile.write(data)

    def do_GET(self):
        self.serve()

    def do_HEAD(self):
        self.serve(head=True)


class RealSignedUpdateTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="ironcell-signature-fixture-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

        self.private = self.root / "fixture.key"
        self.public = self.root / "fixture.pub"
        openssl("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", self.private)
        openssl("pkey", "-in", self.private, "-pubout", "-out", self.public)

        self.cert_dir = self.root / "certs"
        self.cert_dir.mkdir()
        self.tls_key = self.root / "tls.key"
        cert = self.cert_dir / "ca.crt"
        openssl("req", "-x509", "-newkey", "ec",
                "-pkeyopt", "ec_paramgen_curve:prime256v1",
                "-nodes", "-keyout", self.tls_key, "-out", cert, "-days", "1",
                "-subj", "/CN=IronCell local signature fixture",
                "-addext", "subjectAltName=IP:127.0.0.1")

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Registry)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=cert, keyfile=self.tls_key)
        self.server.socket = ctx.wrap_socket(self.server.socket, server_side=True)
        self.server.assets = {}
        thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(thread.join, 3)  # shutdown runs before join
        self.addCleanup(self.server.shutdown)
        self.repo = "127.0.0.1:" + str(self.server.server_port) + "/test/release"
        self.prefix = "/v2/test/release"

        tar = io.BytesIO()
        with tarfile.open(fileobj=tar, mode="w") as archive:
            contents = b"Disposable verification fixture, not a bootable system."
            info = tarfile.TarInfo("fixture.txt")
            info.size = len(contents)
            archive.addfile(info, io.BytesIO(contents))
        compressed = gzip.compress(tar.getvalue(), mtime=0)
        config = blob({
            "architecture": "amd64", "os": "linux",
            "rootfs": {"type": "layers", "diff_ids": [verify.sha256(tar.getvalue())]},
            "config": {"Labels": {"containers.bootc": "1"}},
        })
        self.kind = "application/vnd.oci.image.manifest.v1+json"
        self.manifest = blob({
            "schemaVersion": 2, "mediaType": self.kind,
            "config": descriptor(config, "application/vnd.oci.image.config.v1+json"),
            "layers": [descriptor(compressed, "application/vnd.oci.image.layer.v1.tar+gzip")],
        })
        self.digest = verify.sha256(self.manifest)
        self.add_manifest(self.digest, self.manifest)
        self.add_blob(config)
        self.add_blob(compressed)

    def add_manifest(self, reference, data):
        self.server.assets[self.prefix + "/manifests/" + reference] = data, self.kind

    def add_blob(self, data):
        self.server.assets[self.prefix + "/blobs/" + verify.sha256(data)] = (
            data, "application/octet-stream")

    def sign(self, *, key=None, identity=None, digest=None, corrupt=False):
        payload = blob({
            "critical": {
                "identity": {"docker-reference": identity or self.repo},
                "image": {"docker-manifest-digest": digest or self.digest},
                "type": "cosign container image signature",
            },
            "optional": {},
        })
        signature = openssl("dgst", "-sha256", "-sign", key or self.private, input=payload)
        if corrupt:
            signature = bytes([signature[0] ^ 1]) + signature[1:]
        sig_layer = descriptor(payload, "application/vnd.dev.cosign.simplesigning.v1+json")
        sig_layer["annotations"] = {
            "dev.cosignproject.cosign/signature": base64.b64encode(signature).decode(),
        }
        sig_config = b"{}"
        sig_manifest = blob({
            "schemaVersion": 2, "mediaType": self.kind,
            "config": descriptor(sig_config, "application/vnd.oci.image.config.v1+json"),
            "layers": [sig_layer],
        })
        self.add_blob(payload)
        self.add_blob(sig_config)
        self.add_manifest(self.digest.replace(":", "-") + ".sig", sig_manifest)

    def verify_image(self):
        def runner(argv, **kwargs):
            # Test-only trust for the disposable TLS server; the repository
            # verifier CLI has no option to override its real repo, key or TLS.
            if "inspect" in argv:
                idx = argv.index("--authfile")
                argv = argv[:idx] + ["--cert-dir", str(self.cert_dir)] + argv[idx:]
            else:
                idx = argv.index("--src-authfile")
                argv = argv[:idx] + ["--src-cert-dir", str(self.cert_dir)] + argv[idx:]
                kwargs["stdout"] = subprocess.DEVNULL
            kwargs["stderr"] = subprocess.PIPE
            kwargs["timeout"] = 20
            try:
                return subprocess.run(argv, **kwargs)
            except subprocess.CalledProcessError as exc:
                self.last_error = exc.stderr.decode(errors="replace")
                raise
        self.last_error = ""
        with patch.object(verify, "REPOSITORY", self.repo), patch.object(verify, "KEY", self.public):
            return verify.verify_release(self.digest, runner=runner)

    def test_real_good_signature_and_manifest(self):
        self.sign()
        try:
            result = self.verify_image()
        except verify.VerificationError:
            self.fail(self.last_error)
        self.assertEqual(result["manifest_digest"], self.digest)

    def test_real_unsigned_wrong_key_identity_digest_and_corruption(self):
        for params in [None, {"key": self.tls_key}, {"identity": self.repo + "-other"},
                       {"digest": "sha256:" + "a" * 64}, {"corrupt": True}]:
            with self.subTest(params=params):
                if params is not None:
                    self.sign(**params)
                with self.assertRaises(verify.VerificationError):
                    self.verify_image()
                self.assertIn("signature", self.last_error.lower())
                self.assertIn("rejected", self.last_error.lower())


if __name__ == "__main__":
    unittest.main()
