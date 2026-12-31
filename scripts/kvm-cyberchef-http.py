#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Bounded same-origin static HTTP probe for the disposable CyberChef KVM fixture."""
from html.parser import HTMLParser
import http.client
import re
import time

HOST, PORT = "192.0.2.1", 23011
HTML_LIMIT = 1024 * 1024
JS_LIMIT = 32 * 1024 * 1024
JS_MIN = 1024
# Literal relative/root-relative local paths only. No percent escapes, query,
# fragment, traversal, backslash, scheme, protocol-relative or shell input.
LOCAL_JS = re.compile(r"/?(?:[A-Za-z0-9_-][A-Za-z0-9_.-]{0,80}/){0,3}[A-Za-z0-9_-][A-Za-z0-9_.-]{0,120}\.js\Z")


class Index(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.title = []
        self.in_title = False
        self.scripts = []
        self.base = False

    def handle_starttag(self, tag, attrs):
        if tag == "title":
            self.in_title = True
        if tag == "base":
            self.base = True
        if tag == "script":
            src = [v for k, v in attrs if k == "src"]
            if len(src) == 1 and isinstance(src[0], str):
                self.scripts.append(src[0])

    def handle_endtag(self, tag):
        if tag == "title":
            self.in_title = False

    def handle_data(self, data):
        if self.in_title:
            self.title.append(data)


def index_asset(body):
    if not body or len(body) > HTML_LIMIT:
        raise ValueError("invalid bounded index")
    parser = Index()
    parser.feed(body.decode("utf-8", errors="strict"))
    parser.close()
    if "".join(parser.title).strip() != "CyberChef" or parser.base or len(parser.scripts) > 64:
        raise ValueError("unexpected CyberChef index")
    valid = []
    for src in parser.scripts:
        if len(src) <= 256 and LOCAL_JS.fullmatch(src) and not src.startswith("//"):
            # Regex rejects dot-only path segments, but retain an explicit guard.
            if all(segment not in ("", ".", "..") for segment in src.lstrip("/").split("/")):
                valid.append("/" + src.lstrip("/"))
    if not valid:
        raise ValueError("no safe referenced JavaScript asset")
    # Prefer the entrypoint main bundle when present; never guess a URL.
    return next((path for path in valid if re.search(r"/main(?:[._-][A-Za-z0-9_-]+)?\.js$", path)), valid[0])


def validate_asset(content_type, body):
    if content_type not in ("application/javascript", "text/javascript", "application/x-javascript"):
        raise ValueError("unexpected JavaScript content type")
    if len(body) > JS_LIMIT or len(body.strip()) < JS_MIN or body.lstrip()[:1] == b"<" or b"\0" in body:
        raise ValueError("invalid bounded JavaScript asset")


def get(path, cap):
    # http.client follows no redirects and uses the fixed numeric peer
    # directly: no proxy, external origin, or arbitrary port.
    for attempt in range(6):
        conn = http.client.HTTPConnection(HOST, PORT, timeout=8)
        try:
            conn.request("GET", path, headers={"Accept-Encoding": "identity", "Connection": "close"})
            response = conn.getresponse()
            if response.status != 200:
                raise ValueError("unexpected HTTP status")
            content_types = response.headers.get_all("Content-Type") or []
            if len(content_types) != 1:
                raise ValueError("missing or duplicate content type")
            if response.getheader("Content-Encoding") not in (None, "identity"):
                raise ValueError("unexpected content encoding")
            lengths = response.headers.get_all("Content-Length") or []
            if lengths and (len(lengths) != 1 or not lengths[0].isdigit() or int(lengths[0]) > cap):
                raise ValueError("invalid content length")
            body = response.read(cap + 1)
            if len(body) > cap or (lengths and len(body) != int(lengths[0])):
                raise ValueError("HTTP body bound exceeded")
            return content_types[0].split(";",1)[0].strip().lower(), body
        except ConnectionRefusedError:
            if attempt == 5:
                raise
            time.sleep(.5)
        finally:
            conn.close()


def main():
    try:
        mime, html = get("/", HTML_LIMIT)
        if mime != "text/html":
            raise ValueError("unexpected index content type")
        path = index_asset(html)
        mime, asset = get(path, JS_LIMIT)
        validate_asset(mime, asset)
    except (OSError, ValueError, UnicodeError, http.client.HTTPException):
        # CI wrapper filters fixed stage output. Never echo URLs or bodies.
        raise SystemExit(1)


if __name__ == "__main__":
    main()
