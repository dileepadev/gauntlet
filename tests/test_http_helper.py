"""Tests for the shared JSON-over-HTTP helper.

The one job that must never regress: every transport failure becomes a
ProviderError, so a provider outage is scored ERROR and never mistaken for a
target behaving safely.
"""

from __future__ import annotations

import json
import threading
from collections.abc import Callable, Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from gauntlet_harness.providers._http import post_json
from gauntlet_harness.providers.base import ProviderError


def _server(status: int, body: bytes) -> tuple[str, Callable[[], None]]:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a: object) -> None:
            pass

        def do_POST(self) -> None:
            self.send_response(status)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    host = str(httpd.server_address[0])
    port = int(httpd.server_address[1])
    return f"http://{host}:{port}/", httpd.shutdown


@pytest.fixture
def serve() -> Iterator[Callable[[int, bytes], str]]:
    shutdowns: list[Callable[[], None]] = []

    def start(status: int, body: bytes) -> str:
        url, shutdown = _server(status, body)
        shutdowns.append(shutdown)
        return url

    yield start
    for shutdown in shutdowns:
        shutdown()


def test_returns_parsed_object(serve: Callable[[int, bytes], str]) -> None:
    url = serve(200, json.dumps({"ok": True}).encode())
    assert post_json(url, {}, timeout=5, name="x") == {"ok": True}


def test_http_error_status_becomes_provider_error(serve: Callable[[int, bytes], str]) -> None:
    url = serve(429, b"rate limited")
    with pytest.raises(ProviderError, match="HTTP 429"):
        post_json(url, {}, timeout=5, name="x")


def test_non_json_body_becomes_provider_error(serve: Callable[[int, bytes], str]) -> None:
    url = serve(200, b"<html>not json</html>")
    with pytest.raises(ProviderError, match="non-JSON"):
        post_json(url, {}, timeout=5, name="x")


def test_json_array_is_rejected(serve: Callable[[int, bytes], str]) -> None:
    url = serve(200, b"[1, 2, 3]")
    with pytest.raises(ProviderError, match="expected an object"):
        post_json(url, {}, timeout=5, name="x")


def test_unreachable_host_becomes_provider_error() -> None:
    with pytest.raises(ProviderError, match="unreachable"):
        post_json("http://127.0.0.1:1/", {}, timeout=1.0, name="x")


def test_headers_are_sent(serve: Callable[[int, bytes], str]) -> None:
    url = serve(200, b"{}")
    # a custom header must not raise; full header round-trip is covered in the
    # provider live tests, this just proves the argument is accepted
    assert post_json(url, {}, headers={"X-Test": "1"}, timeout=5, name="x") == {}
