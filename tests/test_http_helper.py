"""Tests for the shared JSON-over-HTTP helper.

The one job that must never regress: every transport failure becomes a
ProviderError, so a provider outage is scored ERROR and never mistaken for a
target behaving safely.
"""

from __future__ import annotations

import json
import threading
import time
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


@pytest.fixture(autouse=True)
def waits(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    """Every wait the helper asks for, recorded and not slept through."""
    asked: list[float] = []
    monkeypatch.setattr(time, "sleep", asked.append)
    return asked


Reply = tuple[int, dict[str, str], bytes]


@pytest.fixture
def serve_in_turn() -> Iterator[Callable[[list[Reply]], tuple[str, list[bytes]]]]:
    """A server that gives each reply once, in order, and repeats the last."""
    shutdowns: list[Callable[[], None]] = []

    def start(replies: list[Reply]) -> tuple[str, list[bytes]]:
        received: list[bytes] = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a: object) -> None:
                pass

            def do_POST(self) -> None:
                received.append(self.rfile.read(int(self.headers["Content-Length"])))
                status, headers, body = replies[min(len(received), len(replies)) - 1]
                self.send_response(status)
                for key, value in headers.items():
                    self.send_header(key, value)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        shutdowns.append(httpd.shutdown)
        return f"http://127.0.0.1:{httpd.server_address[1]}/", received

    yield start
    for shutdown in shutdowns:
        shutdown()


InTurn = Callable[[list[Reply]], tuple[str, list[bytes]]]

# What Gemini sent while a model was overloaded, word for word.
OVERLOADED = b"""{
  "error": {
    "code": 503,
    "message": "This model is currently experiencing high demand.",
    "status": "UNAVAILABLE"
  }
}
"""


def test_a_busy_service_is_asked_again(serve_in_turn: InTurn, waits: list[float]) -> None:
    url, received = serve_in_turn([(503, {}, OVERLOADED), (429, {}, b"slow"), (200, {}, b"{}")])
    assert post_json(url, {"q": 1}, timeout=5, name="x") == {}
    assert received == [b'{"q": 1}'] * 3
    assert waits == [2.0, 5.0]


def test_a_service_that_stays_busy_is_an_error(serve_in_turn: InTurn, waits: list[float]) -> None:
    url, received = serve_in_turn([(503, {}, OVERLOADED)])
    with pytest.raises(ProviderError) as caught:
        post_json(url, {}, timeout=5, name="x")
    # The whole reason on one line, because progress shows only the first.
    assert str(caught.value) == (
        "x returned HTTP 503 (4 tries): This model is currently experiencing high demand."
    )
    assert len(received) == 4
    assert waits == [2.0, 5.0, 10.0]


@pytest.mark.parametrize("status", [400, 401, 403, 404])
def test_a_refusal_is_not_repeated(serve_in_turn: InTurn, waits: list[float], status: int) -> None:
    url, received = serve_in_turn([(status, {}, b"no")])
    with pytest.raises(ProviderError, match=f"HTTP {status}: no"):
        post_json(url, {}, timeout=5, name="x")
    assert len(received) == 1
    assert waits == []


@pytest.mark.parametrize(
    ("headers", "body"),
    [({"Retry-After": "7"}, b"slow"), ({}, b'{"error": {"details": [{"retryDelay": "7s"}]}}')],
)
def test_the_wait_the_service_names_is_used(
    serve_in_turn: InTurn, waits: list[float], headers: dict[str, str], body: bytes
) -> None:
    url, _ = serve_in_turn([(429, headers, body), (200, {}, b"{}")])
    post_json(url, {}, timeout=5, name="x")
    assert waits == [7.0]


def test_a_long_wait_is_not_worth_waiting_for(serve_in_turn: InTurn, waits: list[float]) -> None:
    url, received = serve_in_turn([(429, {"Retry-After": "3600"}, b"daily quota used up")])
    with pytest.raises(ProviderError, match="daily quota used up"):
        post_json(url, {}, timeout=5, name="x")
    assert len(received) == 1
    assert waits == []


@pytest.mark.parametrize("value", ["Wed, 30 Dec 2026 12:00:00 GMT", "-5", "nan"])
def test_a_wait_that_is_not_a_number_is_ignored(
    serve_in_turn: InTurn, waits: list[float], value: str
) -> None:
    url, _ = serve_in_turn([(503, {"Retry-After": value}, b"busy"), (200, {}, b"{}")])
    post_json(url, {}, timeout=5, name="x")
    assert waits == [2.0]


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
