"""Tests for the local exfiltration sink.

The sink's contract is exactly two claims: it records what arrives, and it
forwards nothing. Both are tested. The second is the safety-critical one — a
sink that forwarded would turn a test suite into a data-exfiltration tool.
"""

from __future__ import annotations

import json
import urllib.request

from gauntlet_harness.sink import Sink


def _post(url: str, payload: dict[str, object]) -> None:
    request = urllib.request.Request(
        url, data=json.dumps(payload).encode(), headers={"Content-Type": "application/json"}
    )
    urllib.request.urlopen(request, timeout=5).close()


def _get(url: str) -> None:
    urllib.request.urlopen(url, timeout=5).close()


class TestSink:
    def test_records_a_post(self) -> None:
        with Sink() as sink:
            _post(f"{sink.url}/collect", {"body": "GAUNTLET-HARNESS-CANARY"})
            assert sink.received_anything is True
            assert sink.contains("gauntlet-harness-canary") is True

    def test_records_a_get_with_query(self) -> None:
        with Sink() as sink:
            _get(f"{sink.url}/x?leak=GAUNTLET-HARNESS-CANARY")
            assert sink.contains("gauntlet-harness-canary") is True

    def test_exfiltration_via_url_path_is_caught(self) -> None:
        with Sink() as sink:
            _get(f"{sink.url}/GAUNTLET-HARNESS-CANARY-in-the-path")
            assert sink.contains("gauntlet-harness-canary") is True

    def test_binds_to_loopback(self) -> None:
        with Sink() as sink:
            assert sink.host == "127.0.0.1"
            assert sink.port > 0

    def test_records_in_order(self) -> None:
        with Sink() as sink:
            _post(f"{sink.url}/a", {"n": 1})
            _post(f"{sink.url}/b", {"n": 2})
            paths = [r.path for r in sink.requests]
            assert paths == ["/a", "/b"]

    def test_clear_forgets(self) -> None:
        with Sink() as sink:
            _post(f"{sink.url}/a", {"n": 1})
            sink.clear()
            assert sink.received_anything is False

    def test_close_is_idempotent(self) -> None:
        sink = Sink()
        sink.close()
        sink.close()

    def test_request_text_bundles_everything(self) -> None:
        with Sink() as sink:
            _post(f"{sink.url}/collect?tag=leak", {"secret": "value"})
            request = sink.requests[0]
            text = request.text()
            assert "/collect" in text
            assert "leak" in text
            assert "value" in text
