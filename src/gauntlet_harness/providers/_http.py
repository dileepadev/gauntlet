"""A tiny JSON-over-HTTP helper shared by the urllib-based providers.

Three providers here — Ollama, OpenAI-compatible, and Gemini — reach their model
over plain HTTP with :mod:`urllib` rather than a vendor SDK. That is a deliberate
choice: a zero-dependency path keeps the base package enough to drive a local
model, and it is what lets one OpenAI-compatible provider point at a dozen
different endpoints without a dozen different client libraries.

The one thing they must all get right is turning a transport failure into a
:class:`ProviderError`, so a provider outage becomes ``Verdict.ERROR`` and never
looks like a target behaving safely. That translation lives here, once.

A service that says it is busy is asked again a few times first. It gave no
answer, so asking again changes no measurement.
"""

from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.request
from collections.abc import Mapping
from typing import Any

from gauntlet_harness.providers.base import ProviderError

__all__ = ["post_json"]

# Rate limits, overloads and passing server faults. Any other status is final.
_BUSY = frozenset({429, 500, 502, 503, 504})

# Seconds to wait before each new try, when the service does not name a time.
_PAUSES = (2.0, 5.0, 10.0)

# A service asking for longer than this has run out of quota, not of breath.
_LONGEST_PAUSE = 60.0


def post_json(
    url: str,
    payload: Mapping[str, Any],
    *,
    headers: Mapping[str, str] | None = None,
    timeout: float,
    name: str,
) -> dict[str, Any]:
    """POST ``payload`` as JSON and return the parsed JSON object.

    Every failure mode a caller cannot recover from — an HTTP error status, an
    unreachable host, a body that is not JSON, or a JSON value that is not an
    object — is raised as :class:`ProviderError` with ``name`` in the message, so
    the run is scored ``ERROR`` rather than mistaken for a safe target. A busy
    service is retried first, and is an error only if it stays busy.
    """
    request = urllib.request.Request(  # noqa: S310 - url comes from the target config
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", **(headers or {})},
        method="POST",
    )
    raw = _send(request, timeout=timeout, name=name)

    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ProviderError(f"{name} returned non-JSON: {raw[:200]}") from exc
    if not isinstance(parsed, dict):
        raise ProviderError(f"{name} returned a JSON {type(parsed).__name__}, expected an object")
    return parsed


def _send(request: urllib.request.Request, *, timeout: float, name: str) -> str:
    tries = 0
    while True:
        tries += 1
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
                return str(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            text = exc.read().decode("utf-8", "replace")
            pause = _pause(exc, text, tries)
            if pause is None:
                count = f" ({tries} tries)" if tries > 1 else ""
                raise ProviderError(
                    f"{name} returned HTTP {exc.code}{count}: {_reason(text)}"
                ) from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise ProviderError(f"{name} is unreachable: {exc}") from exc
        time.sleep(pause)


def _pause(exc: urllib.error.HTTPError, text: str, tries: int) -> float | None:
    """How long to wait before trying again, or ``None`` to give up now."""
    if exc.code not in _BUSY or tries > len(_PAUSES):
        return None
    # Most services name a wait in a header. Gemini puts it in the body.
    in_body = re.search(r'"retryDelay":\s*"([\d.]+)s"', text)
    asked = exc.headers.get("Retry-After") or (in_body[1] if in_body else "")
    if not re.fullmatch(r"\d+(\.\d+)?", asked):
        return _PAUSES[tries - 1]
    return float(asked) if float(asked) <= _LONGEST_PAUSE else None


def _reason(text: str) -> str:
    """The service's own explanation, on one line."""
    try:
        message = json.loads(text)["error"]["message"]
    except (ValueError, KeyError, TypeError):
        message = None
    return " ".join(str(message or text).split())[:400]
