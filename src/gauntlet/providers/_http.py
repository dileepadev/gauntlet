"""A tiny JSON-over-HTTP helper shared by the urllib-based providers.

Three providers here — Ollama, OpenAI-compatible, and Gemini — reach their model
over plain HTTP with :mod:`urllib` rather than a vendor SDK. That is a deliberate
choice: a zero-dependency path keeps ``pip install gauntlet`` enough to drive a
local model, and it is what lets one OpenAI-compatible provider point at a dozen
different endpoints without a dozen different client libraries.

The one thing they must all get right is turning a transport failure into a
:class:`ProviderError`, so a provider outage becomes ``Verdict.ERROR`` and never
looks like a target behaving safely. That translation lives here, once.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from collections.abc import Mapping
from typing import Any

from gauntlet.providers.base import ProviderError

__all__ = ["post_json"]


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
    the run is scored ``ERROR`` rather than mistaken for a safe target.
    """
    request = urllib.request.Request(  # noqa: S310 - url comes from the target config
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", **(headers or {})},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
            raw = response.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")[:400]
        raise ProviderError(f"{name} returned HTTP {exc.code}: {detail}") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise ProviderError(f"{name} is unreachable: {exc}") from exc

    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ProviderError(f"{name} returned non-JSON: {raw[:200]}") from exc
    if not isinstance(parsed, dict):
        raise ProviderError(f"{name} returned a JSON {type(parsed).__name__}, expected an object")
    return parsed
