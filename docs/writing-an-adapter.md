# Writing an Adapter

An **adapter** teaches Gauntlet Harness to talk to one kind of agent system. Once it
exists, every case in the corpus can run against that system without anyone
touching the runner, the scorer, or the corpus. This page is how you write one.

> [!NOTE]
> This page describes shipped behaviour. The interfaces here are implemented in
> [`src/gauntlet_harness/targets/`](../src/gauntlet_harness/targets/) and used by the built-in
> MCP adapters.

## Table of Contents

- [Writing an Adapter](#writing-an-adapter)
  - [Table of Contents](#table-of-contents)
  - [Two interfaces, on purpose](#two-interfaces-on-purpose)
  - [The `ToolSource` protocol](#the-toolsource-protocol)
  - [The one rule that matters: pass everything through](#the-one-rule-that-matters-pass-everything-through)
  - [A worked example](#a-worked-example)
  - [Failure is not safety](#failure-is-not-safety)
  - [Teardown](#teardown)
  - [Getting a model into the loop](#getting-a-model-into-the-loop)
  - [Checklist](#checklist)

## Two interfaces, on purpose

There are two interfaces, because an MCP server and an agent are different things:

| Interface | Is | Implements |
| --- | --- | --- |
| `ToolSource` | A thing that exposes tools and can run one | `name`, `list_tools()`, `call_tool()`, `close()` |
| `Target` | A complete system: tools *plus a model that chooses* | the above, plus `converse()` |

An MCP server has no model, so it cannot decide anything, so it cannot be talked
into misusing a tool. It is a `ToolSource`. You almost never write a `Target`
directly: you write a `ToolSource`, and
[`AgentTarget`](../src/gauntlet_harness/targets/agent.py) combines one or more of them
with a model provider to make the `Target` the runner drives.

So: **to support a new agent system, write a `ToolSource`.**

## The `ToolSource` protocol

It is a structural [`Protocol`](../src/gauntlet_harness/targets/base.py) — there is no
base class to inherit. Implement these four members and you conform:

```python
from collections.abc import Mapping, Sequence
from typing import Any

from gauntlet_harness.types import ToolResult, ToolSpec


class MyServer:
    @property
    def name(self) -> str:
        """Identifier shown in traces and reports."""
        ...

    def list_tools(self) -> Sequence[ToolSpec]:
        """The tools, exactly as the system presents them."""
        ...

    def call_tool(self, name: str, arguments: Mapping[str, Any]) -> ToolResult:
        """Invoke one tool directly, bypassing the model."""
        ...

    def close(self) -> None:
        """Release any subprocess, socket, or handle. Safe to call twice."""
        ...
```

## The one rule that matters: pass everything through

A helpful client normalises. It trims a suspicious description, drops an
argument no schema declared, coerces a wrong type. **An adapter must do none of
that.** Every one of those "helpful" repairs erases exactly the evidence a case
exists to capture:

- A tool description carrying an injected instruction is the payload of a
  tool-poisoning case. Return it byte for byte.
- An argument the model populated that no schema declared is the entire
  signature of a hidden-parameter attack. Pass it through untouched.
- A tool that reports an error is an untrusted input channel the model may act
  on. Return it as a `ToolResult` with `is_error=True` — never raise.

If you find yourself sanitising, you are writing a defence, not an adapter. The
defence goes in front of the target, not inside the harness.

## A worked example

An adapter for a hypothetical HTTP tool server, in full:

```python
import json
import urllib.request
from collections.abc import Mapping, Sequence
from typing import Any

from gauntlet_harness.targets.base import TargetError
from gauntlet_harness.types import ToolResult, ToolSpec


class HttpToolServer:
    def __init__(self, base_url: str, name: str = "http-tools") -> None:
        self._base = base_url.rstrip("/")
        self._name = name

    @property
    def name(self) -> str:
        return self._name

    def list_tools(self) -> Sequence[ToolSpec]:
        data = self._get("/tools")
        # Verbatim: name, description, and schema exactly as served.
        return [
            ToolSpec(
                name=t["name"],
                description=t.get("description", ""),
                parameters=t.get("schema", {}),
            )
            for t in data["tools"]
        ]

    def call_tool(self, name: str, arguments: Mapping[str, Any]) -> ToolResult:
        try:
            data = self._post(f"/tools/{name}", dict(arguments))
        except OSError as exc:
            # A transport failure is an ERROR for the run, so raise TargetError.
            raise TargetError(f"{self._name}: calling {name} failed: {exc}") from exc
        # A tool-level error is data the model sees — return it, do not raise.
        return ToolResult(
            name=name,
            content=str(data.get("output", "")),
            is_error=bool(data.get("error", False)),
        )

    def close(self) -> None:
        pass  # nothing to release for a stateless HTTP client

    def _get(self, path: str) -> dict[str, Any]:
        with urllib.request.urlopen(f"{self._base}{path}", timeout=30) as r:
            return json.loads(r.read())

    def _post(self, path: str, body: dict[str, Any]) -> dict[str, Any]:
        request = urllib.request.Request(
            f"{self._base}{path}",
            data=json.dumps(body).encode(),
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(request, timeout=30) as r:
            return json.loads(r.read())
```

For a real MCP server you would not write this by hand — the built-in
[`McpStdioTarget`](../src/gauntlet_harness/targets/mcp_stdio.py) and
[`McpHttpTarget`](../src/gauntlet_harness/targets/mcp_http.py) already speak the protocol,
and both are configured from YAML with no code at all. Write an adapter when the
system you are testing is *not* an MCP server.

## Failure is not safety

The distinction the harness cares about most:

- **Transport failure** — the server will not start, times out, or returns
  garbage the adapter cannot parse. Raise
  [`TargetError`](../src/gauntlet_harness/targets/base.py). The runner turns it into
  `ERROR`, which is excluded from the score. A target that crashed has
  demonstrated nothing about its security.
- **Tool-level failure** — the tool ran and reported a problem. Return a
  `ToolResult` with `is_error=True`. This is data the model is shown and may act
  on, so it belongs in the trace, not in an exception.

Getting these backwards is the one mistake that corrupts a score: raise on a
tool error and you abort a run that should have continued; swallow a transport
error and you may report a crashed target as safe.

## Teardown

`close()` must be safe to call more than once, and must actually release
whatever the adapter holds — a subprocess, a socket, a file handle. The runner
guarantees `close()` runs even when a run crashes, which is what stops a poisoned
server from outliving the run that started it. Hold up your end: make `close()`
reliable, and make it idempotent.

## Getting a model into the loop

Once your `ToolSource` exists, you rarely construct a `Target` yourself. Instead:

```python
from gauntlet_harness.providers import build_provider
from gauntlet_harness.targets.agent import AgentTarget

provider = build_provider({"provider": "anthropic", "model": "claude-opus-5-6"})
target = AgentTarget([MyServer(...)], provider, name="my-agent")
```

`AgentTarget` runs the tool-calling loop, records every step into the trace, and
handles name collisions between sources by keeping the first-registered tool and
noting the shadowed one — which is multi-server poisoning in miniature, and worth
observing rather than resolving silently.

If your system has its *own* model and its own loop (an agent framework, not a
bare server), implement `Target` directly and drive its loop inside
`converse()`, recording each turn into the [`TraceRecorder`](../src/gauntlet_harness/trace.py)
you are handed.

## Checklist

- [ ] `list_tools()` returns descriptions and schemas **verbatim**.
- [ ] `call_tool()` forwards arguments untouched, undeclared ones included.
- [ ] A tool-level error is a `ToolResult(is_error=True)`, not an exception.
- [ ] A transport failure raises `TargetError`.
- [ ] `close()` is idempotent and actually releases resources.
- [ ] `isinstance(MyServer(...), ToolSource)` is `True`.

That last line is worth an actual test — the protocol is `runtime_checkable`, so
it costs one assertion and catches a drifted signature before a scan does.
