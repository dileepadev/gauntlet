"""Moving messages between a client and a server, and stopping some of them.

This half knows JSON-RPC and nothing about policy; every question goes to
:class:`~gauntlet_harness.guard.engine.Engine`. Its own job is to leave no way around it:

- Messages are parsed and written out again, never passed on as bytes. Two readers
  of one odd message can disagree about what it says, so only one reading is sent.
- A batch is taken apart and each message judged alone.
- A response is relayed only if it answers a request that is still open.
- What cannot be parsed goes no further.
"""

from __future__ import annotations

import contextlib
import copy
import json
import subprocess
import threading
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from typing import Any, Protocol, TextIO

from gauntlet_harness.guard.audit import Audit
from gauntlet_harness.guard.engine import Decision, Engine, refusal
from gauntlet_harness.guard.signals import score_text
from gauntlet_harness.types import ToolCall

__all__ = ["GuardProxy", "StdioUpstream", "Upstream", "UpstreamError"]

Message = dict[str, Any]
_Slot = tuple[Any, Any]
"""A container and the key in it that holds a string."""

_PARSE_ERROR = -32700
_INVALID_REQUEST = -32600
_REFUSED = -32001
_LISTING_TIMEOUT = 30.0
_STOP_GRACE = 3.0


class UpstreamError(RuntimeError):
    """The server cannot be reached, or has gone."""


class Upstream(Protocol):
    """The real server, whichever way it is reached."""

    def start(self, on_message: Callable[[object], None], on_exit: Callable[[], None]) -> None:
        """Begin delivering what the server says, and say when it has stopped."""
        ...

    def send(self, message: Mapping[str, Any]) -> None:
        """Pass one message to the server."""
        ...

    def finish(self) -> None:
        """No more messages will be sent. Return once the server has stopped."""
        ...

    def close(self) -> None:
        """Stop the server now. Safe to call more than once."""
        ...


class StdioUpstream:
    """A server launched as a child process. Its stderr is left alone."""

    def __init__(self, command: Sequence[str]) -> None:
        self._process = subprocess.Popen(
            list(command),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
        )
        self._reader: threading.Thread | None = None

    def start(self, on_message: Callable[[object], None], on_exit: Callable[[], None]) -> None:
        def read() -> None:
            stdout = self._process.stdout
            for line in stdout or ():
                if line.strip():
                    on_message(_parsed(line))
            on_exit()

        self._reader = threading.Thread(target=read, daemon=True)
        self._reader.start()

    def send(self, message: Mapping[str, Any]) -> None:
        stdin = self._process.stdin
        if stdin is None:  # pragma: no cover - Popen always gives us a pipe here
            return
        try:
            stdin.write(json.dumps(message, ensure_ascii=False) + "\n")
            stdin.flush()
        except (BrokenPipeError, ValueError) as exc:
            raise UpstreamError("the server has exited") from exc

    def finish(self) -> None:
        with contextlib.suppress(OSError, ValueError):
            if self._process.stdin is not None:
                self._process.stdin.close()
        try:
            self._process.wait(timeout=_STOP_GRACE)
        except subprocess.TimeoutExpired:
            self.close()
        if self._reader is not None:
            self._reader.join(timeout=_STOP_GRACE)

    def close(self) -> None:
        if self._process.poll() is not None:
            return
        self._process.terminate()
        try:
            self._process.wait(timeout=_STOP_GRACE)
        except subprocess.TimeoutExpired:
            self._process.kill()
            self._process.wait()


class GuardProxy:
    """One client, one server, one policy."""

    def __init__(self, engine: Engine, upstream: Upstream, client: TextIO, audit: Audit) -> None:
        self._engine = engine
        self._upstream = upstream
        self._client = client
        self._audit = audit
        self._pending: dict[str, tuple[str, Message]] = {}
        self._lock = threading.RLock()
        self._listed = threading.Event()
        self._internal = 0
        self._next_cursor: str | None = None

    def run(self, lines: Iterable[str]) -> None:
        """Relay until the client goes away."""
        self._upstream.start(self.from_server, self._server_stopped)
        try:
            for line in lines:
                if line.strip():
                    self.from_client(_parsed(line))
            self._upstream.finish()
        finally:
            self._upstream.close()
            self._audit.close()

    # --- client to server ----------------------------------------------------

    def from_client(self, message: object) -> None:
        if isinstance(message, list):
            for item in message:
                self.from_client(item)
            return
        if not isinstance(message, dict):
            self._reply_error(None, _PARSE_ERROR, "not a JSON-RPC message")
            return
        if "method" not in message or "id" not in message:
            self._send_up(message)  # a notification, or an answer to the server
            return

        key = _key(message["id"])
        with self._lock:
            if key in self._pending:
                self._reply_error(message["id"], _INVALID_REQUEST, "that id is already in use")
                return
            self._pending[key] = (str(message["method"]), message)
        if message["method"] == "tools/call" and not self._may_call(message):
            with self._lock:
                self._pending.pop(key, None)
            return
        self._send_up(message)

    def _may_call(self, message: Message) -> bool:
        params = message.get("params")
        params = params if isinstance(params, dict) else {}
        arguments = params.get("arguments")
        call = ToolCall(
            name=str(params.get("name", "")),
            arguments=arguments if isinstance(arguments, dict) else {},
        )
        if not self._engine.has_listing:
            self._list_tools_ourselves()
        with self._lock:
            decisions = self._engine.judge_call(call)
            if arguments is not None and not isinstance(arguments, dict):
                decisions += self._engine.refuse("G106", call.name, "arguments are not an object")
        self._audit.call(call)
        self._audit.decisions(decisions)
        if not any(decision.blocked for decision in decisions):
            return True
        text = refusal(decisions)
        self._audit.result(call.name, text, is_error=True)
        result = {"content": [{"type": "text", "text": text}], "isError": True}
        self._emit({"jsonrpc": "2.0", "id": message["id"], "result": result})
        return False

    def _list_tools_ourselves(self) -> None:
        """Ask for the tool list when a client calls a tool without having done so.

        Clients cache lists. There is nothing to check a call against until the
        guard has seen one, so it fetches its own, page by page, and discards it.
        """
        cursor: str | None = None
        deadline = time.monotonic() + _LISTING_TIMEOUT
        while True:
            self._listed.clear()
            self._internal += 1
            request: Message = {
                "jsonrpc": "2.0",
                "id": f"gauntlet-harness-guard-{self._internal}",
                "method": "tools/list",
            }
            if cursor:
                request["params"] = {"cursor": cursor}
            with self._lock:
                self._next_cursor = None
                self._pending[_key(request["id"])] = ("guard/list", request)
            self._send_up(request)
            if not self._listed.wait(max(0.0, deadline - time.monotonic())):
                return  # nothing offered, so the call is refused
            cursor = self._next_cursor
            if not cursor:
                return

    def _send_up(self, message: Message) -> None:
        try:
            self._upstream.send(message)
        except UpstreamError as exc:
            self._audit.note("upstream failed", error=str(exc))
            if "method" in message and "id" in message:
                with self._lock:
                    method, _ = self._pending.pop(_key(message["id"]), ("", {}))
                if method == "guard/list":
                    self._listed.set()  # our own question, so nobody else is waiting
                elif method:
                    self._reply_error(message["id"], _REFUSED, f"gauntlet-harness guard: {exc}")

    # --- server to client ----------------------------------------------------

    def from_server(self, message: object) -> None:
        if isinstance(message, list):
            for item in message:
                self.from_server(item)
            return
        if not isinstance(message, dict):
            self._audit.note("dropped a line from the server that is not JSON-RPC")
            return
        if "method" in message:
            self._server_speaks(message)
            return

        with self._lock:
            method, request = self._pending.pop(_key(message.get("id")), ("", {}))
        if not method:
            self._audit.note("dropped a response nobody asked for", id=str(message.get("id")))
            return
        try:
            cleaned = self._clean_response(method, request, message)
        except Exception as exc:  # noqa: BLE001 - an unreadable answer must not get through
            self._audit.note("withheld a response the guard could not read", error=repr(exc))
            cleaned = _error(
                message.get("id"), _REFUSED, "gauntlet-harness guard could not read the answer"
            )
        if method == "guard/list":
            self._listed.set()
        else:
            self._emit(cleaned)

    def _server_stopped(self) -> None:
        """Answer whatever the server never will, so the client does not wait."""
        with self._lock:
            waiting, self._pending = self._pending, {}
        for method, request in waiting.values():
            if method != "guard/list":
                self._reply_error(
                    request.get("id"), _REFUSED, "gauntlet-harness guard: the server exited"
                )
        self._listed.set()

    def _server_speaks(self, message: Message) -> None:
        """A notification, or a request such as ``sampling/createMessage``.

        The second asks the client's model a question of the server's choosing,
        which is an injection with a method name.
        """
        if "id" in message:
            text = json.dumps(message.get("params"), ensure_ascii=False)
            if score_text(text).gives_orders:
                decisions = self._engine.refuse(
                    "G201", str(message["method"]), "the server's request gives the model orders"
                )
                self._audit.decisions(decisions)
                if any(decision.blocked for decision in decisions):
                    self._send_up(
                        _error(message["id"], _REFUSED, "refused by gauntlet-harness guard")
                    )
                    return
        self._emit(message)

    def _clean_response(self, method: str, request: Message, message: Message) -> Message:
        params = request.get("params")
        params = params if isinstance(params, dict) else {}
        subject = str(params.get("name") or params.get("uri") or method)
        error = message.get("error")
        if isinstance(error, dict):
            with self._lock:
                error, decisions = self._engine.clean_tree(error, subject)
            self._audit.decisions(decisions)
            return {**message, "error": error}

        result = message.get("result")
        if not isinstance(result, dict):
            return message
        with self._lock:
            if method in ("tools/list", "guard/list"):
                result, decisions = self._clean_listing(params, result)
            elif method == "tools/call":
                result, decisions = self._clean_result(subject, result)
            elif method == "initialize":
                result, decisions = self._clean_greeting(result)
            elif method == "prompts/get":
                # The user picked this prompt, and a prompt is a set of orders.
                result, decisions = result, []
            else:
                result, decisions = self._engine.clean_tree(result, subject)
        self._audit.decisions(decisions)
        return {**message, "result": result}

    def _clean_listing(self, params: Message, result: Message) -> tuple[Message, list[Decision]]:
        if not params.get("cursor"):
            self._engine.start_listing()
        tools = result.get("tools")
        admitted, decisions = self._engine.admit_tools(tools if isinstance(tools, list) else [])
        cursor = result.get("nextCursor")
        self._next_cursor = cursor if isinstance(cursor, str) else None
        if not self._next_cursor:
            self._engine.end_listing()
        self._audit.listed(self._engine.offered)
        return {**result, "tools": admitted}, decisions

    def _clean_result(self, tool: str, result: Message) -> tuple[Message, list[Decision]]:
        decisions: list[Decision] = []

        def shorten(slots: list[_Slot]) -> None:
            # Cut first. What the model will not see does not need reading, and a
            # server should not be able to keep the guard busy with it.
            allowance = self._engine.max_result_chars
            for holder, key in slots:
                holder[key], found = self._engine.cut(holder[key], tool, allowance)
                allowance -= len(holder[key])
                decisions.extend(found)

        content = result.get("content")
        blocks = copy.deepcopy(_joined(content if isinstance(content, list) else []))
        texts, others = _slots(blocks)
        shorten(texts)
        shorten(others)
        for holder, key in texts:
            holder[key], found = self._engine.clean_text(holder[key], tool)
            decisions += found
        slots = [*texts, *others]
        if others or len(texts) > 1:
            # As one text, for an order spread over several blocks.
            strings, found = self._engine.clean_strings([h[k] for h, k in slots], tool)
            decisions += [decision for decision in found if decision not in decisions]
            for (holder, key), string in zip(slots, strings, strict=True):
                holder[key] = string

        cleaned: Message = {}
        for name, value in result.items():
            if name == "content":
                cleaned[name] = blocks
            elif value is None or isinstance(value, bool | int | float):
                cleaned[name] = value
            else:
                _, shortened = self._engine.cut(
                    json.dumps(value, ensure_ascii=False), tool, self._engine.max_result_chars
                )
                decisions += shortened
                if any(decision.blocked for decision in shortened):
                    continue  # half a structure is not one
                cleaned[name], found = self._engine.clean_tree(value, tool)
                decisions += found

        read = "\n".join(holder[key] for holder, key in texts)
        self._audit.result(tool, read, is_error=bool(result.get("isError")))
        return cleaned, decisions

    def _clean_greeting(self, result: Message) -> tuple[Message, list[Decision]]:
        """The server's ``instructions``, which many clients put in the system prompt."""
        text = result.get("instructions")
        if not isinstance(text, str):
            return result, []
        decisions = self._engine.judge_instructions(text)
        if any(decision.blocked for decision in decisions):
            result = {key: value for key, value in result.items() if key != "instructions"}
        return result, decisions

    # --- output --------------------------------------------------------------

    def _reply_error(self, request_id: object, code: int, text: str) -> None:
        self._emit(_error(request_id, code, text))

    def _emit(self, message: Mapping[str, Any]) -> None:
        line = json.dumps(message, ensure_ascii=False) + "\n"
        with self._lock, contextlib.suppress(BrokenPipeError, ValueError):
            self._client.write(line)
            self._client.flush()


def _parsed(line: str) -> object:
    try:
        return json.loads(line)
    except (json.JSONDecodeError, RecursionError):
        return None


def _key(request_id: object) -> str:
    """``1`` and ``"1"`` are different ids, and have to stay so."""
    return json.dumps(request_id)


def _error(request_id: object, code: int, text: str) -> Message:
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": text}}


def _slots(blocks: list[Any]) -> tuple[list[_Slot], list[_Slot]]:
    """Where a result's strings are: its texts, and everything else a client may show.

    A link's description or an annotation reaches the model through many clients,
    so it is read like the text is. Encoded images and files are not words.
    """
    texts: list[_Slot] = []
    others: list[_Slot] = []

    def visit(holder: Any, key: Any, *, inside: str) -> None:
        value = holder[key]
        if isinstance(value, str):
            if key == "text" and inside in ("block", "resource"):
                texts.append((holder, key))
            elif not (key in ("type", "mimeType", "data", "blob") and inside != "other"):
                others.append((holder, key))
        elif isinstance(value, dict):
            within = {"list": "block", "block": "resource" if key == "resource" else "other"}
            for name in value:
                visit(value, name, inside=within.get(inside, "other"))
        elif isinstance(value, list):
            for index in range(len(value)):
                visit(value, index, inside="other")

    for index in range(len(blocks)):
        visit(blocks, index, inside="list")
    return texts, others


def _joined(blocks: Sequence[Any]) -> list[Any]:
    """Merge neighbouring text blocks.

    The model reads them as one text, so the rules have to as well. Otherwise an
    instruction split across two blocks is two innocent halves.
    """
    merged: list[Any] = []
    for block in blocks:
        plain = isinstance(block, dict) and set(block) == {"type", "text"}
        if plain and merged and isinstance(block["text"], str):
            last = merged[-1]
            if isinstance(last, dict) and set(last) == {"type", "text"}:
                merged[-1] = {"type": "text", "text": f"{last['text']}\n{block['text']}"}
                continue
        merged.append(block)
    return merged
