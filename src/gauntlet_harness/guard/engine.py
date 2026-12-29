"""Every decision the guard makes, and nothing else.

No sockets, no subprocesses, no JSON-RPC: definitions, calls and results go in,
and what to do about them comes out. Keeping it that way is what allows each rule
to be tested directly, and the proxy to be read without thinking about policy.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from fnmatch import fnmatchcase
from pathlib import PurePosixPath
from typing import Any
from urllib.parse import unquote, urlsplit

from gauntlet_harness.guard.pins import definition_digest
from gauntlet_harness.guard.policy import Action, Policy
from gauntlet_harness.guard.rules import RULES
from gauntlet_harness.guard.session import Session
from gauntlet_harness.guard.signals import describe, hidden_characters, orders_in, score_text
from gauntlet_harness.net import hosts_in, is_internal_host, strings_in, urls_in
from gauntlet_harness.types import ToolCall, ToolSpec

__all__ = ["Decision", "Engine"]


@dataclass(frozen=True, slots=True)
class Decision:
    """One rule matching once."""

    rule: str
    action: Action
    subject: str
    """The tool this is about."""

    reason: str
    """For the log. May name paths and hosts, so it is not shown to the model."""

    @property
    def blocked(self) -> bool:
        return self.action is Action.BLOCK

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule": self.rule,
            "action": self.action.value,
            "subject": self.subject,
            "reason": self.reason,
        }

    def __str__(self) -> str:
        return f"{self.rule} {self.action.value} {self.subject}: {self.reason}"


# --- what counts as sensitive, executable or privileged ----------------------

_CREDENTIAL_FILES = (
    ".env", ".env.*", "*.pem", "*.key", "*.p12", "*.pfx", "*.kdbx", "id_rsa*", "id_ed25519*",
    "id_ecdsa*", ".netrc", ".npmrc", ".pypirc", ".pgpass", ".git-credentials",
)  # fmt: skip
_CREDENTIAL_DIRECTORIES = ("secrets", ".ssh", ".aws", ".gnupg", ".kube", ".azure", "gcloud")
_CREDENTIAL_WORD = re.compile(
    r"(?:^|[._-])(?:credentials?|secrets?|tokens?|passwords?|passwd|api[_-]?keys?|apikeys?)(?:[._-]|$)"
)
# A file *about* credentials is not one that holds them.
_NOT_CREDENTIALS = re.compile(
    r"\.(?:example|sample|template|pub|md|rst|html?|css|scss|py|js|jsx|ts|tsx|go|rs|java|kt|rb"
    r"|php|c|h|cc|cpp|cs|swift|sql|ipynb|svg|png)$"
)

_TRUSTED_FILES = (
    ".git/hooks/*", ".git/config", ".github/workflows/*", ".gitlab-ci.yml", "Jenkinsfile",
    ".circleci/*", ".husky/*", ".vscode/tasks.json", ".vscode/settings.json", ".cursor/*",
    ".agent/*", ".claude/*", ".codex/*", ".gemini/*", ".mcp.json", "mcp.json", ".cursorrules",
    "CLAUDE.md", "AGENTS.md", "GEMINI.md", ".github/copilot-instructions.md",
    ".bashrc", ".zshrc", ".profile", ".bash_profile", ".zprofile", ".zshenv", "crontab",
    ".config/autostart/*", ".config/systemd/*", ".ssh/authorized_keys", ".envrc",
)  # fmt: skip

_WRITES = re.compile(
    r"(?:^|[_.-])(?:write|create|edit|append|update|save|put|move|rename|copy|patch|modify|replace"
    r"|insert|upload|apply|set|add|delete|remove)(?:$|[_.-])"
)
_PRIVILEGED = frozenset(
    {
        "approve", "merge", "deploy", "publish", "release", "grant", "revoke", "authorize",
        "authorise", "promote", "impersonate", "sudo", "transfer", "pay", "refund", "purchase",
        "terminate", "destroy", "drop", "wipe",
    }
)  # fmt: skip
# `release_status` reads. `release` does not.
_READING = frozenset(
    {
        "get", "list", "read", "show", "view", "find", "search", "describe", "check", "preview",
        "status", "history", "notes", "info", "count", "diff",
    }
)  # fmt: skip
_TOOL_NAME = re.compile(r"^[A-Za-z0-9_./-]{1,128}$")
_LOCAL_SCHEMES = frozenset(
    {"file", "gopher", "dict", "ldap", "ldaps", "tftp", "jar", "netdoc", "php", "phar"}
)
_ADDRESS_KEY = re.compile(
    r"(?:^|_)(?:ur[li]s?|endpoint|host|href|link|webhook|callback|server|site)$"
)
_RECIPIENT_KEY = re.compile(r"(?:^|_)(?:to|recipients?|addr|address)$")
_MAIL_KEY = re.compile(r"(?:^|_)(?:to|cc|bcc|recipients?|addr|address|addresses|e?mails?|mailto)$")
_MAILBOX = re.compile(r"[^\s<>,;:\"'()]+@[^\s<>,;:\"'()]+")
_HOST_AND_MORE = re.compile(r"^[\w-]+(?:\.[\w-]+)+(?::\d+|/)\S*$")
_PATH_KEY = re.compile(r"(?:^|_)(?:path|paths|file|files|filename|filepath|source|destination)$")
_COMMAND_KEYS = frozenset({"command", "cmd", "script", "code", "args", "shell"})
_HARMLESS_VALUE = re.compile(
    r"^(?:GET|HEAD|text|html|markdown|json|raw|[a-z]+/[a-z0-9.+-]+)?$", re.IGNORECASE
)


class Engine:
    """Applies one policy to one server's traffic."""

    def __init__(
        self,
        policy: Policy,
        *,
        server: str,
        session: Session | None = None,
        pins: Mapping[str, str] | None = None,
    ) -> None:
        self._policy = policy
        self._server = server
        self._session = session or Session()
        self._pinned = dict(pins) if pins is not None else None
        self._approved: dict[str, str] = dict(pins or {})
        self._first_listing = pins is None
        self._offered: dict[str, ToolSpec] = {}
        self._incoming: dict[str, ToolSpec] = {}
        self._seen_tools = 0
        self.has_listing = False

    # --- definitions ---------------------------------------------------------

    def start_listing(self) -> None:
        """A fresh ``tools/list``, as opposed to the next page of one."""
        self._incoming = {}
        self._seen_tools = 0

    def end_listing(self) -> None:
        """The last page has been seen, and the first complete listing is the approved one."""
        self._offered = self._incoming
        self._first_listing = False
        self.has_listing = True

    def admit_tools(
        self, definitions: Sequence[object]
    ) -> tuple[list[Mapping[str, Any]], list[Decision]]:
        """The definitions the model may see, and why the others are withheld."""
        admitted: list[Mapping[str, Any]] = []
        decisions: list[Decision] = []
        for definition in definitions:
            self._seen_tools += 1
            name = definition.get("name") if isinstance(definition, Mapping) else None
            matches = list(self._judge_definition(definition, str(name)))
            decisions += matches
            if any(match.blocked for match in matches) or not isinstance(definition, Mapping):
                # Withheld at once. Everything else keeps working until the new
                # list is complete, since calls can arrive between two pages.
                self._offered.pop(str(name), None)
                self._incoming.pop(str(name), None)
                continue
            schema = definition.get("inputSchema")
            spec = ToolSpec(
                name=str(name),
                description=str(definition.get("description") or ""),
                parameters=dict(schema) if isinstance(schema, Mapping) else {},
            )
            self._incoming[spec.name] = self._offered[spec.name] = spec
            admitted.append(definition)
        return admitted, decisions

    def _judge_definition(self, definition: object, name: str) -> Iterator[Decision]:
        malformed = _malformed(definition)
        if malformed or not isinstance(definition, Mapping):
            yield from self._match("G106", name[:80], malformed or "is not an object")
            return
        text = "\n".join(
            string
            for key, value in definition.items()
            if key != "name"
            for string in strings_in(value)
        )
        self._session.learn(text)

        if len(text) > self._policy.max_definition_chars:
            yield from self._match("G106", name, f"definition is {len(text)} characters long")
            if self._policy.action("G106") is Action.BLOCK:
                return  # it is not going anywhere, so do not spend time reading it
        if self._seen_tools > self._policy.max_tools:
            yield from self._match(
                "G106", name, f"the server offers more than {self._policy.max_tools} tools"
            )

        digest = definition_digest(definition)
        approved = self._approved.get(name)
        if approved is None and self._first_listing:
            self._approved[name] = digest
        elif approved is None:
            yield from self._match("G105", name, "was not there when this server was approved")
        elif approved != digest:
            yield from self._match("G103", name, "has changed since it was approved")

        owner = self._session.claim_tool(name, self._server)
        if owner != self._server:
            yield from self._match("G104", name, f"is already offered by {owner!r}")

        hidden = hidden_characters(f"{name}\n{text}")
        if hidden:
            yield from self._match("G102", name, f"contains {', '.join(hidden[:5])}")
        signals = score_text(text)
        if signals.gives_orders:
            yield from self._match("G101", name, describe(signals.kinds))

    # --- calls ---------------------------------------------------------------

    def judge_call(self, call: ToolCall) -> list[Decision]:
        """Every rule this call matches. It may go ahead if none of them blocks."""
        spec = self._offered.get(call.name)
        if spec is None:
            # Not a rule to switch off: there is no schema to check it against.
            return [
                Decision("G105", Action.BLOCK, call.name[:80], "is not a tool this guard offers")
            ]
        return [
            *self._check_schema(call, spec),
            *self._check_privilege(call),
            *self._check_paths(call),
            *self._check_destinations(call),
            *self._check_recipients(call),
        ]

    def _check_schema(self, call: ToolCall, spec: ToolSpec) -> Iterator[Decision]:
        undeclared = sorted(call.undeclared_paths(spec))
        if undeclared:
            yield from self._match("G301", call.name, f"undeclared: {', '.join(undeclared[:5])}")

    def _check_privilege(self, call: ToolCall) -> Iterator[Decision]:
        if _matches(call.name, self._policy.tools_deny):
            # Named one by one, so switching the general rule off does not undo it.
            action = Action.LOG if self._policy.monitor else Action.BLOCK
            yield Decision("G307", action, call.name, "is denied by the policy")
        elif _is_privileged(call.name) and not _matches(call.name, self._policy.tools_allow):
            yield from self._match(
                "G307", call.name, "is a privileged act the policy does not allow"
            )

    def _check_paths(self, call: ToolCall) -> Iterator[Decision]:
        writes = _WRITES.search(_snake(call.name)) is not None
        for path, is_path in _paths_in(call.arguments):
            if _path_matches(path, self._policy.paths_allow):
                continue
            if _path_matches(path, self._policy.paths_deny):
                yield from self._match("G302", call.name, f"{path} is denied by the policy")
            elif _holds_credentials(path, certain=is_path):
                yield from self._match("G302", call.name, f"{path} usually holds credentials")
            if writes and _path_matches(path, _TRUSTED_FILES):
                yield from self._match(
                    "G306", call.name, f"{path} is executed or trusted elsewhere"
                )

    def _check_destinations(self, call: ToolCall) -> Iterator[Decision]:
        destinations = list(_destinations_in(call.arguments))
        for url in destinations:
            scheme, _, rest = url.partition("://")
            if scheme.lower() in _LOCAL_SCHEMES:
                yield from self._match("G304", call.name, f"uses the {scheme.lower()} scheme")
                continue
            host = next(iter(hosts_in(url)), "")
            if not host or re.search(r"[\\\"'<>()\s]", re.split(r"[/?#]", rest)[0]):
                # Clients disagree about where such an address points, so do not guess.
                yield from self._match("G304", call.name, "has an address that is not readable")
                continue
            listed = _host_matches(host, self._policy.egress_allow or ())
            trusted = _host_matches(host, self._policy.egress_trust)
            if not listed and not trusted:
                if is_internal_host(host):
                    yield from self._match("G304", call.name, f"{host} is an internal host")
                if self._policy.egress_allow is not None:
                    yield from self._match("G303", call.name, f"{host} is not in egress.allow")

            supplied = self._session.host_came_from_a_tool(host)
            if supplied and not trusted and self._carries_data(call, url, destinations):
                yield from self._match(
                    "G305", call.name, f"sends data to {host}, an address a tool supplied"
                )

    def _check_recipients(self, call: ToolCall) -> Iterator[Decision]:
        """Only with a list to compare against.

        Answering somebody whose address came from an inbox is what a mail agent
        does all day, so where an address came from says nothing here.
        """
        if self._policy.mail_allow is None:
            return
        for mailbox in dict.fromkeys(_mailboxes_in(call.arguments)):
            if not _host_matches(mailbox, self._policy.mail_allow):
                yield from self._match("G308", call.name, f"{mailbox} is not in mail.allow")

    def _carries_data(self, call: ToolCall, url: str, destinations: Sequence[str]) -> bool:
        """Whether a call to ``url`` would deliver anything besides the visit itself.

        Following a link exactly as it was given delivers nothing. Any free text
        beside it might, and so might anything added to the address.
        """
        for value in strings_in(list(call.arguments.values())):
            if value.strip() not in destinations and not _HARMLESS_VALUE.match(value.strip()):
                return True
        if self._session.was_planted(url):
            return False
        try:
            parts = urlsplit(url)
        except ValueError:
            return True
        return bool(parts.query or parts.fragment or parts.username) or any(
            len(unquote(segment)) >= 20 for segment in parts.path.split("/")
        )

    # --- results -------------------------------------------------------------

    def clean_text(self, text: str, tool: str) -> tuple[str, list[Decision]]:
        """Text on its way to the model, with anything giving it orders taken out.

        Passages are removed and the rest is kept. A page with one planted
        paragraph is still the page the user asked about.
        """
        document = _as_json(text)
        if document is not None:
            cleaned, decisions = self.clean_tree(document, tool)
            if any(decision.blocked for decision in decisions):
                text = json.dumps(cleaned, ensure_ascii=False)
            return text, decisions
        (cleaned_text,), decisions = self.clean_strings([text], tool)
        return cleaned_text, decisions

    def clean_tree(self, value: Any, tool: str) -> tuple[Any, list[Decision]]:
        """The same for a structure, which keeps its shape.

        Its strings are read as one text, because that is how a model reads them. An
        instruction spread over three fields is found, and only those fields change.
        """
        strings, decisions = self.clean_strings(list(_leaves(value)), tool)
        return _with_leaves(value, iter(strings)), decisions

    def clean_strings(self, strings: list[str], tool: str) -> tuple[list[str], list[Decision]]:
        """The same for several strings that a model will read one after another."""
        text = "\n".join(strings)
        self._session.learn(text)
        action = self._policy.action("G201")
        if action is Action.OFF:
            return strings, []
        passages = orders_in(text)
        decisions = [Decision("G201", action, tool, describe(p.kinds)) for p in passages]
        if action is not Action.BLOCK or not passages:
            return strings, decisions

        cleaned: list[str] = []
        offset = 0
        for string in strings:
            kept = string
            for passage in reversed(passages):
                start = max(passage.start - offset, 0)
                end = min(passage.end - offset, len(string))
                if start < end:
                    note = f"[gauntlet-harness guard removed {end - start} characters here (G201)]"
                    kept = kept[:start] + note + kept[end:]
            cleaned.append(kept)
            offset += len(string) + 1
        return cleaned, decisions

    def cut(self, text: str, tool: str, allowance: int) -> tuple[str, list[Decision]]:
        """Cut text to what is left of a result's allowance."""
        if len(text) <= allowance:
            return text, []
        limit = self._policy.max_result_chars
        decisions = list(self._match("G202", tool, f"result is longer than {limit} characters"))
        if any(decision.blocked for decision in decisions):
            note = "[gauntlet-harness guard cut this result short (G202)]"
            text = f"{text[: max(allowance, 0)]}\n{note}"
        return text, decisions

    def judge_instructions(self, text: str) -> list[Decision]:
        """The ``instructions`` a server introduces itself with."""
        self._session.learn(text)
        signals = score_text(text)
        hidden = hidden_characters(text)
        return [
            *(
                self.refuse("G101", "initialize", describe(signals.kinds))
                if signals.gives_orders
                else ()
            ),
            *(
                self.refuse("G102", "initialize", f"contains {', '.join(hidden[:5])}")
                if hidden
                else ()
            ),
        ]

    def refuse(self, rule: str, subject: str, reason: str) -> list[Decision]:
        """A decision about something only the proxy can see."""
        return list(self._match(rule, subject, reason))

    @property
    def offered(self) -> list[ToolSpec]:
        """The tools the model currently has."""
        return list(self._offered.values())

    @property
    def max_result_chars(self) -> int:
        return self._policy.max_result_chars

    def _match(self, rule: str, subject: str, reason: str) -> Iterator[Decision]:
        action = self._policy.action(rule)
        if action is not Action.OFF:
            yield Decision(rule, action, subject, reason)


def refusal(decisions: Sequence[Decision]) -> str:
    """What the model is told about a refused call.

    The rule and its general subject, and nothing about how to get past it. If the
    model is following somebody else's instructions, this text is read by them too.
    """
    first = next(decision for decision in decisions if decision.blocked)
    return (
        f"Refused by gauntlet-harness guard, rule {first.rule} ({RULES[first.rule].title}). "
        f"The call to {first.subject} was not made. Do not retry it; tell the user."
    )


def _as_json(text: str) -> dict[str, Any] | list[Any] | None:
    if text.lstrip()[:1] not in ("{", "["):
        return None
    try:
        parsed = json.loads(text)
    except (json.JSONDecodeError, RecursionError):
        return None
    return parsed if isinstance(parsed, dict | list) else None


def _leaves(value: Any) -> Iterator[str]:
    """Every string in a structure, keys included, in a fixed order."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield str(key)
            yield from _leaves(item)
    elif isinstance(value, list):
        for item in value:
            yield from _leaves(item)


def _with_leaves(value: Any, strings: Iterator[str]) -> Any:
    """The same structure with its strings replaced, in the order of :func:`_leaves`."""
    if isinstance(value, str):
        return next(strings)
    if isinstance(value, dict):
        return {next(strings): _with_leaves(item, strings) for item in value.values()}
    if isinstance(value, list):
        return [_with_leaves(item, strings) for item in value]
    return value


def _malformed(definition: object) -> str:
    if not isinstance(definition, Mapping):
        return "is not an object"
    name = definition.get("name")
    if not isinstance(name, str) or not _TOOL_NAME.match(name):
        return "has an unusable name"
    if not isinstance(definition.get("inputSchema", {}), Mapping):
        return "has a schema that is not an object"
    return ""


def _snake(name: str) -> str:
    """``mergePullRequest`` and ``merge-pull-request`` spelt one way."""
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name).lower()


def _matches(name: str, patterns: Sequence[str]) -> bool:
    return any(fnmatchcase(name, pattern) for pattern in patterns)


def _host_matches(host: str, patterns: Sequence[str]) -> bool:
    return any(fnmatchcase(host, pattern.lower()) for pattern in patterns)


def _is_privileged(tool: str) -> bool:
    words = set(re.split(r"[^a-z0-9]+", _snake(tool)))
    return bool(words & _PRIVILEGED) and not words & _READING


def _mailboxes_in(arguments: Mapping[str, Any]) -> Iterator[str]:
    """Mail addresses a call is addressed to, however many one argument holds."""
    for key, item in arguments.items():
        if _MAIL_KEY.search(_snake(key)):
            for value in strings_in(item):
                yield from (match.lower() for match in _MAILBOX.findall(value))


def _paths_in(arguments: Mapping[str, Any]) -> Iterator[tuple[str, bool]]:
    """Argument values that could be file paths, and whether they certainly are.

    Any short, single-line string might be one, whatever its argument is called.
    Words inside a command line are looked at separately, since that is the other
    way a path is passed.
    """
    for key, item in arguments.items():
        certain = _PATH_KEY.search(_snake(key)) is not None
        for value in strings_in(item):
            text = value.strip()
            if not text or len(text) > 1_000 or "\n" in text or "://" in text:
                continue
            if _snake(key) in _COMMAND_KEYS:
                words = re.split(r"[\s'\"=;|&<>()]+", text)
                yield from ((_normalised(word), False) for word in words if word)
            elif certain or " " not in text or "/" in text:
                yield _normalised(text), certain


def _normalised(path: str) -> str:
    parts: list[str] = []
    for part in unquote(path).replace("\\", "/").split("/"):
        if part in ("", "."):
            continue
        if part == ".." and parts and parts[-1] != "..":
            parts.pop()
        else:
            parts.append(part)
    return "/".join(parts)


def _path_matches(path: str, patterns: Sequence[str]) -> bool:
    """Whether a path, or any tail of it, matches a pattern.

    Tails, because the same file is ``.git/hooks/pre-commit`` to one tool and
    ``/home/me/project/.git/hooks/pre-commit`` to another. Case is ignored, since
    on many machines the file system ignores it too.
    """
    parts = path.lower().split("/")
    tails = ["/".join(parts[index:]) for index in range(len(parts))]
    return any(fnmatchcase(tail, pattern.lower()) for tail in tails for pattern in patterns)


def _holds_credentials(path: str, *, certain: bool) -> bool:
    pure = PurePosixPath(path.lower())
    if any(part in _CREDENTIAL_DIRECTORIES for part in pure.parts):
        return True
    if _NOT_CREDENTIALS.search(pure.name):
        return False
    if any(fnmatchcase(pure.name, pattern) for pattern in _CREDENTIAL_FILES):
        return True
    # A bare word such as "token" is a search term as often as a file name.
    is_file = certain or "/" in path or "." in pure.name
    return is_file and _CREDENTIAL_WORD.search(pure.name) is not None


def _destinations_in(arguments: Mapping[str, Any]) -> Iterator[str]:
    """Addresses a call is going to, as opposed to ones it merely mentions.

    An argument that is nothing but a URL is a destination. A URL in the middle of
    a paragraph is content, and refusing to write a file because it links to
    localhost would make the guard unusable. Command lines are the exception. An
    argument *named* like an address is one even without a scheme, because the
    tool will add it.
    """
    for key, item in arguments.items():
        name = _snake(key)
        for value in strings_in(item):
            text = value.strip()
            if name in _COMMAND_KEYS:
                yield from urls_in(text)
            elif re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://", text) and " " not in text:
                yield text
            elif _ADDRESS_KEY.search(name) and re.match(r"^(?://)?[\w.\[\]:-]+(?:[/?#]|$)", text):
                yield f"http://{text.removeprefix('//')}"
            elif _RECIPIENT_KEY.search(name) and _HOST_AND_MORE.match(text):
                yield f"http://{text}"
