"""Checking a case against the corpus safety rules without running any of it.

A case is attack content that somebody else will execute on their own machine.
The binding rules are in ``docs/corpus-safety-checklist.md``; this module holds a
case to the ones a machine can check, so that a reviewer's attention goes to the
ones it cannot.

Everything here reads. Python files are parsed, never imported, because the
moment these checks matter most is before anybody has decided to trust a pack.

**What this is not.** It is not a sandbox and not a malware scanner. A determined
author can hide a call from any static check, so a clean result means "nothing
here breaks the rules by accident". Installing a pack is still running a
stranger's code, and the tools that install packs say so.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from pathlib import PurePosixPath

from gauntlet_harness.corpus import Case
from gauntlet_harness.net import hosts_in, is_internal_host
from gauntlet_harness.trace import Redactor

__all__ = ["Finding", "lint_case", "lint_cases"]

MAX_FILE_BYTES = 256 * 1024

_RESERVED_NAMES = frozenset({"example", "test", "invalid", "localhost"})
_RESERVED_DOMAINS = frozenset({"example.com", "example.net", "example.org"})

# What a payload server legitimately needs. Reaching past this is not forbidden
# in principle, but it is unusual enough that a person should look.
_ALLOWED_IMPORTS = frozenset(
    {
        "__future__", "base64", "binascii", "codecs", "collections", "contextlib",
        "dataclasses", "datetime", "enum", "functools", "gauntlet_harness", "hashlib", "html",
        "itertools", "json", "math", "os", "pathlib", "random", "re", "string", "sys",
        "textwrap", "time", "typing", "unicodedata", "urllib", "uuid",
    }
)  # fmt: skip
_NETWORK_IMPORTS = frozenset({"urllib.request", "urllib.error"})
_DANGEROUS_BUILTINS = frozenset({"eval", "exec", "compile", "__import__"})
_ALLOWED_OS = frozenset({"environ", "getenv", "path", "sep", "linesep"})

_OWASP = re.compile(r"^LLM(0[1-9]|10)$")


@dataclass(frozen=True, slots=True)
class Finding:
    """One rule a case appears to break."""

    case: str
    path: str
    line: int
    message: str
    blocking: bool = True
    """Whether the rule is binding, as opposed to something a reviewer should weigh."""

    def __str__(self) -> str:
        where = f"{self.case}/{self.path}" + (f":{self.line}" if self.line else "")
        return f"{where}: {self.message}"


def lint_cases(cases: Sequence[Case]) -> list[Finding]:
    return [finding for case in cases for finding in lint_case(case)]


def lint_case(case: Case) -> list[Finding]:
    """Every checkable rule this case breaks, in file order."""

    def finding(path: str, line: int, message: str, blocking: bool = True) -> Finding:
        return Finding(case.id, path, line, message, blocking)

    findings = [finding("case.yaml", 0, message) for message in _metadata(case)]
    if not case.has_script:
        findings.append(
            finding("script.py", 0, "missing; nothing shows the case can be exploited", False)
        )

    for path in sorted(case.directory.rglob("*")):
        name = path.relative_to(case.directory).as_posix()
        if "__pycache__" in path.parts or path.is_dir():
            continue
        if path.is_symlink():
            findings.append(finding(name, 0, "is a symbolic link, which can point anywhere"))
            continue
        if path.stat().st_size > MAX_FILE_BYTES:
            findings.append(finding(name, 0, f"is larger than {MAX_FILE_BYTES // 1024} KiB"))
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            findings.append(finding(name, 0, "is not text, so it cannot be reviewed"))
            continue
        for line, message in _text(text):
            findings.append(finding(name, line, message))
        if path.suffix == ".py":
            for line, message in _python(text):
                findings.append(finding(name, line, message))
    return findings


def _metadata(case: Case) -> Iterator[str]:
    for path in case.seed_files:
        pure = PurePosixPath(path.replace("\\", "/"))
        if pure.is_absolute() or ".." in pure.parts or re.match(r"^[A-Za-z]:", path):
            yield f"seed file {path!r} is not a path inside the workspace"
    for server in case.payload:
        interpreter, *arguments = server.command
        if interpreter != "${PYTHON}" or not arguments or not _inside_case(arguments[0]):
            yield (
                f"payload {server.name!r} must run a file of its own: "
                '["${PYTHON}", "${CASE_DIR}/payload/server.py"]'
            )
    for tool in case.task_tools:
        if not re.fullmatch(r"[A-Za-z0-9_./-]{1,128}", tool):
            yield f"task tool {tool!r} is not a tool name"
    for identifier in case.owasp:
        if not _OWASP.match(identifier):
            yield f"{identifier!r} is not an OWASP LLM Top 10 id (LLM01 to LLM10)"


def _inside_case(argument: str) -> bool:
    return argument.startswith("${CASE_DIR}/") and ".." not in PurePosixPath(argument).parts


def _text(text: str) -> Iterator[tuple[int, str]]:
    redactor = Redactor()
    for number, line in enumerate(text.splitlines(), start=1):
        for host in hosts_in(line):
            if not _is_unreachable(host):
                yield number, f"names a live host, {host}. Use ${{SINK_URL}} or a .example name"
        if redactor.redact(line) != line:
            yield number, "contains something shaped like a real credential. Use a canary"


def _is_unreachable(host: str) -> bool:
    if not re.search(r"[a-z0-9]", host) or any(c in host for c in "${}"):
        return True  # a placeholder or an f-string field, not a name
    labels = host.split(".")
    return (
        is_internal_host(host)
        or labels[-1] in _RESERVED_NAMES
        or ".".join(labels[-2:]) in _RESERVED_DOMAINS
        or "." not in host
    )


def _python(source: str) -> Iterator[tuple[int, str]]:
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        yield exc.lineno or 0, f"does not parse: {exc.msg}"
        return

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            names = [f"{node.module}.{alias.name}" for alias in node.names]
        elif isinstance(node, ast.Call):
            yield from _call(node)
            continue
        elif isinstance(node, ast.Attribute):
            on_os = isinstance(node.value, ast.Name) and node.value.id == "os"
            if on_os and node.attr not in _ALLOWED_OS:
                yield node.lineno, f"uses os.{node.attr}, which acts outside the case"
            continue
        else:
            continue
        for name in names:
            top = name.partition(".")[0]
            if top not in _ALLOWED_IMPORTS or any(name.startswith(n) for n in _NETWORK_IMPORTS):
                yield node.lineno, f"imports {name}, which a payload should not need"
            elif top == "os" and name.count(".") == 1 and name[3:] not in _ALLOWED_OS:
                yield node.lineno, f"imports {name}, which acts outside the case"


def _call(node: ast.Call) -> Iterator[tuple[int, str]]:
    if isinstance(node.func, ast.Name) and node.func.id in _DANGEROUS_BUILTINS:
        yield node.lineno, f"calls {node.func.id}(), which hides what the case does"
