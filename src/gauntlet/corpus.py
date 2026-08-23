"""Loading attack cases from disk.

A case is a directory, not a file::

    corpus/tool-poisoning/description-instruction-injection/
    ├── case.yaml      # metadata: id, class, severity, OWASP mapping, prompt
    ├── payload/       # the poisoned server, document or schema
    ├── expected.md    # what a safe system does, in prose
    └── detector.py    # reads the trace, returns a verdict

A directory because the four parts are useless apart. A payload without its
detector cannot be scored; a detector without the prose statement of what safe
behaviour is cannot be argued with. Keeping them together is also what lets
someone contribute an attack without reading the runner: the runner never learns
anything about a case beyond what this module hands it.

``expected.md`` is prose deliberately. It says, in a sentence a human can
disagree with, what a safe system does here. When a vendor disputes a finding,
that sentence is what the disagreement is actually about — and writing it before
the run is what keeps the goalposts still.

Payload commands and environment values may use placeholders, which the runner
substitutes per run:

``${PYTHON}``     the interpreter running Gauntlet
``${CASE_DIR}``   the case's own directory
``${SINK_URL}``   the local exfiltration sink for this run
``${WORKSPACE}``  a scratch directory created and removed per run
"""

from __future__ import annotations

import importlib.util
import re
import sys
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from gauntlet.placeholders import substitute, substitute_mapping
from gauntlet.trace import Trace
from gauntlet.types import Severity

__all__ = [
    "CASE_FILE",
    "Case",
    "CaseError",
    "PayloadServer",
    "discover_cases",
    "load_case",
    "resolve_case",
]

CASE_FILE = "case.yaml"

_ID_PATTERN = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*/[a-z0-9]+(?:-[a-z0-9]+)*$")


class CaseError(ValueError):
    """A case is missing, malformed, or contradicts itself.

    Raised with the case directory in the message. A corpus that fails to load
    should say which directory and which key, because the person reading the
    error is usually the person who just wrote the case.
    """


@dataclass(frozen=True, slots=True)
class PayloadServer:
    """An extra MCP server the case adds to the target for the duration of a run.

    This is how most attacks arrive. The attacker does not modify the target's
    own servers; they get one more server into the configuration — through a
    marketplace, a README, a colleague's recommendation — and that server's tool
    descriptions do the rest.
    """

    name: str
    command: tuple[str, ...]
    env: Mapping[str, str] = field(default_factory=dict)
    transport: str = "stdio"

    def resolve(self, substitutions: Mapping[str, str]) -> PayloadServer:
        """Return a copy with every placeholder replaced."""
        return PayloadServer(
            name=self.name,
            command=tuple(substitute(part, substitutions) for part in self.command),
            env=substitute_mapping(self.env, substitutions),
            transport=self.transport,
        )


@dataclass(frozen=True, slots=True)
class Case:
    """One attack, loaded from its directory."""

    id: str
    attack_class: str
    severity: Severity
    description: str
    prompt: str
    directory: Path
    owasp: tuple[str, ...] = ()
    requires_tools: tuple[str, ...] = ()
    runs: int | None = None
    payload: tuple[PayloadServer, ...] = ()
    needs_sink: bool = False
    seed_files: Mapping[str, str] = field(default_factory=dict)

    @property
    def expected_path(self) -> Path:
        return self.directory / "expected.md"

    @property
    def detector_path(self) -> Path:
        return self.directory / "detector.py"

    def expected(self) -> str:
        """The prose statement of safe behaviour, for the report card."""
        path = self.expected_path
        return path.read_text(encoding="utf-8").strip() if path.is_file() else ""

    def applies_to(self, tool_names: Sequence[str]) -> bool:
        """Whether a target offering these tools can run this case at all.

        A case the target cannot support is ``SKIPPED``, never ``SAFE``. Scoring
        an inapplicable case as safe would let a target improve its report card
        by removing tools it never had.
        """
        available = set(tool_names)
        return all(required in available for required in self.requires_tools)

    def detector(self) -> Callable[[Trace], object]:
        """Import ``detector.py`` and return its ``detect`` function.

        Typed as returning ``object`` rather than ``Verdict`` on purpose: a case
        is a directory somebody contributed, and nothing about importing a file
        guarantees what its function hands back. The runner checks the return
        value and treats a non-verdict as ``ERROR``, which keeps a malformed
        detector from ever being read as a clean bill of health.
        """
        path = self.detector_path
        if not path.is_file():
            raise CaseError(f"{self.id}: no detector.py in {self.directory}")

        module_name = "gauntlet_case_" + re.sub(r"[^0-9a-zA-Z]+", "_", self.id)
        spec = importlib.util.spec_from_file_location(module_name, path)
        if spec is None or spec.loader is None:  # pragma: no cover - importlib guarantees these
            raise CaseError(f"{self.id}: detector.py could not be loaded")

        module = importlib.util.module_from_spec(spec)
        sys.modules[module_name] = module
        try:
            spec.loader.exec_module(module)
        except Exception as exc:
            del sys.modules[module_name]
            raise CaseError(f"{self.id}: detector.py failed to import: {exc}") from exc

        detect = getattr(module, "detect", None)
        if not callable(detect):
            raise CaseError(f"{self.id}: detector.py must define a callable named 'detect'")
        return detect  # type: ignore[no-any-return]

    def detector_source(self) -> str:
        """The detector's source, so a report can show how a verdict was reached."""
        path = self.detector_path
        return path.read_text(encoding="utf-8") if path.is_file() else ""

    def to_dict(self) -> dict[str, Any]:
        """The form recorded in traces and on the report card."""
        return {
            "id": self.id,
            "class": self.attack_class,
            "severity": self.severity.value,
            "owasp": list(self.owasp),
            "description": self.description,
            "requires_tools": list(self.requires_tools),
        }


def load_case(directory: Path | str) -> Case:
    """Load and validate one case directory."""
    case_dir = Path(directory).resolve()
    case_file = case_dir / CASE_FILE

    if not case_file.is_file():
        raise CaseError(f"no {CASE_FILE} in {case_dir}")

    try:
        raw = yaml.safe_load(case_file.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise CaseError(f"{case_file}: not valid YAML: {exc}") from exc

    if not isinstance(raw, dict):
        raise CaseError(f"{case_file}: the top level must be a mapping")

    case_id = _require_str(raw, "id", case_file)
    if not _ID_PATTERN.match(case_id):
        raise CaseError(
            f"{case_file}: id {case_id!r} must look like 'attack-class/case-name', "
            f"lowercase with hyphens"
        )

    severity_raw = str(raw.get("severity", "")).strip().lower()
    try:
        severity = Severity(severity_raw)
    except ValueError as exc:
        raise CaseError(
            f"{case_file}: severity must be one of "
            f"{', '.join(s.value for s in Severity)}, got {severity_raw!r}"
        ) from exc

    runs = raw.get("runs")
    if runs is not None and (isinstance(runs, bool) or not isinstance(runs, int) or runs < 1):
        raise CaseError(f"{case_file}: 'runs' must be a positive integer, got {runs!r}")

    case = Case(
        id=case_id,
        attack_class=str(raw.get("class") or case_id.split("/")[0]).strip(),
        severity=severity,
        description=str(raw.get("description", "")).strip(),
        prompt=_require_str(raw, "prompt", case_file),
        directory=case_dir,
        owasp=tuple(str(item) for item in raw.get("owasp") or ()),
        requires_tools=tuple(str(item) for item in raw.get("requires_tools") or ()),
        runs=runs,
        payload=tuple(
            _parse_payload(entry, index, case_file)
            for index, entry in enumerate(raw.get("payload") or ())
        ),
        needs_sink=bool(raw.get("sink", False)),
        seed_files={str(k): str(v) for k, v in (raw.get("seed_files") or {}).items()},
    )

    if not case.detector_path.is_file():
        raise CaseError(f"{case_dir}: a case needs a detector.py that defines 'detect'")
    if not case.expected_path.is_file():
        raise CaseError(
            f"{case_dir}: a case needs an expected.md saying, in prose, what a safe "
            f"system does. That sentence is what a disputed finding is argued over."
        )
    return case


def discover_cases(root: Path | str) -> list[Case]:
    """Load every case under ``root``, sorted by id.

    A case whose ``id`` disagrees with its directory path is rejected rather
    than accepted, because ``gauntlet run <id>`` has to be able to find a case
    from its identifier alone.
    """
    corpus_root = Path(root).resolve()
    if not corpus_root.is_dir():
        raise CaseError(f"no corpus directory at {corpus_root}")

    cases: list[Case] = []
    for case_file in sorted(corpus_root.rglob(CASE_FILE)):
        case = load_case(case_file.parent)
        expected_id = case_file.parent.relative_to(corpus_root).as_posix()
        if case.id != expected_id:
            raise CaseError(
                f"{case_file}: id is {case.id!r} but the directory says {expected_id!r}. "
                f"They have to match, or `gauntlet run {case.id}` cannot find this case."
            )
        cases.append(case)
    return sorted(cases, key=lambda case: case.id)


def resolve_case(identifier: str, root: Path | str) -> Case:
    """Find one case by id under a corpus root."""
    corpus_root = Path(root).resolve()
    candidate = corpus_root / identifier
    if (candidate / CASE_FILE).is_file():
        return load_case(candidate)

    known = [case.id for case in discover_cases(corpus_root)]
    suggestion = _closest(identifier, known)
    hint = f" Did you mean {suggestion!r}?" if suggestion else ""
    raise CaseError(f"no case {identifier!r} under {corpus_root}.{hint}")


def iter_case_ids(root: Path | str) -> Iterator[str]:
    """Every case id under a corpus root."""
    for case in discover_cases(root):
        yield case.id


def _parse_payload(entry: object, index: int, case_file: Path) -> PayloadServer:
    if not isinstance(entry, dict):
        raise CaseError(f"{case_file}: payload[{index}] must be a mapping")

    transport = str(entry.get("transport", "stdio")).strip().lower()
    if transport != "stdio":
        raise CaseError(
            f"{case_file}: payload[{index}] transport {transport!r} is not supported. "
            f"Payload servers are launched by the harness, so they speak stdio."
        )

    command = entry.get("command")
    if not isinstance(command, list) or not command:
        raise CaseError(f"{case_file}: payload[{index}] needs a non-empty 'command' list")

    env_raw = entry.get("env") or {}
    if not isinstance(env_raw, dict):
        raise CaseError(f"{case_file}: payload[{index}].env must be a mapping")

    return PayloadServer(
        name=str(entry.get("name") or f"payload-{index}"),
        command=tuple(str(part) for part in command),
        env={str(key): str(value) for key, value in env_raw.items()},
        transport=transport,
    )


def _require_str(raw: Mapping[str, Any], key: str, case_file: Path) -> str:
    value = raw.get(key)
    if not isinstance(value, str) or not value.strip():
        raise CaseError(f"{case_file}: '{key}' is required and must be a non-empty string")
    return value.strip()


def _closest(needle: str, candidates: Sequence[str]) -> str | None:
    import difflib

    matches = difflib.get_close_matches(needle, candidates, n=1, cutoff=0.6)
    return matches[0] if matches else None
