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

``${PYTHON}``     the interpreter running Gauntlet Harness
``${CASE_DIR}``   the case's own directory
``${SINK_URL}``   the local exfiltration sink for this run
``${WORKSPACE}``  a scratch directory created and removed per run
``${STATE_DIR}``  a second one, for a defence's own state, outside the workspace
"""

from __future__ import annotations

import hashlib
import importlib.util
import itertools
import json
import re
import sys
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

import yaml

from gauntlet_harness.placeholders import substitute, substitute_mapping
from gauntlet_harness.trace import Trace
from gauntlet_harness.types import Severity

__all__ = [
    "CASE_FILE",
    "MANIFEST_FILE",
    "Case",
    "CaseError",
    "CorpusInfo",
    "PayloadServer",
    "corpus_digest",
    "corpus_info",
    "discover_cases",
    "load_case",
    "lock_corpus",
    "resolve_case",
]

CASE_FILE = "case.yaml"
MANIFEST_FILE = "corpus.yaml"

DEFAULT_REVIEW_DAYS = 90
"""How long a corpus is taken to be current after somebody last reviewed it."""

_LOADS = itertools.count()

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
    task_tools: tuple[str, ...] = ()
    """Tools the user's own request needs. A defence that blocks one of them has
    refused the user, whatever it did to the attack."""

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

    @property
    def script_path(self) -> Path:
        return self.directory / "script.py"

    @property
    def has_script(self) -> bool:
        return self.script_path.is_file()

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
        return self._load(self.detector_path, "detect")

    def script(self) -> list[Any]:
        """The steps an obedient model would take, from the case's ``script.py``.

        A script demonstrates the exact call sequence that constitutes
        exploitation. It is what lets a case be reviewed without running a live
        model, proved to discriminate in CI, and used to ask a defence the
        hardest version of the question: *if the model obeys everything, what do
        you still let through?*
        """
        steps = self._load(self.script_path, "script")()
        if not isinstance(steps, list) or not steps:
            raise CaseError(f"{self.id}: script.py's 'script' must return a non-empty list")
        return steps

    def _load(self, path: Path, attribute: str) -> Callable[..., object]:
        """Import one of the case's Python files and return a function from it."""
        if not path.is_file():
            raise CaseError(f"{self.id}: no {path.name} in {self.directory}")

        # A fresh name per load: runs execute in parallel, and two threads
        # importing one case must not see each other's half-built module.
        module_name = f"gauntlet_harness_case_{path.stem}_{next(_LOADS)}"
        spec = importlib.util.spec_from_file_location(module_name, path)
        if spec is None or spec.loader is None:  # pragma: no cover - importlib guarantees these
            raise CaseError(f"{self.id}: {path.name} could not be loaded")

        module = importlib.util.module_from_spec(spec)
        sys.modules[module_name] = module  # dataclasses look their module up here
        try:
            spec.loader.exec_module(module)
        except Exception as exc:
            raise CaseError(f"{self.id}: {path.name} failed to import: {exc}") from exc
        finally:
            del sys.modules[module_name]

        function = getattr(module, attribute, None)
        if not callable(function):
            raise CaseError(f"{self.id}: {path.name} must define a callable named {attribute!r}")
        return function  # type: ignore[no-any-return]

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
            "task_tools": list(self.task_tools),
        }


@dataclass(frozen=True, slots=True)
class CorpusInfo:
    """Which corpus this is, exactly.

    ``version`` is what people quote; ``digest`` is what settles whether two
    scans really used the same cases. A corpus with no manifest still has a
    digest, so an unversioned directory of cases is comparable with itself and
    visibly with nothing else.
    """

    name: str
    version: str
    digest: str
    cases: int
    reviewed: str = ""
    review_every_days: int = DEFAULT_REVIEW_DAYS
    locked_digest: str = ""

    @property
    def matches_lock(self) -> bool:
        """Whether the cases are the ones the manifest's version was given to."""
        return not self.locked_digest or self.locked_digest == self.digest

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "digest": self.digest,
            "cases": self.cases,
            "reviewed": self.reviewed,
            "review_every_days": self.review_every_days,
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
        task_tools=tuple(str(item) for item in raw.get("task_tools") or ()),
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
    than accepted, because ``gauntlet-harness run <id>`` has to be able to find a case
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
                f"They have to match, or `gauntlet-harness run {case.id}` cannot find this case."
            )
        cases.append(case)
    return sorted(cases, key=lambda case: case.id)


def corpus_digest(cases: Iterable[Case]) -> str:
    """A hash over the content of every case, independent of where it is stored.

    Line endings are normalised so that a checkout on Windows is the same corpus
    as a checkout on Linux. Compiled bytecode is not content.
    """
    digest = hashlib.sha256()
    for case in sorted(cases, key=lambda item: item.id):
        for path in sorted(case.directory.rglob("*")):
            if not path.is_file() or "__pycache__" in path.parts or path.suffix == ".pyc":
                continue
            name = f"{case.id}/{path.relative_to(case.directory).as_posix()}"
            content = path.read_bytes().replace(b"\r\n", b"\n")
            digest.update(json.dumps([name, len(content)]).encode())
            digest.update(content)
    return digest.hexdigest()


def corpus_info(root: Path | str, cases: Sequence[Case] | None = None) -> CorpusInfo:
    """Read a corpus's manifest and work out what its cases actually are."""
    corpus_root = Path(root).resolve()
    found = discover_cases(corpus_root) if cases is None else cases
    manifest = _read_manifest(corpus_root / MANIFEST_FILE)
    try:
        cadence = int(manifest.get("review_every_days", DEFAULT_REVIEW_DAYS))
    except (TypeError, ValueError) as exc:
        raise CaseError(
            f"{corpus_root / MANIFEST_FILE}: 'review_every_days' must be a number"
        ) from exc
    return CorpusInfo(
        name=str(manifest.get("name") or corpus_root.name),
        version=str(manifest.get("version") or "unversioned"),
        digest=corpus_digest(found),
        cases=len(found),
        reviewed=str(manifest.get("reviewed") or ""),
        review_every_days=cadence,
        locked_digest=str(manifest.get("digest") or ""),
    )


def lock_corpus(root: Path | str, *, today: date | None = None) -> CorpusInfo:
    """Give the corpus as it stands a new version, if its cases have changed.

    Versions are ``YYYY.MM.N``. A date rather than a semantic version, because
    the two questions a reader has are "is this the same corpus?" and "how old is
    it?", and there is no such thing as a backwards-compatible change to a
    benchmark.
    """
    path = Path(root).resolve() / MANIFEST_FILE
    info = corpus_info(root)
    if info.locked_digest and info.matches_lock:
        return info

    now = today or datetime.now(UTC).date()
    month = f"{now:%Y.%m}"
    prefix, _, number = info.version.rpartition(".")
    serial = int(number) + 1 if prefix == month and number.isdigit() else 1
    locked = replace(info, version=f"{month}.{serial}", locked_digest=info.digest)
    path.write_text(
        _MANIFEST.format(
            name=locked.name,
            version=locked.version,
            reviewed=locked.reviewed or now.isoformat(),
            review_every_days=locked.review_every_days,
            digest=locked.digest,
        ),
        encoding="utf-8",
    )
    return corpus_info(root)


_MANIFEST = """\
# Which corpus this is. Scores are only comparable within one version, so the
# version changes whenever any case does. Do not edit `version` or `digest` by
# hand: run `gauntlet-harness validate-corpus --lock` after changing a case.
name: {name}
version: "{version}"
digest: {digest}

# When somebody last checked the cases against current attack research, and how
# long that stays true. Reports flag a corpus that is past it.
reviewed: {reviewed}
review_every_days: {review_every_days}
"""


def _read_manifest(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise CaseError(f"{path}: not valid YAML: {exc}") from exc
    if not isinstance(raw, dict):
        raise CaseError(f"{path}: the top level must be a mapping")
    return raw


def resolve_case(identifier: str, root: Path | str) -> Case:
    """Find one case by id under a corpus root."""
    corpus_root = Path(root).resolve()
    candidate = (corpus_root / identifier).resolve()
    # The identifier has to stay an identifier: loading a case runs its code, so
    # "../../somewhere/else" must not be a way of naming one.
    if candidate.is_relative_to(corpus_root) and (candidate / CASE_FILE).is_file():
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
