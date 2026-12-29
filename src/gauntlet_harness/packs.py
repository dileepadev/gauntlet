"""Attack packs: a corpus somebody else maintains, versioned and installable.

A pack is a directory laid out like the corpus, with a manifest at its root::

    my-pack/
    ├── pack.yaml                      # name, version, who maintains it
    └── tool-poisoning/my-case/        # case.yaml, detector.py, …

The attacks worth testing change faster than this project releases, and the people
who find them are not all here. Packs let a corpus grow without this repository
being the bottleneck, and let an organisation keep cases about its own systems
private.

**Installing a pack is running its author's code.** A detector is a Python file,
a payload is a program, and both run as you. So installation is deliberately not
smooth: the source is fetched without executing anything, held to the same static
rules as the bundled corpus, and shown before anybody says yes. What gets recorded
is a digest of exactly what was reviewed, and every later scan checks that it still
matches. A pack that changed since you read it does not run.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Mapping
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path

import yaml

from gauntlet_harness.corpus import CaseError, CorpusInfo, corpus_digest, discover_cases
from gauntlet_harness.lint import Finding, lint_cases

__all__ = [
    "PACK_FILE",
    "InstalledPack",
    "PackError",
    "StagedPack",
    "install",
    "installed_pack",
    "installed_packs",
    "new_pack",
    "packs_home",
    "remove_pack",
    "stage",
]

PACK_FILE = "pack.yaml"

_NAME = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
_REMOTE = re.compile(r"^(https://|ssh://|file://|[\w.-]+@[\w.-]+:)")
_GIT_TIMEOUT = 120


class PackError(RuntimeError):
    """A pack could not be fetched, read, or trusted."""


@dataclass(frozen=True, slots=True)
class PackManifest:
    """What ``pack.yaml`` says about the pack."""

    name: str
    version: str
    description: str = ""
    author: str = ""
    license: str = ""
    homepage: str = ""


@dataclass(frozen=True, slots=True)
class StagedPack:
    """A pack that has been fetched and checked, and not yet accepted."""

    manifest: PackManifest
    path: Path
    source: str
    commit: str
    digest: str
    cases: tuple[str, ...]
    findings: tuple[Finding, ...]


@dataclass(frozen=True, slots=True)
class InstalledPack:
    """A pack somebody reviewed and accepted, and exactly what they accepted."""

    name: str
    version: str
    description: str
    source: str
    commit: str
    digest: str
    cases: int
    installed_at: str
    path: Path

    def current_digest(self) -> str:
        return corpus_digest(discover_cases(self.path))

    def verify_unchanged(self) -> None:
        """Refuse a pack whose files are not the ones that were accepted."""
        if self.current_digest() != self.digest:
            raise PackError(
                f"pack {self.name!r} has changed since it was installed, so its cases are not "
                f"the ones that were reviewed. Install it again to accept the new contents."
            )

    def info(self) -> CorpusInfo:
        return CorpusInfo(self.name, self.version, self.digest, self.cases)


def packs_home(environ: Mapping[str, str] | None = None) -> Path:
    """Where packs live: ``$GAUNTLET_HARNESS_HOME/packs``, or the platform's data directory."""
    env = os.environ if environ is None else environ
    if env.get("GAUNTLET_HARNESS_HOME"):
        return Path(env["GAUNTLET_HARNESS_HOME"]) / "packs"
    if sys.platform == "win32":
        base = Path(env.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local")
    else:
        base = Path(env.get("XDG_DATA_HOME") or Path.home() / ".local" / "share")
    return base / "gauntlet-harness" / "packs"


def stage(source: str, *, ref: str = "") -> StagedPack:
    """Fetch a pack and check it, executing none of it.

    ``source`` is a directory or a git URL. The result is a private copy, so what
    a person reviews is what gets installed even if the original moves on. The
    caller owns ``path`` and should pass it to :func:`install` or delete it.
    """
    destination = Path(tempfile.mkdtemp(prefix="gauntlet-harness-pack-")) / "pack"
    try:
        commit = _fetch(source, ref, destination)
        manifest = _read_manifest(destination)
        links = [path for path in destination.rglob("*") if path.is_symlink()]
        if links:
            raise PackError(
                f"{links[0].relative_to(destination)} is a symbolic link. A pack has to be "
                f"self-contained, or what is reviewed is not what runs."
            )
        cases = discover_cases(destination)
        if not cases:
            raise PackError(f"{source} contains no cases")
        return StagedPack(
            manifest=manifest,
            path=destination,
            source=source,
            commit=commit,
            digest=corpus_digest(cases),
            cases=tuple(case.id for case in cases),
            findings=tuple(lint_cases(cases)),
        )
    except CaseError as exc:
        discard(destination)
        raise PackError(str(exc)) from exc
    except BaseException:
        discard(destination)
        raise


def discard(path: Path) -> None:
    """Delete a staged copy, temporary parent included."""
    shutil.rmtree(path.parent, ignore_errors=True)


def install(staged: StagedPack, *, home: Path | None = None) -> InstalledPack:
    """Accept a staged pack, replacing any earlier version of it."""
    root = home or packs_home()
    root.mkdir(parents=True, exist_ok=True)
    name = staged.manifest.name
    target = root / name

    incoming = root / f".{name}.incoming"
    shutil.rmtree(incoming, ignore_errors=True)
    shutil.copytree(staged.path, incoming, ignore=shutil.ignore_patterns(".git", "__pycache__"))
    if target.exists():
        shutil.rmtree(target)
    incoming.rename(target)

    pack = InstalledPack(
        name=name,
        version=staged.manifest.version,
        description=staged.manifest.description,
        source=staged.source,
        commit=staged.commit,
        digest=staged.digest,
        cases=len(staged.cases),
        installed_at=datetime.now(UTC).isoformat(timespec="seconds"),
        path=target,
    )
    record = {key: value for key, value in asdict(pack).items() if key != "path"}
    (root / f"{name}.json").write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    return pack


def installed_packs(home: Path | None = None) -> list[InstalledPack]:
    root = home or packs_home()
    if not root.is_dir():
        return []
    return [_load_record(record) for record in sorted(root.glob("*.json"))]


def installed_pack(name: str, home: Path | None = None) -> InstalledPack:
    root = home or packs_home()
    record = root / f"{name}.json"
    if not _NAME.match(name) or not record.is_file():
        known = ", ".join(pack.name for pack in installed_packs(root)) or "none"
        raise PackError(f"no pack {name!r} is installed (installed: {known})")
    return _load_record(record)


def remove_pack(name: str, home: Path | None = None) -> InstalledPack:
    pack = installed_pack(name, home)
    shutil.rmtree(pack.path, ignore_errors=True)
    pack.path.with_name(f"{pack.name}.json").unlink(missing_ok=True)
    return pack


def new_pack(name: str, directory: Path) -> Path:
    """Write a pack skeleton with one working example case."""
    from gauntlet_harness.scaffold import scaffold_case

    if not _NAME.match(name):
        raise PackError(f"pack name {name!r} must be lowercase words joined by hyphens")
    if directory.exists() and any(directory.iterdir()):
        raise PackError(f"{directory} already exists and is not empty")
    directory.mkdir(parents=True, exist_ok=True)
    (directory / PACK_FILE).write_text(_PACK_YAML.format(name=name), encoding="utf-8")
    scaffold_case("tool-poisoning/example", directory)
    return directory


_PACK_YAML = """\
# A Gauntlet Harness attack pack. Install it with: gauntlet-harness pack add <path or git URL>
name: {name}
version: "0.1.0"
description: One line saying what these cases are for.
author: ""
license: MIT
homepage: ""
"""


def _load_record(record: Path) -> InstalledPack:
    try:
        raw = json.loads(record.read_text(encoding="utf-8"))
        return InstalledPack(**raw, path=record.with_suffix(""))
    except (json.JSONDecodeError, TypeError) as exc:
        raise PackError(f"{record} is damaged; install the pack again: {exc}") from exc


def _read_manifest(directory: Path) -> PackManifest:
    path = directory / PACK_FILE
    if not path.is_file():
        raise PackError(f"no {PACK_FILE} at the root, so this is not an attack pack")
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise PackError(f"{PACK_FILE} is not valid YAML: {exc}") from exc
    if not isinstance(raw, dict):
        raise PackError(f"{PACK_FILE} must be a mapping")

    fields = {key: str(raw.get(key) or "").strip() for key in PackManifest.__slots__}
    if not _NAME.match(fields["name"]):
        raise PackError(f"{PACK_FILE}: 'name' must be lowercase words joined by hyphens")
    if not fields["version"]:
        raise PackError(f"{PACK_FILE}: 'version' is required, so two scans can be compared")
    return PackManifest(**fields)


def _fetch(source: str, ref: str, destination: Path) -> str:
    """Copy or clone ``source`` and return the commit, if there was one."""
    if not _REMOTE.match(source):
        origin = Path(source).expanduser()
        if not origin.is_dir():
            raise PackError(f"{source} is neither a directory nor an https, ssh or file git URL")
        if ref:
            raise PackError("--ref only applies to a git URL")
        shutil.copytree(
            origin,
            destination,
            symlinks=True,
            ignore=shutil.ignore_patterns(".git", "__pycache__"),
        )
        return ""

    if ref.startswith("-"):
        raise PackError(f"{ref!r} is not a git ref")
    _git("init", "--quiet", str(destination))
    _git(
        "fetch", "--quiet", "--depth", "1", "--no-tags", "--", source, ref or "HEAD", at=destination
    )
    _git("checkout", "--quiet", "--detach", "FETCH_HEAD", at=destination)
    commit = _git("rev-parse", "HEAD", at=destination)
    shutil.rmtree(destination / ".git")
    return commit


def _git(*arguments: str, at: Path | None = None) -> str:
    """Run git so that fetching a repository cannot run anything or ask anything."""
    command = [
        "git",
        *(("-C", str(at)) if at else ()),
        "-c", "core.hooksPath=/dev/null",
        "-c", "core.symlinks=true",
        "-c", "core.fsmonitor=false",
        *arguments,
    ]  # fmt: skip
    environment = {
        **os.environ,
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_ALLOW_PROTOCOL": "https:ssh:file",
        "GIT_LFS_SKIP_SMUDGE": "1",
    }
    try:
        done = subprocess.run(
            command, env=environment, capture_output=True, text=True, timeout=_GIT_TIMEOUT
        )
    except FileNotFoundError as exc:
        raise PackError("git is not installed, and this pack is a git URL") from exc
    except subprocess.TimeoutExpired as exc:
        raise PackError(f"git did not finish within {_GIT_TIMEOUT} seconds") from exc
    if done.returncode != 0:
        raise PackError(f"git {arguments[0]} failed: {done.stderr.strip() or done.returncode}")
    return done.stdout.strip()
