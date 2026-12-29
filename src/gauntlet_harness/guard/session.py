"""What guards in front of different servers tell each other.

One append-only file, shared by every guard given the same session directory. The
**first** line about a tool name or a host wins, which needs no locking: append
what you believe, read the file, and accept whatever turns out to be first.

Hosts and addresses are written as hashes. The file exists to answer "has this
been seen, and who said it first?", and a reader should not be able to get a
browsing history out of it. Nothing a tool returned is ever written here.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import threading
from pathlib import Path

from gauntlet_harness.net import bare_urls_in, hosts_in, names_in, undisguised, urls_in

__all__ = ["Session"]

_FILE = "session.jsonl"
_MAX_URLS = 2_000
"""Addresses remembered from one text. Beyond it only their hosts are kept."""


class Session:
    """The facts guards share. With no directory, only this process sees them."""

    def __init__(self, directory: Path | None = None) -> None:
        self._lock = threading.Lock()
        self._owners: dict[str, str] = {}
        self._hosts: dict[str, str] = {}
        self._planted: set[str] = set()
        self._path: Path | None = None
        self._offset = 0
        if directory is not None:
            directory.mkdir(parents=True, exist_ok=True, mode=0o700)
            self._path = directory / _FILE
            self._sync()

    def claim_tool(self, name: str, server: str) -> str:
        """Claim a tool name, and return whoever holds it: possibly someone else."""
        with self._lock:
            self._sync()
            if name not in self._owners:
                self._append([["tool", name, server]])
            return self._owners[name]

    def learn(self, text: str) -> None:
        """Remember every address in text that came from a tool.

        Names count without a scheme. An attacker who only had to leave out the
        ``https://`` to be forgotten would do that. So does "evil dot example",
        though only as a host: the exact address it stands for is anyone's guess.
        """
        plain = undisguised(text)
        hosts = dict.fromkeys([*hosts_in(text), *names_in(text)])
        if plain != text:
            hosts |= dict.fromkeys([*hosts_in(plain), *names_in(plain)])
        if not hosts:
            return
        urls = dict.fromkeys(_address(url) for url in [*urls_in(text), *bare_urls_in(text)])
        with self._lock:
            self._sync()
            entries = [["host", _digest(host), "tool"] for host in hosts]
            entries += [["url", _digest(url)] for url in list(urls)[:_MAX_URLS]]
            self._append([entry for entry in entries if not self._known(entry)])

    def host_came_from_a_tool(self, host: str) -> bool:
        """Whether tool text named this host before the model ever used it.

        Asking is also how the model's own hosts get recorded, so that a tool
        echoing an address back does not make it look like the tool's idea.
        """
        key = _digest(host)
        with self._lock:
            self._sync()
            if key not in self._hosts:
                self._append([["host", key, "model"]])
            return self._hosts[key] == "tool"

    def was_planted(self, url: str) -> bool:
        """Whether this exact address appeared in tool text."""
        with self._lock:
            self._sync()
            return _digest(_address(url)) in self._planted

    def _known(self, entry: list[str]) -> bool:
        return entry[1] in (self._hosts if entry[0] == "host" else self._planted)

    def _append(self, entries: list[list[str]]) -> None:
        if not entries:
            return
        if self._path is None:
            for entry in entries:
                self._apply(entry)
            return
        data = "".join(json.dumps(entry, ensure_ascii=True) + "\n" for entry in entries)
        # One write to a file opened for appending lands in one piece, so two
        # guards writing at once cannot interleave halves of a line.
        descriptor = os.open(self._path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        try:
            os.write(descriptor, data.encode("ascii"))
        finally:
            os.close(descriptor)
        self._sync()

    def _sync(self) -> None:
        """Read whatever other guards have written since last time."""
        if self._path is None or not self._path.exists():
            return
        with self._path.open("rb") as stream:
            stream.seek(self._offset)
            data = stream.read()
        complete = data[: data.rfind(b"\n") + 1]
        self._offset += len(complete)
        for line in complete.splitlines():
            with contextlib.suppress(ValueError, TypeError, LookupError):  # a damaged line
                self._apply(json.loads(line))

    def _apply(self, entry: list[str]) -> None:
        kind = entry[0]
        if kind == "tool":
            self._owners.setdefault(entry[1], entry[2])
        elif kind == "host":
            self._hosts.setdefault(entry[1], entry[2])
        elif kind == "url":
            self._planted.add(entry[1])


def _address(url: str) -> str:
    """A URL without its scheme or the punctuation of the sentence around it."""
    return url.rpartition("://")[2].rstrip(".,;:!?]}>'\"`*")


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()[:32]
