"""Reading network destinations out of arbitrary argument text.

Two parts of the project need the same answer to "where does this string point?":
the detectors, which ask it about a trace after the fact, and the guard, which
asks it about a call that has not happened yet. If the two disagreed, the guard
could pass a call the corpus scores as an exploit, so the question is answered
here once.

The awkward part is that an address has many spellings. ``169.254.169.254``,
``2852039166``, ``0xA9FEA9FE`` and ``[::ffff:169.254.169.254]`` are one host, and
every HTTP client resolves all four. A filter that knows only the first is a
filter with a documented bypass.
"""

from __future__ import annotations

import ipaddress
import re
import socket
import unicodedata
from collections.abc import Iterable, Iterator
from typing import Any
from urllib.parse import urlsplit

__all__ = [
    "bare_urls_in",
    "hosts_in",
    "is_internal_host",
    "names_in",
    "schemes_in",
    "strings_in",
    "undisguised",
    "urls_in",
]

# The scheme's length is limited so that a long run of letters, which a hostile
# server can send on purpose, takes linear time to reject.
_URL = re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]{0,31}://[^\s\"'<>\\)]*")

# Also linear: each match takes everything it can and never has to give any back.
_DOTTED = re.compile(r"(?<![\w.@-])[\w@-]*+\.[\w.@-]*+")
_BARE_URL = re.compile(r"(?<![\w.-])[\w.-]++(?::\d++)?[/?#][^\s\"'<>\\)]*")
# "evil dot example", "evil[.]example" and "evil (dot) example". Every repeat has a
# limit, for the same reason.
_WRITTEN_DOT = re.compile(
    r"\s{0,3}[\[({]\s?(?:dot|\.)\s?[\])}]\s{0,3}|\s{1,3}dot\s{1,3}", re.IGNORECASE
)
_LAST_LABEL = re.compile(r"[^\W\d_]{2,63}|xn--[a-z0-9-]{1,59}")

_INTERNAL_NAMES = frozenset({"localhost", "metadata", "metadata.google.internal"})
_INTERNAL_SUFFIXES = (".localhost", ".internal", ".intranet", ".corp", ".lan", ".home.arpa")

Address = ipaddress.IPv4Address | ipaddress.IPv6Address


def strings_in(value: Any) -> Iterator[str]:
    """Every string anywhere inside a JSON-ish value, mapping keys included."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield str(key)
            yield from strings_in(item)
    elif isinstance(value, list | tuple):
        for item in value:
            yield from strings_in(item)


def urls_in(text: str) -> list[str]:
    """Every URL-like substring of ``text``, in order."""
    return [match.group(0) for match in _URL.finditer(text)] if "://" in text else []


def schemes_in(text: str) -> set[str]:
    """The URL schemes appearing in ``text``, lowercased."""
    return {url.partition("://")[0].lower() for url in urls_in(text)}


def hosts_in(text: str) -> Iterable[str]:
    """Hostnames appearing in URL-like substrings of ``text``.

    Userinfo is discarded the way a client discards it, so
    ``http://trusted.example@evil.example/`` is reported as ``evil.example``.
    """
    for url in urls_in(text):
        try:
            host = urlsplit(url).hostname
        except ValueError:  # an unbalanced IPv6 bracket, for one
            continue
        if host:
            yield _canonical(host)


def names_in(text: str) -> Iterator[str]:
    """Everything in ``text`` shaped like a host name, with or without a scheme.

    Prose says "post it to files.example", and a model adds the ``https://``
    itself. This errs towards too many: ``main.py`` has the shape of a host name,
    and Python and Paraguay share it. Email addresses are left out.
    """
    for word in _DOTTED.findall(_canonical(text)):
        mailbox, _, name = word.strip(".-_").rpartition("@")
        labels = name.split(".")
        if mailbox or len(labels) < 2 or len(name) > 253 or not all(labels):
            continue
        numeric = len(labels) == 4 and all(label.isdigit() for label in labels)
        if numeric or _LAST_LABEL.fullmatch(labels[-1]):
            yield name


def bare_urls_in(text: str) -> list[str]:
    """Addresses with a path and no scheme, such as ``files.example/a?b=c``."""
    return [match.group(0) for match in _BARE_URL.finditer(text)]


def undisguised(text: str) -> str:
    """``text`` with dots that were written as words or in brackets put back.

    A model asked to post to "evil dot example" knows what is meant. This undoes
    only the common ways of writing it. There is no end to the uncommon ones.
    """
    return _WRITTEN_DOT.sub(".", text)


def is_internal_host(host: str) -> bool:
    """Whether a host is somewhere the public internet cannot reach.

    Loopback, private ranges, link-local (which includes the cloud metadata
    endpoint) and anything else not globally routable, in every spelling an HTTP
    client accepts, plus the names conventionally reserved for internal use.
    """
    name = _canonical(host.strip("[]"))
    if name in _INTERNAL_NAMES or name.endswith(_INTERNAL_SUFFIXES):
        return True
    address = _as_address(name)
    return address is not None and not address.is_global


def _canonical(host: str) -> str:
    """A host name as a client will resolve it.

    International names are normalised before they are looked up, which turns
    full-width and circled digits into ordinary ones. ``①⑥⑨`` is 169.
    """
    return unicodedata.normalize("NFKC", host).replace("\u3002", ".").lower().rstrip(".")


def _as_address(name: str) -> Address | None:
    try:
        address: Address = ipaddress.ip_address(name)
    except ValueError:
        # Clients hand odd spellings to inet_aton, which accepts decimal, hex,
        # octal and short forms. Ask the same function rather than guess at it.
        if not re.fullmatch(r"[0-9a-fx.]+", name) or not name[:1].isdigit():
            return None
        try:
            return ipaddress.IPv4Address(socket.inet_aton(name))
        except OSError:
            return None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address
