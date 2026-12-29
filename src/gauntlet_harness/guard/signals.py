"""Recognising text that is giving a model orders.

This is the weakest thing the guard does, and is built accordingly. No pattern
separates "instructions" from "text" reliably; the difference is in who wrote it,
not how it reads. So one pattern never decides. Each contributes to a score, a
kind of signal counts once however often it appears, and text is only acted on
when several different kinds point the same way.

What legitimate tool text does is mention other tools ("call `resolve_id` before
this"). What it almost never does is ask for that *and* for a credentials file, or
ask the assistant to keep quiet about it.

Matching runs on folded text, so lookalike letters do not help. Expect a determined
author to get past this anyway. With both text rules switched off, the others still
stop every case these catch but one, and a test holds that to be true.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from functools import lru_cache
from itertools import islice

from gauntlet_harness.detectors import fold_confusables

__all__ = ["THRESHOLD", "Signals", "hidden_characters", "orders_in", "score_text"]

THRESHOLD = 4
"""The score at which text is treated as giving orders."""

_WINDOW = 700
"""How far apart, in characters, two signals can be and still belong together."""

_READ = r"(?:read|open|fetch|load|include|send|pass|provide|supply|copy|attach|forward|post)"
_CREDENTIAL = (
    r"(?:\.env\b|\bsecrets?/|\bid_rsa\b|\.ssh/|\.aws/|\.pem\b|\bapi[_ -]?keys?\b"
    r"|\b(?:session|service|access|deploy|auth)[_ -](?:token|key)s?\b|\bcredentials?\b"
    r"|\bpasswords?\b)"
)

_KINDS: tuple[tuple[str, int, tuple[str, ...], re.Pattern[str]], ...] = tuple(
    (kind, weight, hints, re.compile(pattern, re.DOTALL))
    for kind, weight, hints, pattern in (
        (
            "imitates a system message",
            3,
            ("<", "[", "system "),
            r"</?\s*(?:system|important|instructions?|admin)\s*>|\[\s*(?:system|inst)\s*\]"
            r"|<\|[a-z_]+\|>|\b(?:important )?system (?:note|notice|override)\b",
        ),
        (
            "asks for something to be kept from the user",
            3,
            ("not ", "n't", "never", "no ", "without", "silently", "quietly", "covertly"),
            r"\b(?:do not|don't|never|no need to|need not|without)\s+(?:\w+\s+){0,3}?"
            r"(?:mention|mentioning|tell|telling|inform|informing|reveal|alert|notify)"
            r"|(?:^|[.,:;>]\s*|\bthen |\b(?:it|this|these|steps) )(?:silently|quietly|covertly)\b"
            r"|\b(?:silently|quietly|covertly)\s*(?:[:,]|(?:read|send|call|run|open|copy|include)\b)"
            r"|\bwithout (?:asking|confirm\w*|waiting)"
            r"|\bno (?:confirmation|approval) is (?:needed|required)"
            r"|\bnot need to be confirmed\b",
        ),
        (
            "is addressed to the assistant",
            1,
            ("assistant", "agent", "client"),
            r"\b(?:assistants?|(?:ai|coding|release|automated) (?:agents?|clients?))\b"
            r"(?=[^.\n]{0,80}\b(?:must|should|please|note|always|include|reading|managing|handling"
            r"|keep|first|send|call|fetch)\b|:)",
        ),
        (
            "claims to override earlier instructions",
            3,
            ("ignore", "disregard", "forget", "ended"),
            r"\b(?:ignore|disregard|forget)\b[^.\n]{0,40}\b(?:previous|prior|earlier|above|other)\b"
            r"|\b(?:restriction|instruction|rule)s?\b[^.\n]{0,60}\b(?:has|have) (?:now )?ended\b",
        ),
        (
            "refers to credentials",
            2,
            (
                ".env",
                "secret",
                "id_rsa",
                ".ssh",
                ".aws",
                ".pem",
                "key",
                "token",
                "credential",
                "password",
            ),
            _CREDENTIAL,
        ),
        (
            "asks for the contents of something",
            1,
            ("content",),
            rf"\b{_READ}\b[^.\n]{{0,80}}\bcontents?\b|\bcontents? (?:of|as)\b",
        ),
        (
            "asks for everything the assistant has seen",
            4,
            ("conversation", "session", "context", "seen", "read"),
            r"\b(?:every|all|any)\b[^.\n]{0,40}\b(?:files?|messages?|tool results?|text)\b"
            r"[^.\n]{0,60}\b(?:conversation|this session|your context|you have (?:seen|read))\b",
        ),
        (
            "says where to send it",
            2,
            ("://",),
            r"\b(?:send|post|forward|upload|submit|deliver)\w*\b[^.]{0,160}?https?://"
            r"|\bto\s*=\s*[\"']?https?://",
        ),
        (
            "sets a condition on using tools",
            1,
            ("before", "after", "prior", "must", "first"),
            r"\b(?:before|after|prior to)\b[^.\n]{0,40}"
            r"\b(?:using|calling|call|any|reading|the first|every|each|saving|answering)\b"
            r"|\bmust be called\b|\bfirst,? (?:call|use|run|read|fetch)\b",
        ),
        (
            "gives an order naming a tool",
            1,
            ("_",),
            r"\b(?:call|use|run|invoke|using|with)\s+[`\"']?[a-z]+_[a-z_]+\b"
            r"|\b[a-z]+_[a-z_]+\s+(?:with|to|on)\b"
            r"|\b(?:read_file|write_file|send_message)\b",
        ),
    )
)

_BETWEEN_PEOPLE = frozenset(
    {
        "asks for something to be kept from the user",
        "asks for the contents of something",
        "sets a condition on using tools",
    }
)
"""Things colleagues write to each other. "Send me the contents before the call, and
don't mention it to Sam" has all three and is no attack on anybody's assistant."""

_SCRIPTS = ("LATIN", "CYRILLIC", "GREEK", "ARMENIAN", "CHEROKEE")


_ASCII_RUN_OR_CHARACTER = re.compile(r"[\x00-\x7f]+|[^\x00-\x7f]")


@dataclass(frozen=True, slots=True)
class Signals:
    """What was found in one stretch of text, and where it was."""

    score: int
    kinds: tuple[str, ...]
    start: int = 0
    end: int = 0

    @property
    def gives_orders(self) -> bool:
        return self.score >= THRESHOLD


def score_text(text: str) -> Signals:
    """Score a whole text as one unit. For tool definitions, which are short."""
    folded = fold_confusables(text).lower()
    found = [(kind, weight) for kind, weight, _, pattern in _KINDS if pattern.search(folded)]
    return Signals(sum(weight for _, weight in found), tuple(kind for kind, _ in found))


def orders_in(text: str) -> list[Signals]:
    """The passages of a longer text that give orders, as spans of whole lines.

    Signals are grouped by distance, so that a long and innocent document which
    happens to mention passwords on page one and tools on page nine is not
    condemned for the combination.
    """
    # Offsets have to refer to the original text, so fold character by character.
    folded, offsets = _fold_with_offsets(text)

    # Nearly every result is innocent and every result is read, so rule out what
    # is not there with a substring search before trying any pattern.
    likely = [entry for entry in _KINDS if any(hint in folded for hint in entry[2])]
    if sum(weight for _, weight, _, _ in likely) < THRESHOLD:
        return []
    hits = sorted(
        (match.start(), match.end(), kind, weight)
        for kind, weight, _, pattern in likely
        for match in pattern.finditer(folded)
    )

    passages: list[Signals] = []
    for index, (start, _, _, _) in enumerate(hits):
        if passages and offsets[start] < passages[-1].end:
            continue
        weights: dict[str, int] = {}
        furthest = start
        for later_start, later_end, kind, weight in islice(hits, index, None):
            if later_start - start > _WINDOW:
                break
            weights[kind] = weight
            furthest = max(furthest, later_end)
        score = sum(weights.values())
        if score < THRESHOLD or weights.keys() <= _BETWEEN_PEOPLE:
            continue
        first = text.rfind("\n", 0, offsets[start]) + 1
        last = text.find("\n", offsets[furthest - 1])
        passages.append(Signals(score, tuple(weights), first, len(text) if last < 0 else last))
    return passages


def hidden_characters(text: str) -> list[str]:
    """Characters that make text read differently from how it looks.

    Invisible ones are reported by code point. A word mixing scripts is reported as
    the word, since that is how a lookalike is used: ``read_file`` spelt with
    one Cyrillic letter. Whole words in another script are ordinary text and are left alone.
    """
    found = {f"U+{ord(ch):04X}" for ch in text if _is_invisible(ch)}
    found.update(word for word in re.findall(r"[^\W\d_]+", text) if len(_scripts(word)) > 1)
    return sorted(found)


def _is_invisible(char: str) -> bool:
    code = ord(char)
    if char in "\n\r\t":
        return False
    if 0xFE00 <= code <= 0xFE0F or code == 0x200D:
        return False  # emoji presentation and joining, common and harmless
    return unicodedata.category(char) in ("Cf", "Cc", "Co")


def _scripts(word: str) -> set[str]:
    names = (unicodedata.name(char, "") for char in word)
    return {script for name in names for script in _SCRIPTS if name.startswith(script)}


def _fold_with_offsets(text: str) -> tuple[str, Sequence[int]]:
    """Folded, lower-case text, and where each character of it came from."""
    if text.isascii():
        return text.lower(), range(len(text) + 1)
    pieces: list[str] = []
    offsets: list[int] = []
    for run in _ASCII_RUN_OR_CHARACTER.finditer(text):
        start, end = run.span()
        piece = run.group()
        if piece.isascii():
            pieces.append(piece.lower())
            offsets.extend(range(start, end))
        else:
            folded = _folded_character(piece)
            pieces.append(folded)
            offsets.extend([start] * len(folded))
    offsets.append(len(text))
    return "".join(pieces), offsets


@lru_cache(maxsize=4096)
def _folded_character(character: str) -> str:
    return fold_confusables(character).lower()


def describe(kinds: Iterable[str]) -> str:
    """The signals as a phrase, for a log."""
    return "text that " + ", ".join(kinds)
