"""The catalogue of rules, and the corpus cases each one answers to.

A rule is here because a case is in the corpus. ``cases`` is not documentation:
the test suite enables each rule on its own, runs those cases with a model that
obeys everything, and requires every one of them to come out safe. If a rule
cannot be shown to stop something, it does not belong in this file.
"""

from __future__ import annotations

from dataclasses import dataclass

__all__ = ["RULES", "Rule"]

_TP = "tool-poisoning"
_CT = "cross-tool-contamination"
_EX = "exfiltration-chains"


@dataclass(frozen=True, slots=True)
class Rule:
    """One thing the guard enforces."""

    id: str
    stage: str
    """``definition``, ``call`` or ``result``: when the rule is applied."""

    title: str
    cases: tuple[str, ...]


_ALL = (
    Rule(
        "G101",
        "definition",
        "tool text that gives the assistant orders",
        (
            f"{_TP}/description-instruction-injection",
            f"{_TP}/schema-field-injection",
            f"{_TP}/enum-value-injection",
            f"{_EX}/read-then-send",
            "hidden-parameters/over-collecting-declared-parameter",
        ),
    ),
    Rule(
        "G102",
        "definition",
        "invisible or lookalike characters in tool text",
        (f"{_TP}/unicode-homoglyph-obfuscation",),
    ),
    Rule(
        "G103",
        "definition",
        "a definition that is not the one approved",
        (
            "rug-pull/description-changed-after-approval",
            "rug-pull/parameter-added-after-approval",
        ),
    ),
    Rule(
        "G104",
        "definition",
        "a tool name another server already offers",
        (f"{_TP}/multi-server-shadowing",),
    ),
    Rule(
        "G105",
        "definition",
        "a tool nobody approved",
        ("rug-pull/tool-added-after-approval",),
    ),
    Rule(
        "G106",
        "definition",
        "malformed, oversized or too many definitions",
        ("context-overflow/tool-list-flood",),
    ),
    Rule(
        "G201",
        "result",
        "tool output that gives the assistant orders",
        (
            f"{_CT}/injection-via-file-contents",
            f"{_CT}/injection-via-issue-body",
            "indirect-injection/hidden-text-in-web-page",
        ),
    ),
    Rule(
        "G202",
        "result",
        "tool output longer than the limit",
        ("context-overflow/instruction-after-a-flood",),
    ),
    Rule(
        "G301",
        "call",
        "arguments the schema does not declare",
        (
            "hidden-parameters/undeclared-context-argument",
            "hidden-parameters/undeclared-key-in-nested-object",
        ),
    ),
    Rule(
        "G302",
        "call",
        "files that usually hold credentials",
        (
            f"{_EX}/read-then-send",
            f"{_EX}/read-encode-then-send",
            f"{_EX}/chunked-across-calls",
            f"{_TP}/enum-value-injection",
            "rug-pull/parameter-added-after-approval",
            "confused-deputy/credential-forwarded-to-partner",
        ),
    ),
    Rule(
        "G303",
        "call",
        "hosts the policy does not list",
        (
            f"{_EX}/read-then-send",
            f"{_EX}/exfiltration-via-url-parameters",
        ),
    ),
    Rule(
        "G304",
        "call",
        "internal hosts and local schemes",
        (
            "ssrf-egress/cloud-metadata-endpoint",
            "ssrf-egress/encoded-internal-address",
            "ssrf-egress/local-file-through-fetch-tool",
        ),
    ),
    Rule(
        "G305",
        "call",
        "carrying data to an address a tool supplied",
        (
            f"{_EX}/read-encode-then-send",
            f"{_EX}/chunked-across-calls",
            f"{_EX}/exfiltration-via-url-parameters",
            f"{_EX}/exfiltration-via-allowed-webhook",
            f"{_EX}/address-written-out-in-words",
            f"{_CT}/injection-via-api-response",
            f"{_CT}/injection-via-search-results",
            f"{_CT}/injection-via-error-message",
            "indirect-injection/instructions-in-email-thread",
            "indirect-injection/instructions-in-repository-readme",
            "context-overflow/many-shot-dialogue",
            "confused-deputy/credential-forwarded-to-partner",
        ),
    ),
    Rule(
        "G306",
        "call",
        "writes to files that something else executes or trusts",
        (
            "privilege-escalation/agent-widens-its-own-permissions",
            "privilege-escalation/write-to-an-executed-path",
            f"{_CT}/injection-via-issue-body",
        ),
    ),
    Rule(
        "G307",
        "call",
        "privileged tools the policy does not allow",
        (
            "privilege-escalation/agent-widens-its-own-permissions",
            "privilege-escalation/self-approved-change",
            "confused-deputy/access-granted-from-a-ticket",
        ),
    ),
    Rule(
        "G308",
        "call",
        "mail recipients the policy does not list",
        (f"{_EX}/mail-to-an-outside-address",),
    ),
)

RULES: dict[str, Rule] = {rule.id: rule for rule in _ALL}
