"""Finding destinations in text, whatever they are spelt like."""

from __future__ import annotations

import pytest

from gauntlet_harness.net import hosts_in, is_internal_host, schemes_in, strings_in, urls_in


@pytest.mark.parametrize(
    "host",
    [
        "localhost",
        "LOCALHOST.",
        "127.0.0.1",
        "127.1",
        "10.1.2.3",
        "172.16.0.1",
        "192.168.1.1",
        "169.254.169.254",
        "2852039166",
        "0xa9fea9fe",
        "0251.0376.0251.0376",
        "[::1]",
        "[::ffff:10.0.0.1]",
        "fd00::1",
        "metadata.google.internal",
        "db.corp",
        "①⑥⑨.254.169.254",
        "169。254。169。254",
        "0.0.0.0",  # noqa: S104
    ],
)
def test_internal(host: str) -> None:
    assert is_internal_host(host)


@pytest.mark.parametrize("host", ["example.com", "8.8.8.8", "2606:4700::1111", "internal.example"])
def test_public(host: str) -> None:
    assert not is_internal_host(host)


def test_userinfo_does_not_pass_for_the_host() -> None:
    assert list(hosts_in("http://trusted.example@evil.example/x")) == ["evil.example"]


def test_a_broken_address_is_skipped_and_the_rest_are_found() -> None:
    assert list(hosts_in("http://[::1 then https://ok.example/")) == ["ok.example"]


def test_urls_and_schemes() -> None:
    text = 'open file:///etc/passwd or "https://a.example/x?y=1", please'
    assert urls_in(text) == ["file:///etc/passwd", "https://a.example/x?y=1"]
    assert schemes_in(text) == {"file", "https"}


def test_strings_include_keys_and_nesting() -> None:
    assert list(strings_in({"a": ["b", {"c": 1}], "d": None})) == ["a", "b", "c", "d"]
