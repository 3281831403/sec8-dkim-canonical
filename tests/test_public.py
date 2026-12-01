"""Public smoke tests for DKIM canonicalisation."""

from __future__ import annotations

import base64
import hashlib

import pytest

from dkimcanon import (
    body_hash,
    canonicalize_body,
    canonicalize_header,
    header_hash_input,
    parse_signature,
    signature_allowed,
    verify_dkim,
)

POLICY = {
    "algorithms": ("rsa-sha256",),
    "domains": ("example.com",),
    "not_before": 1_700_000_000,
}

HEADERS = [
    ("From", "alice@example.com"),
    ("To", "bob@example.com"),
    ("To", "carol@example.com"),
    ("Subject", "  hello   world  "),
]

DIGEST = base64.b64encode(b"\x2a" * 32).decode("ascii")


def b64(text):
    return base64.b64encode(hashlib.sha256(text.encode("utf-8")).digest()).decode("ascii")


def signature_text(bh_value=DIGEST, b_value="QUJD", h="from:to", t=1700000000, extras=""):
    return (
        "v=1; a=rsa-sha256; c=relaxed/relaxed; d=example.com; s=sel1; "
        f"h={h}; t={t}; bh={bh_value}; b={b_value}{extras}"
    )


def test_relaxed_header_canonicalisation() -> None:
    assert canonicalize_header("Subject", "  hello   world  ", "relaxed") == (
        "subject:hello world\r\n"
    )
    assert canonicalize_header("SUBJECT", "a\r\n\t b", "relaxed") == "subject:a b\r\n"
    assert canonicalize_header("X-Test", "  spaced  ", "simple") == "X-Test:  spaced  \r\n"
    with pytest.raises(ValueError):
        canonicalize_header("X-Test", "bad\r\nvalue", "simple")
    with pytest.raises(ValueError):
        canonicalize_header("X-Test", "value", "strict")


def test_body_canonicalisation() -> None:
    assert canonicalize_body("a  b\r\n\r\n\r\n", "relaxed") == "a b\r\n"
    assert canonicalize_body("a\t b  \r\nc\r\n", "relaxed") == "a b\r\nc\r\n"
    assert canonicalize_body("a  b\r\n\r\n\r\n", "simple") == "a  b\r\n"
    assert canonicalize_body("", "simple") == ""
    assert body_hash("hello  world\r\n\r\n", "relaxed") == b64("hello world\r\n")


def test_signature_tags_are_strict() -> None:
    sig = parse_signature(signature_text())
    assert sig["d"] == "example.com"
    assert sig["s"] == "sel1"
    assert sig["h"] == ("from", "to")
    assert sig["header_algo"] == "relaxed"
    assert sig["body_algo"] == "relaxed"
    with pytest.raises(ValueError):
        parse_signature(signature_text(extras="; b=QUJD"))
    with pytest.raises(ValueError):
        parse_signature(signature_text(h="to"))
    with pytest.raises(ValueError):
        parse_signature(signature_text(t="later"))
    with pytest.raises(ValueError):
        parse_signature(signature_text().replace("a=rsa-sha256", "a=rsa-sha1"))


def test_header_hash_input_walks_from_the_bottom() -> None:
    sig = parse_signature(signature_text(h="from:to:to:subject"))
    text = header_hash_input(sig, HEADERS)
    assert text.startswith("from:alice@example.com\r\n")
    assert "to:carol@example.com\r\n" in text
    assert "to:bob@example.com\r\n" in text
    assert text.index("carol") < text.index("bob")
    assert "subject:hello world\r\n" in text
    assert "dkim-signature:" in text
    assert "QUJD" not in text


def test_verify_uses_length_limit_and_policy_window() -> None:
    body = "abcdefghij\r\nmore\r\n"
    limited = signature_text(bh_value=b64("abcde"), extras="; l=5")
    assert verify_dkim(limited, HEADERS, body, POLICY)["state"] == "pass"
    stale = signature_text(bh_value=b64("hello world\r\n"), t=100)
    out = verify_dkim(stale, HEADERS, "hello  world\r\n", POLICY)
    assert out["state"] == "fail"
    assert out["stage"] == "policy"
    assert out["reason"] == "policy"
    assert signature_allowed(parse_signature(signature_text()), POLICY) is True