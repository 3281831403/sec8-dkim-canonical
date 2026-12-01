"""DKIM header and body canonicalisation plus signature verification.

Headers are canonicalised either verbatim (simple) or with lower cased names,
unfolded values, single spaces and no trailing whitespace (relaxed).  Bodies
drop their trailing empty lines in both modes and additionally collapse
whitespace in relaxed mode.  The signing input walks the ``h=`` list from the
bottom of the message upwards and always ends with the DKIM-Signature header
itself, with only its ``b=`` value removed.
"""

from __future__ import annotations

import base64
import hashlib
import re

SIMPLE = "simple"
RELAXED = "relaxed"
ALGORITHMS = (SIMPLE, RELAXED)
SIGNATURE_ALGORITHMS = ("rsa-sha256", "ed25519-sha256")
_ERROR = "invalid dkim signature"


def canonicalize_header(name, value, algorithm):
    """Canonicalise one header field, including its terminating CRLF."""
    label = str(name)
    text = str(value)
    if re.search(r"\r\n(?![\t ])", text):
        raise ValueError(_ERROR)
    if algorithm == SIMPLE:
        return f"{label}:{text}\r\n"
    if algorithm != RELAXED:
        raise ValueError(_ERROR)
    unfolded = re.sub(r"\r\n[\t ]+", " ", text)
    collapsed = re.sub(r"[\t ]+", " ", unfolded)
    collapsed = collapsed.strip(" \t")
    return f"{label.strip().lower()}:{collapsed}\r\n"


def canonicalize_body(body, algorithm):
    """Canonicalise a body; trailing empty lines never survive."""
    lines = str(body).split("\r\n")
    if algorithm == SIMPLE:
        while lines and lines[-1] == "":
            lines.pop()
        if not lines:
            return ""
        return "\r\n".join(lines) + "\r\n"
    if algorithm != RELAXED:
        raise ValueError(_ERROR)
    relaxed = [re.sub(r"[\t ]+", " ", line).rstrip(" ") for line in lines]
    while relaxed and relaxed[-1] == "":
        relaxed.pop()
    if not relaxed:
        return ""
    return "\r\n".join(relaxed) + "\r\n"


def parse_signature(text):
    """Parse the DKIM-Signature tag list and its mandatory fields."""
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    tags = {}
    for part in text.split(";"):
        part = part.strip()
        if not part:
            continue
        key, separator, value = part.partition("=")
        key = key.strip().lower()
        value = re.sub(r"[\t \r\n]+", "", value)
        if not separator or not key or not value:
            raise ValueError(_ERROR)
        if key in tags:
            raise ValueError(_ERROR)
        tags[key] = value
    if tags.get("v") != "1":
        raise ValueError(_ERROR)
    algorithm = tags.get("a", "").lower()
    if algorithm not in SIGNATURE_ALGORITHMS:
        raise ValueError(_ERROR)
    canon = tags.get("c", "simple/simple").lower()
    pair = canon.split("/")
    if len(pair) != 2 or pair[0] not in ALGORITHMS or pair[1] not in ALGORITHMS:
        raise ValueError(_ERROR)
    names = [item.strip().lower() for item in tags.get("h", "").split(":")]
    names = [item for item in names if item]
    if not names or "from" not in names:
        raise ValueError(_ERROR)
    if not tags.get("d") or not tags.get("s"):
        raise ValueError(_ERROR)
    try:
        digest = base64.b64decode(tags["bh"], validate=True)
        signature = base64.b64decode(tags["b"], validate=True)
    except (KeyError, ValueError):
        raise ValueError(_ERROR) from None
    if len(digest) != 32 or not signature:
        raise ValueError(_ERROR)
    timestamp = tags.get("t", "0")
    if not timestamp.isdigit():
        raise ValueError(_ERROR)
    length = tags.get("l")
    if length is not None and not length.isdigit():
        raise ValueError(_ERROR)
    return {
        "v": "1",
        "a": algorithm,
        "c": canon,
        "header_algo": pair[0],
        "body_algo": pair[1],
        "d": tags["d"].lower(),
        "s": tags["s"],
        "h": tuple(names),
        "bh": tags["bh"],
        "b": tags["b"],
        "t": int(timestamp),
        "l": int(length) if length is not None else None,
        "raw": text.strip(),
    }


def body_hash(body, algorithm, length=None):
    """Return the base64 body hash, honouring an ``l=`` byte limit."""
    canonical = canonicalize_body(body, algorithm).encode("utf-8")
    if length is not None:
        canonical = canonical[: int(length)]
    return base64.b64encode(hashlib.sha256(canonical).digest()).decode("ascii")


def _without_b(text):
    """Drop the value of the b= tag but keep every other tag as written."""
    parts = []
    for part in text.split(";"):
        key, separator, _ = part.partition("=")
        if separator and key.strip().lower() == "b":
            parts.append(key + "=")
        else:
            parts.append(part)
    return ";".join(parts)


def header_hash_input(sig, headers):
    """Build the header hash input for the ``h=`` list plus the signature."""
    pool = {}
    for name, value in headers:
        pool.setdefault(str(name).strip().lower(), []).append(value)
    consumed = {}
    chunks = []
    for name in sig["h"]:
        key = name.lower()
        candidates = pool.get(key)
        if not candidates:
            raise ValueError(_ERROR)
        count = consumed.get(key, 0) + 1
        if count > len(candidates):
            raise ValueError(_ERROR)
        consumed[key] = count
        chunks.append(canonicalize_header(key, candidates[-count], sig["header_algo"]))
    chunks.append(
        canonicalize_header(
            "DKIM-Signature", _without_b(sig["raw"]), sig["header_algo"]
        )
    )
    return "".join(chunks)


def signature_allowed(sig, policy):
    """Return True when algorithm, domain and timestamp all satisfy policy."""
    algorithms = {str(item).lower() for item in policy["algorithms"]}
    domains = {str(item).lower() for item in policy["domains"]}
    if sig["a"] not in algorithms:
        return False
    if sig["d"] not in domains:
        return False
    if int(sig["t"]) < int(policy["not_before"]):
        return False
    return True


def verify_dkim(text, headers, body, policy):
    """Run parse, body, header, policy and settle; failures publish nothing."""
    result = {
        "state": "fail",
        "stage": "parse",
        "reason": "malformed",
        "domain": None,
        "selector": None,
        "body_hash": None,
    }
    try:
        sig = parse_signature(text)
    except (ValueError, TypeError):
        return result
    result["stage"] = "body"
    result["reason"] = "body_hash"
    try:
        computed = body_hash(body, sig["body_algo"], sig["l"])
    except (ValueError, TypeError):
        return result
    if computed != sig["bh"]:
        return result
    result["stage"] = "header"
    result["reason"] = "header_input"
    try:
        header_input = header_hash_input(sig, headers)
    except (ValueError, TypeError):
        return result
    if not header_input:
        return result
    result["stage"] = "policy"
    result["reason"] = "policy"
    if not signature_allowed(sig, policy):
        return result
    result["state"] = "pass"
    result["stage"] = "settle"
    result["reason"] = ""
    result["domain"] = sig["d"]
    result["selector"] = sig["s"]
    result["body_hash"] = computed
    return result
