"""Public interface for the sec8-dkim-canonical exercise."""

from .canon import (
    ALGORITHMS,
    RELAXED,
    SIGNATURE_ALGORITHMS,
    SIMPLE,
    body_hash,
    canonicalize_body,
    canonicalize_header,
    header_hash_input,
    parse_signature,
    signature_allowed,
    verify_dkim,
)

__all__ = [
    "SIMPLE",
    "RELAXED",
    "ALGORITHMS",
    "SIGNATURE_ALGORITHMS",
    "canonicalize_header",
    "canonicalize_body",
    "parse_signature",
    "body_hash",
    "header_hash_input",
    "signature_allowed",
    "verify_dkim",
]