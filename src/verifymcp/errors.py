"""Typed exceptions shared across verifymcp modules."""

from __future__ import annotations


class VerifymcpError(Exception):
    """Base class for all verifymcp errors."""


class PolicyError(VerifymcpError):
    """Policy file is missing, malformed, or internally inconsistent."""


class NormalizationError(VerifymcpError):
    """Arguments cannot be safely canonicalized; callers must fail closed."""

    def __init__(self, message: str, *, rule_id: str = "malformed_arguments") -> None:
        super().__init__(message)
        self.rule_id = rule_id


class ReceiptIntegrityError(VerifymcpError):
    """An existing receipt chain or key is invalid; never append to it."""


class ProxyError(VerifymcpError):
    """Fatal proxy startup or transport error."""
