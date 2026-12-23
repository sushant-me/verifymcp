"""Monotonic session taint tracking and the lethal-trifecta model."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Self

from pydantic import BaseModel, ConfigDict, Field

from .normalizer import NormalizedArguments
from .policy import CompiledPolicy


class TaintState(BaseModel):
    """Immutable taint latch.

    There is intentionally no method that clears a flag. Updates only turn
    flags on, so taint is monotonic for the lifetime of the state object.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    taint_secret: bool = False
    taint_untrusted: bool = False
    secret_reasons: tuple[str, ...] = Field(default_factory=tuple)
    untrusted_reasons: tuple[str, ...] = Field(default_factory=tuple)

    @property
    def tainted(self) -> bool:
        return self.taint_secret or self.taint_untrusted

    def model_copy(self, *, update: Mapping[str, Any] | None = None, deep: bool = False) -> Self:
        """Apply a validated monotonic update snapshot.

        Pydantic's stock ``model_copy(update=...)`` bypasses validation and
        would allow a caller holding a tainted state to flip a flag back to
        False. This override rejects any attempted clear.
        """

        if update:
            if self.taint_secret and update.get("taint_secret") is False:
                raise ValueError("taint_secret is monotonic and cannot be cleared")
            if self.taint_untrusted and update.get("taint_untrusted") is False:
                raise ValueError("taint_untrusted is monotonic and cannot be cleared")
            if "secret_reasons" in update and self.taint_secret and not update["secret_reasons"]:
                raise ValueError("secret taint reasons cannot be cleared")
            if (
                "untrusted_reasons" in update
                and self.taint_untrusted
                and not update["untrusted_reasons"]
            ):
                raise ValueError("untrusted taint reasons cannot be cleared")
        return super().model_copy(update=update, deep=deep)

    def latch_secret(self, reasons: list[str] | tuple[str, ...]) -> TaintState:
        if self.taint_secret:
            return self
        return self.model_copy(
            update={
                "taint_secret": True,
                "secret_reasons": tuple(dict.fromkeys((*self.secret_reasons, *reasons))),
            }
        )

    def latch_untrusted(self, reasons: list[str] | tuple[str, ...]) -> TaintState:
        if self.taint_untrusted:
            return self
        return self.model_copy(
            update={
                "taint_untrusted": True,
                "untrusted_reasons": tuple(dict.fromkeys((*self.untrusted_reasons, *reasons))),
            }
        )


@dataclass(frozen=True)
class TaintTransition:
    """Before/after snapshot of one taint evaluation."""

    before: TaintState
    after: TaintState
    newly_secret: bool
    newly_untrusted: bool
    sensitive_fields: tuple[str, ...]
    untrusted_tool: bool


class TaintEvaluator:
    """Applies policy taint rules to normalized arguments."""

    def evaluate(
        self,
        normalized: NormalizedArguments,
        state: TaintState,
        policy: CompiledPolicy,
    ) -> TaintTransition:
        sensitive_fields: list[str] = []
        for path in normalized.paths:
            if policy.sensitive_sources.matches_any(path.value, path.resolved):
                sensitive_fields.append(path.field)
        for token in normalized.shell_tokens:
            if policy.sensitive_sources.matches_any(token.value, token.resolved):
                sensitive_fields.append(token.field)

        untrusted_tool = policy.tool_untrusted(normalized.tool)
        after = state
        newly_secret = bool(sensitive_fields) and not state.taint_secret
        if sensitive_fields:
            after = after.latch_secret(
                tuple(dict.fromkeys(f"sensitive:{field}" for field in sensitive_fields))
            )
        newly_untrusted = untrusted_tool and not state.taint_untrusted
        if untrusted_tool:
            after = after.latch_untrusted((f"untrusted_tool:{normalized.tool}",))

        return TaintTransition(
            before=state,
            after=after,
            newly_secret=newly_secret,
            newly_untrusted=newly_untrusted,
            sensitive_fields=tuple(dict.fromkeys(sensitive_fields)),
            untrusted_tool=untrusted_tool,
        )
