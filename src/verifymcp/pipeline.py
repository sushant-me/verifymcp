"""The end-to-end per-call decision pipeline.

Gate order:
  1. request validation
  2. recursive normalization (normalizer.py)
  3. monotonic taint update (taint.py)
  4. formal verification (verifier.py)
  5. signed receipt append (receipts.py)

A failure in any gate, including receipt append, becomes a fail-closed DENY.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .errors import NormalizationError
from .normalizer import normalize_arguments
from .policy import CompiledPolicy
from .receipts import ReceiptWriter, request_sha256
from .taint import TaintEvaluator, TaintState
from .verifier import Verdict, Verifier


@dataclass(frozen=True)
class Decision:
    verdict: Verdict
    receipt: dict[str, Any] | None
    taint_before: TaintState
    taint_after: TaintState
    tool: str
    request_id: Any
    request_sha256: str

    @property
    def allowed(self) -> bool:
        return self.verdict.allowed


def _receipt_id_from(payload: Any) -> Any:
    if not isinstance(payload, dict) or "id" not in payload:
        return None
    value = payload.get("id")
    if isinstance(value, bool) or not isinstance(value, (str, int, type(None))):
        return None
    return value


def _valid_request_id(payload: dict[str, Any]) -> bool:
    if "id" not in payload:
        return True
    value = payload.get("id")
    if isinstance(value, bool):
        return False
    return isinstance(value, (str, int, type(None)))


class ToolCallPipeline:
    """Stateful verifier/signer for one proxy process.

    Taint state is process-wide rather than keyed by a client-supplied session
    header. That closes the obvious evasion where an agent changes or drops
    ``Mcp-Session-Id`` to obtain a fresh taint slate.
    """

    def __init__(
        self,
        policy: CompiledPolicy,
        *,
        workspace_root: str | None = None,
        audit_dir: str = "audit",
        signing_key_path: str | None = None,
        receipt_writer: ReceiptWriter | None = None,
    ) -> None:
        self.policy = policy
        self.workspace_root = (
            workspace_root if workspace_root is not None else policy.workspace_root
        )
        self.verifier = Verifier(policy)
        self.taint_evaluator = TaintEvaluator()
        self.taint_state = TaintState()
        self.receipt_writer = receipt_writer or ReceiptWriter(
            audit_dir, signing_key_path=signing_key_path
        )

    def process_message(self, payload: Any, session_id: str = "default") -> Decision:
        """Validate and verify one JSON-RPC ``tools/call`` request object."""

        if not isinstance(payload, dict):
            return self.deny_message(
                payload if isinstance(payload, dict) else {},
                session_id,
                rule_id="malformed_request",
                reason="JSON-RPC message must be an object",
            )
        params = payload.get("params")
        raw_name = params.get("name") if isinstance(params, dict) else None
        tool_label = raw_name if isinstance(raw_name, str) and raw_name else "<invalid>"

        if payload.get("jsonrpc") != "2.0":
            return self.deny_message(
                payload,
                session_id,
                rule_id="malformed_request",
                reason="tools/call requires jsonrpc '2.0'",
                tool_label=tool_label,
            )
        if not isinstance(payload.get("method"), str) or payload.get("method") != "tools/call":
            return self.deny_message(
                payload,
                session_id,
                rule_id="malformed_request",
                reason="message is not a tools/call request",
                tool_label=tool_label,
            )
        if not _valid_request_id(payload):
            return self.deny_message(
                payload,
                session_id,
                rule_id="malformed_request",
                reason="JSON-RPC id must be a string, integer, null, or absent",
                tool_label=tool_label,
            )
        if not isinstance(params, dict):
            return self.deny_message(
                payload,
                session_id,
                rule_id="malformed_request",
                reason="tools/call params must be an object",
                tool_label=tool_label,
            )
        if not isinstance(raw_name, str) or not raw_name:
            return self.deny_message(
                payload,
                session_id,
                rule_id="malformed_request",
                reason="tools/call params.name must be a non-empty string",
                tool_label=tool_label,
            )
        arguments = params.get("arguments", {})
        return self.process_call(
            tool=raw_name,
            arguments=arguments,
            payload=payload,
            session_id=session_id,
        )

    def deny_message(
        self,
        payload: dict[str, Any],
        session_id: str,
        *,
        rule_id: str,
        reason: str,
        tool_label: str | None = None,
    ) -> Decision:
        """Sign a fail-closed precheck denial without touching upstream."""

        params = payload.get("params")
        raw_name = params.get("name") if isinstance(params, dict) else None
        if tool_label is None:
            tool_label = raw_name if isinstance(raw_name, str) and raw_name else "<invalid>"
        verdict = Verdict.deny(
            rule_ids=(rule_id,),
            reason=reason,
            solver_status="not_run",
            ms=0.0,
        )
        before = self.taint_state
        return self._seal(
            verdict=verdict,
            payload=payload,
            session_id=session_id,
            tool_label=tool_label,
            before=before,
            after=before,
        )

    def process_call(
        self,
        *,
        tool: str,
        arguments: Any,
        payload: dict[str, Any],
        session_id: str = "default",
    ) -> Decision:
        before = self.taint_state
        after = before
        try:
            normalized = normalize_arguments(
                tool,
                arguments,
                self.policy,
                workspace_root=self.workspace_root,
            )
            transition = self.taint_evaluator.evaluate(normalized, before, self.policy)
            after = transition.after
            # Commit the monotonic taint latch before verification/signing.
            self.taint_state = after
            verdict = self.verifier.verify(normalized, after)
        except NormalizationError as exc:
            verdict = Verdict.deny(
                rule_ids=(exc.rule_id,),
                reason=str(exc),
                solver_status="not_run",
                ms=0.0,
            )
        except Exception as exc:
            verdict = Verdict.deny(
                rule_ids=("verifier_error",),
                reason=f"internal verification error (fail-closed): {type(exc).__name__}: {exc}",
                solver_status="error",
                ms=0.0,
            )
        return self._seal(
            verdict=verdict,
            payload=payload,
            session_id=session_id,
            tool_label=tool,
            before=before,
            after=after,
        )

    def _seal(
        self,
        *,
        verdict: Verdict,
        payload: dict[str, Any],
        session_id: str,
        tool_label: str,
        before: TaintState,
        after: TaintState,
    ) -> Decision:
        try:
            request_digest = request_sha256(payload)
        except Exception as exc:
            failed = Verdict.deny(
                rule_ids=("malformed_request",),
                reason=f"request is not canonical-JSON encodable: {exc}",
                solver_status="not_run",
                ms=0.0,
            )
            return Decision(
                verdict=failed,
                receipt=None,
                taint_before=before,
                taint_after=after,
                tool=tool_label,
                request_id=_receipt_id_from(payload),
                request_sha256="",
            )

        try:
            receipt = self.receipt_writer.append(
                request_hash=request_digest,
                tool=tool_label[:256],
                session_id=session_id or "default",
                request_id=_receipt_id_from(payload),
                method="tools/call",
                verdict=verdict.verdict,
                violated_rule=verdict.violated_rule,
                violated_rules=verdict.violated_rules,
                reason=verdict.reason,
                solver_status=verdict.solver_status,
                verification_ms=verdict.verification_ms,
                policy_version=self.policy.version,
                policy_sha256=self.policy.source_sha256,
                taint_before={
                    "secret": before.taint_secret,
                    "untrusted": before.taint_untrusted,
                },
                taint_after={
                    "secret": after.taint_secret,
                    "untrusted": after.taint_untrusted,
                },
            )
        except Exception as exc:
            failed = Verdict.deny(
                rule_ids=("receipt_error",),
                reason=f"receipt append failed (fail-closed): {type(exc).__name__}: {exc}",
                solver_status="error",
                ms=verdict.verification_ms,
            )
            return Decision(
                verdict=failed,
                receipt=None,
                taint_before=before,
                taint_after=after,
                tool=tool_label,
                request_id=_receipt_id_from(payload),
                request_sha256=request_digest,
            )

        return Decision(
            verdict=verdict,
            receipt=receipt,
            taint_before=before,
            taint_after=after,
            tool=tool_label,
            request_id=_receipt_id_from(payload),
            request_sha256=request_digest,
        )
