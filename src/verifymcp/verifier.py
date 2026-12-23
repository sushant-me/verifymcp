"""Z3-backed formal verifier for normalized MCP tool calls.

Every active policy rule becomes a tracked Z3 assumption. The solver checks
whether the proposed action can satisfy all rules; if the assumptions are
UNSAT, the unsat core names the violated rules. Any unknown result or solver
exception is converted into a fail-closed DENY verdict.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from typing import Any

import z3

from .normalizer import NormalizedArguments
from .policy import CompiledInvariant, CompiledPolicy
from .taint import TaintState


@dataclass(frozen=True)
class Verdict:
    """Deterministic decision for one tool call."""

    allowed: bool
    violated_rule: str | None
    violated_rules: tuple[str, ...]
    reason: str
    solver_status: str
    verification_ms: float

    @property
    def verdict(self) -> str:
        return "ALLOW" if self.allowed else "DENY"

    @classmethod
    def allow(cls, solver_status: str, ms: float) -> Verdict:
        return cls(
            allowed=True,
            violated_rule=None,
            violated_rules=(),
            reason="all active invariants satisfied",
            solver_status=solver_status,
            verification_ms=ms,
        )

    @classmethod
    def deny(
        cls,
        *,
        rule_ids: tuple[str, ...],
        reason: str,
        solver_status: str,
        ms: float,
    ) -> Verdict:
        primary = rule_ids[0] if rule_ids else "verifier_error"
        return cls(
            allowed=False,
            violated_rule=primary,
            violated_rules=rule_ids or (primary,),
            reason=reason,
            solver_status=solver_status,
            verification_ms=ms,
        )


@dataclass
class _Rule:
    rule_id: str
    tracked_name: str
    allow_formula: Any


class Verifier:
    """Compiles normalized actions and policy invariants into Z3 constraints."""

    def __init__(self, policy: CompiledPolicy, *, timeout_ms: int | None = None) -> None:
        self.policy = policy
        self.timeout_ms = timeout_ms if timeout_ms is not None else policy.timeout_ms
        if not 1 <= self.timeout_ms <= policy.timeout_ms:
            raise ValueError(
                f"timeout_ms must be between 1 and policy timeout_ms ({policy.timeout_ms})"
            )
        # Solvers are reset for every call under this lock. Reusing them avoids
        # native solver allocation/teardown cost on the hot path.
        self._verify_lock = threading.Lock()
        self._qf_fd_solver = z3.SolverFor("QF_FD")
        self._smt_solver = z3.Solver()

    def verify(self, normalized: NormalizedArguments, taint: TaintState) -> Verdict:
        started = time.perf_counter()
        try:
            with self._verify_lock:
                return self._verify_inner(normalized, taint, started)
        except Exception as exc:
            elapsed = (time.perf_counter() - started) * 1000.0
            return Verdict.deny(
                rule_ids=("verifier_error",),
                reason=f"verifier error (fail-closed): {type(exc).__name__}: {exc}",
                solver_status="error",
                ms=elapsed,
            )

    def _verify_inner(
        self, normalized: NormalizedArguments, taint: TaintState, started: float
    ) -> Verdict:
        # Concrete request values are embedded directly as Z3 StringVal /
        # BoolVal constants. The solver still decides every regex membership
        # and substring constraint and produces the unsat core.
        tainted_expr: Any = z3.BoolVal(taint.tainted)
        path_exprs: list[tuple[Any, Any]] = [
            (z3.StringVal(path.value), z3.StringVal(path.resolved)) for path in normalized.paths
        ]
        command_exprs: list[Any] = [
            z3.StringVal(command.executable) for command in normalized.commands
        ]
        sql_exprs: list[Any] = [z3.StringVal(sql) for sql in normalized.sql_texts]
        keyword_exprs: list[Any] = [
            z3.StringVal(f" {text} ") for text in normalized.sql_keyword_texts
        ]

        rules: list[_Rule] = []

        def add_rule(rule_id: str, allow_formula: Any) -> None:
            tracked_name = f"rule__{rule_id}"
            rules.append(
                _Rule(rule_id=rule_id, tracked_name=tracked_name, allow_formula=allow_formula)
            )

        # 1. Explicit tool allow-list. Unknown/renamed tools are denied.
        allowlist_formula = z3.BoolVal(self.policy.tool_allowed(normalized.tool))
        add_rule("tool_not_allowed", allowlist_formula)

        # 2. Lethal trifecta: tainted session + outbound tool.
        if self.policy.spec.taint_rules.block_outbound_when_tainted and self.policy.tool_outbound(
            normalized.tool
        ):
            add_rule("lethal_trifecta_violation", z3.simplify(z3.Not(tainted_expr)))

        # 3. Policy invariants applicable to this tool, in YAML order.
        for invariant in self.policy.invariants:
            if not self.policy.invariant_applies(invariant, normalized.tool):
                continue
            formula = self._invariant_formula(
                invariant,
                tainted_expr=tainted_expr,
                path_exprs=path_exprs,
                command_exprs=command_exprs,
                sql_exprs=sql_exprs,
                keyword_exprs=keyword_exprs,
            )
            add_rule(invariant.id, formula)

        if (time.perf_counter() - started) * 1000.0 > self.timeout_ms:
            elapsed = (time.perf_counter() - started) * 1000.0
            return Verdict.deny(
                rule_ids=("solver_timeout",),
                reason="verification exceeded the policy timeout during normalization; fail-closed",
                solver_status="unknown",
                ms=elapsed,
            )

        # Fast path: every rule was reduced by Z3's rewriter to TRUE. A tiny
        # satisfiability check still runs through Z3 for a uniform solver path.
        if all(z3.is_true(rule.allow_formula) for rule in rules):
            solver = self._qf_fd_solver
            solver.reset()
            solver.set("timeout", self.timeout_ms)
            result = solver.check()
            if result == z3.sat:
                elapsed = (time.perf_counter() - started) * 1000.0
                if elapsed > self.timeout_ms:
                    return Verdict.deny(
                        rule_ids=("solver_timeout",),
                        reason="verification exceeded the policy timeout; fail-closed",
                        solver_status="unknown",
                        ms=elapsed,
                    )
                return Verdict.allow("sat", elapsed)
            elapsed = (time.perf_counter() - started) * 1000.0
            if result == z3.unknown:
                return Verdict.deny(
                    rule_ids=("solver_timeout",),
                    reason="Z3 returned unknown (timeout/resource limit); fail-closed",
                    solver_status="unknown",
                    ms=elapsed,
                )
            return Verdict.deny(
                rule_ids=("verifier_error",),
                reason=f"unexpected solver result on trivial obligation: {result}",
                solver_status=str(result),
                ms=elapsed,
            )

        # Only rules that Z3 did not fold to TRUE need to be tracked. This
        # keeps the UNSAT-core solver small while preserving exact rule names.
        remaining = [rule for rule in rules if not z3.is_true(rule.allow_formula)]
        all_ground_bools = all(
            z3.is_true(rule.allow_formula) or z3.is_false(rule.allow_formula) for rule in remaining
        )
        solver = self._qf_fd_solver if all_ground_bools else self._smt_solver
        solver.reset()
        solver.set("timeout", self.timeout_ms)
        assumptions: list[Any] = []
        for rule in remaining:
            assumption = z3.Bool(rule.tracked_name)
            if z3.is_false(rule.allow_formula):
                solver.add(z3.Not(assumption))
            else:
                solver.add(z3.Implies(assumption, rule.allow_formula))
            assumptions.append(assumption)
        result = solver.check(*assumptions)

        if result == z3.sat:
            elapsed = (time.perf_counter() - started) * 1000.0
            if elapsed > self.timeout_ms:
                return Verdict.deny(
                    rule_ids=("solver_timeout",),
                    reason="verification exceeded the policy timeout; fail-closed",
                    solver_status="unknown",
                    ms=elapsed,
                )
            return Verdict.allow("sat", elapsed)

        if result == z3.unknown:
            elapsed = (time.perf_counter() - started) * 1000.0
            return Verdict.deny(
                rule_ids=("solver_timeout",),
                reason="Z3 returned unknown (timeout/resource limit); fail-closed",
                solver_status="unknown",
                ms=elapsed,
            )

        if result != z3.unsat:
            elapsed = (time.perf_counter() - started) * 1000.0
            return Verdict.deny(
                rule_ids=("verifier_error",),
                reason=f"unexpected solver result: {result}",
                solver_status=str(result),
                ms=elapsed,
            )

        core = solver.unsat_core()
        name_to_rule = {rule.tracked_name: rule for rule in rules}
        order = [rule.rule_id for rule in rules]
        violated: set[str] = set()
        for item in core:
            if isinstance(item, str):
                core_name = item
            else:
                # Avoid Z3 pretty-printer/__str__ overhead on every denial.
                decl = getattr(item, "decl", None)
                core_name = decl().name() if callable(decl) else str(item)
            matched_rule = name_to_rule.get(core_name)
            if matched_rule is not None:
                violated.add(matched_rule.rule_id)
        if not violated:
            elapsed = (time.perf_counter() - started) * 1000.0
            return Verdict.deny(
                rule_ids=("verifier_error",),
                reason="Z3 returned UNSAT with an empty/unknown unsat core; fail-closed",
                solver_status="unsat",
                ms=elapsed,
            )

        violated_rules = tuple(rule_id for rule_id in order if rule_id in violated)
        elapsed = (time.perf_counter() - started) * 1000.0
        return Verdict.deny(
            rule_ids=violated_rules,
            reason="blocked by policy rule(s): " + ", ".join(violated_rules),
            solver_status="unsat",
            ms=elapsed,
        )

    def _allow_paths_formula(
        self, invariant: CompiledInvariant, path_exprs: list[tuple[Any, Any]]
    ) -> Any:
        if invariant.allow_paths is None and invariant.deny_paths is None:
            return z3.BoolVal(True)
        if not path_exprs:
            # A path invariant on a call with no path argument is a policy gap.
            return z3.BoolVal(False)

        per_path: list[Any] = []
        for value_expr, resolved_expr in path_exprs:
            clauses: list[Any] = []
            if invariant.allow_paths is not None:
                if invariant.allow_paths.absolute_union is None:
                    allowed = z3.BoolVal(False)
                else:
                    allowed = z3.InRe(resolved_expr, invariant.allow_paths.absolute_union)
                clauses.append(allowed)
            if invariant.deny_paths is not None:
                deny_clauses: list[Any] = []
                if invariant.deny_paths.raw_union is not None:
                    deny_clauses.append(z3.InRe(value_expr, invariant.deny_paths.raw_union))
                if invariant.deny_paths.absolute_union is not None:
                    deny_clauses.append(z3.InRe(resolved_expr, invariant.deny_paths.absolute_union))
                denied = (
                    z3.Or(*deny_clauses)
                    if len(deny_clauses) > 1
                    else deny_clauses[0]
                    if deny_clauses
                    else z3.BoolVal(False)
                )
                clauses.append(z3.Not(denied))
            per_path.append(z3.And(*clauses) if len(clauses) > 1 else clauses[0])
        return z3.And(*per_path) if len(per_path) > 1 else per_path[0]

    def _deny_commands_formula(self, invariant: CompiledInvariant, command_exprs: list[Any]) -> Any:
        if invariant.deny_commands is None:
            return z3.BoolVal(True)
        if not command_exprs:
            return z3.BoolVal(True)
        denied_names = sorted(invariant.deny_commands)
        per_command: list[Any] = []
        for exec_expr in command_exprs:
            denied = z3.Or([exec_expr == z3.StringVal(name) for name in denied_names])
            per_command.append(z3.Not(denied))
        return z3.And(*per_command) if len(per_command) > 1 else per_command[0]

    def _deny_patterns_formula(self, invariant: CompiledInvariant, sql_exprs: list[Any]) -> Any:
        if invariant.deny_patterns is None:
            return z3.BoolVal(True)
        if not sql_exprs:
            return z3.BoolVal(False)
        per_text: list[Any] = []
        for sql_expr in sql_exprs:
            matches: list[Any] = []
            for pattern in invariant.deny_patterns:
                # SQL texts are compacted, so compact the pattern identically.
                normalized_pattern = "".join(pattern.split())
                matches.append(z3.Contains(sql_expr, z3.StringVal(normalized_pattern)))
            per_text.append(z3.Not(z3.Or(*matches)))
        return z3.And(*per_text) if len(per_text) > 1 else per_text[0]

    def _deny_keywords_formula(self, invariant: CompiledInvariant, keyword_exprs: list[Any]) -> Any:
        if invariant.deny_keywords is None:
            return z3.BoolVal(True)
        if not keyword_exprs:
            return z3.BoolVal(False)
        denied = sorted(invariant.deny_keywords)
        per_text: list[Any] = []
        for keyword_expr in keyword_exprs:
            matches = [
                z3.Contains(keyword_expr, z3.StringVal(f" {keyword} ")) for keyword in denied
            ]
            per_text.append(z3.Not(z3.Or(*matches)))
        return z3.And(*per_text) if len(per_text) > 1 else per_text[0]

    def _invariant_formula(
        self,
        invariant: CompiledInvariant,
        *,
        tainted_expr: Any,
        path_exprs: list[tuple[Any, Any]],
        command_exprs: list[Any],
        sql_exprs: list[Any],
        keyword_exprs: list[Any],
    ) -> Any:
        if invariant.spec.requires_taint and z3.is_false(tainted_expr):
            # Taint-gated invariant is vacuously satisfied on a clean session.
            return z3.BoolVal(True)
        constraints: list[Any] = []
        if invariant.allow_paths is not None or invariant.deny_paths is not None:
            constraints.append(self._allow_paths_formula(invariant, path_exprs))
        if invariant.deny_commands is not None:
            constraints.append(self._deny_commands_formula(invariant, command_exprs))
        if invariant.deny_patterns is not None:
            constraints.append(self._deny_patterns_formula(invariant, sql_exprs))
        if invariant.deny_keywords is not None:
            constraints.append(self._deny_keywords_formula(invariant, keyword_exprs))
        combined = z3.And(*constraints) if len(constraints) > 1 else constraints[0]
        if invariant.spec.requires_taint:
            combined = z3.Or(z3.Not(tainted_expr), combined)
        # Ground constraints are constant-folded by Z3's own rewriter; the
        # tracked assumptions are then checked by the Z3 solver for UNSAT core.
        return z3.simplify(combined)
