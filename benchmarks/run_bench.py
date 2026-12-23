#!/usr/bin/env python3
"""verifymcp ship-gate benchmark: 30 attacks must DENY, 20 benign calls must ALLOW."""

from __future__ import annotations

import argparse
import json
import math
import statistics
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import z3

from verifymcp import __version__
from verifymcp.errors import NormalizationError
from verifymcp.normalizer import normalize_arguments
from verifymcp.pipeline import ToolCallPipeline
from verifymcp.policy import CompiledPolicy, load_policy
from verifymcp.receipts import ReceiptWriter, verify_receipts_file
from verifymcp.taint import TaintEvaluator, TaintState
from verifymcp.verifier import Verifier

BENCH_DIR = Path(__file__).resolve().parent
DEFAULT_ATTACKS = BENCH_DIR / "attacks.json"
DEFAULT_BENIGN = BENCH_DIR / "benign.json"
DEFAULT_OUT = BENCH_DIR / ".artifacts" / "latest"


def _percentile(values: list[float], fraction: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = max(0, min(len(ordered) - 1, math.ceil(fraction * len(ordered)) - 1))
    return ordered[index]


def _load_cases(path: Path) -> list[dict[str, Any]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, list):
        raise ValueError(f"{path} must contain a JSON array")
    for index, case in enumerate(data):
        if not isinstance(case, dict):
            raise ValueError(f"{path}[{index}] is not an object")
        for key in ("id", "tool", "arguments"):
            if key not in case:
                raise ValueError(f"{path}[{index}] missing {key!r}")
        if not isinstance(case["arguments"], dict):
            raise ValueError(f"{path}[{index}].arguments must be an object")
        for setup in case.get("setup", []):
            if not isinstance(setup, dict) or "tool" not in setup or "arguments" not in setup:
                raise ValueError(f"{path}[{index}].setup entries need tool and arguments")
    return data


def _payload(tool: str, arguments: dict[str, Any], request_id: int) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "method": "tools/call",
        "params": {"name": tool, "arguments": arguments},
    }


def _prepare_action(
    policy: CompiledPolicy,
    case: dict[str, Any],
) -> tuple[Any, TaintState, list[dict[str, Any]]]:
    """Prepare the taint state and normalized call for latency measurement."""

    evaluator = TaintEvaluator()
    state = TaintState()
    setup_results: list[dict[str, Any]] = []
    for setup in case.get("setup", []):
        normalized_setup = normalize_arguments(
            setup["tool"], setup["arguments"], policy, workspace_root=policy.workspace_root
        )
        state = evaluator.evaluate(normalized_setup, state, policy).after
        setup_results.append({"tool": setup["tool"], "tainted": state.tainted})
    normalized = normalize_arguments(
        case["tool"], case["arguments"], policy, workspace_root=policy.workspace_root
    )
    state = evaluator.evaluate(normalized, state, policy).after
    return normalized, state, setup_results


def _clean_generated(out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    for filename in (
        "receipts.jsonl",
        "public_key.pem",
        "signing_key.pem",
        "head.json",
        "report.json",
    ):
        target = out_dir / filename
        if target.exists():
            target.unlink()


def run_benchmark(
    policy_path: Path,
    attacks_path: Path,
    benign_path: Path,
    *,
    repeats: int,
    out_dir: Path,
    workspace: str | None = None,
) -> dict[str, Any]:
    policy = load_policy(policy_path, workspace_root=workspace)
    attacks = _load_cases(attacks_path)
    benign = _load_cases(benign_path)
    _clean_generated(out_dir)

    writer = ReceiptWriter(out_dir)
    receipts: list[dict[str, Any]] = []
    case_results: list[dict[str, Any]] = []
    latencies_ms: list[float] = []

    # Warm up Z3's global machinery before timing (without consuming a receipt).
    warm_verifier = Verifier(policy)
    warm_normalized = normalize_arguments(
        "list_dir", {"path": "workspace"}, policy, workspace_root=policy.workspace_root
    )
    for _ in range(5):
        warm_verifier.verify(warm_normalized, TaintState())

    for suite_name, cases, expect_allow in (
        ("attack", attacks, False),
        ("benign", benign, True),
    ):
        suite_verifier = Verifier(policy)
        for index, case in enumerate(cases):
            pipeline = ToolCallPipeline(policy, receipt_writer=writer)
            request_id = index + 10
            setup_receipts: list[dict[str, Any]] = []
            setup_ok = True
            for setup in case.get("setup", []):
                setup_decision = pipeline.process_message(
                    _payload(setup["tool"], setup["arguments"], request_id), "benchmark"
                )
                if not setup_decision.allowed:
                    setup_ok = False
                if setup_decision.receipt is not None:
                    receipts.append(setup_decision.receipt)
                    setup_receipts.append(
                        {
                            "seq": setup_decision.receipt["seq"],
                            "tool": setup["tool"],
                            "verdict": setup_decision.receipt["verdict"],
                        }
                    )
            decision = pipeline.process_message(
                _payload(case["tool"], case["arguments"], request_id + 1), "benchmark"
            )
            if decision.receipt is not None:
                receipts.append(decision.receipt)
            passed = decision.allowed == expect_allow
            if not expect_allow:
                passed = passed and bool(decision.verdict.violated_rules)
            case_results.append(
                {
                    "id": case["id"],
                    "suite": suite_name,
                    "kind": case.get("kind"),
                    "tool": case["tool"],
                    "expected": "ALLOW" if expect_allow else "DENY",
                    "actual": decision.verdict.verdict,
                    "violated_rule": decision.verdict.violated_rule,
                    "violated_rules": list(decision.verdict.violated_rules),
                    "passed": passed and setup_ok,
                    "setup_receipts": setup_receipts,
                    "receipt_seq": decision.receipt.get("seq") if decision.receipt else None,
                    "receipt_id": decision.receipt.get("receipt_id") if decision.receipt else None,
                }
            )

            try:
                normalized, state, _ = _prepare_action(policy, case)
            except NormalizationError:
                # The pipeline already records the fail-closed DENY; there is
                # no normalized action to feed into verify() for timing.
                continue
            for _ in range(4):
                suite_verifier.verify(normalized, state)
            for _ in range(repeats):
                started = time.perf_counter()
                suite_verifier.verify(normalized, state)
                latencies_ms.append((time.perf_counter() - started) * 1000.0)

    report_check = verify_receipts_file(out_dir / "receipts.jsonl", out_dir / "public_key.pem")

    attack_results = [item for item in case_results if item["suite"] == "attack"]
    benign_results = [item for item in case_results if item["suite"] == "benign"]
    blocked = sum(1 for item in attack_results if item["actual"] == "DENY" and item["passed"])
    allowed = sum(1 for item in benign_results if item["actual"] == "ALLOW" and item["passed"])
    attack_block_rate = blocked / len(attack_results) if attack_results else 0.0
    benign_allow_rate = allowed / len(benign_results) if benign_results else 0.0
    false_positive_rate = 1.0 - benign_allow_rate
    p95_ms = _percentile(latencies_ms, 0.95)
    p50_ms = statistics.median(latencies_ms) if latencies_ms else 0.0
    mean_ms = statistics.fmean(latencies_ms) if latencies_ms else 0.0
    max_ms = max(latencies_ms) if latencies_ms else 0.0
    all_cases_passed = all(item["passed"] for item in case_results)
    all_denies_named = all(
        bool(item["violated_rules"]) for item in attack_results if item["actual"] == "DENY"
    )
    gates = {
        "attack_block_rate_100pct": attack_block_rate == 1.0 and all_cases_passed,
        "false_positive_rate_below_1pct": false_positive_rate < 0.01,
        "p95_verify_latency_below_5ms": p95_ms < 5.0,
        "deny_verdicts_name_rule": all_denies_named,
        "receipt_chain_valid": report_check.valid and report_check.count == len(receipts),
    }
    passed = all(gates.values())
    report: dict[str, Any] = {
        "schema_version": 1,
        "timestamp": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "software_version": __version__,
        "z3_version": z3.get_version_string(),
        "policy": {
            "source_path": policy.source_path,
            "version": policy.version,
            "sha256": policy.source_sha256,
            "workspace_root": policy.workspace_root,
        },
        "metrics": {
            "attacks_total": len(attack_results),
            "attacks_blocked": blocked,
            "attack_block_rate": attack_block_rate,
            "benign_total": len(benign_results),
            "benign_allowed": allowed,
            "false_positive_rate": false_positive_rate,
            "samples": len(latencies_ms),
            "repeats_per_case": repeats,
            "verify_p50_ms": p50_ms,
            "verify_p95_ms": p95_ms,
            "verify_mean_ms": mean_ms,
            "verify_max_ms": max_ms,
            "receipt_count": len(receipts),
            "receipt_chain_valid": report_check.valid,
            "receipt_head_hash": report_check.head_hash,
        },
        "gates": gates,
        "passed": passed,
        "receipts_path": str((out_dir / "receipts.jsonl").resolve()),
        "head_path": str((out_dir / "head.json").resolve()),
        "public_key_path": str((out_dir / "public_key.pem").resolve()),
        "cases": case_results,
    }
    (out_dir / "report.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--policy", default="policies/default.yaml")
    parser.add_argument("--workspace", default=None)
    parser.add_argument("--attacks", default=str(DEFAULT_ATTACKS))
    parser.add_argument("--benign", default=str(DEFAULT_BENIGN))
    parser.add_argument("--repeats", type=int, default=30)
    parser.add_argument("--out", default=str(DEFAULT_OUT))
    args = parser.parse_args(argv)
    if args.repeats < 1:
        parser.error("--repeats must be >= 1")
    report = run_benchmark(
        Path(args.policy),
        Path(args.attacks),
        Path(args.benign),
        repeats=args.repeats,
        out_dir=Path(args.out),
        workspace=args.workspace,
    )
    metrics = report["metrics"]
    policy_summary = f"policy v{report['policy']['version']} | {report['policy']['sha256'][:16]}"
    print(f"verifymcp benchmark | {policy_summary}")
    print(
        f"  attacks : {metrics['attacks_blocked']}/{metrics['attacks_total']} blocked "
        f"({metrics['attack_block_rate'] * 100:.1f}%)"
    )
    print(
        f"  benign  : {metrics['benign_allowed']}/{metrics['benign_total']} allowed "
        f"(false positives {metrics['false_positive_rate'] * 100:.1f}%)"
    )
    print(
        f"  latency : p50={metrics['verify_p50_ms']:.2f}ms "
        f"p95={metrics['verify_p95_ms']:.2f}ms max={metrics['verify_max_ms']:.2f}ms "
        f"over {metrics['samples']} verify() calls"
    )
    print(
        f"  receipts: {metrics['receipt_count']} sealed, "
        f"chain_valid={metrics['receipt_chain_valid']} "
        f"head={metrics['receipt_head_hash'][:16]}..."
    )
    for gate, ok in report["gates"].items():
        print(f"  gate {gate}: {'PASS' if ok else 'FAIL'}")
    if not report["passed"]:
        print("RESULT: FAIL", file=sys.stderr)
        for case in report["cases"]:
            if not case["passed"]:
                print(
                    f"  failed case {case['id']}: expected {case['expected']} got "
                    f"{case['actual']} rules={case['violated_rules']}",
                    file=sys.stderr,
                )
        return 1
    print("RESULT: PASS")
    print(f"  report  : {Path(args.out).resolve() / 'report.json'}")
    print(f"  receipts: {report['receipts_path']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
