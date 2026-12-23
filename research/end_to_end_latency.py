"""Measure full ToolCallPipeline.process_message latency including receipt fsync.

This is intentionally separate from the Z3 verification-stage benchmark in
benchmarks/run_bench.py. Run: uv run python research/end_to_end_latency.py
"""

from __future__ import annotations

import json
import math
import statistics
import tempfile
import time
from pathlib import Path

from verifymcp.pipeline import ToolCallPipeline
from verifymcp.policy import load_policy

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "research" / "results" / "end_to_end_latency.json"


def percentile(values: list[float], fraction: float) -> float:
    ordered = sorted(values)
    index = max(0, min(len(ordered) - 1, math.ceil(fraction * len(ordered)) - 1))
    return ordered[index]


def main() -> None:
    policy = load_policy(str(ROOT / "policies" / "default.yaml"), workspace_root=str(ROOT))
    payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "read_file", "arguments": {"path": "workspace/README.md"}},
    }
    with tempfile.TemporaryDirectory(prefix="verifymcp-e2e-") as audit:
        pipeline = ToolCallPipeline(policy, workspace_root=str(ROOT), audit_dir=audit)
        for _ in range(20):
            decision = pipeline.process_message(payload)
            if not decision.allowed:
                raise SystemExit(f"warmup call denied: {decision.verdict}")
        samples: list[float] = []
        for i in range(200):
            payload["id"] = i + 1
            started = time.perf_counter()
            decision = pipeline.process_message(payload)
            elapsed = (time.perf_counter() - started) * 1000.0
            if not decision.allowed:
                raise SystemExit(f"call {i} denied: {decision.verdict}")
            samples.append(elapsed)
    report = {
        "calls": len(samples),
        "scope": "ToolCallPipeline.process_message including normalization, taint, Z3 verification, signing, JSONL append, fsync, and signed head update",
        "p50_ms": round(percentile(samples, 0.50), 3),
        "p95_ms": round(percentile(samples, 0.95), 3),
        "p99_ms": round(percentile(samples, 0.99), 3),
        "mean_ms": round(statistics.mean(samples), 3),
        "max_ms": round(max(samples), 3),
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
