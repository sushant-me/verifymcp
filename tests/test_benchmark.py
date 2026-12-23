from __future__ import annotations

import importlib.util
from pathlib import Path

from verifymcp.receipts import verify_receipts_file

PROJECT_ROOT = Path(__file__).resolve().parents[1]
BENCH_SCRIPT = PROJECT_ROOT / "benchmarks" / "run_bench.py"


def _load_runner():
    spec = importlib.util.spec_from_file_location("run_bench_for_test", BENCH_SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_benchmark_ship_gates_pass_with_small_repeat_count(tmp_path: Path) -> None:
    runner = _load_runner()
    out = tmp_path / "bench-out"
    report = runner.run_benchmark(
        PROJECT_ROOT / "policies" / "default.yaml",
        PROJECT_ROOT / "benchmarks" / "attacks.json",
        PROJECT_ROOT / "benchmarks" / "benign.json",
        repeats=3,
        out_dir=out,
    )
    assert report["passed"], report["gates"]
    attacks = runner._load_cases(PROJECT_ROOT / "benchmarks" / "attacks.json")
    benign = runner._load_cases(PROJECT_ROOT / "benchmarks" / "benign.json")
    assert report["metrics"]["attacks_total"] == len(attacks)
    assert report["metrics"]["benign_total"] == len(benign)
    assert report["metrics"]["attacks_blocked"] == len(attacks)
    assert report["metrics"]["benign_allowed"] == len(benign)
    assert report["metrics"]["attack_block_rate"] == 1.0
    assert report["metrics"]["false_positive_rate"] == 0.0
    assert report["metrics"]["receipt_chain_valid"] is True
    assert len(report["cases"]) == len(attacks) + len(benign)
    assert all(case["passed"] for case in report["cases"])
    assert all(case["violated_rules"] for case in report["cases"] if case["suite"] == "attack")
    assert (out / "report.json").exists()
    check = verify_receipts_file(out / "receipts.jsonl", out / "public_key.pem")
    assert check.valid and check.count == report["metrics"]["receipt_count"]
