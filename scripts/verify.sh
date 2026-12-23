#!/usr/bin/env bash
# Reproducible full verification: dependencies, format/lint/types, tests, benchmark, receipts.
set -euo pipefail
cd "$(dirname "$0")/.."

uv sync --extra dev
uv run ruff format --check src tests benchmarks examples
uv run ruff check src tests benchmarks examples
uv run mypy src
uv run pytest -q
uv run python benchmarks/run_bench.py --policy policies/default.yaml --repeats 30
uv run verifymcp verify-receipts benchmarks/.artifacts/latest/receipts.jsonl
echo "verifymcp verification: PASS"
