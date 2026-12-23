#!/usr/bin/env bash
# Run the research evaluation: default tests, 25k campaign, standalone summary, and pipeline latency.
set -euo pipefail
cd "$(dirname "$0")/.."

uv sync --extra dev
uv run pytest -q
uv run pytest research/test_campaign.py -q
uv run pytest tests research/test_campaign.py -o addopts="" -q
uv run python research/run_campaign.py
uv run python research/end_to_end_latency.py
