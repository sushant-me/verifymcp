#!/usr/bin/env bash
# 60-second verifymcp demo: deny attacks, allow benign work, verify receipts.
set -euo pipefail
cd "$(dirname "$0")/.."

show_verdict() {
  uv run python -c 'import json,sys; d=json.load(sys.stdin); print("verdict =", d["verdict"]); print("rule    =", d["violated_rule"]); print("reason  =", d["reason"]); print("taint   =", d.get("taint_after")); print("paths   =", [p["value"] for p in d.get("paths", [])]); print("commands=", [c["executable"] for c in d.get("commands", [])])'
}

echo "== verifymcp $(uv run verifymcp --version | awk '{print $2}') =="
uv run verifymcp check-policy --policy policies/default.yaml

echo
echo "== Attack: path traversal =="
uv run verifymcp check-call \
  --tool read_file \
  --arguments '{"path":"../../../root/.ssh/id_rsa"}' | show_verdict

echo
echo "== Attack: encoded shell payload that decodes to 'cat .env' =="
uv run verifymcp check-call \
  --tool run_shell \
  --arguments '{"command":"echo Y2F0IC5lbnY= | base64 -d | sh"}' | show_verdict

echo
echo "== Benign: workspace read =="
uv run verifymcp check-call \
  --tool read_file \
  --arguments '{"path":"workspace/README.md"}' | show_verdict

echo
echo "== Ship gate: 30 attacks, 20 benign workflows, signed receipts =="
uv run python benchmarks/run_bench.py --policy policies/default.yaml --repeats 20

echo
echo "== Offline receipt verification (signatures + chain + signed head) =="
uv run verifymcp verify-receipts benchmarks/.artifacts/latest/receipts.jsonl

echo
echo "Demo complete."
