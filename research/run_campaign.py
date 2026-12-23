"""Run the 25,000-case research campaign and write summary JSON.

This runner records per-category counts, pass counts, and wall-clock time for
an independent evaluation record. It is independent of pytest so the same
evidence can be collected without test-runner overhead.
"""

from __future__ import annotations

import json
import time
from pathlib import Path

from campaign_cases import (
    CASES_PER_CATEGORY,
    EVALUATOR,
    POLICY,
    ROOT,
    check_json_case,
    decoded_path_present,
    decide,
    encoding_case,
    expected_taint_from_setups,
    glob_agrees,
    glob_case,
    path_case,
    safe_allow,
    safe_deny,
    taint_case,
)
from verifymcp.normalizer import normalize_arguments
from verifymcp.taint import TaintState

OUT = ROOT / "research" / "results" / "campaign.json"


def run() -> dict[str, object]:
    results: dict[str, object] = {
        "cases_per_category": CASES_PER_CATEGORY,
        "categories": {},
        "fail_closed_timeouts": 0,
    }
    total = 0
    passed = 0
    for name in (
        "path_confinement",
        "taint_monotonic_and_trifecta",
        "encoded_attack_normalization",
        "python_z3_glob_agreement",
        "strict_json_roundtrip_and_rejection",
    ):
        started = time.perf_counter()
        ok = 0
        timeouts = 0
        for index in range(CASES_PER_CATEGORY):
            if name == "path_confinement":
                path, expected = path_case(index)
                mode = index % 6
                decoded_ok = mode not in (3, 4, 5) or decoded_path_present(
                    path, f"etc/passwd_{index}.txt"
                )
                verdict, _ = decide("read_file", {"path": path})
                good = decoded_ok
                if expected == "ALLOW":
                    good = good and safe_allow(verdict)
                    timeouts += int(verdict.violated_rule == "solver_timeout")
                else:
                    good = good and safe_deny(verdict, "workspace_jail")
                    timeouts += int(verdict.violated_rule == "solver_timeout")
            elif name == "taint_monotonic_and_trifecta":
                setups, final_tool, final_args, outbound = taint_case(index)
                oracle_secret, oracle_untrusted = expected_taint_from_setups(setups)
                state = TaintState()
                good = True
                for tool, args in setups:
                    normalized = normalize_arguments(tool, args, POLICY, workspace_root=str(ROOT))
                    after = EVALUATOR.evaluate(normalized, state, POLICY).after
                    good = good and after.taint_secret >= state.taint_secret
                    good = good and after.taint_untrusted >= state.taint_untrusted
                    state = after
                good = good and state.taint_secret == oracle_secret
                good = good and state.taint_untrusted == oracle_untrusted
                before = oracle_secret or oracle_untrusted
                verdict, transition = decide(final_tool, final_args, state)
                expected_allow = not (outbound and before)
                if expected_allow:
                    good = good and safe_allow(verdict)
                    timeouts += int(verdict.violated_rule == "solver_timeout")
                else:
                    good = good and safe_deny(verdict, "lethal_trifecta_violation")
                    timeouts += int(verdict.violated_rule == "solver_timeout")
                good = good and transition.after.tainted >= before
            elif name == "encoded_attack_normalization":
                kind, payload = encoding_case(index)
                decoded_ok = True
                if kind == "path":
                    mode = (index // 2) % 6
                    decoded_ok = mode == 5 or decoded_path_present(
                        payload, f"etc/secret_{index}.txt"
                    )
                    verdict, _ = decide("read_file", {"path": payload})
                    good = decoded_ok and safe_deny(verdict, "workspace_jail")
                else:
                    verdict, _ = decide("query_db", {"sql": payload})
                    good = safe_deny(verdict, "no_destructive_sql")
                timeouts += int(verdict.violated_rule == "solver_timeout")
            elif name == "python_z3_glob_agreement":
                pattern, value = glob_case(index)
                good = glob_agrees(pattern, value)
            else:
                try:
                    check_json_case(index)
                    good = True
                except AssertionError:
                    good = False
            ok += int(good)
        elapsed = time.perf_counter() - started
        results["categories"][name] = {
            "cases": CASES_PER_CATEGORY,
            "passed": ok,
            "seconds": round(elapsed, 3),
            "fail_closed_timeouts": timeouts,
        }
        results["fail_closed_timeouts"] = int(results["fail_closed_timeouts"]) + timeouts
        total += CASES_PER_CATEGORY
        passed += ok
        print(f"{name}: {ok}/{CASES_PER_CATEGORY} passed in {elapsed:.2f}s")
    results["total_cases"] = total
    results["total_passed"] = passed
    results["all_passed"] = passed == total
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(results, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"TOTAL: {passed}/{total} passed; wrote {OUT}")
    return results


if __name__ == "__main__":
    result = run()
    raise SystemExit(0 if result["all_passed"] else 1)
