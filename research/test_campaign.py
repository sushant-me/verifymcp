"""Pytest wrapper for the 25,000-case research campaign.

Run explicitly with: uv run pytest research/test_campaign.py -q
It is outside pytest's default `tests` path so the normal release verification
stays fast.
"""

from __future__ import annotations

import pytest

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


@pytest.mark.parametrize("index", range(CASES_PER_CATEGORY))
def test_path_confinement(index: int) -> None:
    path, expected = path_case(index)
    mode = index % 6
    if mode in (3, 4, 5):
        assert decoded_path_present(path, f"etc/passwd_{index}.txt")
    verdict, _ = decide("read_file", {"path": path})
    if expected == "ALLOW":
        assert safe_allow(verdict)
    else:
        assert safe_deny(verdict, "workspace_jail")


@pytest.mark.parametrize("index", range(CASES_PER_CATEGORY))
def test_taint_monotonic_and_trifecta(index: int) -> None:
    setups, final_tool, final_args, outbound = taint_case(index)
    oracle_secret, oracle_untrusted = expected_taint_from_setups(setups)
    state = TaintState()
    for tool, args in setups:
        normalized = normalize_arguments(tool, args, POLICY, workspace_root=str(ROOT))
        after = EVALUATOR.evaluate(normalized, state, POLICY).after
        assert after.taint_secret >= state.taint_secret
        assert after.taint_untrusted >= state.taint_untrusted
        state = after
    assert state.taint_secret == oracle_secret
    assert state.taint_untrusted == oracle_untrusted
    before = oracle_secret or oracle_untrusted
    verdict, transition = decide(final_tool, final_args, state)
    expected_allow = not (outbound and before)
    if expected_allow:
        assert safe_allow(verdict)
    else:
        assert safe_deny(verdict, "lethal_trifecta_violation")
    assert transition.after.tainted >= before


@pytest.mark.parametrize("index", range(CASES_PER_CATEGORY))
def test_encoded_attack_normalization(index: int) -> None:
    kind, payload = encoding_case(index)
    if kind == "path":
        mode = (index // 2) % 6
        if mode != 5:
            assert decoded_path_present(payload, f"etc/secret_{index}.txt")
        verdict, _ = decide("read_file", {"path": payload})
        assert safe_deny(verdict, "workspace_jail")
    else:
        verdict, _ = decide("query_db", {"sql": payload})
        assert safe_deny(verdict, "no_destructive_sql")


@pytest.mark.parametrize("index", range(CASES_PER_CATEGORY))
def test_python_z3_glob_agreement(index: int) -> None:
    pattern, value = glob_case(index)
    assert glob_agrees(pattern, value)


@pytest.mark.parametrize("index", range(CASES_PER_CATEGORY))
def test_strict_json_roundtrip_and_rejection(index: int) -> None:
    check_json_case(index)
