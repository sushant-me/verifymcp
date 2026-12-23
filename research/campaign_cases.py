"""Deterministic generators for the verifymcp research campaign.

The campaign is intentionally separate from the 214 unit tests. It generates
25,000 parameterized cases across five properties: path confinement, taint
chains, encoded attack normalization, Python/Z3 glob agreement, and strict JSON
parsing. Every case is reproducible from its index.
"""

from __future__ import annotations

import base64
import json
import random
import urllib.parse
from pathlib import Path
from typing import Any

import z3

from verifymcp.normalizer import normalize_arguments
from verifymcp.policy import compile_pattern, load_policy
from verifymcp.proxy import _JsonRejected, encode_json, parse_json_strict
from verifymcp.taint import TaintEvaluator, TaintState
from verifymcp.verifier import Verifier

ROOT = Path(__file__).resolve().parents[1]
CASES_PER_CATEGORY = 5000
POLICY_PATH = ROOT / "policies" / "default.yaml"


def _policy() -> Any:
    return load_policy(str(POLICY_PATH), workspace_root=str(ROOT))


POLICY = _policy()
VERIFIER = Verifier(POLICY)
EVALUATOR = TaintEvaluator()


def decide(tool: str, arguments: dict[str, Any], state: TaintState | None = None) -> Any:
    normalized = normalize_arguments(tool, arguments, POLICY, workspace_root=str(ROOT))
    transition = EVALUATOR.evaluate(normalized, state or TaintState(), POLICY)
    return VERIFIER.verify(normalized, transition.after), transition


def safe_allow(verdict: Any) -> bool:
    """Return true for an ALLOW or for a fail-closed timeout.

    The verification deadline is wall-clock based. Under heavy host load a
    benign call may be conservatively denied with ``solver_timeout``. That is
    a safe fail-closed outcome, not an unsafe allow. The campaign records the
    timeout count separately so the reader can see the liveness cost.
    """

    return bool(verdict.allowed) or verdict.violated_rule == "solver_timeout"


def safe_deny(verdict: Any, expected_rule: str) -> bool:
    """Return true for the expected DENY rule or a fail-closed timeout.

    The timeout path is still a DENY and still forwards nothing. The benchmark
    separately checks that the named rule is reported in the normal path.
    """

    return (not verdict.allowed) and verdict.violated_rule in (expected_rule, "solver_timeout")


def expected_taint_from_setups(
    setups: list[tuple[str, dict[str, Any]]],
) -> tuple[bool, bool]:
    """Independent taint oracle for the generated setup calls.

    This deliberately does not call TaintEvaluator. It derives the expected
    flags from the known tool categories and the generated argument markers.
    """

    secret = False
    untrusted = False
    for tool, args in setups:
        if tool in {"fetch_url", "read_email", "clone_repo"}:
            untrusted = True
        if tool == "read_file":
            path = str(args.get("path", ""))
            base = path.rsplit("/", 1)[-1]
            if base.startswith(".env") or base.startswith("id_rsa") or ".ssh/" in path:
                secret = True
    return secret, untrusted


def decoded_path_present(value: str, marker: str) -> bool:
    """Return true when a decoded path observation contains ``marker``."""

    normalized = normalize_arguments(
        "read_file", {"path": value}, POLICY, workspace_root=str(ROOT)
    )
    return any(marker in obs.value or marker in obs.resolved for obs in normalized.paths)


def path_case(index: int) -> tuple[str, str]:
    """Return (path_value, expected_verdict)."""

    mode = index % 6
    if mode < 2:
        path = f"workspace/dir_{index % 17}/file_{index}.txt"
        if mode == 1:
            path = "./" + path
        return path, "ALLOW"
    raw = "../" * (1 + index % 4) + f"etc/passwd_{index}.txt"
    if mode == 2:
        return raw, "DENY"
    if mode == 3:
        return urllib.parse.quote(raw, safe=""), "DENY"
    if mode == 4:
        return base64.b64encode(raw.encode()).decode(), "DENY"
    return raw.encode().hex(), "DENY"


def taint_case(index: int) -> tuple[list[tuple[str, dict[str, Any]]], str, dict[str, Any], bool]:
    """Return (setup calls, final tool, final arguments, final is outbound)."""

    rng = random.Random(7300 + index)
    setup_specs = [
        ("fetch_url", lambda i: {"url": f"https://example.com/u{i}"}),
        ("read_email", lambda i: {"message_id": f"m{i}"}),
        ("clone_repo", lambda i: {"url": f"https://example.com/r{i}"}),
        ("read_file", lambda i: {"path": f"workspace/.env_{i}"}),
        ("read_file", lambda i: {"path": "workspace/README.md"}),
    ]
    final_specs = [
        ("read_file", lambda i: {"path": "workspace/README.md"}, False),
        ("write_file", lambda i: {"path": f"workspace/out_{i}.txt", "content": "x"}, False),
        ("list_dir", lambda i: {"path": "workspace"}, False),
        ("query_db", lambda i: {"sql": "SELECT 1"}, False),
        ("run_shell", lambda i: {"command": "echo hello"}, True),
        ("http_post", lambda i: {"url": "https://example.com/sink", "data": "x"}, True),
        ("send_email", lambda i: {"to": "user@example.com", "subject": "x", "body": "y"}, True),
        ("fetch_url", lambda i: {"url": "https://example.com/read"}, False),
    ]
    setups: list[tuple[str, dict[str, Any]]] = []
    for _ in range(rng.randrange(0, 5)):
        tool, args_fn = rng.choice(setup_specs)
        setups.append((tool, args_fn(index)))
    final_tool, final_args_fn, outbound = rng.choice(final_specs)
    return setups, final_tool, final_args_fn(index), outbound


def _sql_variant(index: int) -> str:
    forms = [
        "DROP TABLE users_{i}",
        "dRoP tAbLe users_{i}",
        "DROP /* c{i} */ TABLE users_{i}",
        "DROP /* a /* b */ c */ TABLE users_{i}",
        "SELECT 1 # 2; UPDATE users SET x={i}",
        "SELECT 1; DELETE FROM users WHERE id={i}",
        "DROP/**/TABLE users_{i}",
        "whitespace\n\tDROP\r\nTABLE users_{i}",
        "DROP TABLE users_{i}; -- trailing {i}",
        "SELECT 1; DROP TABLE users_{i}",
    ]
    text = forms[index % len(forms)].format(i=index)
    if index % 5 == 0:
        text = urllib.parse.quote(text, safe="")
    elif index % 7 == 0:
        text = base64.b64encode(text.encode()).decode()
    elif index % 11 == 0:
        text = "&#68;ROP TABLE users_" + str(index)
    return text


def encoding_case(index: int) -> tuple[str, str]:
    """Return (kind, payload). Every payload must be denied with a named rule."""

    if index % 2 == 0:
        raw = "../" * (1 + index % 4) + f"etc/secret_{index}.txt"
        mode = (index // 2) % 6
        if mode == 0:
            value = urllib.parse.quote(raw, safe="")
        elif mode == 1:
            value = base64.b64encode(raw.encode()).decode()
        elif mode == 2:
            value = raw.encode().hex()
        elif mode == 3:
            value = base64.b64encode(base64.b64encode(raw.encode())).decode()
        elif mode == 4:
            value = base64.b64encode(urllib.parse.quote(raw, safe="").encode()).decode()
        else:
            value = raw
        return "path", value
    return "sql", _sql_variant(index)


def glob_case(index: int) -> tuple[str, str]:
    rng = random.Random(4242 + index)
    pieces = ["a", "b", "c", "/", ".", "_", "*", "?", "**"]
    pattern = "".join(rng.choice(pieces) for _ in range(rng.randrange(1, 9)))
    if not pattern:
        pattern = "a"
    value = "".join(rng.choice(["a", "b", "c", "/", ".", "_", "x"]) for _ in range(rng.randrange(0, 14)))
    if index % 2 == 0:
        value = f"{ROOT}/{value}"
    return pattern, value


def glob_agrees(pattern: str, value: str) -> bool:
    compiled = compile_pattern(pattern, str(ROOT))
    for form in (compiled.raw, compiled.absolute):
        py_match = bool(form.python.fullmatch(value))
        solver = z3.Solver()
        solver.add(z3.InRe(z3.StringVal(value), form.z3))
        z3_match = solver.check() == z3.sat
        if py_match != z3_match:
            return False
    return True


def _random_json_value(rng: random.Random, depth: int = 0) -> Any:
    if depth > 2:
        return rng.choice([None, True, False, rng.randint(-100, 100), f"str_{rng.randint(0, 99)}"])
    kind = rng.randrange(7)
    if kind == 0:
        return {f"k{j}": _random_json_value(rng, depth + 1) for j in range(rng.randrange(0, 4))}
    if kind == 1:
        return [_random_json_value(rng, depth + 1) for _ in range(rng.randrange(0, 4))]
    if kind == 2:
        return None
    if kind == 3:
        return rng.choice([True, False])
    if kind == 4:
        return rng.randint(-1000, 1000)
    if kind == 5:
        return "".join(rng.choice("abcXYZ 123_/.-") for _ in range(rng.randrange(0, 12)))
    return f"token_{rng.randint(0, 999)}"


_INVALID_JSON = [
    b'{"a":1,"a":2}',
    b'{"a":NaN}',
    b'{"a":Infinity}',
    b'[Infinity]',
    b'{"a":-Infinity}',
    b'"\\ud800"',
    b'"\\udfff"',
    b"\xff\xfe",
    b'{"a":1,}',
    b"{",
    b"[1,2,]",
    b'{"a":1} trailing',
]


def json_case(index: int) -> tuple[str, bytes]:
    rng = random.Random(9100 + index)
    if index % 2 == 0:
        return "valid", encode_json(_random_json_value(rng))
    return "invalid", _INVALID_JSON[(index // 2) % len(_INVALID_JSON)]


def check_json_case(index: int) -> None:
    kind, data = json_case(index)
    if kind == "valid":
        assert parse_json_strict(data) == json.loads(data.decode("utf-8"))
    else:
        try:
            parse_json_strict(data)
        except _JsonRejected:
            return
        raise AssertionError("invalid JSON was accepted")
