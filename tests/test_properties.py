from __future__ import annotations

import base64
import contextlib
import random
from pathlib import Path

import z3

from verifymcp.normalizer import normalize_arguments
from verifymcp.policy import CompiledPolicy, compile_pattern
from verifymcp.proxy import _JsonRejected, parse_json_strict


def test_random_bytes_never_escape_strict_json_parser() -> None:
    rng = random.Random(0xC0FFEE)
    for _ in range(300):
        length = rng.randint(0, 200)
        data = bytes(rng.randrange(256) for _ in range(length))
        with contextlib.suppress(_JsonRejected):
            parse_json_strict(data)


def test_random_globs_python_and_z3_agree(tmp_path: Path) -> None:
    rng = random.Random(0x5EED)
    tokens = ["a", "b", ".", "*", "?", "**/", "**", "/", "[ab]", "[!a]"]
    path_chars = "ab./"
    workspace = str(tmp_path)
    for _ in range(15):
        pattern = "workspace/" + "".join(rng.choice(tokens) for _ in range(rng.randint(1, 6)))
        if pattern.endswith("/"):
            continue
        compiled = compile_pattern(pattern, workspace)
        for _ in range(20):
            relative = "".join(rng.choice(path_chars) for _ in range(rng.randint(1, 18)))
            path = str(tmp_path / "workspace" / relative)
            py_abs = bool(compiled.absolute.python.fullmatch(path))
            z3_abs = z3.is_true(z3.simplify(z3.InRe(z3.StringVal(path), compiled.absolute.z3)))
            assert py_abs == z3_abs, (pattern, path)


def test_randomly_encoded_paths_still_resolve_absolute(policy: CompiledPolicy) -> None:
    rng = random.Random(0xDECAF)
    seeds = ["workspace/a.txt", "../secret", "/etc/passwd", "workspace/../workspace/b"]
    for _ in range(40):
        value = rng.choice(seeds)
        layers = rng.randint(0, 3)
        for _layer in range(layers):
            mode = rng.choice(["url", "b64", "hex"])
            if mode == "url":
                from urllib.parse import quote

                value = quote(value, safe="")
            elif mode == "b64":
                value = base64.b64encode(value.encode()).decode()
            else:
                value = value.encode().hex()
        normalized = normalize_arguments(
            "read_file",
            {"path": value},
            policy,
            workspace_root=policy.workspace_root,
        )
        assert normalized.paths
        for observation in normalized.paths:
            assert Path(observation.resolved).is_absolute()
            assert not observation.resolved.startswith("~")
