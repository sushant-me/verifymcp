from __future__ import annotations

import copy
import re
from pathlib import Path

import pytest
import yaml
import z3

from verifymcp.errors import PolicyError
from verifymcp.policy import (
    CompiledPolicy,
    compile_pattern,
    default_policy_path,
    load_policy,
    parse_policy_bytes,
)

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def _remove_path_constraints(data: dict) -> None:
    data["invariants"][0].pop("allow_paths", None)
    data["invariants"][0].pop("deny_paths", None)


def _default_dict() -> dict:
    return yaml.safe_load((PROJECT_ROOT / "policies" / "default.yaml").read_text())


def _write(tmp_path: Path, data: dict) -> Path:
    path = tmp_path / "policy.yaml"
    path.write_text(yaml.safe_dump(data, sort_keys=False))
    return path


def test_packaged_default_matches_repository_policy() -> None:
    assert (
        default_policy_path().read_bytes()
        == (PROJECT_ROOT / "policies" / "default.yaml").read_bytes()
    )


def test_default_policy_loads_with_expected_surface(policy: CompiledPolicy) -> None:
    assert policy.version == 1
    assert policy.spec.fail_mode == "closed"
    assert policy.timeout_ms == 50
    assert "read_file" in policy.allowed_tools
    assert policy.shell_tools == frozenset({"run_shell"})
    assert [item.id for item in policy.invariants] == [
        "workspace_jail",
        "no_curl_exfil",
        "no_destructive_sql",
        "no_config_tampering",
    ]
    assert len(policy.source_sha256) == 64
    assert policy.workspace_root == str(Path(policy.workspace_root))
    assert policy.tool_outbound("http_post")
    assert policy.tool_untrusted("fetch_url")


def test_glob_compiler_matches_expected_semantics(tmp_path: Path) -> None:
    workspace = str(tmp_path)
    allow = compile_pattern("./workspace/**", workspace)
    assert allow.absolute.python.fullmatch(str(tmp_path / "workspace" / "a.txt"))
    assert allow.absolute.python.fullmatch(str(tmp_path / "workspace" / ".env"))
    assert not allow.absolute.python.fullmatch(str(tmp_path / "workspace2" / "a.txt"))
    assert not allow.absolute.python.fullmatch(str(tmp_path / "other" / "a.txt"))

    env = compile_pattern("**/.env*", workspace)
    assert env.raw.python.fullmatch(".env")
    assert env.raw.python.fullmatch("/home/user/project/.env.local")
    assert env.raw.python.fullmatch("/home/user/project/.env")
    assert not env.raw.python.fullmatch("/home/user/project/.envrc/child")

    question = compile_pattern("workspace/file?.txt", workspace)
    assert question.absolute.python.fullmatch(str(tmp_path / "workspace" / "file1.txt"))
    assert not question.absolute.python.fullmatch(str(tmp_path / "workspace" / "file10.txt"))

    classes = compile_pattern("workspace/[ab]?.log", workspace)
    assert classes.absolute.python.fullmatch(str(tmp_path / "workspace" / "a1.log"))
    assert not classes.absolute.python.fullmatch(str(tmp_path / "workspace" / "c1.log"))

    negated = compile_pattern("workspace/[!a]*.log", workspace)
    assert negated.absolute.python.fullmatch(str(tmp_path / "workspace" / "b.log"))
    assert not negated.absolute.python.fullmatch(str(tmp_path / "workspace" / "a.log"))


def test_relative_escape_pattern_is_not_resolved_to_parent_tree(tmp_path: Path) -> None:
    escape = compile_pattern("../**", str(tmp_path))
    inside = str(tmp_path / "workspace" / "a.txt")
    assert not escape.raw.python.fullmatch(inside)
    assert not escape.absolute.python.fullmatch(inside)
    assert escape.raw.python.fullmatch("../secret.txt")
    assert escape.raw.python.fullmatch("../../secret.txt")


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d.update(fail_mode="open"),
        lambda d: d.update(timeout_ms=51),
        lambda d: d.update(timeout_ms=0),
        lambda d: d.pop("allowed_tools"),
        lambda d: d.update(unknown_field=True),
        lambda d: d.update(allowed_tools=[]),
        lambda d: d["invariants"][0].update(tools=["not_allowed"]),
        lambda d: d["invariants"][0].update(id="tool_not_allowed"),
        lambda d: d["invariants"][0].update(id="Bad-ID"),
        lambda d: d["invariants"][0].update(id=d["invariants"][1]["id"]),
        lambda d: d["invariants"][0].update(deny_commands=["curl"]),
        _remove_path_constraints,
        lambda d: d["shell_tools"].append("not_allowed"),
        lambda d: d["taint_rules"]["outbound_tools"].append("no_such_tool"),
        lambda d: d.update(path_fields=["local_file", "LOCAL_FILE"]),
        lambda d: d.update(path_fields=["bad name"]),
        lambda d: d["invariants"][0].update(deny_paths=[]),
        lambda d: d["invariants"][2].update(deny_keywords=["DROP TABLE"]),
    ],
)
def test_invalid_policies_are_rejected(tmp_path: Path, mutate) -> None:
    data = _default_dict()
    mutate(data)
    with pytest.raises(PolicyError):
        parse_policy_bytes(yaml.safe_dump(data).encode(), workspace_root=str(tmp_path))


def test_invalid_yaml_and_missing_policy_file(tmp_path: Path) -> None:
    with pytest.raises(PolicyError, match="invalid YAML"):
        parse_policy_bytes(b"version: [unterminated", workspace_root=str(tmp_path))
    with pytest.raises(PolicyError, match="YAML mapping"):
        parse_policy_bytes(b"- just\n- a list\n", workspace_root=str(tmp_path))
    with pytest.raises(PolicyError, match="cannot read policy"):
        load_policy(tmp_path / "missing.yaml", workspace_root=str(tmp_path))


def test_policy_digest_changes_with_comment(tmp_path: Path) -> None:
    first = _default_dict()
    second = copy.deepcopy(first)
    one = parse_policy_bytes(yaml.safe_dump(first).encode(), workspace_root=str(tmp_path))
    two = parse_policy_bytes(
        (yaml.safe_dump(second) + "\n# a comment\n").encode(), workspace_root=str(tmp_path)
    )
    assert one.source_sha256 != two.source_sha256


def test_glob_compiler_rejects_reversed_character_range(tmp_path: Path) -> None:
    with pytest.raises(PolicyError, match="invalid character range"):
        compile_pattern("workspace/[z-a]", str(tmp_path))


def test_workspace_override_is_realpathed(tmp_path: Path) -> None:
    workspace = tmp_path / "nested" / ".." / "workspace"
    workspace.mkdir(parents=True)
    policy = load_policy(PROJECT_ROOT / "policies" / "default.yaml", workspace_root=str(workspace))
    assert policy.workspace_root == str(workspace.resolve())
    assert re.fullmatch(r"/.*", policy.workspace_root)


def test_python_and_z3_glob_engines_agree(tmp_path: Path) -> None:
    workspace = str(tmp_path)
    patterns = [
        "workspace/**/*.py",
        "**/.env*",
        "workspace/file?.txt",
        "workspace/[ab]*.log",
        "/tmp/**",
        "../**",
        "**/.github/workflows/*.yml",
    ]
    paths = [
        str(tmp_path / "workspace" / "a.py"),
        str(tmp_path / "workspace" / "sub" / "a.py"),
        str(tmp_path / "workspace" / "file1.txt"),
        str(tmp_path / "workspace" / "file10.txt"),
        str(tmp_path / "workspace" / "a1.log"),
        str(tmp_path / "workspace" / "c1.log"),
        "/tmp/project/.vscode/settings.json",
        "/home/user/.env.local",
        ".env",
        "../secret",
        "../../secret",
        str(tmp_path / "workspace" / ".github" / "workflows" / "ci.yml"),
        str(tmp_path / "workspace2" / "file.py"),
    ]
    for pattern in patterns:
        compiled = compile_pattern(pattern, workspace)
        for path in paths:
            py_abs = bool(compiled.absolute.python.fullmatch(path))
            z3_abs = z3.is_true(z3.simplify(z3.InRe(z3.StringVal(path), compiled.absolute.z3)))
            assert py_abs == z3_abs, ("absolute", pattern, path, py_abs, z3_abs)
            py_raw = bool(compiled.raw.python.fullmatch(path))
            z3_raw = z3.is_true(z3.simplify(z3.InRe(z3.StringVal(path), compiled.raw.z3)))
            assert py_raw == z3_raw, ("raw", pattern, path, py_raw, z3_raw)
