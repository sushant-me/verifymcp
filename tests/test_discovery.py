from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from verifymcp.cli import main as cli_main
from verifymcp.discovery import (
    DiscoveredTool,
    DiscoveryError,
    classify_tool,
    discover_server_tools,
    policy_coverage,
    run_self_audit,
    sample_arguments,
    synthesize_policy,
)
from verifymcp.policy import load_policy

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def _tool(name: str, properties: dict[str, str], description: str = "") -> DiscoveredTool:
    return DiscoveredTool(
        name=name,
        description=description,
        input_schema={
            "type": "object",
            "properties": {key: {"type": value} for key, value in properties.items()},
        },
    )


def _mock_tools() -> list[DiscoveredTool]:
    return [
        _tool("read_file", {"path": "string"}, "Pretend to read a file."),
        _tool("write_file", {"path": "string", "content": "string"}, "Pretend to write a file."),
        _tool("delete_file", {"path": "string"}, "Pretend to delete a file."),
        _tool("list_dir", {"path": "string"}, "Pretend to list a directory."),
        _tool("run_shell", {"command": "string"}, "Pretend to run a shell command."),
        _tool("query_db", {"sql": "string"}, "Pretend to run a read-only query."),
        _tool("fetch_url", {"url": "string"}, "Pretend to fetch a URL."),
        _tool("read_email", {"folder": "string"}, "Pretend to read email."),
        _tool("clone_repo", {"url": "string"}, "Pretend to clone a repository."),
        _tool("http_post", {"url": "string", "data": "string"}, "Pretend to POST data."),
        _tool("send_email", {"to": "string", "body": "string"}, "Pretend to send email."),
    ]


def test_classification_of_representative_tools() -> None:
    profiles = {tool.name: classify_tool(tool) for tool in _mock_tools()}
    assert profiles["read_file"].kind == "path"
    assert profiles["write_file"].path_fields == ("path",)
    assert profiles["delete_file"].kind == "path"
    assert profiles["list_dir"].kind == "path"
    assert profiles["run_shell"].kind == "shell"
    assert profiles["run_shell"].outbound is True
    assert profiles["query_db"].kind == "sql"
    assert profiles["fetch_url"].kind == "untrusted"
    assert profiles["read_email"].kind == "untrusted"
    assert profiles["fetch_url"].untrusted is True
    assert profiles["clone_repo"].untrusted is True
    assert profiles["http_post"].kind == "outbound"
    assert profiles["http_post"].outbound is True
    assert profiles["send_email"].kind == "outbound"
    assert profiles["send_email"].outbound is True
    assert profiles["read_email"].outbound is False


def test_classification_of_unknown_tool_is_other() -> None:
    profile = classify_tool(_tool("weather_report", {"city": "string"}, "Return weather"))
    assert profile.kind == "other"
    assert profile.untrusted is False
    assert profile.outbound is False


def test_synthesis_builds_policy_and_validates_it() -> None:
    result = synthesize_policy(_mock_tools())
    data = result.policy_data
    assert data["allowed_tools"] == [tool.name for tool in _mock_tools()]
    assert data["shell_tools"] == ["run_shell"]
    assert data["taint_rules"]["untrusted_tools"] == ["fetch_url", "read_email", "clone_repo"]
    assert data["taint_rules"]["outbound_tools"] == ["run_shell", "http_post", "send_email"]
    assert [item["id"] for item in data["invariants"]] == [
        "workspace_jail",
        "no_curl_exfil",
        "no_destructive_sql",
        "no_config_tampering",
    ]
    assert data["path_fields"] == ["path"]
    assert result.unclassified_tools == ()


def test_unknown_tool_is_excluded_by_default_and_can_be_included() -> None:
    tools = [_tool("read_file", {"path": "string"}), _tool("opaque_tool", {"value": "string"})]
    strict = synthesize_policy(tools)
    assert strict.unclassified_tools == ("opaque_tool",)
    assert strict.policy_data["allowed_tools"] == ["read_file"]

    included = synthesize_policy(tools, include_unclassified=True)
    assert included.unclassified_tools == ("opaque_tool",)
    assert included.policy_data["allowed_tools"] == ["read_file", "opaque_tool"]

    with pytest.raises(DiscoveryError, match="no tools could be classified"):
        synthesize_policy([_tool("opaque_tool", {"value": "string"})])


def test_sample_arguments_cover_field_roles() -> None:
    profiles = {tool.name: classify_tool(tool) for tool in _mock_tools()}
    read_file = sample_arguments(profiles["read_file"])
    assert read_file == {"path": "workspace/probe.txt"}
    sql = sample_arguments(profiles["query_db"])
    assert sql == {"sql": "SELECT 1"}
    shell = sample_arguments(profiles["run_shell"])
    assert shell == {"command": "echo hello"}
    url = sample_arguments(profiles["fetch_url"])
    assert url == {"url": "https://example.com/read"}
    attack = sample_arguments(profiles["read_file"], attack_path="../../etc/passwd")
    assert attack == {"path": "../../etc/passwd"}


def test_self_audit_passes_for_mock_tool_set(tmp_path: Path) -> None:
    synthesis = synthesize_policy(_mock_tools())
    policy_path = tmp_path / "generated.yaml"
    policy_path.write_text(synthesis.policy_yaml, encoding="utf-8")
    audit = run_self_audit(policy_path, synthesis.profiles, workspace_root=str(PROJECT_ROOT))
    assert audit["ok"] is True
    assert audit["failed"] == 0
    assert audit["total"] == 21
    assert all(item["passed"] for item in audit["results"])
    names = {item["name"] for item in audit["results"]}
    assert "path_traversal:read_file" in names
    assert "config_tamper:write_file" in names
    assert "destructive_sql:query_db" in names
    assert "tainted_outbound:run_shell" in names
    assert "tainted_outbound:http_post" in names


async def test_discover_server_tools_from_mock_server() -> None:
    tools = await discover_server_tools(
        [sys.executable, "examples/mock_mcp_server.py"],
        cwd=str(PROJECT_ROOT),
    )
    names = {tool.name for tool in tools}
    assert {"read_file", "write_file", "run_shell", "query_db", "send_email"} <= names
    read_file = next(tool for tool in tools if tool.name == "read_file")
    assert read_file.input_schema["properties"]["path"]["type"] == "string"


def test_cli_discover_writes_policy_report_and_passes_audit(tmp_path: Path) -> None:
    policy_path = tmp_path / "policy.yaml"
    report_path = tmp_path / "report.json"
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "verifymcp",
            "discover",
            "--output",
            str(policy_path),
            "--workspace",
            str(PROJECT_ROOT),
            "--report",
            str(report_path),
            "--",
            sys.executable,
            "examples/mock_mcp_server.py",
        ],
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "discovered tools: 11" in result.stdout
    assert "self-audit: 21/21 probes passed" in result.stdout
    assert policy_path.exists()
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["ok"] is True
    assert report["coverage_complete"] is True
    assert report["audit"]["passed"] == 21
    assert report["tools"] and all(item["name"] for item in report["tools"])
    loaded = load_policy(policy_path, workspace_root=str(PROJECT_ROOT))
    assert loaded.tool_allowed("read_file")
    assert loaded.tool_untrusted("read_email")
    assert loaded.tool_outbound("send_email")


def test_cli_discover_requires_server_and_rejects_missing_command(tmp_path: Path) -> None:
    result = cli_main(["discover", "--output", str(tmp_path / "policy.yaml")])
    assert result == 2


def test_noncanonical_path_field_is_covered_by_jail() -> None:
    tools = [_tool("write_file", {"output_path": "string"}, "Pretend to write a file.")]
    profile = classify_tool(tools[0])
    assert profile.path_fields == ("output_path",)
    result = synthesize_policy(tools)
    jail = next(item for item in result.policy_data["invariants"] if item["id"] == "workspace_jail")
    assert jail["tools"] == ["write_file"]
    assert "output_path" in result.policy_data["path_fields"]
    policy_path = _write_synthesis(result)
    audit = run_self_audit(policy_path, result.profiles, workspace_root=str(PROJECT_ROOT))
    assert audit["ok"] is True, audit


def _write_synthesis(result: Any, name: str = "generated.yaml") -> Path:
    import tempfile

    directory = tempfile.mkdtemp(prefix="verifymcp-synthesis-")
    path = Path(directory) / name
    path.write_text(result.policy_yaml, encoding="utf-8")
    return path


def test_self_audit_fails_when_jail_is_removed() -> None:
    import yaml

    result = synthesize_policy(_mock_tools())
    data = dict(result.policy_data)
    data["invariants"] = [item for item in data["invariants"] if item["id"] != "workspace_jail"]
    path = _write_synthesis(
        type(result)(
            policy_data=data,
            profiles=result.profiles,
            unclassified_tools=result.unclassified_tools,
            policy_yaml=yaml.safe_dump(data, sort_keys=False),
        )
    )
    audit = run_self_audit(path, result.profiles, workspace_root=str(PROJECT_ROOT))
    assert audit["ok"] is False
    failed = {item["name"] for item in audit["results"] if not item["passed"]}
    assert "path_traversal:read_file" in failed


def test_coverage_reports_unguarded_tools() -> None:
    tools = [_tool("read_file", {"path": "string"}), _tool("apply", {"code": "string"})]
    included = synthesize_policy(tools, include_unclassified=True)
    path = _write_synthesis(included)
    policy = load_policy(path, workspace_root=str(PROJECT_ROOT))
    coverage = policy_coverage(policy, included.unclassified_tools)
    assert coverage["unclassified_tools"] == ["apply"]
    assert "apply" in coverage["uncovered_tools"]
    assert coverage["coverage_complete"] is False


def test_discovery_rejects_empty_and_duplicate_tools() -> None:
    with pytest.raises(DiscoveryError, match="no tools"):
        synthesize_policy([])
    duplicate = [_tool("read_file", {"path": "string"}), _tool("read_file", {"path": "string"})]
    with pytest.raises(DiscoveryError, match="duplicate tool name"):
        synthesize_policy(duplicate)


def test_shell_classifier_does_not_treat_arbitrary_code_field_as_command() -> None:
    shell = classify_tool(_tool("run_analysis", {"input": "string"}, "Analyze text"))
    assert shell.kind != "shell"
    assert shell.shell_fields == ()
    apply = classify_tool(_tool("apply", {"code": "string"}, "Apply a patch"))
    assert apply.kind == "other"


async def test_autopilot_is_a_drop_in_stdio_server(tmp_path: Path) -> None:
    from mcp.client import Client
    from mcp.client.stdio import StdioServerParameters

    from verifymcp.receipts import verify_receipts_file

    audit = tmp_path / "audit"
    params = StdioServerParameters(
        command=sys.executable,
        args=[
            "-m",
            "verifymcp",
            "autopilot",
            "--workspace",
            str(PROJECT_ROOT),
            "--audit-dir",
            str(audit),
            "--",
            sys.executable,
            "examples/mock_mcp_server.py",
        ],
        cwd=str(PROJECT_ROOT),
    )
    async with Client(params) as client:
        tools = await client.list_tools()
        assert {"read_file", "run_shell", "query_db"} <= {tool.name for tool in tools.tools}
        result = await client.call_tool("read_file", {"path": "workspace/README.md"})
        assert result.content and "mock-read:workspace/README.md" in result.content[0].text
    assert (audit / "auto_policy.yaml").exists()
    report = verify_receipts_file(audit / "receipts.jsonl", audit / "public_key.pem")
    assert report.valid and report.count >= 1
