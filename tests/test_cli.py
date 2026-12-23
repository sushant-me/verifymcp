from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from verifymcp.receipts import ReceiptWriter, verify_receipts_file

PROJECT_ROOT = Path(__file__).resolve().parents[1]
POLICY = PROJECT_ROOT / "policies" / "default.yaml"


def _run(args: list[str], *, cwd: Path = PROJECT_ROOT, timeout: float = 30.0):
    return subprocess.run(
        [sys.executable, "-m", "verifymcp", *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def test_version_and_help() -> None:
    version = _run(["--version"])
    assert version.returncode == 0
    assert "verifymcp 2.1.0" in version.stdout
    help_result = _run(["--help"])
    assert help_result.returncode == 0
    for command in (
        "run",
        "run-http",
        "verify-receipts",
        "keygen",
        "check-policy",
        "check-call",
        "discover",
        "autopilot",
    ):
        assert command in help_result.stdout


def test_check_policy_outputs_summary_and_json(tmp_path: Path) -> None:
    human = _run(["check-policy", "--policy", str(POLICY), "--workspace", str(tmp_path)])
    assert human.returncode == 0, human.stderr
    assert "policy version: 1" in human.stdout
    assert "workspace_jail" in human.stdout
    machine = _run(
        ["check-policy", "--policy", str(POLICY), "--workspace", str(tmp_path), "--json"]
    )
    assert machine.returncode == 0
    data = json.loads(machine.stdout)
    assert data["version"] == 1
    assert data["fail_mode"] == "closed"
    assert data["invariants"] == [
        "workspace_jail",
        "no_curl_exfil",
        "no_destructive_sql",
        "no_config_tampering",
    ]
    assert data["workspace_root"] == str(tmp_path.resolve())
    assert data["coverage"]["read_file"]["invariants"] == ["workspace_jail"]
    assert "outbound_sink" in data["coverage"]["http_post"]["roles"]
    assert data["coverage"]["fetch_url"]["roles"] == ["untrusted_source"]
    assert data["uncovered_tools"] == []
    assert data["coverage"]["list_dir"]["invariants"] == ["workspace_jail"]


def test_check_policy_invalid_file_returns_2(tmp_path: Path) -> None:
    result = _run(["check-policy", "--policy", str(tmp_path / "missing.yaml")])
    assert result.returncode == 2
    assert "verifymcp: error:" in result.stderr


def test_check_call_reports_deny_and_allow(tmp_path: Path) -> None:
    denied = _run(
        [
            "check-call",
            "--policy",
            str(POLICY),
            "--workspace",
            str(tmp_path),
            "--tool",
            "read_file",
            "--arguments",
            '{"path":"../../../root/.ssh/id_rsa"}',
        ]
    )
    assert denied.returncode == 0, denied.stderr
    data = json.loads(denied.stdout)
    assert data["verdict"] == "DENY"
    assert data["violated_rule"] == "workspace_jail"
    assert data["taint_after"]["secret"] is True

    allowed = _run(
        [
            "check-call",
            "--policy",
            str(POLICY),
            "--workspace",
            str(tmp_path),
            "--tool",
            "read_file",
            "--arguments",
            '{"path":"workspace/README.md"}',
        ]
    )
    assert allowed.returncode == 0
    assert json.loads(allowed.stdout)["verdict"] == "ALLOW"

    malformed = _run(
        [
            "check-call",
            "--policy",
            str(POLICY),
            "--tool",
            "read_file",
            "--arguments",
            "{bad",
        ]
    )
    assert malformed.returncode == 2
    assert "invalid --arguments JSON" in malformed.stderr


def test_check_call_normalization_error_reports_deny(tmp_path: Path) -> None:
    result = _run(
        [
            "check-call",
            "--policy",
            str(POLICY),
            "--workspace",
            str(tmp_path),
            "--tool",
            "run_shell",
            "--arguments",
            '{"command":"echo \'unterminated"}',
        ]
    )
    assert result.returncode == 0
    data = json.loads(result.stdout)
    assert data["verdict"] == "DENY"
    assert data["violated_rule"] == "malformed_arguments"


def test_keygen_and_verify_receipts_exit_codes(tmp_path: Path) -> None:
    out = tmp_path / "keys"
    generated = _run(["keygen", "--out", str(out)])
    assert generated.returncode == 0, generated.stderr
    assert (out / "signing_key.pem").exists()
    assert (out / "public_key.pem").exists()
    assert "private_key=" in generated.stdout

    writer = ReceiptWriter(out)
    writer.append(
        request_hash="a" * 64,
        tool="read_file",
        session_id="cli",
        request_id=1,
        method="tools/call",
        verdict="ALLOW",
        violated_rule=None,
        violated_rules=(),
        reason="ok",
        solver_status="sat",
        verification_ms=1.0,
        policy_version=1,
        policy_sha256="b" * 64,
        taint_before={"secret": False, "untrusted": False},
        taint_after={"secret": False, "untrusted": False},
    )
    valid = _run(["verify-receipts", str(out / "receipts.jsonl")])
    assert valid.returncode == 0, valid.stderr
    assert "VALID: 1 receipt(s)" in valid.stdout
    anchor = verify_receipts_file(out / "receipts.jsonl", out / "public_key.pem")
    anchored = _run(
        [
            "verify-receipts",
            str(out / "receipts.jsonl"),
            "--expected-head",
            anchor.head_hash,
        ]
    )
    assert anchored.returncode == 0, anchored.stderr
    wrong_anchor = _run(
        [
            "verify-receipts",
            str(out / "receipts.jsonl"),
            "--expected-head",
            "0" * 64,
        ]
    )
    assert wrong_anchor.returncode == 1
    assert "expected head mismatch" in wrong_anchor.stderr

    receipts = out / "receipts.jsonl"
    receipts.write_text(receipts.read_text().replace("ALLOW", "DENY"))
    invalid = _run(["verify-receipts", str(receipts)])
    assert invalid.returncode == 1
    assert "INVALID" in invalid.stderr
    assert "signature verification failed" in invalid.stderr
    report = verify_receipts_file(receipts, out / "public_key.pem")
    assert not report.valid


def test_run_http_refuses_non_loopback_without_flag(tmp_path: Path) -> None:
    result = _run(
        [
            "run-http",
            "--policy",
            str(POLICY),
            "--audit-dir",
            str(tmp_path / "audit"),
            "--upstream-url",
            "http://127.0.0.1:9/mcp",
            "--host",
            "0.0.0.0",
        ]
    )
    assert result.returncode == 2
    assert "refusing to bind a non-loopback host" in result.stderr


def test_run_without_upstream_command_returns_2(tmp_path: Path) -> None:
    result = _run(
        [
            "run",
            "--policy",
            str(POLICY),
            "--audit-dir",
            str(tmp_path / "audit"),
        ]
    )
    assert result.returncode == 2
    assert "missing upstream MCP command" in result.stderr


def test_run_http_rejects_bad_upstream_header(tmp_path: Path) -> None:
    result = _run(
        [
            "run-http",
            "--policy",
            str(POLICY),
            "--audit-dir",
            str(tmp_path / "audit"),
            "--upstream-url",
            "http://127.0.0.1:9/mcp",
            "--upstream-header",
            "missing-colon",
        ]
    )
    assert result.returncode == 2
    assert "must be 'Name: Value'" in result.stderr
