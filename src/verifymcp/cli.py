"""Command-line interface for verifymcp."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import json
import logging
import sys
from pathlib import Path
from typing import Any, cast

from . import __version__
from .discovery import (
    DiscoveryError,
    discover_server_tools,
    policy_coverage,
    run_self_audit,
    synthesize_policy,
)
from .errors import NormalizationError, PolicyError, ProxyError, ReceiptIntegrityError
from .normalizer import normalize_arguments
from .pipeline import ToolCallPipeline
from .policy import CompiledPolicy, load_default_policy, load_policy
from .proxy import (
    _JsonRejected,
    create_http_app,
    is_loopback_host,
    parse_json_strict,
    run_http_server,
    run_stdio_proxy,
    validate_upstream_url,
)
from .receipts import generate_keypair, verify_receipts_file
from .taint import TaintEvaluator, TaintState
from .verifier import Verifier

logger = logging.getLogger("verifymcp")


def _configure_logging(level: str) -> None:
    numeric = getattr(logging, level.upper(), None)
    if not isinstance(numeric, int):
        raise ValueError(f"invalid log level: {level}")
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(logging.Formatter("verifymcp %(levelname)s %(message)s"))
    logger.handlers.clear()
    logger.addHandler(handler)
    logger.setLevel(numeric)
    logger.propagate = False


def _load_selected_policy(args: argparse.Namespace) -> CompiledPolicy:
    workspace_root = args.workspace
    if args.policy:
        return load_policy(args.policy, workspace_root=workspace_root)
    return load_default_policy(workspace_root=workspace_root)


def _print_banner(mode: str, policy: CompiledPolicy, audit_dir: str) -> None:
    print(
        f"verifymcp {__version__} | fail-closed | mode={mode} | "
        f"policy v{policy.version} sha256:{policy.source_sha256[:16]} | "
        f"workspace={policy.workspace_root} | audit={Path(audit_dir).resolve()}",
        file=sys.stderr,
        flush=True,
    )


def _base_proxy_parser(subparsers: Any, name: str, help_text: str) -> argparse.ArgumentParser:
    parser = cast(
        argparse.ArgumentParser,
        subparsers.add_parser(name, help=help_text, description=help_text),
    )
    parser.add_argument(
        "--policy",
        default=None,
        help="Path to a YAML policy (default: bundled fail-closed policy)",
    )
    parser.add_argument(
        "--workspace",
        default=None,
        help="Workspace root used for relative-path resolution (default: current directory)",
    )
    parser.add_argument(
        "--audit-dir",
        default="audit",
        help="Directory for receipts.jsonl and generated keys (default: ./audit)",
    )
    parser.add_argument(
        "--signing-key",
        default=None,
        help="Existing Ed25519 private key PEM (default: ./audit/signing_key.pem)",
    )
    parser.add_argument(
        "--log-level",
        default="info",
        choices=["debug", "info", "warning", "error"],
        help="Diagnostic log level written to stderr (default: info)",
    )
    return parser


def _cmd_run(args: argparse.Namespace) -> int:
    _configure_logging(args.log_level)
    upstream = list(args.upstream)
    if upstream and upstream[0] == "--":
        upstream = upstream[1:]
    if not upstream:
        print("verifymcp: error: missing upstream MCP command after `--`", file=sys.stderr)
        return 2
    policy = _load_selected_policy(args)
    pipeline = ToolCallPipeline(
        policy,
        workspace_root=policy.workspace_root,
        audit_dir=args.audit_dir,
        signing_key_path=args.signing_key,
    )
    _print_banner("stdio", policy, args.audit_dir)
    try:
        return asyncio.run(run_stdio_proxy(pipeline, upstream))
    except KeyboardInterrupt:
        return 130


def _cmd_autopilot(args: argparse.Namespace) -> int:
    _configure_logging(args.log_level)
    upstream = list(args.upstream)
    if upstream and upstream[0] == "--":
        upstream = upstream[1:]
    if not upstream:
        print("verifymcp: error: missing MCP server command after `--`", file=sys.stderr)
        return 2
    try:
        tools = asyncio.run(discover_server_tools(upstream, inherit_env=args.inherit_env))
        synthesis = synthesize_policy(tools)
    except DiscoveryError as exc:
        print(f"verifymcp: error: {exc}", file=sys.stderr)
        return 1
    workspace_root = args.workspace or str(Path.cwd())
    audit_dir = Path(args.audit_dir)
    policy_path = Path(args.policy_out) if args.policy_out else audit_dir / "auto_policy.yaml"
    temp_policy = policy_path.with_name(policy_path.name + ".tmp")
    candidate_policy = policy_path.with_name(policy_path.name + ".candidate")
    try:
        policy_path.parent.mkdir(parents=True, exist_ok=True)
        temp_policy.write_text(synthesis.policy_yaml, encoding="utf-8")
    except OSError as exc:
        print(f"verifymcp: error: cannot write generated policy: {exc}", file=sys.stderr)
        return 1
    try:
        audit = run_self_audit(
            temp_policy,
            synthesis.profiles,
            workspace_root=workspace_root,
            include_unclassified=False,
        )
        compiled = load_policy(temp_policy, workspace_root=workspace_root)
        coverage = policy_coverage(compiled, synthesis.unclassified_tools)
    except Exception as exc:
        print(
            f"verifymcp: error: generated policy could not be audited: {type(exc).__name__}: {exc}",
            file=sys.stderr,
        )
        with contextlib.suppress(OSError):
            temp_policy.unlink()
        return 1
    if not audit["ok"] or not coverage["coverage_complete"]:
        with contextlib.suppress(OSError):
            temp_policy.replace(candidate_policy)
        print(
            "verifymcp: error: generated policy did not pass the local self-audit or "
            f"has uncovered tools; review {candidate_policy} with `verifymcp discover`",
            file=sys.stderr,
        )
        if synthesis.unclassified_tools:
            print(
                "  unclassified: " + ", ".join(synthesis.unclassified_tools),
                file=sys.stderr,
            )
        if coverage["uncovered_tools"]:
            print(
                "  uncovered: " + ", ".join(coverage["uncovered_tools"]),
                file=sys.stderr,
            )
        return 1
    try:
        temp_policy.replace(policy_path)
    except OSError as exc:
        print(f"verifymcp: error: cannot finalize policy {policy_path}: {exc}", file=sys.stderr)
        return 1
    pipeline = ToolCallPipeline(
        compiled,
        workspace_root=workspace_root,
        audit_dir=str(audit_dir),
        signing_key_path=args.signing_key,
    )
    _print_banner("stdio-auto", compiled, str(audit_dir))
    print(
        f"verifymcp: auto policy {policy_path} sha256:{compiled.source_sha256[:16]} "
        f"({audit['passed']}/{audit['total']} self-audit probes passed)",
        file=sys.stderr,
        flush=True,
    )
    try:
        return asyncio.run(run_stdio_proxy(pipeline, upstream))
    except KeyboardInterrupt:
        return 130


def _cmd_run_http(args: argparse.Namespace) -> int:
    _configure_logging(args.log_level)
    if not is_loopback_host(args.host) and not args.allow_public_bind:
        print(
            "verifymcp: error: refusing to bind a non-loopback host without --allow-public-bind",
            file=sys.stderr,
        )
        return 2
    policy = _load_selected_policy(args)
    upstream_url = validate_upstream_url(args.upstream_url)
    upstream_headers: dict[str, str] = {}
    for raw in args.upstream_header or []:
        if ":" not in raw:
            print(
                f"verifymcp: error: --upstream-header must be 'Name: Value', got {raw!r}",
                file=sys.stderr,
            )
            return 2
        key, value = raw.split(":", 1)
        key = key.strip()
        if not key:
            print("verifymcp: error: empty header name in --upstream-header", file=sys.stderr)
            return 2
        upstream_headers[key] = value.lstrip()
    pipeline = ToolCallPipeline(
        policy,
        workspace_root=policy.workspace_root,
        audit_dir=args.audit_dir,
        signing_key_path=args.signing_key,
    )
    app = create_http_app(pipeline, upstream_url, upstream_headers=upstream_headers)
    _print_banner("streamable-http", policy, args.audit_dir)
    print(
        f"verifymcp: listening on http://{args.host}:{args.port} -> {upstream_url}",
        file=sys.stderr,
        flush=True,
    )
    try:
        run_http_server(app, host=args.host, port=args.port, log_level=args.log_level)
    except KeyboardInterrupt:
        return 130
    return 0


def _cmd_verify_receipts(args: argparse.Namespace) -> int:
    receipts_path = Path(args.path)
    public_key = (
        Path(args.public_key) if args.public_key else receipts_path.parent / "public_key.pem"
    )
    report = verify_receipts_file(
        receipts_path,
        public_key,
        require_head=not args.no_head,
    )
    errors = list(report.errors)
    if args.expected_head:
        expected = args.expected_head.strip().lower()
        if report.head_hash != expected:
            errors.append(
                f"expected head mismatch: expected {expected}, computed {report.head_hash}"
            )
    if report.valid and not errors:
        print(
            f"VALID: {report.count} receipt(s), head={report.head_hash}, "
            f"file={receipts_path}, public_key={public_key}"
        )
        return 0
    print(
        f"INVALID: verified_prefix={report.count}, file={receipts_path}, public_key={public_key}",
        file=sys.stderr,
    )
    for error in errors:
        print(f"  - {error}", file=sys.stderr)
    return 1


def _cmd_keygen(args: argparse.Namespace) -> int:
    private_path, public_path = generate_keypair(args.out, overwrite=args.overwrite)
    print(f"private_key={private_path}")
    print(f"public_key={public_path}")
    return 0


def _cmd_check_policy(args: argparse.Namespace) -> int:
    policy = _load_selected_policy(args)
    coverage: dict[str, dict[str, list[str]]] = {}
    for tool in sorted(policy.allowed_tools):
        roles: list[str] = []
        if policy.tool_untrusted(tool):
            roles.append("untrusted_source")
        if policy.tool_outbound(tool):
            roles.append("outbound_sink")
        if tool in policy.shell_tools:
            roles.append("shell_parsed")
        coverage[tool] = {
            "invariants": [
                invariant.id
                for invariant in policy.invariants
                if policy.invariant_applies(invariant, tool)
            ],
            "roles": roles,
        }
    uncovered = [
        tool for tool, entry in coverage.items() if not entry["invariants"] and not entry["roles"]
    ]
    summary = {
        "version": policy.version,
        "source_path": policy.source_path,
        "source_sha256": policy.source_sha256,
        "workspace_root": policy.workspace_root,
        "timeout_ms": policy.timeout_ms,
        "fail_mode": policy.spec.fail_mode,
        "allowed_tools": sorted(policy.allowed_tools),
        "shell_tools": sorted(policy.shell_tools),
        "path_fields": sorted(policy.path_fields),
        "taint_rules": policy.spec.taint_rules.model_dump(),
        "invariants": [invariant.id for invariant in policy.invariants],
        "coverage": coverage,
        "uncovered_tools": uncovered,
    }
    if args.json:
        print(json.dumps(summary, indent=2, sort_keys=True))
    else:
        print(f"policy version: {policy.version}")
        print(f"sha256: {policy.source_sha256}")
        print(f"workspace: {policy.workspace_root}")
        tools = ", ".join(sorted(policy.allowed_tools))
        print(f"allowed tools ({len(policy.allowed_tools)}): {tools}")
        print(
            f"invariants ({len(policy.invariants)}): {', '.join(i.id for i in policy.invariants)}"
        )
        if uncovered:
            print(f"tools with no invariant/taint role: {', '.join(uncovered)}")
    return 0


def _cmd_check_call(args: argparse.Namespace) -> int:
    policy = _load_selected_policy(args)
    try:
        arguments = parse_json_strict(args.arguments.encode("utf-8"))
    except _JsonRejected as exc:
        print(f"verifymcp: error: invalid --arguments JSON: {exc}", file=sys.stderr)
        return 2
    state = TaintState(
        taint_secret=args.taint_secret,
        taint_untrusted=args.taint_untrusted,
    )
    try:
        normalized = normalize_arguments(
            args.tool,
            arguments,
            policy,
            workspace_root=policy.workspace_root,
        )
    except NormalizationError as exc:
        verdict_dict: dict[str, Any] = {
            "verdict": "DENY",
            "violated_rule": exc.rule_id,
            "violated_rules": [exc.rule_id],
            "reason": str(exc),
            "solver_status": "not_run",
        }
        print(json.dumps(verdict_dict, indent=2, sort_keys=True))
        return 0
    transition = TaintEvaluator().evaluate(normalized, state, policy)
    verdict = Verifier(policy).verify(normalized, transition.after)
    result: dict[str, Any] = {
        "tool": args.tool,
        "verdict": verdict.verdict,
        "violated_rule": verdict.violated_rule,
        "violated_rules": list(verdict.violated_rules),
        "reason": verdict.reason,
        "solver_status": verdict.solver_status,
        "verification_ms": verdict.verification_ms,
        "taint_after": {
            "secret": transition.after.taint_secret,
            "untrusted": transition.after.taint_untrusted,
        },
        "paths": [
            {"field": path.field, "value": path.value, "resolved": path.resolved}
            for path in normalized.paths
        ],
        "commands": [
            {"executable": command.executable, "argv": list(command.argv), "depth": command.depth}
            for command in normalized.commands
        ],
        "sql_texts": list(normalized.sql_texts),
        "max_decode_depth": normalized.max_decode_depth,
    }
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


def _cmd_discover(args: argparse.Namespace) -> int:
    upstream = list(args.upstream)
    if upstream and upstream[0] == "--":
        upstream = upstream[1:]
    if not upstream:
        print("verifymcp: error: missing MCP server command after `--`", file=sys.stderr)
        return 2
    try:
        tools = asyncio.run(
            discover_server_tools(upstream, cwd=args.cwd, inherit_env=args.inherit_env)
        )
        synthesis = synthesize_policy(tools, include_unclassified=args.include_unclassified)
    except DiscoveryError as exc:
        print(f"verifymcp: error: {exc}", file=sys.stderr)
        return 1

    output = Path(args.output)
    workspace_root = args.workspace or str(Path.cwd())
    temp_policy = output.with_name(output.name + ".tmp")
    candidate_policy = output.with_name(output.name + ".candidate")
    try:
        output.parent.mkdir(parents=True, exist_ok=True)
        temp_policy.write_text(synthesis.policy_yaml, encoding="utf-8")
    except OSError as exc:
        print(f"verifymcp: error: cannot write policy {output}: {exc}", file=sys.stderr)
        return 1

    audit: dict[str, Any] | None = None
    if not args.no_audit:
        try:
            audit = run_self_audit(
                temp_policy,
                synthesis.profiles,
                workspace_root=workspace_root,
                include_unclassified=args.include_unclassified,
            )
        except Exception as exc:
            print(
                f"verifymcp: error: self-audit failed to run: {type(exc).__name__}: {exc}",
                file=sys.stderr,
            )
            with contextlib.suppress(OSError):
                temp_policy.unlink()
            return 1

    audit_ok = bool(audit["ok"]) if audit is not None else False
    final_policy = output if audit_ok or args.no_audit else candidate_policy
    try:
        temp_policy.replace(final_policy)
    except OSError as exc:
        print(f"verifymcp: error: cannot finalize policy {final_policy}: {exc}", file=sys.stderr)
        return 1

    try:
        compiled = load_policy(final_policy, workspace_root=workspace_root)
    except PolicyError as exc:
        print(f"verifymcp: error: generated policy did not compile: {exc}", file=sys.stderr)
        return 1
    policy_sha256 = compiled.source_sha256

    coverage = policy_coverage(compiled, synthesis.unclassified_tools)
    uncovered_tools = coverage["uncovered_tools"]
    tool_report = [
        {
            "name": profile.name,
            "kind": profile.kind,
            "path_fields": list(profile.path_fields),
            "shell_fields": list(profile.shell_fields),
            "sql_fields": list(profile.sql_fields),
            "untrusted": profile.untrusted,
            "outbound": profile.outbound,
        }
        for profile in synthesis.profiles
    ]
    coverage_complete = bool(coverage["coverage_complete"])
    report: dict[str, Any] = {
        "policy": {
            "path": str(final_policy.resolve()),
            "sha256": policy_sha256,
            "workspace_root": workspace_root,
        },
        "tools": tool_report,
        **coverage,
        "coverage_complete": coverage_complete,
        "audit": audit,
        "ok": audit_ok and coverage_complete,
    }
    if args.report:
        report_path = Path(args.report)
        try:
            report_path.parent.mkdir(parents=True, exist_ok=True)
            report_path.write_text(
                json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
            )
        except OSError as exc:
            print(f"verifymcp: error: cannot write report {report_path}: {exc}", file=sys.stderr)
            return 1

    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(f"discovered tools: {len(synthesis.profiles)}")
        print(f"allowed tools: {len(synthesis.policy_data['allowed_tools'])}")
        print(f"policy: {final_policy.resolve()} sha256={policy_sha256[:16]}")
        if synthesis.unclassified_tools:
            print(
                "unclassified tools not allowed by default: "
                + ", ".join(synthesis.unclassified_tools)
            )
        if uncovered_tools:
            print("tools without an invariant or taint role: " + ", ".join(uncovered_tools))
        if audit is not None:
            print(f"self-audit: {audit['passed']}/{audit['total']} probes passed")
            for result in audit["results"]:
                if not result["passed"]:
                    print(f"  FAIL {result['name']}: {result['detail']}")
        else:
            print("self-audit: skipped (unverified)")
        if final_policy is candidate_policy:
            print(f"policy saved as candidate only: {final_policy.resolve()}")
    return 0 if report["ok"] else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="verifymcp",
        description="Deterministic, fail-closed verification proxy for MCP tool calls.",
    )
    parser.add_argument("--version", action="version", version=f"verifymcp {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    run_parser = _base_proxy_parser(
        subparsers, "run", "Run the transparent stdio proxy in front of an MCP server"
    )
    run_parser.add_argument(
        "upstream",
        nargs=argparse.REMAINDER,
        help="Upstream MCP command, preceded by `--`",
    )
    run_parser.set_defaults(func=_cmd_run)

    http_parser = _base_proxy_parser(
        subparsers, "run-http", "Run the streamable-HTTP interception proxy"
    )
    http_parser.add_argument(
        "--upstream-url", required=True, help="Exact upstream MCP endpoint URL"
    )
    http_parser.add_argument("--host", default="127.0.0.1", help="Listen host (default: 127.0.0.1)")
    http_parser.add_argument("--port", type=int, default=8787, help="Listen port (default: 8787)")
    http_parser.add_argument(
        "--allow-public-bind",
        action="store_true",
        help="Required to bind a non-loopback address (loopback is the safe default)",
    )
    http_parser.add_argument(
        "--upstream-header",
        action="append",
        default=[],
        metavar="NAME:VALUE",
        help="Header to set on upstream requests (repeatable; operator-configured)",
    )
    http_parser.set_defaults(func=_cmd_run_http)

    verify_parser = subparsers.add_parser(
        "verify-receipts",
        aliases=["verify"],
        help="Verify receipt signatures and the hash chain offline",
    )
    verify_parser.add_argument(
        "path",
        nargs="?",
        default="audit/receipts.jsonl",
        help="Path to receipts.jsonl (default: ./audit/receipts.jsonl)",
    )
    verify_parser.add_argument(
        "--public-key",
        default=None,
        help="Path to public_key.pem (default: public_key.pem beside receipts)",
    )
    verify_parser.add_argument(
        "--expected-head",
        default=None,
        help="Expected final receipt head hash (external anchor against tail truncation)",
    )
    verify_parser.add_argument(
        "--no-head",
        action="store_true",
        help="Do not require/check the signed head.json checkpoint (legacy logs only)",
    )
    verify_parser.set_defaults(func=_cmd_verify_receipts)

    keygen_parser = subparsers.add_parser(
        "keygen", help="Generate an Ed25519 receipt signing keypair"
    )
    keygen_parser.add_argument("--out", default="audit", help="Output directory (default: ./audit)")
    keygen_parser.add_argument(
        "--overwrite", action="store_true", help="Replace existing key files in --out"
    )
    keygen_parser.set_defaults(func=_cmd_keygen)

    policy_parser = subparsers.add_parser(
        "check-policy", help="Validate a policy and print a summary"
    )
    policy_parser.add_argument("--policy", default=None, help="Path to YAML policy")
    policy_parser.add_argument("--workspace", default=None, help="Workspace root override")
    policy_parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON")
    policy_parser.set_defaults(func=_cmd_check_policy)

    call_parser = subparsers.add_parser(
        "check-call", help="Evaluate one hypothetical tool call without receipts or network"
    )
    call_parser.add_argument("--policy", default=None, help="Path to YAML policy")
    call_parser.add_argument("--workspace", default=None, help="Workspace root override")
    call_parser.add_argument("--tool", required=True, help="Tool name")
    call_parser.add_argument(
        "--arguments",
        default="{}",
        help="JSON object passed as tool arguments (default: '{}')",
    )
    call_parser.add_argument(
        "--taint-secret", action="store_true", help="Assume secret taint already latched"
    )
    call_parser.add_argument(
        "--taint-untrusted", action="store_true", help="Assume untrusted taint already latched"
    )
    call_parser.set_defaults(func=_cmd_check_call)

    autopilot_parser = subparsers.add_parser(
        "autopilot",
        help="Discover the server, synthesize and audit a policy, then proxy it",
    )
    autopilot_parser.add_argument(
        "--workspace", default=None, help="Workspace root for the generated policy"
    )
    autopilot_parser.add_argument(
        "--audit-dir",
        default="audit",
        help="Directory for the auto policy, receipts, and generated keys (default: ./audit)",
    )
    autopilot_parser.add_argument(
        "--policy-out",
        default=None,
        help="Path for the generated policy (default: audit/auto_policy.yaml)",
    )
    autopilot_parser.add_argument(
        "--signing-key", default=None, help="Existing Ed25519 private key PEM (default: audit key)"
    )
    autopilot_parser.add_argument(
        "--inherit-env",
        action="store_true",
        help="Pass the full environment to the discovered server (default: filtered environment)",
    )
    autopilot_parser.add_argument(
        "--log-level",
        default="info",
        choices=["debug", "info", "warning", "error"],
        help="Diagnostic log level written to stderr (default: info)",
    )
    autopilot_parser.add_argument(
        "upstream",
        nargs=argparse.REMAINDER,
        help="MCP server command, preceded by `--`",
    )
    autopilot_parser.set_defaults(func=_cmd_autopilot)

    discover_parser = subparsers.add_parser(
        "discover",
        help="Discover MCP tools, synthesize a policy, and self-audit it",
    )
    discover_parser.add_argument(
        "--output", "-o", required=True, help="Path for the synthesized YAML policy"
    )
    discover_parser.add_argument(
        "--workspace", default=None, help="Workspace root for the generated policy"
    )
    discover_parser.add_argument(
        "--cwd", default=None, help="Working directory for the MCP server process"
    )
    discover_parser.add_argument(
        "--report", default=None, help="Write the full discovery JSON report to this path"
    )
    discover_parser.add_argument(
        "--json", action="store_true", help="Print the discovery report as JSON"
    )
    discover_parser.add_argument(
        "--no-audit", action="store_true", help="Skip the local self-audit probes"
    )
    discover_parser.add_argument(
        "--include-unclassified",
        action="store_true",
        help="Allow tools that could not be classified; they remain without tailored invariants",
    )
    discover_parser.add_argument(
        "--inherit-env",
        action="store_true",
        help="Pass the full environment to the discovered server (default: filtered environment)",
    )
    discover_parser.add_argument(
        "upstream",
        nargs=argparse.REMAINDER,
        help="MCP server command, preceded by `--`",
    )
    discover_parser.set_defaults(func=_cmd_discover)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        result = args.func(args)
        return int(result) if result is not None else 0
    except (PolicyError, ReceiptIntegrityError, ProxyError) as exc:
        print(f"verifymcp: error: {exc}", file=sys.stderr)
        return 2
    except FileNotFoundError as exc:
        print(f"verifymcp: error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
