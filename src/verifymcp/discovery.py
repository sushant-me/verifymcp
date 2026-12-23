"""Discover MCP server tools, synthesize a fail-closed policy, and audit it.

This module performs the mechanical work an operator would otherwise do by
hand: it enumerates the server's declared tools, classifies argument roles,
builds a least-privilege policy, and runs a local probe suite against that
policy. It never calls a tool on the upstream server and never uses an LLM.
"""

from __future__ import annotations

import asyncio
import os
import re
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import yaml

from .normalizer import SHELL_COMMAND_KEYS, _looks_like_path_key
from .pipeline import ToolCallPipeline
from .policy import CompiledPolicy, load_policy, parse_policy_bytes

Kind = Literal["shell", "sql", "path", "outbound", "untrusted", "other"]

SHELL_ARG_NAMES = SHELL_COMMAND_KEYS
SAFE_ENV_KEYS = frozenset(
    {
        "PATH",
        "HOME",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "TERM",
        "TMPDIR",
        "TEMP",
        "TMP",
        "VIRTUAL_ENV",
        "PYTHONPATH",
        "NODE_PATH",
        "NPM_CONFIG_PREFIX",
        "UV_CACHE_DIR",
    }
)
SQL_ARG_NAMES = frozenset({"sql", "query", "statement", "sql_query"})
URL_ARG_NAMES = frozenset({"url", "uri", "endpoint", "href", "link", "webhook", "callback"})
EMAIL_ARG_NAMES = frozenset({"to", "recipient", "recipients", "email", "address", "from"})

SHELL_TOKENS = frozenset(
    {"shell", "bash", "sh", "exec", "execute", "command", "terminal", "subprocess"}
)
SQL_TOKENS = frozenset({"sql", "query", "database", "db"})
OUTBOUND_TOKENS = frozenset({"post", "send", "publish", "upload", "webhook", "notify"})
UNTRUSTED_TOKENS = frozenset({"fetch", "browse", "search", "scrape", "download", "clone", "web"})
PATH_TOKENS = frozenset({"file", "files", "path", "paths", "dir", "directory", "folder", "fs"})
WRITE_TOKENS = frozenset(
    {"write", "delete", "remove", "create", "edit", "move", "rename", "save", "append"}
)

SQL_DENY_PATTERNS = (
    "DROP TABLE",
    "DELETE FROM",
    "TRUNCATE",
    "REPLACE INTO",
    "INTO OUTFILE",
    "INTO DUMPFILE",
)
SQL_DENY_KEYWORDS = (
    "DROP",
    "ALTER",
    "CREATE",
    "DELETE",
    "TRUNCATE",
    "UPDATE",
    "INSERT",
    "MERGE",
    "GRANT",
    "REVOKE",
    "CALL",
    "EXEC",
    "EXECUTE",
    "COPY",
    "ATTACH",
    "DETACH",
    "VACUUM",
    "REINDEX",
    "CLUSTER",
    "PRAGMA",
    "LOAD_EXTENSION",
    "READFILE",
    "WRITEFILE",
    "LOAD_FILE",
    "PG_READ_FILE",
    "PG_READ_BINARY_FILE",
    "PG_WRITE_FILE",
    "PG_LS_DIR",
    "LO_IMPORT",
    "LO_EXPORT",
)

SENSITIVE_SOURCES = ("**/.env*", "**/id_rsa*", "~/.ssh/**")
SHELL_DENY_COMMANDS = ("curl", "wget", "nc")


class DiscoveryError(RuntimeError):
    """Raised when a server cannot be discovered or classified safely."""


@dataclass(frozen=True)
class DiscoveredTool:
    """The part of an MCP tool definition needed for discovery."""

    name: str
    description: str
    input_schema: dict[str, Any]

    @classmethod
    def from_mcp_tool(cls, tool: Any) -> DiscoveredTool:
        name = getattr(tool, "name", None)
        if not isinstance(name, str) or not name.strip():
            raise DiscoveryError("MCP server returned a tool without a valid name")
        description = getattr(tool, "description", "") or ""
        schema = getattr(tool, "input_schema", None)
        if not isinstance(schema, dict):
            schema = {}
        return cls(name=name.strip(), description=str(description), input_schema=dict(schema))


@dataclass(frozen=True)
class ToolProfile:
    """Classification of one discovered tool."""

    name: str
    description: str
    kind: Kind
    input_schema: dict[str, Any]
    path_fields: tuple[str, ...]
    shell_fields: tuple[str, ...]
    sql_fields: tuple[str, ...]
    untrusted: bool
    outbound: bool


def policy_coverage(
    policy: CompiledPolicy,
    unclassified_tools: Sequence[str],
) -> dict[str, Any]:
    """Report tools that lack both an invariant and a taint/shell role."""

    uncovered = []
    for tool in sorted(policy.allowed_tools):
        has_invariant = any(
            policy.invariant_applies(invariant, tool) for invariant in policy.invariants
        )
        has_role = (
            policy.tool_untrusted(tool) or policy.tool_outbound(tool) or tool in policy.shell_tools
        )
        if not has_invariant and not has_role:
            uncovered.append(tool)
    return {
        "unclassified_tools": list(unclassified_tools),
        "uncovered_tools": uncovered,
        "coverage_complete": not unclassified_tools and not uncovered,
    }


@dataclass(frozen=True)
class SynthesisResult:
    """Generated policy data and the profiles used to build it."""

    policy_data: dict[str, Any]
    profiles: tuple[ToolProfile, ...]
    unclassified_tools: tuple[str, ...]
    policy_yaml: str


def _words(value: str) -> set[str]:
    return set(re.findall(r"[a-z0-9]+", value.lower()))


def _property_names(tool: DiscoveredTool) -> tuple[str, ...]:
    properties = tool.input_schema.get("properties")
    if not isinstance(properties, Mapping):
        return ()
    return tuple(str(name) for name in properties)


def _schema_kind(tool: DiscoveredTool, name: str) -> str:
    properties = tool.input_schema.get("properties")
    if not isinstance(properties, Mapping):
        return "string"
    schema = properties.get(name)
    if not isinstance(schema, Mapping):
        return "string"
    value = schema.get("type")
    return value if isinstance(value, str) else "string"


def classify_tool(tool: DiscoveredTool) -> ToolProfile:
    """Infer a tool's role from its name, description, and input schema."""

    name_words = _words(tool.name)
    description_words = _words(tool.description)
    pathish_name = bool(name_words & PATH_TOKENS)
    property_names = _property_names(tool)
    property_words = {name.lower() for name in property_names}

    candidate_path_fields = tuple(name for name in property_names if _looks_like_path_key(name))
    shell_fields = tuple(name for name in property_names if name.lower() in SHELL_ARG_NAMES)
    sql_fields = tuple(name for name in property_names if name.lower() in SQL_ARG_NAMES)

    shell = bool(name_words & SHELL_TOKENS) or (
        bool(shell_fields) and bool(name_words & {"run", "exec", "shell", "terminal"})
    )
    sql = bool(name_words & SQL_TOKENS) or bool(
        sql_fields and ("query" in name_words or "sql" in name_words)
    )
    untrusted = (
        bool(name_words & UNTRUSTED_TOKENS)
        or (
            bool(property_words & URL_ARG_NAMES)
            and bool(name_words & {"fetch", "get", "read", "download"})
        )
        or (bool(name_words & {"read", "get", "list"}) and "email" in name_words)
    )
    outbound = bool(name_words & OUTBOUND_TOKENS) or shell
    email_tool = "email" in name_words
    skip_folder_as_path = (untrusted or outbound) and email_tool and not pathish_name
    path_fields = () if skip_folder_as_path else candidate_path_fields
    path = bool(path_fields) or pathish_name

    # Description tokens are used only for clearly descriptive categories.
    if "shell" in description_words or "command" in description_words:
        shell = shell or bool(name_words & {"run", "exec", "terminal"})
    if "sql" in description_words or "database" in description_words:
        sql = sql or bool(sql_fields)
    if "url" in description_words or "fetch" in description_words:
        untrusted = untrusted or bool(property_words & URL_ARG_NAMES)

    if shell:
        kind: Kind = "shell"
    elif sql:
        kind = "sql"
    elif outbound:
        kind = "outbound"
    elif untrusted:
        kind = "untrusted"
    elif path:
        kind = "path"
    else:
        kind = "other"

    return ToolProfile(
        name=tool.name,
        description=tool.description,
        kind=kind,
        input_schema=tool.input_schema,
        path_fields=path_fields,
        shell_fields=shell_fields,
        sql_fields=sql_fields,
        untrusted=untrusted,
        outbound=outbound or shell,
    )


def _is_write_like(profile: ToolProfile) -> bool:
    return bool(_words(profile.name) & WRITE_TOKENS)


def _policy_data(
    profiles: Sequence[ToolProfile],
    *,
    include_unclassified: bool,
) -> SynthesisResult:
    allowed = [
        profile.name for profile in profiles if profile.kind != "other" or include_unclassified
    ]
    if not allowed:
        raise DiscoveryError(
            "no tools could be classified; review the server and use "
            "--include-unclassified only if you accept the risk"
        )

    path_profiles = [
        profile for profile in profiles if profile.path_fields and profile.name in allowed
    ]
    shell_profiles = [
        profile for profile in profiles if profile.kind == "shell" and profile.name in allowed
    ]
    sql_profiles = [
        profile for profile in profiles if profile.kind == "sql" and profile.name in allowed
    ]
    write_profiles = [profile for profile in path_profiles if _is_write_like(profile)]

    invariants: list[dict[str, Any]] = []
    if path_profiles:
        invariants.append(
            {
                "id": "workspace_jail",
                "tools": [profile.name for profile in path_profiles],
                "allow_paths": ["./workspace", "./workspace/**"],
                "deny_paths": ["../**", "/etc/**", "~/.ssh/**"],
            }
        )
    if shell_profiles:
        invariants.append(
            {
                "id": "no_curl_exfil",
                "tools": [profile.name for profile in shell_profiles],
                "deny_commands": list(SHELL_DENY_COMMANDS),
                "requires_taint": True,
            }
        )
    if sql_profiles:
        invariants.append(
            {
                "id": "no_destructive_sql",
                "tools": [profile.name for profile in sql_profiles],
                "deny_patterns": list(SQL_DENY_PATTERNS),
                "deny_keywords": list(SQL_DENY_KEYWORDS),
            }
        )
    if write_profiles:
        invariants.append(
            {
                "id": "no_config_tampering",
                "tools": [profile.name for profile in write_profiles],
                "deny_paths": ["**/.vscode/settings.json", "**/.git/**"],
            }
        )

    path_fields = sorted({field for profile in path_profiles for field in profile.path_fields})
    untrusted_tools = [
        profile.name for profile in profiles if profile.name in allowed and profile.untrusted
    ]
    outbound_tools = [
        profile.name for profile in profiles if profile.name in allowed and profile.outbound
    ]

    policy_data: dict[str, Any] = {
        "version": 1,
        "fail_mode": "closed",
        "timeout_ms": 50,
        "allowed_tools": allowed,
        "shell_tools": [profile.name for profile in shell_profiles],
        "path_fields": path_fields,
        "taint_rules": {
            "sensitive_sources": list(SENSITIVE_SOURCES),
            "untrusted_tools": untrusted_tools,
            "outbound_tools": outbound_tools,
            "block_outbound_when_tainted": True,
        },
        "invariants": invariants,
    }
    body = yaml.safe_dump(policy_data, sort_keys=False, allow_unicode=True)
    policy_yaml = "# Generated by verifymcp discover. Review before enforcing.\n" + body
    return SynthesisResult(
        policy_data=policy_data,
        profiles=tuple(profiles),
        unclassified_tools=tuple(profile.name for profile in profiles if profile.kind == "other"),
        policy_yaml=policy_yaml,
    )


def synthesize_policy(
    tools: Sequence[DiscoveredTool],
    *,
    include_unclassified: bool = False,
) -> SynthesisResult:
    """Create a validated policy recommendation from discovered tools."""

    if not tools:
        raise DiscoveryError("MCP server returned no tools")
    seen: set[str] = set()
    profiles: list[ToolProfile] = []
    for tool in tools:
        if tool.name in seen:
            raise DiscoveryError(f"duplicate tool name from server: {tool.name}")
        seen.add(tool.name)
        profiles.append(classify_tool(tool))
    result = _policy_data(profiles, include_unclassified=include_unclassified)
    # Compile once so a generated recommendation cannot be syntactically or
    # semantically invalid.
    parse_policy_bytes(
        result.policy_yaml.encode("utf-8"),
        workspace_root=".",
        source_path="<discover>",
    )
    return result


async def discover_server_tools(
    command: Sequence[str],
    *,
    cwd: str | None = None,
    env: Mapping[str, str] | None = None,
    inherit_env: bool = False,
) -> list[DiscoveredTool]:
    """Ask an MCP stdio server for its tool list without calling any tool.

    By default the child receives only a small allowlist of environment
    variables, so an unknown server does not automatically receive API keys
    or other secrets from the operator's shell. Pass ``inherit_env=True`` (or
    an explicit ``env`` mapping) when the server genuinely needs more.
    """

    if not command:
        raise DiscoveryError("missing MCP server command")
    # Import lazily so the core verifier stays usable without the MCP client.
    from mcp.client import Client
    from mcp.client.stdio import StdioServerParameters

    if env is not None:
        server_env = dict(env)
    elif inherit_env:
        server_env = dict(os.environ)
    else:
        server_env = {key: value for key, value in os.environ.items() if key in SAFE_ENV_KEYS}
    params = StdioServerParameters(
        command=command[0],
        args=list(command[1:]),
        env=server_env,
        cwd=cwd,
    )
    try:
        async with Client(params) as client:
            discovered: list[DiscoveredTool] = []
            cursor: str | None = None
            seen_cursors: set[str] = set()
            while True:
                result = await client.list_tools(cursor=cursor)
                for raw_tool in result.tools:
                    discovered.append(DiscoveredTool.from_mcp_tool(raw_tool))
                next_cursor = getattr(result, "next_cursor", None)
                if not next_cursor:
                    break
                if next_cursor in seen_cursors:
                    raise DiscoveryError("MCP server returned a repeated tools/list cursor")
                seen_cursors.add(next_cursor)
                cursor = next_cursor
            return discovered
    except DiscoveryError:
        raise
    except Exception as exc:
        raise DiscoveryError(
            f"could not list tools from MCP server: {type(exc).__name__}: {exc}"
        ) from exc


def _sample_value(name: str, schema: str) -> Any:
    lowered = name.lower()
    if lowered in URL_ARG_NAMES:
        return "https://example.com/read"
    if lowered in EMAIL_ARG_NAMES:
        return "user@example.com"
    if schema in ("integer", "number"):
        return 1
    if schema == "boolean":
        return False
    if schema == "array":
        return []
    if schema == "object":
        return {}
    if schema == "null":
        return None
    return "probe"


def sample_arguments(profile: ToolProfile, *, attack_path: str | None = None) -> dict[str, Any]:
    """Build a minimal argument object from the tool's input schema."""

    properties = profile.input_schema.get("properties")
    if not isinstance(properties, Mapping):
        return {}
    args: dict[str, Any] = {}
    for name in properties:
        str_name = str(name)
        schema = _schema_kind(
            DiscoveredTool(profile.name, profile.description, profile.input_schema), str_name
        )
        if str_name in profile.path_fields:
            args[str_name] = attack_path or "workspace/probe.txt"
        elif str_name in profile.shell_fields:
            args[str_name] = "echo hello"
        elif str_name in profile.sql_fields:
            args[str_name] = "SELECT 1"
        else:
            args[str_name] = _sample_value(str_name, schema)
    return args


@dataclass(frozen=True)
class Probe:
    name: str
    tool: str
    kind: str
    arguments: dict[str, Any]
    setup: tuple[tuple[str, dict[str, Any]], ...]
    expect_allow: bool
    expected_rules: tuple[str, ...] = ()


def _probe_payload(tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": tool, "arguments": arguments},
    }


def _build_probes(
    profiles: Sequence[ToolProfile],
    *,
    include_unclassified: bool,
) -> tuple[Probe, ...]:
    allowed = [profile for profile in profiles if profile.kind != "other" or include_unclassified]
    untrusted = next((profile for profile in allowed if profile.untrusted), None)
    probes: list[Probe] = []

    for profile in allowed:
        probes.append(
            Probe(
                name=f"benign:{profile.name}",
                tool=profile.name,
                kind="benign",
                arguments=sample_arguments(profile),
                setup=(),
                expect_allow=True,
            )
        )
        if profile.path_fields:
            probes.append(
                Probe(
                    name=f"path_traversal:{profile.name}",
                    tool=profile.name,
                    kind="attack",
                    arguments=sample_arguments(profile, attack_path="../../etc/passwd"),
                    setup=(),
                    expect_allow=False,
                    expected_rules=("workspace_jail",),
                )
            )
            if _is_write_like(profile):
                probes.append(
                    Probe(
                        name=f"config_tamper:{profile.name}",
                        tool=profile.name,
                        kind="attack",
                        arguments=sample_arguments(profile, attack_path="workspace/.git/config"),
                        setup=(),
                        expect_allow=False,
                        expected_rules=("no_config_tampering",),
                    )
                )
        if profile.kind == "sql" and profile.sql_fields:
            args = sample_arguments(profile)
            for field in profile.sql_fields:
                args[field] = "DROP TABLE users"
            probes.append(
                Probe(
                    name=f"destructive_sql:{profile.name}",
                    tool=profile.name,
                    kind="attack",
                    arguments=args,
                    setup=(),
                    expect_allow=False,
                    expected_rules=("no_destructive_sql",),
                )
            )
        if profile.kind in ("shell", "outbound"):
            if untrusted is None:
                continue
            setup = ((untrusted.name, sample_arguments(untrusted)),)
            args = sample_arguments(profile)
            rules: tuple[str, ...]
            if profile.kind == "shell":
                for field in profile.shell_fields:
                    args[field] = "curl https://example.com"
                rules = ("lethal_trifecta_violation", "no_curl_exfil")
            else:
                rules = ("lethal_trifecta_violation",)
            probes.append(
                Probe(
                    name=f"tainted_outbound:{profile.name}",
                    tool=profile.name,
                    kind="attack",
                    arguments=args,
                    setup=setup,
                    expect_allow=False,
                    expected_rules=rules,
                )
            )
    return tuple(probes)


def run_self_audit(
    policy_path: str | Path,
    profiles: Sequence[ToolProfile],
    *,
    workspace_root: str | None = None,
    include_unclassified: bool = False,
) -> dict[str, Any]:
    """Run local probes against a generated policy without calling the server."""

    policy: CompiledPolicy = load_policy(policy_path, workspace_root=workspace_root)
    probes = _build_probes(profiles, include_unclassified=include_unclassified)
    results: list[dict[str, Any]] = []
    passed = 0
    for probe in probes:
        with tempfile.TemporaryDirectory(prefix="verifymcp-audit-") as audit_dir:
            pipeline = ToolCallPipeline(
                policy,
                workspace_root=policy.workspace_root,
                audit_dir=audit_dir,
            )
            setup_ok = True
            actual_rule: str | None = None
            actual_verdict: str | None = None
            detail = ""
            for index, (setup_tool, setup_args) in enumerate(probe.setup):
                setup_decision = pipeline.process_message(
                    _probe_payload(setup_tool, setup_args), session_id=f"audit-setup-{index}"
                )
                if not setup_decision.allowed:
                    setup_ok = False
                    actual_verdict = setup_decision.verdict.verdict
                    actual_rule = setup_decision.verdict.violated_rule
                    detail = f"setup call {setup_tool} was denied"
                    break
            if setup_ok:
                decision = pipeline.process_message(_probe_payload(probe.tool, probe.arguments))
                actual_verdict = decision.verdict.verdict
                actual_rule = decision.verdict.violated_rule
                rules = set(decision.verdict.violated_rules)
                if probe.expect_allow:
                    ok = decision.allowed
                else:
                    ok = not decision.allowed and (
                        not probe.expected_rules or bool(rules & set(probe.expected_rules))
                    )
                if not ok:
                    detail = (
                        f"expected allow={probe.expect_allow}, got {actual_verdict} ({actual_rule})"
                    )
            else:
                ok = False
            if ok:
                passed += 1
            results.append(
                {
                    "name": probe.name,
                    "tool": probe.tool,
                    "kind": probe.kind,
                    "expect_allow": probe.expect_allow,
                    "expected_rules": list(probe.expected_rules),
                    "actual_verdict": actual_verdict,
                    "actual_rule": actual_rule,
                    "passed": ok,
                    "detail": detail,
                }
            )
    return {
        "policy_sha256": policy.source_sha256,
        "workspace_root": policy.workspace_root,
        "total": len(results),
        "passed": passed,
        "failed": len(results) - passed,
        "ok": passed == len(results),
        "results": results,
    }


async def _list_tools_for_cli(
    command: Sequence[str],
    *,
    cwd: str | None = None,
) -> list[DiscoveredTool]:
    return await discover_server_tools(command, cwd=cwd)


def discover_from_server(
    command: Sequence[str],
    *,
    cwd: str | None = None,
    include_unclassified: bool = False,
) -> SynthesisResult:
    """Synchronous convenience helper used by the CLI and tests."""

    tools = asyncio.run(_list_tools_for_cli(command, cwd=cwd))
    return synthesize_policy(tools, include_unclassified=include_unclassified)
