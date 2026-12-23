"""Policy schema, YAML loading, and one-pass glob compilation.

The glob compiler builds a Python regex and a Z3 regular expression from the
same token stream. Python-side matching is used by the taint tracker; Z3-side
matching is used by the formal verifier. Sharing one compiler keeps those two
decision paths from drifting apart.
"""

from __future__ import annotations

import fnmatch
import hashlib
import os
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, Self

import yaml
import z3
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .errors import PolicyError

# Z3 has no built-in "any character except slash" regex. Construct it once.
_STRING_SORT = z3.StringSort()
_REGEX_SORT = z3.ReSort(_STRING_SORT)
_ALL_CHAR = z3.AllChar(_REGEX_SORT)
_SLASH = z3.Re("/")
_NOT_SLASH = z3.Intersect(_ALL_CHAR, z3.Complement(_SLASH))

RESERVED_RULE_IDS = frozenset(
    {
        "tool_not_allowed",
        "lethal_trifecta_violation",
        "malformed_request",
        "malformed_arguments",
        "normalization_overflow",
        "solver_timeout",
        "verifier_error",
        "receipt_error",
        "batch_not_supported",
    }
)

_ID_RE = re.compile(r"^[a-z][a-z0-9_]{1,63}$")


class TaintRules(BaseModel):
    """Session-taint sources and outbound sinks."""

    model_config = ConfigDict(extra="forbid")

    sensitive_sources: list[str] = Field(default_factory=list)
    untrusted_tools: list[str] = Field(default_factory=list)
    outbound_tools: list[str] = Field(default_factory=list)
    block_outbound_when_tainted: bool = True

    @field_validator("sensitive_sources", "untrusted_tools", "outbound_tools")
    @classmethod
    def _non_empty_entries(cls, values: list[str]) -> list[str]:
        for value in values:
            if not isinstance(value, str) or not value.strip():
                raise ValueError("taint rule entries must be non-empty strings")
        return values


class Invariant(BaseModel):
    """A named, human-readable policy invariant.

    At least one constraint field must be present. Multiple constraints in one
    invariant are AND-ed (all must hold).
    """

    model_config = ConfigDict(extra="forbid")

    id: str
    tools: list[str] = Field(min_length=1)
    allow_paths: list[str] | None = None
    deny_paths: list[str] | None = None
    deny_commands: list[str] | None = None
    deny_patterns: list[str] | None = None
    deny_keywords: list[str] | None = None
    requires_taint: bool = False

    @field_validator("id")
    @classmethod
    def _valid_id(cls, value: str) -> str:
        if value in RESERVED_RULE_IDS:
            raise ValueError(f"invariant id {value!r} is reserved")
        if not _ID_RE.fullmatch(value):
            raise ValueError(
                "invariant id must match ^[a-z][a-z0-9_]{1,63}$ (lowercase, 2-64 chars)"
            )
        return value

    @field_validator("tools")
    @classmethod
    def _valid_tools(cls, values: list[str]) -> list[str]:
        for value in values:
            if not isinstance(value, str) or not value:
                raise ValueError("tool names must be non-empty strings")
        if len(set(values)) != len(values):
            raise ValueError("duplicate tool names in invariant")
        return values

    @field_validator("allow_paths", "deny_paths", "deny_commands", "deny_patterns", "deny_keywords")
    @classmethod
    def _valid_string_lists(cls, values: list[str] | None) -> list[str] | None:
        if values is None:
            return None
        if not values:
            raise ValueError("constraint lists must not be empty; omit the field instead")
        for value in values:
            if not isinstance(value, str) or not value:
                raise ValueError("list entries must be non-empty strings")
        return values

    @field_validator("deny_keywords")
    @classmethod
    def _valid_keywords(cls, values: list[str] | None) -> list[str] | None:
        if values is None:
            return None
        for value in values:
            if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", value):
                raise ValueError(f"deny_keywords entry {value!r} must be a single SQL identifier")
        return values

    @model_validator(mode="after")
    def _has_constraint(self) -> Self:
        if not any(
            value is not None
            for value in (
                self.allow_paths,
                self.deny_paths,
                self.deny_commands,
                self.deny_patterns,
                self.deny_keywords,
            )
        ):
            raise ValueError(
                f"invariant {self.id!r} has no constraint "
                "(allow_paths/deny_paths/deny_commands/deny_patterns/deny_keywords)"
            )
        return self


class PolicySpec(BaseModel):
    """Validated YAML policy schema."""

    model_config = ConfigDict(extra="forbid")

    version: int = Field(ge=1)
    fail_mode: Literal["closed"] = "closed"
    timeout_ms: int = Field(default=50, ge=1, le=50)
    allowed_tools: list[str] = Field(min_length=1)
    shell_tools: list[str] = Field(default_factory=list)
    path_fields: list[str] = Field(default_factory=list)
    taint_rules: TaintRules = Field(default_factory=TaintRules)
    invariants: list[Invariant] = Field(default_factory=list)

    @field_validator("allowed_tools")
    @classmethod
    def _unique_allowed_tools(cls, values: list[str]) -> list[str]:
        for value in values:
            if not isinstance(value, str) or not value.strip():
                raise ValueError("allowed_tools entries must be non-empty strings")
        if len(set(values)) != len(values):
            raise ValueError("duplicate entries in allowed_tools")
        return values

    @field_validator("shell_tools")
    @classmethod
    def _unique_shell_tools(cls, values: list[str]) -> list[str]:
        if len(set(values)) != len(values):
            raise ValueError("duplicate entries in shell_tools")
        return values

    @field_validator("path_fields")
    @classmethod
    def _valid_path_fields(cls, values: list[str]) -> list[str]:
        normalized: list[str] = []
        for value in values:
            if not isinstance(value, str) or not value.strip():
                raise ValueError("path_fields entries must be non-empty strings")
            name = value.strip().lower().replace("-", "_")
            if not re.fullmatch(r"[a-z_][a-z0-9_]*", name):
                raise ValueError(f"path_fields entry {value!r} is not an identifier")
            if name in normalized:
                raise ValueError(f"duplicate path_fields entry: {value!r}")
            normalized.append(name)
        return values

    @model_validator(mode="after")
    def _cross_field_checks(self) -> Self:
        allowed = set(self.allowed_tools)
        unknown = [tool for tool in self.shell_tools if tool not in allowed]
        if unknown:
            raise ValueError(f"shell_tools not present in allowed_tools: {unknown}")
        seen_ids: set[str] = set()
        for invariant in self.invariants:
            if invariant.id in seen_ids:
                raise ValueError(f"duplicate invariant id {invariant.id!r}")
            seen_ids.add(invariant.id)
            not_allowed = [tool for tool in invariant.tools if tool not in allowed]
            if not_allowed:
                raise ValueError(
                    f"invariant {invariant.id!r} references tools not in allowed_tools: "
                    f"{not_allowed}"
                )
            if invariant.deny_commands is not None:
                not_shell = [tool for tool in invariant.tools if tool not in self.shell_tools]
                if not_shell:
                    raise ValueError(
                        f"invariant {invariant.id!r} uses deny_commands on tools not in "
                        f"shell_tools: {not_shell}"
                    )
        for label, patterns in (
            ("untrusted_tools", self.taint_rules.untrusted_tools),
            ("outbound_tools", self.taint_rules.outbound_tools),
        ):
            for pattern in patterns:
                if not any(fnmatch.fnmatchcase(tool, pattern) for tool in allowed):
                    raise ValueError(
                        f"taint_rules.{label} pattern {pattern!r} matches no allowed tool"
                    )
        return self


@dataclass(frozen=True)
class GlobRegex:
    """A glob compiled into equivalent Python and Z3 regular expressions."""

    source: str
    python: re.Pattern[str]
    z3: Any  # z3.ReRef (typed as Any because z3 has no stubs)


@dataclass(frozen=True)
class CompiledPattern:
    """A path pattern in raw (workspace-relative) and absolute forms."""

    source: str
    raw: GlobRegex
    absolute: GlobRegex


def _chars_to_z3(items: Sequence[tuple[str, ...]]) -> Any:
    parts: list[Any] = []
    for item in items:
        if len(item) == 1:
            parts.append(z3.Re(item[0]))
        else:
            parts.append(z3.Range(item[0], item[1]))
    if len(parts) == 1:
        return parts[0]
    return z3.Union(*parts)


def _compile_glob(pattern: str) -> GlobRegex:
    """Compile a path glob to Python and Z3 regexes from the same parse.

    Semantics:
      *      any run of non-'/' characters
      ?      exactly one non-'/' character
      **     any run of characters (including '/')
      **/    zero or more complete directory prefixes
      [abc]  character class (supports ranges and leading ! or ^ negation)
      \\x     literal x
    """

    py_parts: list[str] = []
    z3_parts: list[Any] = []
    literal_buf: list[str] = []

    def flush_literal() -> None:
        if literal_buf:
            text = "".join(literal_buf)
            py_parts.append(re.escape(text))
            z3_parts.append(z3.Re(text))
            literal_buf.clear()

    i = 0
    length = len(pattern)
    while i < length:
        char = pattern[i]
        if char == "*":
            flush_literal()
            j = i
            while j < length and pattern[j] == "*":
                j += 1
            if j - i >= 2 and j < length and pattern[j] == "/":
                py_parts.append("(?:.*/)?")
                z3_parts.append(z3.Option(z3.Concat(z3.Star(_ALL_CHAR), z3.Re("/"))))
                j += 1
            elif j - i >= 2:
                py_parts.append(".*")
                z3_parts.append(z3.Star(_ALL_CHAR))
            else:
                py_parts.append("[^/]*")
                z3_parts.append(z3.Star(_NOT_SLASH))
            i = j
            continue
        if char == "?":
            flush_literal()
            py_parts.append("[^/]")
            z3_parts.append(_NOT_SLASH)
            i += 1
            continue
        if char == "\\" and i + 1 < length:
            literal_buf.append(pattern[i + 1])
            i += 2
            continue
        if char == "[":
            closing = pattern.find("]", i + 1)
            if closing == -1:
                literal_buf.append(char)
                i += 1
                continue
            flush_literal()
            body = pattern[i + 1 : closing]
            negated = False
            if body.startswith(("!", "^")):
                negated = True
                body = body[1:]
            if body == "":
                literal_buf.append("[")
                literal_buf.append("]")
                i = closing + 1
                continue
            items: list[tuple[str, ...]] = []
            py_class: list[str] = []
            k = 0
            while k < len(body):
                if k + 2 < len(body) and body[k + 1] == "-":
                    low, high = body[k], body[k + 2]
                    if ord(low) > ord(high):
                        raise PolicyError(f"invalid character range {low}-{high} in {pattern!r}")
                    items.append((low, high))
                    py_class.append(f"{re.escape(low)}-{re.escape(high)}")
                    k += 3
                else:
                    items.append((body[k],))
                    py_class.append(re.escape(body[k]))
                    k += 1
            py_parts.append("[" + ("^" if negated else "") + "".join(py_class) + "]")
            z3_class = _chars_to_z3(items)
            if negated:
                z3_class = z3.Intersect(_ALL_CHAR, z3.Complement(z3_class))
            z3_parts.append(z3_class)
            i = closing + 1
            continue
        literal_buf.append(char)
        i += 1

    flush_literal()

    py_regex = "".join(py_parts)
    py_compiled = re.compile(py_regex, re.DOTALL)
    if not z3_parts:
        z3_compiled: Any = z3.Re("")
    elif len(z3_parts) == 1:
        z3_compiled = z3_parts[0]
    else:
        z3_compiled = z3.Concat(*z3_parts)
    return GlobRegex(source=pattern, python=py_compiled, z3=z3_compiled)


def _escape_glob_literal(text: str) -> str:
    """Escape glob metacharacters so a literal path segment stays literal."""

    return "".join("\\" + char if char in "\\*?[]" else char for char in text)


def _normalize_glob_absolute(pattern: str, base: str) -> str:
    """Join a possibly-relative glob with escaped base and collapse dot segments."""

    path = os.path.expanduser(pattern)
    if not os.path.isabs(path):
        escaped_base = _escape_glob_literal(base.rstrip("/"))
        path = (escaped_base if escaped_base else "") + "/" + path
    path = path.replace(os.sep, "/")
    absolute = path.startswith("/")
    segments: list[str] = []
    for segment in path.split("/"):
        if segment in ("", "."):
            continue
        if segment == "..":
            if segments:
                segments.pop()
            continue
        segments.append(segment)
    prefix = "/" if absolute else ""
    return prefix + "/".join(segments)


def compile_pattern(pattern: str, workspace_root: str) -> CompiledPattern:
    raw_pattern = os.path.expanduser(pattern)
    raw_glob = _compile_glob(raw_pattern)
    # ``../**`` is a relative-escape guard: it must only match raw paths that
    # actually begin with ``..``. Resolving it against the workspace would turn
    # it into a parent-directory glob that matches every valid workspace path.
    if raw_pattern == ".." or raw_pattern.startswith("../"):
        absolute_glob = raw_glob
    else:
        absolute_pattern = _normalize_glob_absolute(pattern, workspace_root)
        absolute_glob = _compile_glob(absolute_pattern)
    return CompiledPattern(
        source=pattern,
        raw=raw_glob,
        absolute=absolute_glob,
    )


@dataclass(frozen=True)
class PathMatcher:
    """Path pattern set used by Python-side taint checks and receipt reasons."""

    compiled: tuple[CompiledPattern, ...]
    absolute_union: Any = None
    raw_union: Any = None

    def __post_init__(self) -> None:
        if not self.compiled:
            return
        absolute_parts = [item.absolute.z3 for item in self.compiled]
        raw_parts = [item.raw.z3 for item in self.compiled]
        object.__setattr__(
            self,
            "absolute_union",
            absolute_parts[0] if len(absolute_parts) == 1 else z3.Union(*absolute_parts),
        )
        object.__setattr__(
            self,
            "raw_union",
            raw_parts[0] if len(raw_parts) == 1 else z3.Union(*raw_parts),
        )

    def matches_allowed(self, resolved_path: str) -> bool:
        return any(item.absolute.python.fullmatch(resolved_path) for item in self.compiled)

    def matches_any(self, raw_path: str, resolved_path: str) -> bool:
        for item in self.compiled:
            if (
                item.raw.python.fullmatch(raw_path)
                or item.raw.python.fullmatch(resolved_path)
                or item.absolute.python.fullmatch(resolved_path)
            ):
                return True
        return False


@dataclass(frozen=True)
class CompiledInvariant:
    spec: Invariant
    allow_paths: PathMatcher | None
    deny_paths: PathMatcher | None
    deny_commands: frozenset[str] | None
    deny_patterns: tuple[str, ...] | None
    deny_keywords: frozenset[str] | None

    @property
    def id(self) -> str:
        return self.spec.id


@dataclass(frozen=True)
class CompiledPolicy:
    """Validated, immutable policy with all patterns precompiled."""

    spec: PolicySpec
    source_path: str | None
    source_sha256: str
    workspace_root: str
    allowed_tools: frozenset[str]
    shell_tools: frozenset[str]
    path_fields: frozenset[str]
    sensitive_sources: PathMatcher
    untrusted_tools: tuple[str, ...]
    outbound_tools: tuple[str, ...]
    invariants: tuple[CompiledInvariant, ...]

    @property
    def version(self) -> int:
        return self.spec.version

    @property
    def timeout_ms(self) -> int:
        return self.spec.timeout_ms

    def tool_allowed(self, tool: str) -> bool:
        return tool in self.allowed_tools

    def tool_untrusted(self, tool: str) -> bool:
        return any(fnmatch.fnmatchcase(tool, pattern) for pattern in self.untrusted_tools)

    def tool_outbound(self, tool: str) -> bool:
        return any(fnmatch.fnmatchcase(tool, pattern) for pattern in self.outbound_tools)

    def invariant_applies(self, invariant: CompiledInvariant, tool: str) -> bool:
        return tool in invariant.spec.tools


def _compile_matcher(patterns: Iterable[str], workspace_root: str) -> PathMatcher:
    return PathMatcher(tuple(compile_pattern(pattern, workspace_root) for pattern in patterns))


def compile_policy_spec(
    spec: PolicySpec,
    *,
    workspace_root: str,
    source_sha256: str,
    source_path: str | None = None,
) -> CompiledPolicy:
    root = os.path.realpath(os.path.expanduser(workspace_root))
    compiled_invariants: list[CompiledInvariant] = []
    for invariant in spec.invariants:
        compiled_invariants.append(
            CompiledInvariant(
                spec=invariant,
                allow_paths=(
                    _compile_matcher(invariant.allow_paths, root)
                    if invariant.allow_paths is not None
                    else None
                ),
                deny_paths=(
                    _compile_matcher(invariant.deny_paths, root)
                    if invariant.deny_paths is not None
                    else None
                ),
                deny_commands=(
                    frozenset(command.lower() for command in invariant.deny_commands)
                    if invariant.deny_commands is not None
                    else None
                ),
                deny_patterns=(
                    tuple(pattern.casefold() for pattern in invariant.deny_patterns)
                    if invariant.deny_patterns is not None
                    else None
                ),
                deny_keywords=(
                    frozenset(keyword.casefold() for keyword in invariant.deny_keywords)
                    if invariant.deny_keywords is not None
                    else None
                ),
            )
        )
    return CompiledPolicy(
        spec=spec,
        source_path=source_path,
        source_sha256=source_sha256,
        workspace_root=root,
        allowed_tools=frozenset(spec.allowed_tools),
        shell_tools=frozenset(spec.shell_tools),
        path_fields=frozenset(name.strip().lower().replace("-", "_") for name in spec.path_fields),
        sensitive_sources=_compile_matcher(spec.taint_rules.sensitive_sources, root),
        untrusted_tools=tuple(spec.taint_rules.untrusted_tools),
        outbound_tools=tuple(spec.taint_rules.outbound_tools),
        invariants=tuple(compiled_invariants),
    )


def parse_policy_bytes(
    data: bytes,
    *,
    workspace_root: str = ".",
    source_path: str | None = None,
) -> CompiledPolicy:
    try:
        raw: Any = yaml.safe_load(data.decode("utf-8"))
    except (UnicodeDecodeError, yaml.YAMLError) as exc:
        raise PolicyError(f"invalid YAML policy: {exc}") from exc
    if not isinstance(raw, dict):
        raise PolicyError("policy must be a YAML mapping")
    try:
        spec = PolicySpec.model_validate(raw)
    except Exception as exc:
        raise PolicyError(f"policy schema error: {exc}") from exc
    digest = hashlib.sha256(data).hexdigest()
    return compile_policy_spec(
        spec,
        workspace_root=workspace_root,
        source_sha256=digest,
        source_path=source_path,
    )


def load_policy(
    path: str | os.PathLike[str],
    *,
    workspace_root: str | None = None,
) -> CompiledPolicy:
    policy_path = Path(path)
    try:
        data = policy_path.read_bytes()
    except OSError as exc:
        raise PolicyError(f"cannot read policy {policy_path}: {exc}") from exc
    root = workspace_root if workspace_root is not None else "."
    return parse_policy_bytes(data, workspace_root=root, source_path=str(policy_path.resolve()))


def default_policy_path() -> Path:
    return Path(__file__).with_name("default_policy.yaml")


def load_default_policy(*, workspace_root: str | None = None) -> CompiledPolicy:
    return load_policy(default_policy_path(), workspace_root=workspace_root)
