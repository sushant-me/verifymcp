"""Deterministic argument canonicalization.

Decoded values are never executed. This module turns obfuscated argument
strings into inspectable variants, resolves path candidates with
``os.path.realpath``, and turns shell strings into command observations using a
small shell AST parser backed by :mod:`shlex`.
"""

from __future__ import annotations

import base64
import binascii
import glob
import html
import os
import re
import shlex
import urllib.parse
from collections import deque
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass
from itertools import islice
from typing import Any

from .errors import NormalizationError
from .policy import CompiledPolicy, PathMatcher

MAX_DECODE_DEPTH = 8
MAX_VARIANTS_PER_STRING = 64
MAX_FRAGMENTS_PER_STRING = 64
MAX_TOTAL_STRINGS = 4096
MAX_TEXT_LENGTH = 2_000_000
MAX_PATH_LENGTH = 4096
MAX_SHELL_TEXT_LENGTH = 100_000
MAX_SQL_TEXT_LENGTH = 200_000
MAX_GLOB_MATCHES = 256
MAX_NESTING_DEPTH = 64

_B64_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9+/=_-])([A-Za-z0-9+/_-]{8,}={0,2})(?![A-Za-z0-9+/=_-])")
_HEX_TOKEN_RE = re.compile(r"(?<![0-9A-Fa-f])(?:0[xX])?([0-9A-Fa-f]{12,})(?![0-9A-Fa-f])")
_B64_FULL_RE = re.compile(r"^[A-Za-z0-9+/_-]+={0,2}$")
_HEX_FULL_RE = re.compile(r"^(?:0[xX])?[0-9A-Fa-f]+$")
_PERCENT_RE = re.compile(r"%[0-9A-Fa-f]{2}")
_ENV_VAR_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)")
_ASSIGNMENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_QUOTED_SUBSTRING_RE = re.compile(r"'([^']{1,512})'|\"([^\"]{1,512})\"|`([^`]{1,512})`")
_SHELL_VAR_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)")
_UNRESOLVED_SHELL_PARAM_RE = re.compile(r"\$\{|\$[0-9@*#?$!-]")
_DURATION_RE = re.compile(r"^\d+(?:\.\d+)?[smhd]?$")
_GLOB_META_RE = re.compile(r"[*?\[]")
_SHELL_ASSIGNMENT_BUILTINS = frozenset({"export", "readonly", "declare", "typeset", "local"})

PATH_KEY_NAMES = frozenset(
    {
        "path",
        "paths",
        "file",
        "files",
        "filepath",
        "file_path",
        "filename",
        "file_name",
        "dir",
        "directory",
        "dirname",
        "folder",
        "target",
        "destination",
        "dest",
        "dst",
        "source",
        "src",
        "from_path",
        "to_path",
        "old_path",
        "new_path",
        "infile",
        "outfile",
        "input_file",
        "output_file",
        "cwd",
        "workdir",
        "working_directory",
        "root",
        "root_dir",
        "input_path",
        "output_path",
        "save_path",
        "load_path",
    }
)
SHELL_COMMAND_KEYS = frozenset(
    {"command", "cmd", "script", "shell", "command_line", "commandline", "argv"}
)

_CONTROL_OPERATORS = frozenset({"|", "||", "&&", ";", "&", "(", ")", "|&", ";;"})
_REDIRECT_OPERATORS = frozenset({">", ">>", "<", "<<", "<<<", "<>", ">&", "<&", "&>", "&>>", ">|"})
_SHELL_KEYWORDS = frozenset(
    {
        "if",
        "then",
        "elif",
        "else",
        "fi",
        "for",
        "while",
        "until",
        "do",
        "done",
        "case",
        "esac",
        "in",
        "function",
        "select",
        "time",
        "coproc",
        "!",
        "{",
        "}",
    }
)
_SHELLS = frozenset({"sh", "bash", "dash", "zsh", "ksh", "ash", "mksh", "fish"})
_WRAPPER_OPTIONS_WITH_ARGUMENT = {
    "sudo": {
        "-u",
        "-g",
        "-C",
        "-h",
        "-p",
        "-r",
        "-t",
        "-U",
        "-T",
        "-R",
        "--user",
        "--group",
        "--host",
        "--prompt",
        "--role",
        "--type",
        "--other-user",
        "--chdir",
        "--close-from",
    },
    "env": {"-u", "-C", "-S", "--unset", "--chdir", "--split-string"},
    "exec": {"-a"},
    "nice": {"-n", "--adjustment"},
    "timeout": {"-s", "-k", "--signal", "--kill-after"},
}
_WRAPPER_BOOLEAN_OPTIONS = {
    "env": {
        "-i",
        "-0",
        "-v",
        "--ignore-environment",
        "--null",
        "--debug",
        "--list-signal-handling",
        "--help",
        "--version",
    },
    "sudo": {
        "-A",
        "-B",
        "-b",
        "-E",
        "-e",
        "-H",
        "-i",
        "-K",
        "-k",
        "-l",
        "-N",
        "-n",
        "-P",
        "-S",
        "-s",
        "-V",
        "-v",
        "--askpass",
        "--background",
        "--bell",
        "--preserve-env",
        "--edit",
        "--set-home",
        "--login",
        "--remove-timestamp",
        "--reset-timestamp",
        "--list",
        "--no-update",
        "--non-interactive",
        "--preserve-groups",
        "--stdin",
        "--shell",
        "--version",
        "--validate",
        "--help",
    },
    "exec": {"-c", "-l"},
    "command": {"-p", "-v", "-V", "--help"},
    "builtin": {"--help"},
    "nohup": {"--help", "--version"},
    "setsid": {
        "-c",
        "--ctty",
        "-f",
        "--fork",
        "-w",
        "--wait",
        "-h",
        "--help",
        "-V",
        "--version",
    },
    "time": {
        "-p",
        "--portability",
        "-v",
        "--verbose",
        "-q",
        "--quiet",
        "-h",
        "--help",
        "-V",
        "--version",
    },
    "nice": {"--help", "--version"},
    "timeout": {
        "--preserve-status",
        "--foreground",
        "-v",
        "--verbose",
        "--help",
        "--version",
    },
}
_WRAPPERS = frozenset(
    {"env", "sudo", "command", "builtin", "exec", "nohup", "setsid", "time", "nice", "timeout"}
)


@dataclass(frozen=True)
class PathObservation:
    """One decoded path candidate and its canonical absolute form."""

    field: str
    value: str
    resolved: str
    workspace_relative: str
    escaped_workspace: bool
    origin: str = "argument"


@dataclass(frozen=True)
class CommandObservation:
    """One simple command recovered from the shell AST."""

    executable: str
    argv: tuple[str, ...]
    depth: int
    source: str


@dataclass(frozen=True)
class ShellTokenObservation:
    """A shell token that may be a path (used for taint checks)."""

    value: str
    resolved: str
    workspace_relative: str
    escaped_workspace: bool
    field: str


@dataclass(frozen=True)
class NormalizedArguments:
    """Canonical view of a tool call's arguments."""

    tool: str
    arguments: dict[str, Any]
    paths: tuple[PathObservation, ...]
    shell_tokens: tuple[ShellTokenObservation, ...]
    commands: tuple[CommandObservation, ...]
    text_values: tuple[str, ...]
    sql_texts: tuple[str, ...]
    sql_keyword_texts: tuple[str, ...]
    fragments: tuple[str, ...]
    max_decode_depth: int


@dataclass(frozen=True)
class _DecodeOutcome:
    variants: tuple[str, ...]
    depths: tuple[int, ...]
    fragments: tuple[str, ...]
    max_depth: int
    overflow: bool

    @property
    def canonical(self) -> str:
        # Deepest variant wins; ties keep the first discovered (deterministic).
        best_index = 0
        best_depth = self.depths[0] if self.depths else 0
        for index, depth in enumerate(self.depths):
            if depth > best_depth:
                best_depth = depth
                best_index = index
        return self.variants[best_index] if self.variants else ""


def _safe_printable_text(data: bytes) -> str | None:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not text or len(text) > MAX_TEXT_LENGTH:
        return None
    for char in text:
        if char in "\n\r\t":
            continue
        if not char.isprintable():
            return None
    return text


def _decode_base64_token(token: str) -> str | None:
    if len(token) < 8 or len(token) > MAX_TEXT_LENGTH or not _B64_FULL_RE.fullmatch(token):
        return None
    stripped = token.rstrip("=")
    if len(stripped) % 4 == 1:
        return None
    padding = "=" * ((4 - len(stripped) % 4) % 4)
    padded = stripped + padding
    try:
        data = base64.b64decode(padded, altchars=b"-_", validate=True)
    except (binascii.Error, ValueError):
        return None
    decoded = _safe_printable_text(data)
    if decoded is None or decoded == token:
        return None
    return decoded


def _decode_hex_token(token: str) -> str | None:
    candidate = token[2:] if token.lower().startswith("0x") else token
    if len(candidate) < 8 or len(candidate) % 2 != 0 or len(candidate) > MAX_TEXT_LENGTH:
        return None
    try:
        data = bytes.fromhex(candidate)
    except ValueError:
        return None
    decoded = _safe_printable_text(data)
    if decoded is None or decoded == token:
        return None
    return decoded


def _whole_decodes(text: str) -> list[str]:
    """Return deterministic one-step decodings of an entire string."""

    candidates: list[str] = []
    if _PERCENT_RE.search(text):
        unquoted = urllib.parse.unquote(text, errors="replace")
        if unquoted != text:
            candidates.append(unquoted)
    if "&" in text and ";" in text:
        unescaped = html.unescape(text)
        if unescaped != text:
            candidates.append(unescaped)
    stripped = text.strip()
    if stripped and len(stripped) == len(text):
        if _B64_FULL_RE.fullmatch(stripped):
            decoded = _decode_base64_token(stripped)
            if decoded is not None:
                candidates.append(decoded)
        if _HEX_FULL_RE.fullmatch(stripped):
            decoded = _decode_hex_token(stripped)
            if decoded is not None:
                candidates.append(decoded)
    seen: set[str] = set()
    result: list[str] = []
    for item in candidates:
        if item not in seen:
            seen.add(item)
            result.append(item)
    return result


def _embedded_tokens(text: str) -> Iterator[tuple[str, str]]:
    """Yield (kind, token) for embedded base64/hex-looking runs."""

    seen_spans: set[tuple[int, int]] = set()
    for match in _B64_TOKEN_RE.finditer(text):
        seen_spans.add(match.span(1))
        yield "b64", match.group(1)
    for match in _HEX_TOKEN_RE.finditer(text):
        if match.span(1) in seen_spans:
            continue
        yield "hex", match.group(1)


def _variant_closure(
    root: str, start_depth: int
) -> tuple[list[tuple[str, int]], bool, list[tuple[str, int]]]:
    """Compute whole-string decode variants up to MAX_DECODE_DEPTH.

    Returns (variants with depth, overflow, immediate token payloads with depth).
    """

    variants: list[tuple[str, int]] = [(root, start_depth)]
    seen = {root}
    frontier = [(root, start_depth)]
    overflow = False
    token_payloads: list[tuple[str, int]] = []
    current_depth = start_depth

    while frontier:
        next_frontier: list[tuple[str, int]] = []
        for text, depth in frontier:
            if depth >= MAX_DECODE_DEPTH:
                continue
            for decoded in _whole_decodes(text):
                if decoded not in seen:
                    seen.add(decoded)
                    variants.append((decoded, depth + 1))
                    next_frontier.append((decoded, depth + 1))
                    if len(variants) > MAX_VARIANTS_PER_STRING:
                        overflow = True
                        break
            if len(variants) > MAX_VARIANTS_PER_STRING:
                break
        if overflow:
            break
        if not next_frontier:
            break
        current_depth = max(depth for _, depth in next_frontier)
        frontier = next_frontier
        if current_depth >= MAX_DECODE_DEPTH:
            # If anything at the cap can still be decoded, the cap was reached.
            for text, depth in frontier:
                if depth >= MAX_DECODE_DEPTH and _whole_decodes(text):
                    overflow = True
                    break
                if depth >= MAX_DECODE_DEPTH:
                    for kind, token in _embedded_tokens(text):
                        cap_decoded = _decode_token(kind, token)
                        if cap_decoded is not None:
                            overflow = True
                            break
                    if overflow:
                        break
            break

    if overflow:
        return variants, True, []

    for text, depth in variants:
        for kind, token in _embedded_tokens(text):
            # A pure token is already represented by the whole-string closure.
            if token == text.strip():
                continue
            tok_decoded = _decode_token(kind, token)
            if tok_decoded is not None:
                token_payloads.append((tok_decoded, depth + 1))
    return variants, False, token_payloads


def _decode_token(kind: str, token: str) -> str | None:
    if kind == "b64":
        return _decode_base64_token(token)
    return _decode_hex_token(token)


def _decode_string(value: str) -> _DecodeOutcome:
    if len(value) > MAX_TEXT_LENGTH:
        raise NormalizationError(
            "argument string exceeds decoder size limit", rule_id="normalization_overflow"
        )
    variants, overflow, payloads = _variant_closure(value, 0)
    fragments: list[str] = []
    seen_fragments: set[str] = set()
    queue: deque[tuple[str, int]] = deque(payloads)

    while queue:
        payload, depth = queue.popleft()
        if payload in seen_fragments:
            continue
        if depth > MAX_DECODE_DEPTH or len(fragments) >= MAX_FRAGMENTS_PER_STRING:
            overflow = True
            break
        seen_fragments.add(payload)
        fragments.append(payload)
        sub_variants, sub_overflow, sub_payloads = _variant_closure(payload, depth)
        if sub_overflow:
            overflow = True
            break
        for text, text_depth in sub_variants:
            # Deep decoded variants are also inspection fragments.
            if text != payload and text not in seen_fragments:
                if len(fragments) >= MAX_FRAGMENTS_PER_STRING:
                    overflow = True
                    break
                seen_fragments.add(text)
                fragments.append(text)
            if text_depth >= MAX_DECODE_DEPTH:
                for kind, token in _embedded_tokens(text):
                    decoded = _decode_token(kind, token)
                    if decoded is not None:
                        overflow = True
                        break
                if overflow:
                    break
        if overflow:
            break
        for decoded_payload, payload_depth in sub_payloads:
            if payload_depth > MAX_DECODE_DEPTH:
                overflow = True
                break
            queue.append((decoded_payload, payload_depth))
        if overflow:
            break

    if overflow:
        raise NormalizationError(
            "encoded payload exceeded decode depth/fan-out limit",
            rule_id="normalization_overflow",
        )

    variant_texts = tuple(text for text, _ in variants)
    variant_depths = tuple(depth for _, depth in variants)
    max_depth = max(variant_depths) if variant_depths else 0
    return _DecodeOutcome(
        variants=variant_texts,
        depths=variant_depths,
        fragments=tuple(fragments),
        max_depth=max_depth,
        overflow=False,
    )


def _canonical_decode(value: str) -> str:
    return _decode_string(value).canonical


def _decode_tree(node: Any, depth: int = 0) -> tuple[Any, list[_DecodeOutcome]]:
    if depth > MAX_NESTING_DEPTH:
        raise NormalizationError("arguments nested too deeply", rule_id="malformed_arguments")
    if isinstance(node, str):
        outcome = _decode_string(node)
        return outcome.canonical, [outcome]
    if isinstance(node, Mapping):
        result: dict[str, Any] = {}
        outcomes: list[_DecodeOutcome] = []
        for key, value in node.items():
            if not isinstance(key, str):
                raise NormalizationError(
                    "argument object keys must be strings", rule_id="malformed_arguments"
                )
            decoded_key = _canonical_decode(key)
            decoded_value, child_outcomes = _decode_tree(value, depth + 1)
            result[decoded_key] = decoded_value
            outcomes.extend(child_outcomes)
        return result, outcomes
    if isinstance(node, list):
        decoded_list: list[Any] = []
        outcomes = []
        for item in node:
            decoded_item, child_outcomes = _decode_tree(item, depth + 1)
            decoded_list.append(decoded_item)
            outcomes.extend(child_outcomes)
        return decoded_list, outcomes
    if node is None or isinstance(node, (bool, int, float)):
        return node, []
    raise NormalizationError(
        f"unsupported JSON value type: {type(node).__name__}", rule_id="malformed_arguments"
    )


def _looks_like_path_key(name: str, extra_fields: frozenset[str] = frozenset()) -> bool:
    lower = name.lower().replace("-", "_")
    if lower in extra_fields:
        return True
    if lower in PATH_KEY_NAMES or lower.endswith("_path") or lower.endswith("_paths"):
        return True
    if lower.endswith("_file") or lower.endswith("_filename") or lower.endswith("_file_name"):
        return True
    return "path" in lower and "url" not in lower and "depth" not in lower


def _looks_like_path_value(value: str) -> bool:
    return (
        "/" in value or value.startswith((".", "~", "$")) or value.startswith("..") or "\\" in value
    )


def expand_env_vars(value: str) -> str:
    def replace(match: re.Match[str]) -> str:
        name = match.group(1) or match.group(2)
        replacement = os.environ.get(name)
        return replacement if replacement is not None else match.group(0)

    return _ENV_VAR_RE.sub(replace, value)


def resolve_path(value: str, workspace_root: str) -> PathObservation:
    if "\x00" in value:
        raise NormalizationError("path contains NUL byte", rule_id="malformed_arguments")
    expanded = expand_env_vars(os.path.expanduser(value))
    if expanded == "":
        raise NormalizationError("path argument is empty", rule_id="malformed_arguments")
    if len(expanded) > MAX_PATH_LENGTH:
        raise NormalizationError("path exceeds maximum length", rule_id="normalization_overflow")
    try:
        if not os.path.isabs(expanded):
            expanded = os.path.join(workspace_root, expanded)
        resolved = os.path.realpath(expanded)
        root = os.path.realpath(workspace_root)
    except (OSError, UnicodeError, ValueError) as exc:
        raise NormalizationError(
            f"path cannot be resolved: {exc}", rule_id="malformed_arguments"
        ) from exc
    try:
        relative = os.path.relpath(resolved, root)
        escaped = os.path.commonpath([root, resolved]) != root
    except ValueError:
        relative = resolved
        escaped = True
    return PathObservation(
        field="",
        value=value,
        resolved=resolved,
        workspace_relative=relative,
        escaped_workspace=escaped,
    )


def _path_observations_for_value(
    value: str, field: str, workspace_root: str, origin: str = "argument"
) -> list[PathObservation]:
    outcome = _decode_string(value)
    observations: list[PathObservation] = []
    seen: set[tuple[str, str]] = set()
    for variant in outcome.variants:
        base = resolve_path(variant, workspace_root)
        key = (variant, base.resolved)
        if key in seen:
            continue
        seen.add(key)
        observations.append(
            PathObservation(
                field=field,
                value=variant,
                resolved=base.resolved,
                workspace_relative=base.workspace_relative,
                escaped_workspace=base.escaped_workspace,
                origin=origin,
            )
        )
    return observations


def _collect_path_value(
    value: Any, field: str, workspace_root: str, output: list[PathObservation]
) -> None:
    if isinstance(value, str):
        output.extend(_path_observations_for_value(value, field, workspace_root))
        return
    if isinstance(value, list):
        for idx, item in enumerate(value):
            _collect_path_value(item, f"{field}[{idx}]", workspace_root, output)
        return
    if isinstance(value, Mapping):
        for key, item in value.items():
            _collect_path_value(item, f"{field}[{key!r}]", workspace_root, output)
        return
    raise NormalizationError(
        f"path field {field!r} must contain string paths", rule_id="malformed_arguments"
    )


def _extract_argument_paths(
    arguments: Any,
    workspace_root: str,
    extra_path_fields: frozenset[str] = frozenset(),
) -> tuple[list[PathObservation], list[Any]]:
    """Walk decoded arguments and collect path candidates."""

    observations: list[PathObservation] = []
    texts: list[Any] = []

    def walk(node: Any, prefix: str, depth: int) -> None:
        if depth > MAX_NESTING_DEPTH:
            raise NormalizationError("arguments nested too deeply", rule_id="malformed_arguments")
        if isinstance(node, Mapping):
            for key, value in node.items():
                field = f"{prefix}.{key}" if prefix else str(key)
                if isinstance(key, str) and _looks_like_path_key(key, extra_path_fields):
                    _collect_path_value(value, field, workspace_root, observations)
                else:
                    walk(value, field, depth + 1)
        elif isinstance(node, list):
            for idx, item in enumerate(node):
                walk(item, f"{prefix}[{idx}]", depth + 1)
        else:
            texts.append(node)

    walk(arguments, "", 0)

    # Mapping-style path arguments: {".vscode/settings.json": "..."}. Only
    # consulted when no recognised path field exists, to avoid treating
    # arbitrary content as paths.
    if not observations and isinstance(arguments, Mapping):
        for key, _ in arguments.items():
            if isinstance(key, str) and _looks_like_path_value(key):
                observations.extend(
                    _path_observations_for_value(key, f"argument-key[{key!r}]", workspace_root)
                )

    # Preserve stable ordering and remove duplicates.
    unique: dict[tuple[str, str, str], PathObservation] = {}
    for obs in observations:
        unique.setdefault((obs.field, obs.value, obs.resolved), obs)
    return list(unique.values()), texts


_ANSI_C_SIMPLE_ESCAPES = {
    "a": "\a",
    "b": "\b",
    "e": "\x1b",
    "E": "\x1b",
    "f": "\f",
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "v": "\v",
    "\\": "\\",
    "'": "'",
    '"': '"',
    "?": "?",
}


def _decode_ansi_c_body(body: str) -> str:
    """Decode the escapes supported by bash ANSI-C quoting ($'...')."""

    result: list[str] = []
    index = 0
    length = len(body)
    while index < length:
        char = body[index]
        if char != "\\":
            result.append(char)
            index += 1
            continue
        if index + 1 >= length:
            raise NormalizationError("unterminated ANSI-C escape", rule_id="malformed_arguments")
        code = body[index + 1]
        index += 2
        if code in _ANSI_C_SIMPLE_ESCAPES:
            result.append(_ANSI_C_SIMPLE_ESCAPES[code])
            continue
        if code in ("x", "u", "U"):
            max_digits = {"x": 2, "u": 4, "U": 8}[code]
            start = index
            while (
                index < length
                and index - start < max_digits
                and body[index] in "0123456789abcdefABCDEF"
            ):
                index += 1
            digits = body[start:index]
            if not digits:
                raise NormalizationError(
                    f"invalid ANSI-C \\{code} escape", rule_id="malformed_arguments"
                )
            value = int(digits, 16)
            if value > 0x10FFFF or 0xD800 <= value <= 0xDFFF:
                raise NormalizationError(
                    "invalid Unicode code point in ANSI-C quote",
                    rule_id="malformed_arguments",
                )
            result.append(chr(value))
            continue
        if code in "01234567":
            digits = code
            while index < length and len(digits) < 3 and body[index] in "01234567":
                digits += body[index]
                index += 1
            value = int(digits, 8)
            if value == 0:
                raise NormalizationError(
                    "NUL byte in ANSI-C quoted token",
                    rule_id="malformed_arguments",
                )
            result.append(chr(value))
            continue
        if code == "c":
            if index >= length:
                raise NormalizationError(
                    "incomplete ANSI-C control escape", rule_id="malformed_arguments"
                )
            result.append(chr(ord(body[index].upper()) & 0x1F))
            index += 1
            continue
        # Bash retains the backslash for unrecognized escapes.
        result.append("\\")
        result.append(code)
    return "".join(result)


def _single_quote_shell(value: str) -> str:
    return "'" + value.replace("'", "'\\''") + "'"


def _decode_ansi_c_quotes(text: str) -> str:
    """Rewrite bash ANSI-C and locale quoted strings into plain quotes.

    ANSI-C escapes can otherwise construct a sensitive path without that path
    ever appearing literally in the normalized token stream.
    """

    output: list[str] = []
    index = 0
    length = len(text)
    quote: str | None = None
    while index < length:
        char = text[index]
        if quote == "'":
            output.append(char)
            index += 1
            if char == "'":
                quote = None
            continue
        if quote == '"':
            output.append(char)
            index += 1
            if char == "\\" and index < length:
                output.append(text[index])
                index += 1
            elif char == '"':
                quote = None
            continue
        if char == "\\" and index + 1 < length:
            output.append(char)
            output.append(text[index + 1])
            index += 2
            continue
        if char == "'":
            quote = "'"
            output.append(char)
            index += 1
            continue
        if char == '"':
            quote = '"'
            output.append(char)
            index += 1
            continue
        if text.startswith('$"', index):
            # $"..." is locale translation quoting; for inspection it has the
            # same value shape as "...".
            index += 1
            continue
        if text.startswith("$'", index):
            cursor = index + 2
            body: list[str] = []
            closed = False
            while cursor < length:
                current = text[cursor]
                if current == "'":
                    closed = True
                    cursor += 1
                    break
                if current == "\\":
                    if cursor + 1 >= length:
                        raise NormalizationError(
                            "unterminated ANSI-C quote", rule_id="malformed_arguments"
                        )
                    body.append(current)
                    body.append(text[cursor + 1])
                    cursor += 2
                    continue
                body.append(current)
                cursor += 1
            if not closed:
                raise NormalizationError("unterminated ANSI-C quote", rule_id="malformed_arguments")
            decoded = _decode_ansi_c_body("".join(body))
            if "\x00" in decoded:
                raise NormalizationError(
                    "NUL byte in ANSI-C quoted token",
                    rule_id="malformed_arguments",
                )
            output.append(_single_quote_shell(decoded))
            index = cursor
            continue
        output.append(char)
        index += 1
    return "".join(output)


def _reject_unsupported_brace_expansion(text: str) -> None:
    """Fail closed on unquoted bash brace expansion we cannot track safely."""

    depth = 0
    index = 0
    length = len(text)
    quote: str | None = None
    while index < length:
        char = text[index]
        if quote == "'":
            if char == "'":
                quote = None
            index += 1
            continue
        if quote == '"':
            if char == "\\" and index + 1 < length:
                index += 2
                continue
            if char == '"':
                quote = None
            index += 1
            continue
        if char == "\\" and index + 1 < length:
            index += 2
            continue
        if char in ("'", '"'):
            quote = char
            index += 1
            continue
        if char == "{":
            depth += 1
            index += 1
            continue
        if char == "}":
            if depth > 0:
                depth -= 1
            index += 1
            continue
        if depth > 0 and (char == "," or text.startswith("..", index)):
            raise NormalizationError(
                "shell brace expansion is not supported; expand the argument explicitly",
                rule_id="malformed_arguments",
            )
        index += 1


def _strip_unquoted_newlines_and_comments(text: str) -> str:
    """Normalize shell newlines/comments while respecting quotes."""

    result: list[str] = []
    quote: str | None = None
    escaped = False
    token_start = True
    index = 0
    length = len(text)
    while index < length:
        char = text[index]
        if escaped:
            result.append(char)
            escaped = False
            token_start = False
            index += 1
            continue
        if quote == "'":
            result.append(char)
            if char == "'":
                quote = None
            index += 1
            continue
        if quote == '"':
            if text.startswith("\\\r\n", index):
                index += 3
                continue
            if text.startswith("\\\n", index):
                index += 2
                continue
            if char == "\\":
                escaped = True
                result.append(char)
            elif char == '"':
                quote = None
                result.append(char)
            else:
                result.append(char)
            index += 1
            continue
        if char == "\\":
            if text.startswith("\\\r\n", index):
                index += 3
                continue
            if text.startswith("\\\n", index):
                index += 2
                continue
            escaped = True
            result.append(char)
            token_start = False
            index += 1
            continue
        if char in ("'", '"'):
            quote = char
            result.append(char)
            token_start = False
            index += 1
            continue
        if char == "#" and token_start:
            # Comment through end of line; newline becomes a separator.
            while index < length and text[index] != "\n":
                index += 1
            continue
        if char == "\n":
            result.append(" ; ")
            token_start = True
            index += 1
            continue
        if char in " \t\r":
            result.append(char)
            token_start = True
        else:
            result.append(char)
            token_start = char in ";&|()<>"
        index += 1
    return "".join(result)


def _extract_command_substitutions(text: str, depth: int) -> tuple[str, list[str]]:
    """Replace $(...), `...`, <(...) and >(...) with opaque tokens."""

    if depth > MAX_DECODE_DEPTH:
        raise NormalizationError(
            "shell substitution depth exceeded", rule_id="normalization_overflow"
        )
    inner_scripts: list[str] = []
    out: list[str] = []
    i = 0
    quote: str | None = None
    while i < len(text):
        char = text[i]
        if quote == "'":
            out.append(char)
            if char == "'":
                quote = None
            i += 1
            continue
        if quote == '"':
            if char == '"':
                quote = None
                out.append(char)
                i += 1
                continue
            # Command substitutions remain active inside double quotes.
            if char == "\\" and i + 1 < len(text):
                out.append(char)
                out.append(text[i + 1])
                i += 2
                continue
            if text.startswith("$(", i):
                end = _find_matching_paren(text, i + 2)
                if end == -1:
                    raise NormalizationError(
                        "unterminated command substitution", rule_id="malformed_arguments"
                    )
                inner = text[i + 2 : end]
                inner_scripts.append(inner)
                out.append("__VERIFYMCP_SUBST__")
                i = end + 1
                continue
            if char == "`":
                end = _find_backtick(text, i + 1)
                if end == -1:
                    raise NormalizationError(
                        "unterminated backtick substitution", rule_id="malformed_arguments"
                    )
                inner_scripts.append(text[i + 1 : end])
                out.append("__VERIFYMCP_SUBST__")
                i = end + 1
                continue
            out.append(char)
            i += 1
            continue
        if char == "\\" and i + 1 < len(text):
            out.append(char)
            out.append(text[i + 1])
            i += 2
            continue
        if char in ("'", '"'):
            quote = char
            out.append(char)
            i += 1
            continue
        if text.startswith("$(", i):
            end = _find_matching_paren(text, i + 2)
            if end == -1:
                raise NormalizationError(
                    "unterminated command substitution", rule_id="malformed_arguments"
                )
            inner_scripts.append(text[i + 2 : end])
            out.append("__VERIFYMCP_SUBST__")
            i = end + 1
            continue
        if char == "`":
            end = _find_backtick(text, i + 1)
            if end == -1:
                raise NormalizationError(
                    "unterminated backtick substitution", rule_id="malformed_arguments"
                )
            inner_scripts.append(text[i + 1 : end])
            out.append("__VERIFYMCP_SUBST__")
            i = end + 1
            continue
        if char in ("<", ">") and i + 1 < len(text) and text[i + 1] == "(":
            end = _find_matching_paren(text, i + 2)
            if end == -1:
                raise NormalizationError(
                    "unterminated process substitution", rule_id="malformed_arguments"
                )
            inner_scripts.append(text[i + 2 : end])
            out.append("__VERIFYMCP_SUBST__")
            i = end + 1
            continue
        out.append(char)
        i += 1
    return "".join(out), inner_scripts


def _find_matching_paren(text: str, start: int) -> int:
    depth = 1
    quote: str | None = None
    i = start
    while i < len(text):
        char = text[i]
        if quote:
            if char == "\\" and quote == '"' and i + 1 < len(text):
                i += 2
                continue
            if char == quote:
                quote = None
        else:
            if char in ("'", '"'):
                quote = char
            elif char == "\\" and i + 1 < len(text):
                i += 2
                continue
            elif char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
                if depth == 0:
                    return i
        i += 1
    return -1


def _find_backtick(text: str, start: int) -> int:
    i = start
    while i < len(text):
        if text[i] == "\\" and i + 1 < len(text):
            i += 2
            continue
        if text[i] == "`":
            return i
        i += 1
    return -1


def _tokenize_shell(text: str) -> list[str]:
    prepared = text.replace("${IFS}", " ").replace("$IFS", " ")
    lexer = shlex.shlex(prepared, posix=True, punctuation_chars="();<>|&")
    lexer.whitespace_split = True
    lexer.commenters = ""
    try:
        return list(lexer)
    except ValueError as exc:
        raise NormalizationError(
            f"shell parse error: {exc}", rule_id="malformed_arguments"
        ) from exc


def _split_simple_commands(tokens: Iterable[str]) -> Iterator[list[str]]:
    current: list[str] = []
    for token in tokens:
        if token in _CONTROL_OPERATORS:
            if current:
                yield current
                current = []
        else:
            current.append(token)
    if current:
        yield current


def _resolve_wrapper(
    tokens: list[str], expand: Callable[[str], str]
) -> tuple[
    str,
    list[str],
    list[tuple[str, list[str]]],
    list[tuple[str, str]],
]:
    """Strip env assignments and execution wrappers.

    Non-script tokens are expanded by ``expand``. Nested shell scripts (``-c``)
    are returned raw so they can be analyzed in a child scope after their own
    assignments are recorded.
    """

    nested: list[tuple[str, list[str]]] = []
    wrapper_assignments: list[tuple[str, str]] = []
    remaining = list(tokens)
    while remaining:
        raw_head = remaining[0]
        if _ASSIGNMENT_RE.match(raw_head) or raw_head in _SHELL_KEYWORDS:
            remaining.pop(0)
            continue
        head = expand(raw_head)
        base = os.path.basename(head).lower()
        if base == "eval":
            nested.append(("eval", remaining[1:]))
            return "", [], nested, wrapper_assignments
        if base in _WRAPPERS:
            options_with_arg = _WRAPPER_OPTIONS_WITH_ARGUMENT.get(base, set())
            boolean_options = _WRAPPER_BOOLEAN_OPTIONS.get(base, set())
            remaining.pop(0)
            while remaining:
                raw_arg = remaining[0]
                if _ASSIGNMENT_RE.match(raw_arg):
                    name, raw_value = raw_arg.split("=", 1)
                    if name == "IFS":
                        raise NormalizationError(
                            "IFS assignment cannot be statically verified",
                            rule_id="malformed_arguments",
                        )
                    wrapper_assignments.append((name, expand(raw_value)))
                    remaining.pop(0)
                    continue
                arg = expand(raw_arg)
                if arg == "--":
                    remaining.pop(0)
                    break
                if base == "env" and arg in ("-S", "--split-string"):
                    if len(remaining) <= 1:
                        raise NormalizationError(
                            "env split-string option requires a command string",
                            rule_id="malformed_arguments",
                        )
                    nested.append(("env-S", [remaining[1]]))
                    remaining = remaining[2:]
                    continue
                if base == "env" and arg.startswith("--split-string="):
                    nested.append(("env-S", [arg.split("=", 1)[1]]))
                    remaining.pop(0)
                    continue
                if base == "env" and arg.startswith("-S") and len(arg) > 2:
                    nested.append(("env-S", [arg[2:]]))
                    remaining.pop(0)
                    continue
                if (
                    base == "exec"
                    and arg.startswith("-a")
                    and len(arg) > 2
                    and not arg.startswith("--")
                ):
                    remaining.pop(0)
                    continue
                if arg.startswith("-") and len(arg) > 1:
                    remaining.pop(0)
                    option_name, separator, _option_value = arg.partition("=")
                    if option_name in options_with_arg:
                        if separator:
                            continue
                        if not remaining:
                            raise NormalizationError(
                                f"wrapper option {arg!r} requires an argument",
                                rule_id="malformed_arguments",
                            )
                        remaining.pop(0)
                        continue
                    if separator or arg in boolean_options:
                        continue
                    if base == "nice" and re.fullmatch(r"-\d+", arg):
                        continue
                    raise NormalizationError(
                        f"unsupported wrapper option {arg!r} for {base}; "
                        "cannot safely determine which argument it consumes",
                        rule_id="malformed_arguments",
                    )
                break
            if base == "timeout" and remaining:
                duration = expand(remaining[0])
                if _DURATION_RE.fullmatch(duration):
                    remaining.pop(0)
            continue
        if base in _SHELLS:
            # A shell with -c executes the following argument as a script.
            flags = remaining[1:]
            script_index: int | None = None
            for idx, raw_arg in enumerate(flags):
                arg = expand(raw_arg) if raw_arg.startswith("-") else raw_arg
                if arg == "--":
                    break
                if arg.startswith("-") and not arg.startswith("--") and "c" in arg[1:]:
                    if idx + 1 < len(flags):
                        nested.append((base, [flags[idx + 1]]))
                        script_index = idx + 1
                    break
            args: list[str] = []
            for idx, token in enumerate(remaining[1:]):
                if script_index is not None and idx == script_index:
                    args.append(token)
                else:
                    args.append(expand(token))
            return head, args, nested, wrapper_assignments
        break

    if not remaining:
        return "", [], nested, wrapper_assignments
    head = expand(remaining[0])
    args = [expand(token) for token in remaining[1:]]
    return head, args, nested, wrapper_assignments


def _shell_has_command_string(args: list[str]) -> bool:
    for arg in args:
        if arg == "--":
            break
        if arg.startswith("-") and not arg.startswith("--") and "c" in arg[1:]:
            return True
    return False


def _render_simple_printf(args: list[str]) -> str | None:
    """Render the literal subset of printf used to hide a path in plain text."""

    if not args or (args[0].startswith("-") and args[0] != "-"):
        return None
    try:
        fmt = _decode_ansi_c_body(args[0])
    except NormalizationError:
        return None
    values = args[1:]
    output: list[str] = []
    value_index = 0
    index = 0
    while index < len(fmt):
        char = fmt[index]
        if char != "%":
            output.append(char)
            index += 1
            continue
        if index + 1 >= len(fmt):
            return None
        spec = fmt[index + 1]
        if spec == "%":
            output.append("%")
            index += 2
            continue
        if spec not in ("s", "b", "c"):
            return None
        value = values[value_index] if value_index < len(values) else ""
        value_index += 1
        if spec == "s":
            output.append(value)
        elif spec == "b":
            try:
                output.append(_decode_ansi_c_body(value))
            except NormalizationError:
                return None
        else:
            output.append(value[:1])
        index += 2
    rendered = "".join(output)
    if len(rendered) > MAX_SHELL_TEXT_LENGTH:
        return None
    return rendered


class _ShellAnalyzer:
    def __init__(self, workspace_root: str) -> None:
        self.workspace_root = workspace_root
        self.commands: list[CommandObservation] = []
        self.tokens: list[ShellTokenObservation] = []
        self._seen_commands: set[tuple[str, tuple[str, ...], int]] = set()
        self._seen_tokens: set[tuple[str, str, str]] = set()
        self.variables: dict[str, str] = {
            "HOME": os.environ.get("HOME", os.path.expanduser("~")),
            "PWD": os.environ.get("PWD", workspace_root),
        }

    def _lookup_variable(self, name: str) -> str:
        if name in self.variables:
            return self.variables[name]
        if name in os.environ:
            return os.environ[name]
        raise NormalizationError(
            f"unresolved shell variable: ${name}", rule_id="malformed_arguments"
        )

    def _expand_shell_token(self, value: str) -> str:
        expanded = _SHELL_VAR_RE.sub(
            lambda match: self._lookup_variable(match.group(1) or match.group(2)),
            value,
        )
        if _UNRESOLVED_SHELL_PARAM_RE.search(expanded):
            raise NormalizationError(
                "unresolved shell parameter expansion", rule_id="malformed_arguments"
            )
        return expanded

    def _record_assignment_token(self, token: str) -> bool:
        if not _ASSIGNMENT_RE.match(token):
            return False
        name, raw_value = token.split("=", 1)
        if name == "IFS":
            raise NormalizationError(
                "IFS assignment cannot be statically verified",
                rule_id="malformed_arguments",
            )
        self.variables[name] = self._expand_shell_token(raw_value)
        return True

    def _add_command(self, executable: str, argv: list[str], depth: int, source: str) -> None:
        if not executable:
            return
        key = (executable, tuple(argv), depth)
        if key in self._seen_commands:
            return
        self._seen_commands.add(key)
        self.commands.append(
            CommandObservation(
                executable=executable,
                argv=tuple(argv),
                depth=depth,
                source=source,
            )
        )

    def _add_literal_token(self, value: str, field: str) -> None:
        obs = resolve_path(value, self.workspace_root)
        key = (value, obs.resolved, field)
        if key in self._seen_tokens:
            return
        self._seen_tokens.add(key)
        self.tokens.append(
            ShellTokenObservation(
                value=value,
                resolved=obs.resolved,
                workspace_relative=obs.workspace_relative,
                escaped_workspace=obs.escaped_workspace,
                field=field,
            )
        )

    def _add_glob_tokens(self, value: str, field: str) -> None:
        expanded = expand_env_vars(os.path.expanduser(value))
        if len(expanded) > MAX_PATH_LENGTH or expanded.count("**") > 2:
            raise NormalizationError(
                "shell glob pattern exceeds complexity limit",
                rule_id="normalization_overflow",
            )
        pattern = expanded
        if not os.path.isabs(pattern):
            pattern = os.path.join(self.workspace_root, pattern)
        try:
            matches = list(
                islice(
                    glob.iglob(pattern, recursive=True, include_hidden=True),
                    MAX_GLOB_MATCHES + 1,
                )
            )
        except (OSError, re.error) as exc:
            raise NormalizationError(
                f"shell glob expansion failed: {exc}", rule_id="malformed_arguments"
            ) from exc
        if len(matches) > MAX_GLOB_MATCHES:
            raise NormalizationError(
                "shell glob expansion limit exceeded", rule_id="normalization_overflow"
            )
        for matched in matches:
            self._add_literal_token(matched, f"{field}[glob]")

    def _add_token(self, value: str, field: str, _depth: int = 0) -> None:
        if not value:
            return
        # Command/process substitution outputs cannot be recombined statically
        # with surrounding token text (e.g. .e$(printf n)v -> .env). Failing
        # closed on any embedded marker prevents path reconstruction bypasses.
        if "__VERIFYMCP_SUBST__" in value:
            raise NormalizationError(
                "command or process substitution output inside an argument token "
                "is not statically resolvable",
                rule_id="malformed_arguments",
            )
        if _depth < 2:
            # String payloads may contain commands or paths with spaces, e.g.
            # alias definitions or shell scripts echoed into a pipe. Inspect
            # their whitespace-separated words as well.
            if any(char.isspace() for char in value):
                for part in value.split():
                    if part != value:
                        self._add_token(part, f"{field}[word]", _depth + 1)
            # printf/echo-style escape sequences can construct a path without
            # the decoded text ever appearing literally in the token.
            if "\\" in value:
                try:
                    escaped_variant = _decode_ansi_c_body(value)
                except NormalizationError:
                    escaped_variant = None
                if escaped_variant and escaped_variant != value:
                    self._add_token(escaped_variant, f"{field}[escaped]", _depth + 1)
            # Option/assignment forms such as --data-binary=@.env,
            # file=@.env, and dd if=.env hide a value after '='.
            if "=" in value:
                _, rhs = value.split("=", 1)
                if rhs:
                    self._add_token(rhs, f"{field}[=]", _depth + 1)
            # curl/wget-style file references (e.g. @.env).
            if value.startswith("@") and len(value) > 1:
                self._add_token(value[1:], f"{field}[@]", _depth + 1)
            elif "@" in value:
                # Attached option file references such as -d@.env.
                for match in re.finditer("@", value):
                    candidate = value[match.end() :]
                    if candidate:
                        self._add_token(candidate, f"{field}[@]", _depth + 1)
            # Attached short-option argument, e.g. -T.env or -d@.env.
            if value.startswith("-") and not value.startswith("--") and len(value) > 2:
                self._add_token(value[2:], f"{field}[short-opt]", _depth + 1)
            # Simple quoted substrings such as python -c "open('.env')".
            if "'" in value or '"' in value or "`" in value:
                for match in _QUOTED_SUBSTRING_RE.finditer(value):
                    inner = next((group for group in match.groups() if group is not None), None)
                    if inner is not None:
                        self._add_token(inner, f"{field}[quoted]", _depth + 1)
        if _depth < 2 and _GLOB_META_RE.search(value):
            self._add_glob_tokens(value, field)
            return
        self._add_literal_token(value, field)

    def analyze(
        self,
        text: str,
        depth: int = 0,
        source: str = "shell",
        *,
        isolated: bool = False,
    ) -> None:
        saved_variables = self.variables if isolated else None
        if isolated:
            self.variables = dict(self.variables)
        try:
            if depth > MAX_DECODE_DEPTH:
                raise NormalizationError(
                    "shell nesting depth exceeded", rule_id="normalization_overflow"
                )
            text = _decode_ansi_c_quotes(text)
            text = _strip_unquoted_newlines_and_comments(text)
            _reject_unsupported_brace_expansion(text)
            outer, substitutions = _extract_command_substitutions(text, depth)
            for inner in substitutions:
                self.analyze(
                    inner,
                    depth + 1,
                    source=f"{source}:substitution",
                    isolated=True,
                )

            tokens = _tokenize_shell(outer)
            for segment in _split_simple_commands(tokens):
                self._analyze_segment(segment, depth, source)
        finally:
            if saved_variables is not None:
                self.variables = saved_variables

    def _analyze_segment(self, segment: list[str], depth: int, source: str) -> None:
        raw_argv: list[str] = []
        raw_redirects: list[str] = []
        index = 0
        while index < len(segment):
            token = segment[index]
            if token in _REDIRECT_OPERATORS:
                if index + 1 < len(segment):
                    raw_redirects.append(segment[index + 1])
                    index += 2
                else:
                    index += 1
                continue
            if (
                token.isdigit()
                and index + 1 < len(segment)
                and segment[index + 1] in _REDIRECT_OPERATORS
            ):
                index += 1
                continue
            raw_argv.append(token)
            index += 1

        # Shell-local assignments apply to subsequent commands in this
        # analyzer's scope (over-approximated across branches/subshells).
        if any(token.startswith("IFS=") or token.startswith("IFS[") for token in raw_argv):
            raise NormalizationError(
                "IFS assignment cannot be statically verified",
                rule_id="malformed_arguments",
            )
        if len(raw_argv) >= 2 and raw_argv[0] in {"for", "select"} and raw_argv[1] == "IFS":
            raise NormalizationError(
                "IFS assignment cannot be statically verified",
                rule_id="malformed_arguments",
            )
        index = 0
        while index < len(raw_argv) and _ASSIGNMENT_RE.match(raw_argv[index]):
            self._record_assignment_token(raw_argv[index])
            index += 1

        if index < len(raw_argv):
            builtin = os.path.basename(raw_argv[index]).lower()
            if builtin in _SHELL_ASSIGNMENT_BUILTINS:
                for token in raw_argv[index + 1 :]:
                    if token.startswith("-"):
                        continue
                    if _ASSIGNMENT_RE.match(token):
                        self._record_assignment_token(token)
                    elif token == "IFS":
                        raise NormalizationError(
                            "IFS assignment cannot be statically verified",
                            rule_id="malformed_arguments",
                        )
                    elif token not in self.variables and token in os.environ:
                        self.variables[token] = os.environ[token]
                for target in raw_redirects:
                    self._add_token(self._expand_shell_token(target), f"{source}:redirect")
                return

        redirect_targets = [self._expand_shell_token(token) for token in raw_redirects]
        for target in redirect_targets:
            self._add_token(target, f"{source}:redirect")

        head, args, nested, wrapper_assignments = _resolve_wrapper(
            raw_argv[index:], self._expand_shell_token
        )
        saved_variables = dict(self.variables) if wrapper_assignments else None
        if wrapper_assignments:
            self.variables = dict(self.variables)
            for name, value in wrapper_assignments:
                self.variables[name] = value
        try:
            for nested_kind, nested_args in nested:
                if not nested_args:
                    continue
                if nested_kind == "eval":
                    self.analyze(" ".join(nested_args), depth + 1, source=f"{source}:eval")
                else:
                    self.analyze(
                        nested_args[0],
                        depth + 1,
                        source=f"{source}:{nested_kind}-c",
                        isolated=True,
                    )
            if head:
                self._analyze_command(head, args, depth, source)
        finally:
            if saved_variables is not None:
                self.variables = saved_variables

    def _analyze_command(self, head: str, args: list[str], depth: int, source: str) -> None:
        if "__VERIFYMCP_SUBST__" in head:
            raise NormalizationError(
                "command name produced by command substitution is not statically resolvable",
                rule_id="malformed_arguments",
            )
        if _GLOB_META_RE.search(head):
            raise NormalizationError(
                "globbed executable name cannot be statically verified",
                rule_id="malformed_arguments",
            )
        if any(char.isspace() for char in head) or any(char in ";|&<>()\n`" for char in head):
            # Unquoted variable expansion can introduce word splitting, and a
            # variable expanded inside a nested shell script can introduce
            # shell syntax. Re-parse the effective command word instead of
            # treating it as a literal executable name.
            self.analyze(head, depth + 1, source=f"{source}:split", isolated=True)
            for token in args:
                self._add_token(token, f"{source}:argv")
            return
        executable = os.path.basename(head).lower()
        if executable in {"read", "mapfile", "readarray"} and any(
            arg == "IFS" or arg.startswith("IFS=") or arg.startswith("IFS[") for arg in args
        ):
            raise NormalizationError(
                "IFS assignment cannot be statically verified",
                rule_id="malformed_arguments",
            )
        if executable == "printf":
            for index, arg in enumerate(args):
                if arg == "-v":
                    if index + 1 < len(args) and args[index + 1] == "IFS":
                        raise NormalizationError(
                            "IFS assignment cannot be statically verified",
                            rule_id="malformed_arguments",
                        )
                elif arg.startswith("-v") and arg[2:] == "IFS":
                    raise NormalizationError(
                        "IFS assignment cannot be statically verified",
                        rule_id="malformed_arguments",
                    )
        if executable == "getopts" and len(args) >= 2 and args[1] == "IFS":
            raise NormalizationError(
                "IFS assignment cannot be statically verified",
                rule_id="malformed_arguments",
            )
        if executable == "let" and any(re.search(r"(?<![A-Za-z0-9_])IFS\s*=", arg) for arg in args):
            raise NormalizationError(
                "IFS assignment cannot be statically verified",
                rule_id="malformed_arguments",
            )
        if executable in _SHELLS and not _shell_has_command_string(args):
            raise NormalizationError(
                "shell execution from a script file or stdin is not statically verifiable; "
                "use -c with an explicit script",
                rule_id="malformed_arguments",
            )
        if executable in {"source", "."}:
            raise NormalizationError(
                "source/dot executes a script file whose contents cannot be verified",
                rule_id="malformed_arguments",
            )
        if executable == "xargs":
            raise NormalizationError(
                "xargs executes arguments from runtime stdin and cannot be statically verified",
                rule_id="malformed_arguments",
            )
        if executable == "find" and any(
            arg in {"-exec", "-execdir", "-ok", "-okdir"} for arg in args
        ):
            raise NormalizationError(
                "find -exec executes dynamic commands and cannot be statically verified",
                rule_id="malformed_arguments",
            )
        command_argv = [head, *args]
        self._add_command(executable, command_argv, depth, source)
        for token in command_argv:
            self._add_token(token, f"{source}:argv")
        if executable == "printf":
            rendered = _render_simple_printf(args)
            if rendered:
                self._add_token(rendered, f"{source}:printf-output")


def _find_shell_texts(
    node: Any, prefix: str = "", prefer_keys: bool = True
) -> tuple[list[str], bool]:
    """Extract shell text candidates, preferring command-like keys when present."""

    preferred: list[str] = []
    all_strings: list[str] = []

    def walk(current: Any, depth: int) -> None:
        if depth > MAX_NESTING_DEPTH:
            raise NormalizationError("arguments nested too deeply", rule_id="malformed_arguments")
        if isinstance(current, str):
            all_strings.append(current)
            return
        if isinstance(current, Mapping):
            for key, value in current.items():
                if isinstance(key, str) and key.lower() in SHELL_COMMAND_KEYS:
                    if isinstance(value, str):
                        preferred.append(value)
                    elif isinstance(value, list):
                        for item in value:
                            if isinstance(item, str):
                                preferred.append(item)
                walk(value, depth + 1)
            return
        if isinstance(current, list):
            for item in current:
                walk(item, depth + 1)

    walk(node, 0)
    if prefer_keys and preferred:
        return preferred, True
    return all_strings, bool(preferred)


def _strip_sql_comments(text: str, dialect: str, comment_replacement: str) -> str:
    """Strip SQL comments under one dialect interpretation.

    Dialect differences are security-relevant: MySQL treats ``#`` as a
    comment, allows backslash string escapes, and requires whitespace after
    ``--``; PostgreSQL nests block comments and treats ``#`` as an operator.
    The verifier checks the union of these interpretations so no single
    dialect's comment/quote rules can hide a keyword from every variant.
    """

    mysql = dialect == "mysql"
    output: list[str] = []
    index = 0
    length = len(text)
    quote: str | None = None
    while index < length:
        char = text[index]
        if quote is not None:
            output.append(char)
            index += 1
            if char == quote:
                if index < length and text[index] == quote:
                    output.append(text[index])
                    index += 1
                else:
                    quote = None
            elif mysql and char == "\\" and index < length:
                output.append(text[index])
                index += 1
            continue
        if char in (("'", '"', "`") if mysql else ("'", '"')):
            quote = char
            output.append(char)
            index += 1
            continue
        if char == "[":
            closing = text.find("]", index + 1)
            if closing == -1:
                output.append(text[index:])
                break
            output.append(text[index : closing + 1])
            index = closing + 1
            continue
        if text.startswith("--", index):
            if mysql and not (index + 2 >= length or text[index + 2].isspace()):
                output.append(char)
                index += 1
                continue
            newline = text.find("\n", index + 2)
            output.append(comment_replacement)
            index = length if newline == -1 else newline + 1
            continue
        if mysql and char == "#":
            newline = text.find("\n", index + 1)
            output.append(comment_replacement)
            index = length if newline == -1 else newline + 1
            continue
        if text.startswith("/*", index):
            cursor = index + 2
            versioned = False
            if mysql and cursor < length and text[cursor] == "!":
                versioned = True
                cursor += 1
                while cursor < length and text[cursor].isdigit():
                    cursor += 1
            depth = 1
            scan = cursor
            while scan < length:
                if text.startswith("/*", scan):
                    if mysql:
                        # MySQL block comments do not nest.
                        pass
                    else:
                        depth += 1
                    scan += 2
                elif text.startswith("*/", scan):
                    depth -= 1
                    if depth == 0:
                        break
                    scan += 2
                else:
                    scan += 1
            if depth != 0:
                raise NormalizationError(
                    "unterminated SQL block comment", rule_id="malformed_arguments"
                )
            if versioned:
                output.append(" ")
                output.append(_strip_sql_comments(text[cursor:scan], dialect, comment_replacement))
                output.append(" ")
            else:
                output.append(comment_replacement)
            index = scan + 2
            continue
        output.append(char)
        index += 1
    return "".join(output)


def _redact_sql_quoted(text: str, dialect: str) -> str:
    """Blank quoted strings/identifiers for SQL keyword-token analysis."""

    mysql = dialect == "mysql"
    output: list[str] = []
    index = 0
    length = len(text)
    quote: str | None = None
    while index < length:
        char = text[index]
        if quote is not None:
            if char == quote:
                if index + 1 < length and text[index + 1] == quote:
                    index += 2
                    continue
                quote = None
                output.append(" ")
                index += 1
                continue
            if mysql and char == "\\" and index + 1 < length:
                index += 2
                continue
            index += 1
            continue
        if char in (("'", '"', "`") if mysql else ("'", '"')):
            quote = char
            output.append(" ")
            index += 1
            continue
        if char == "[":
            closing = text.find("]", index + 1)
            output.append(" ")
            index = length if closing == -1 else closing + 1
            continue
        output.append(char)
        index += 1
    return "".join(output)


def _normalize_sql_variants(text: str) -> list[tuple[str, str]]:
    variants: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for dialect in ("postgres", "mysql"):
        for comment_replacement in (" ", ""):
            stripped = _strip_sql_comments(text, dialect, comment_replacement)
            spaced = re.sub(r"\s+", " ", stripped).strip().casefold()
            compact = re.sub(r"\s+", "", spaced)
            keyword_source = _redact_sql_quoted(spaced, dialect)
            keyword_text = " ".join(
                re.findall(r"[A-Za-z_][A-Za-z0-9_]*", keyword_source)
            ).casefold()
            pair = (compact, keyword_text)
            if pair not in seen:
                seen.add(pair)
                variants.append(pair)
    return variants


def normalize_arguments(
    tool: str,
    arguments: Any,
    policy: CompiledPolicy,
    *,
    workspace_root: str | None = None,
) -> NormalizedArguments:
    """Canonicalize a tool call's arguments.

    Raises:
        NormalizationError: when arguments are malformed, encoding exceeds the
            depth/fan-out cap, or shell syntax cannot be parsed. The caller
            must convert this into a fail-closed DENY.
    """

    if not isinstance(arguments, dict):
        raise NormalizationError(
            "tool arguments must be a JSON object", rule_id="malformed_arguments"
        )
    root = workspace_root if workspace_root is not None else policy.workspace_root
    if len(arguments) > 4096:
        raise NormalizationError("too many argument fields", rule_id="malformed_arguments")

    decoded_tree, outcomes = _decode_tree(arguments)
    if len(outcomes) > MAX_TOTAL_STRINGS:
        raise NormalizationError(
            "too many argument strings to inspect", rule_id="normalization_overflow"
        )

    # Extract from both the raw and canonical-decoded trees. This preserves
    # every ambiguity variant (e.g. raw "%2e%2e" plus decoded "../..") and also
    # catches mapping-style keys whose names were themselves encoded.
    raw_path_values, _ = _extract_argument_paths(arguments, root, policy.path_fields)
    decoded_path_values, _ = _extract_argument_paths(decoded_tree, root, policy.path_fields)
    unique_paths: dict[tuple[str, str, str], PathObservation] = {}
    for observation in (*raw_path_values, *decoded_path_values):
        unique_paths.setdefault(
            (observation.field, observation.value, observation.resolved),
            observation,
        )
    paths = list(unique_paths.values())

    all_texts: list[str] = []
    seen_texts: set[str] = set()
    fragments: list[str] = []
    seen_fragments: set[str] = set()
    max_depth = 0
    for outcome in outcomes:
        max_depth = max(max_depth, outcome.max_depth)
        for text in outcome.variants:
            if text not in seen_texts:
                seen_texts.add(text)
                all_texts.append(text)
        for fragment in outcome.fragments:
            if fragment not in seen_fragments:
                seen_fragments.add(fragment)
                fragments.append(fragment)
                if fragment not in seen_texts:
                    seen_texts.add(fragment)
                    all_texts.append(fragment)

    commands: list[CommandObservation] = []
    shell_tokens: list[ShellTokenObservation] = []
    if tool in policy.shell_tools:
        shell_texts, _ = _find_shell_texts(decoded_tree)
        if not shell_texts:
            raise NormalizationError(
                "shell tool call has no command string", rule_id="malformed_arguments"
            )
        analyzer = _ShellAnalyzer(root)
        parsed_texts: set[str] = set()
        for raw_text in shell_texts:
            if len(raw_text) > MAX_SHELL_TEXT_LENGTH:
                raise NormalizationError(
                    "shell command exceeds maximum length", rule_id="normalization_overflow"
                )
            outcome = _decode_string(raw_text)
            scripts = list(outcome.variants) + list(outcome.fragments)
            for script in scripts:
                if script in parsed_texts or not script.strip():
                    continue
                if len(script) > MAX_SHELL_TEXT_LENGTH:
                    raise NormalizationError(
                        "decoded shell command exceeds maximum length",
                        rule_id="normalization_overflow",
                    )
                parsed_texts.add(script)
                analyzer.analyze(script, 0, source=f"{tool}:shell")
        commands = analyzer.commands
        shell_tokens = analyzer.tokens

    sql_texts: list[str] = []
    seen_sql: set[str] = set()
    sql_keyword_texts: list[str] = []
    seen_sql_keywords: set[str] = set()
    needs_sql_inspection = any(
        (invariant.spec.deny_patterns is not None or invariant.spec.deny_keywords is not None)
        and tool in invariant.spec.tools
        for invariant in policy.invariants
    )
    if needs_sql_inspection:
        for text in all_texts:
            if len(text) > MAX_SQL_TEXT_LENGTH:
                raise NormalizationError(
                    "text argument exceeds SQL inspection length limit",
                    rule_id="normalization_overflow",
                )
            for compact_sql, keyword_text in _normalize_sql_variants(text):
                if compact_sql and compact_sql not in seen_sql:
                    seen_sql.add(compact_sql)
                    sql_texts.append(compact_sql)
                if keyword_text and keyword_text not in seen_sql_keywords:
                    seen_sql_keywords.add(keyword_text)
                    sql_keyword_texts.append(keyword_text)

    return NormalizedArguments(
        tool=tool,
        arguments=decoded_tree,
        paths=tuple(paths),
        shell_tokens=tuple(shell_tokens),
        commands=tuple(commands),
        text_values=tuple(all_texts),
        sql_texts=tuple(sql_texts),
        sql_keyword_texts=tuple(sql_keyword_texts),
        fragments=tuple(fragments),
        max_decode_depth=max_depth,
    )


def path_is_sensitive(obs: PathObservation | ShellTokenObservation, matcher: PathMatcher) -> bool:
    """Check a path observation against a sensitive-source matcher."""

    return matcher.matches_any(obs.value, obs.resolved)
