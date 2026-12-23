"""Transparent stdio and streamable-HTTP MCP interception.

The proxy sits in front of an upstream MCP server. It never writes diagnostic
text to stdout: stdout is reserved for JSON-RPC frames on both transports.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import math
import os
import signal
import stat
import urllib.parse
from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Any, BinaryIO

import httpx
import uvicorn
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import Response, StreamingResponse
from starlette.routing import Route

from .errors import ProxyError
from .pipeline import Decision, ToolCallPipeline

logger = logging.getLogger("verifymcp")

DENIED_ERROR_CODE = -32001
UPSTREAM_ERROR_CODE = -32002
BATCH_REJECTED_ERROR_CODE = -32004
MAX_STDIO_MESSAGE_BYTES = 16 * 1024 * 1024
MAX_HTTP_BODY_BYTES = 16 * 1024 * 1024
SHUTDOWN_TIMEOUT_SECONDS = 5.0

_HOP_BY_HOP_HEADERS = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "host",
        "content-length",
    }
)


class _JsonRejected(ValueError):
    pass


def _reject_constant(value: str) -> Any:
    raise _JsonRejected(f"non-finite JSON constant not allowed: {value}")


def _parse_finite_float(value: str) -> float:
    try:
        number = float(value)
    except ValueError as exc:
        raise _JsonRejected(f"invalid JSON number: {value!r}") from exc
    if not math.isfinite(number):
        raise _JsonRejected(f"non-finite JSON number not allowed: {value!r}")
    return number


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise _JsonRejected(f"duplicate JSON object key: {key!r}")
        result[key] = value
    return result


def _reject_surrogate_strings(value: Any) -> None:
    if isinstance(value, str):
        if any(0xD800 <= ord(char) <= 0xDFFF for char in value):
            raise _JsonRejected("JSON strings must not contain lone surrogate code points")
        return
    if isinstance(value, dict):
        for key, item in value.items():
            _reject_surrogate_strings(key)
            _reject_surrogate_strings(item)
        return
    if isinstance(value, list):
        for item in value:
            _reject_surrogate_strings(item)


def parse_json_strict(data: bytes) -> Any:
    """Parse JSON while rejecting duplicate keys and non-finite numbers.

    Duplicate keys are dangerous in a verification proxy: a permissive JSON
    parser could verify the last ``method``/``params`` while an upstream server
    acts on the first. Rejecting them keeps the proxy and upstream views
    identical.
    """

    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise _JsonRejected("request body is not valid UTF-8") from exc
    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_no_duplicate_keys,
            parse_constant=_reject_constant,
            parse_float=_parse_finite_float,
        )
        _reject_surrogate_strings(parsed)
        return parsed
    except _JsonRejected:
        raise
    except json.JSONDecodeError as exc:
        raise _JsonRejected(f"invalid JSON: {exc.msg}") from exc
    except RecursionError as exc:
        raise _JsonRejected("JSON nesting is too deep") from exc
    except ValueError as exc:
        raise _JsonRejected(f"invalid JSON: {exc}") from exc


def encode_json(value: Any) -> bytes:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode(
        "utf-8"
    )


def _valid_id(value: Any) -> bool:
    if isinstance(value, bool):
        return False
    return isinstance(value, (str, int, type(None)))


def _request_id(payload: dict[str, Any]) -> Any:
    value = payload.get("id")
    return value if _valid_id(value) else None


def denial_error_object(decision: Decision) -> dict[str, Any]:
    """Build the JSON-RPC error returned to the agent for a denied call."""

    data: dict[str, Any] = {
        "verdict": "DENY",
        "violated_rule": decision.verdict.violated_rule,
        "violated_rules": list(decision.verdict.violated_rules),
        "reason": decision.verdict.reason,
        "receipt_id": decision.receipt.get("receipt_id") if decision.receipt else None,
    }
    if decision.receipt is not None:
        data["receipt"] = decision.receipt
    return {
        "jsonrpc": "2.0",
        "id": decision.request_id,
        "error": {
            "code": DENIED_ERROR_CODE,
            "message": "verifymcp denied tool call",
            "data": data,
        },
    }


def _log_decision(decision: Decision, session_id: str) -> None:
    receipt_seq = decision.receipt.get("seq") if decision.receipt else None
    logger.info(
        "tool=%s verdict=%s rule=%s session=%s seq=%s latency_ms=%.3f",
        decision.tool,
        decision.verdict.verdict,
        decision.verdict.violated_rule or "-",
        session_id,
        receipt_seq,
        decision.verdict.verification_ms,
    )


@dataclass(frozen=True)
class MessageOutcome:
    """What the transport should do with one decoded JSON-RPC payload."""

    forward: bool
    response: Any = None
    batch_response: bool = False


def _notification(payload: dict[str, Any]) -> bool:
    return "id" not in payload


def _batch_rejection_responses(
    pipeline: ToolCallPipeline, elements: Sequence[Any], session_id: str
) -> list[dict[str, Any]]:
    responses: list[dict[str, Any]] = []
    for element in elements:
        if not isinstance(element, dict):
            responses.append(
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {
                        "code": -32600,
                        "message": "Invalid Request in rejected batch",
                    },
                }
            )
            continue
        if element.get("method") == "tools/call":
            decision = pipeline.deny_message(
                element,
                session_id,
                rule_id="batch_not_supported",
                reason=(
                    "JSON-RPC batches containing tools/call are rejected as a unit; "
                    "no element was executed"
                ),
            )
            _log_decision(decision, session_id)
            if not _notification(element):
                responses.append(denial_error_object(decision))
        elif "id" in element and _valid_id(element.get("id")):
            responses.append(
                {
                    "jsonrpc": "2.0",
                    "id": _request_id(element),
                    "error": {
                        "code": BATCH_REJECTED_ERROR_CODE,
                        "message": "batch rejected because it contains tools/call",
                        "data": {
                            "verdict": "DENY",
                            "violated_rule": "batch_not_supported",
                            "violated_rules": ["batch_not_supported"],
                            "reason": "no element of a batch containing tools/call is executed",
                        },
                    },
                }
            )
    return responses


def process_payload(
    pipeline: ToolCallPipeline, payload: Any, session_id: str = "default"
) -> MessageOutcome:
    """Apply verification and return the transport-neutral outcome."""

    if isinstance(payload, dict):
        if payload.get("method") == "tools/call":
            decision = pipeline.process_message(payload, session_id)
            _log_decision(decision, session_id)
            if decision.allowed:
                return MessageOutcome(forward=True)
            if _notification(payload):
                return MessageOutcome(forward=False)
            return MessageOutcome(forward=False, response=denial_error_object(decision))
        # All non-tool-call MCP methods (initialize, tools/list, resources,
        # prompts, notifications, responses) are transparent pass-through.
        return MessageOutcome(forward=True)

    if isinstance(payload, list):
        contains_tool_call = any(
            isinstance(item, dict) and item.get("method") == "tools/call" for item in payload
        )
        if not contains_tool_call:
            return MessageOutcome(forward=True)
        responses = _batch_rejection_responses(pipeline, payload, session_id)
        if not responses:
            return MessageOutcome(forward=False)
        return MessageOutcome(forward=False, response=responses, batch_response=True)

    return MessageOutcome(
        forward=False,
        response={
            "jsonrpc": "2.0",
            "id": None,
            "error": {"code": -32600, "message": "Invalid Request: expected object or array"},
        },
    )


def _write_all(stream: BinaryIO, data: bytes) -> None:
    stream.write(data)
    stream.flush()


class _LazyLineReader:
    """Read lines from a binary file without blocking the event loop.

    Uses ``loop.add_reader`` when a real file descriptor is available (the
    normal CLI case) and falls back to ``asyncio.to_thread`` for in-memory
    streams used by tests.
    """

    def __init__(self, stream: BinaryIO, *, max_bytes: int = MAX_STDIO_MESSAGE_BYTES) -> None:
        self.stream = stream
        self.max_bytes = max_bytes
        self._buffer = b""
        self._fd: int | None = None
        with contextlib.suppress(Exception):
            self._fd = stream.fileno()
        if self._fd is not None:
            try:
                mode = os.fstat(self._fd).st_mode
                selectable = stat.S_ISFIFO(mode) or stat.S_ISSOCK(mode) or os.isatty(self._fd)
                if not selectable:
                    # Regular files and /dev/null cannot be registered with
                    # epoll/select; use the blocking-file reader fallback.
                    self._fd = None
            except OSError:
                self._fd = None

    async def readline(self) -> bytes:
        if self._fd is None:
            line = await asyncio.to_thread(self.stream.readline)
            if len(line) > self.max_bytes:
                raise ProxyError("client message exceeded stdio size limit")
            return line

        fd = self._fd
        loop = asyncio.get_running_loop()
        while b"\n" not in self._buffer:
            if len(self._buffer) > self.max_bytes:
                raise ProxyError("client message exceeded stdio size limit")
            future: asyncio.Future[bytes] = loop.create_future()

            def on_readable(future: asyncio.Future[bytes] = future) -> None:
                if future.done():
                    return
                try:
                    chunk = os.read(fd, 65536)
                except OSError as exc:  # pragma: no cover - defensive
                    future.set_exception(exc)
                else:
                    future.set_result(chunk)

            loop.add_reader(fd, on_readable)
            try:
                chunk = await future
            finally:
                loop.remove_reader(fd)
            if not chunk:
                break
            self._buffer += chunk
            if len(self._buffer) > self.max_bytes and b"\n" not in self._buffer:
                raise ProxyError("client message exceeded stdio size limit")

        if b"\n" in self._buffer:
            line, _, self._buffer = self._buffer.partition(b"\n")
            if len(line) + 1 > self.max_bytes:
                raise ProxyError("client message exceeded stdio size limit")
            return line + b"\n"
        line = self._buffer
        self._buffer = b""
        return line


async def _pump_upstream_stderr(stream: asyncio.StreamReader, target: BinaryIO) -> None:
    while True:
        chunk = await stream.read(65536)
        if not chunk:
            return
        await asyncio.to_thread(_write_all, target, chunk)


async def _terminate_process(proc: asyncio.subprocess.Process) -> None:
    if proc.returncode is not None:
        return
    with contextlib.suppress(ProcessLookupError):
        proc.terminate()
    try:
        await asyncio.wait_for(proc.wait(), timeout=2.0)
    except TimeoutError:
        with contextlib.suppress(ProcessLookupError):
            proc.kill()
        await proc.wait()


def _normalized_exit_code(returncode: int | None) -> int:
    """Translate a negative signal return code to shell convention (128+signal)."""

    if returncode is None:
        return 1
    if returncode < 0:
        return 128 + (-returncode)
    return returncode


async def run_stdio_proxy(
    pipeline: ToolCallPipeline,
    upstream_cmd: Sequence[str],
    *,
    stdin: BinaryIO | None = None,
    stdout: BinaryIO | None = None,
    stderr: BinaryIO | None = None,
    cwd: str | None = None,
    env: dict[str, str] | None = None,
) -> int:
    """Run the transparent stdio MCP proxy and return the upstream exit code."""

    if not upstream_cmd:
        raise ProxyError("upstream MCP command is required")
    stdin = stdin or __import__("sys").stdin.buffer
    stdout = stdout or __import__("sys").stdout.buffer
    stderr = stderr or __import__("sys").stderr.buffer

    child_env = os.environ.copy()
    if env:
        child_env.update(env)
    child_env.setdefault("PYTHONUNBUFFERED", "1")
    try:
        proc = await asyncio.create_subprocess_exec(
            *upstream_cmd,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            cwd=cwd,
            env=child_env,
            limit=MAX_STDIO_MESSAGE_BYTES,
        )
    except OSError as exc:
        raise ProxyError(f"cannot start upstream MCP server: {exc}") from exc
    assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
    upstream_stdin = proc.stdin
    upstream_stdout = proc.stdout
    upstream_stderr = proc.stderr

    stdout_lock = asyncio.Lock()
    client_reader = _LazyLineReader(stdin)
    session_id = "stdio"

    async def write_client(data: bytes) -> None:
        async with stdout_lock:
            await asyncio.to_thread(_write_all, stdout, data)

    async def write_upstream(data: bytes) -> None:
        try:
            upstream_stdin.write(data)
            await upstream_stdin.drain()
        except (BrokenPipeError, ConnectionResetError) as exc:
            raise ProxyError("upstream MCP server closed its stdin") from exc

    async def pump_upstream_stdout() -> None:
        while True:
            line = await upstream_stdout.readline()
            if not line:
                return
            await write_client(line)

    async def client_loop() -> None:
        while True:
            line = await client_reader.readline()
            if not line:
                return
            if not line.strip():
                continue
            try:
                payload = parse_json_strict(line)
            except _JsonRejected as exc:
                logger.warning("rejected malformed JSON-RPC message: %s", exc)
                await write_client(
                    encode_json(
                        {
                            "jsonrpc": "2.0",
                            "id": None,
                            "error": {"code": -32700, "message": f"Parse error: {exc}"},
                        }
                    )
                    + b"\n"
                )
                continue
            outcome = process_payload(pipeline, payload, session_id)
            if outcome.forward:
                await write_upstream(line if line.endswith(b"\n") else line + b"\n")
            elif outcome.response is not None:
                await write_client(encode_json(outcome.response) + b"\n")

    upstream_stderr_task = asyncio.create_task(_pump_upstream_stderr(upstream_stderr, stderr))
    upstream_stdout_task = asyncio.create_task(pump_upstream_stdout())
    client_task = asyncio.create_task(client_loop())

    loop = asyncio.get_running_loop()
    main_task = asyncio.current_task()
    signal_received: list[int] = []
    installed_signals: list[int] = []

    def handle_termination_signal(signum: int) -> None:
        if signal_received:
            return
        signal_received.append(signum)
        if main_task is not None and not main_task.done():
            main_task.cancel()

    for signal_number in (signal.SIGTERM, signal.SIGHUP):
        with contextlib.suppress(NotImplementedError, RuntimeError, ValueError):
            loop.add_signal_handler(signal_number, handle_termination_signal, signal_number)
            installed_signals.append(int(signal_number))

    exit_code = 0
    try:
        done, _ = await asyncio.wait(
            {client_task, upstream_stdout_task}, return_when=asyncio.FIRST_COMPLETED
        )
        if upstream_stdout_task in done:
            # Upstream exited or its stdout closed. Stop reading client input.
            upstream_stdout_task.result()
            if proc.returncode is None:
                try:
                    await asyncio.wait_for(proc.wait(), timeout=SHUTDOWN_TIMEOUT_SECONDS)
                except TimeoutError:
                    logger.warning("upstream closed stdout but did not exit; terminating it")
                    await _terminate_process(proc)
            exit_code = _normalized_exit_code(proc.returncode)
            client_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await client_task
        else:
            client_task.result()
            with contextlib.suppress(BrokenPipeError, ConnectionResetError):
                upstream_stdin.close()
                await upstream_stdin.wait_closed()
            try:
                await asyncio.wait_for(upstream_stdout_task, timeout=SHUTDOWN_TIMEOUT_SECONDS)
            except TimeoutError:
                logger.warning("upstream did not exit after stdin EOF; terminating it")
                await _terminate_process(proc)
                upstream_stdout_task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await upstream_stdout_task
            if proc.returncode is None:
                try:
                    exit_code = _normalized_exit_code(
                        await asyncio.wait_for(proc.wait(), timeout=1.0)
                    )
                except TimeoutError:
                    await _terminate_process(proc)
                    exit_code = _normalized_exit_code(proc.returncode)
            else:
                exit_code = _normalized_exit_code(proc.returncode)
    except asyncio.CancelledError:
        await _terminate_process(proc)
        if signal_received:
            exit_code = 128 + signal_received[0]
        else:
            raise
    except (ProxyError, OSError, ValueError, asyncio.LimitOverrunError) as exc:
        logger.error("stdio proxy error: %s", exc)
        await _terminate_process(proc)
        exit_code = 1
    finally:
        for task in (client_task, upstream_stdout_task, upstream_stderr_task):
            if not task.done():
                task.cancel()
        for task in (client_task, upstream_stdout_task, upstream_stderr_task):
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await task
        for installed_signal in installed_signals:
            with contextlib.suppress(NotImplementedError, RuntimeError, ValueError):
                loop.remove_signal_handler(installed_signal)
    return exit_code


# ---------------------------------------------------------------------------
# streamable-http transport
# ---------------------------------------------------------------------------


def validate_upstream_url(url: str) -> str:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ProxyError("upstream URL must be http(s)://host[:port][/path]")
    if parsed.username is not None or parsed.password is not None:
        raise ProxyError("upstream URL must not contain credentials")
    if parsed.fragment:
        raise ProxyError("upstream URL must not contain a fragment")
    return url


def _sanitize_session_id(value: str | None) -> str:
    if not value:
        return "http"
    cleaned = "".join(ch for ch in value if 0x21 <= ord(ch) <= 0x7E)
    return cleaned[:128] or "http"


def _is_sse_only(request: Request) -> bool:
    accept = request.headers.get("accept", "")
    return "text/event-stream" in accept and "application/json" not in accept


def _denial_http_response(request: Request, payload: Any, *, status_code: int = 200) -> Response:
    if payload is None:
        return Response(status_code=202)
    if _is_sse_only(request):
        data = encode_json(payload).decode("utf-8")
        body = f"event: message\ndata: {data}\n\n"
        return Response(
            content=body,
            status_code=status_code,
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache"},
        )
    return Response(
        content=encode_json(payload),
        status_code=status_code,
        media_type="application/json",
    )


def _http_error(code: int, message: str, *, status_code: int) -> Response:
    return Response(
        content=encode_json(
            {"jsonrpc": "2.0", "id": None, "error": {"code": code, "message": message}}
        ),
        status_code=status_code,
        media_type="application/json",
    )


async def _read_limited_body(request: Request) -> bytes:
    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > MAX_HTTP_BODY_BYTES:
            raise ValueError("request body exceeded limit")
        chunks.append(chunk)
    return b"".join(chunks)


def create_http_app(
    pipeline: ToolCallPipeline,
    upstream_url: str,
    *,
    upstream_headers: dict[str, str] | None = None,
    client: httpx.AsyncClient | None = None,
) -> Starlette:
    """Create the streamable-HTTP interception app.

    The app forwards every HTTP method to the exact upstream URL, preserving
    streaming responses (JSON and SSE). Only POST bodies containing
    ``tools/call`` are verified.
    """

    upstream_url = validate_upstream_url(upstream_url)
    operator_headers = dict(upstream_headers or {})

    @asynccontextmanager
    async def lifespan(app: Starlette) -> AsyncIterator[None]:
        owned = client is None
        if owned:
            app.state.http_client = httpx.AsyncClient(
                timeout=httpx.Timeout(connect=10.0, read=None, write=None, pool=None),
                follow_redirects=False,
                trust_env=False,
            )
        else:
            app.state.http_client = client
        try:
            yield
        finally:
            if owned:
                await app.state.http_client.aclose()

    async def proxy_endpoint(request: Request) -> Response:
        http_client: httpx.AsyncClient = request.app.state.http_client
        session_id = _sanitize_session_id(request.headers.get("mcp-session-id"))
        body: bytes | None = None

        for header_name, header_value in request.headers.items():
            try:
                header_name.encode("ascii")
                header_value.encode("ascii")
            except UnicodeEncodeError:
                return _http_error(
                    -32600,
                    "Request headers must be ASCII-encodable",
                    status_code=400,
                )

        try:
            body = await _read_limited_body(request)
        except ValueError:
            return _http_error(-32600, "request body too large", status_code=413)

        if request.method == "POST":
            try:
                payload = parse_json_strict(body)
            except _JsonRejected as exc:
                logger.warning("rejected malformed HTTP JSON-RPC body: %s", exc)
                return _http_error(-32700, f"Parse error: {exc}", status_code=400)

            if isinstance(payload, list) and any(
                isinstance(item, dict) and item.get("method") == "tools/call" for item in payload
            ):
                responses = _batch_rejection_responses(pipeline, payload, session_id)
                return _denial_http_response(
                    request, responses if responses else None, status_code=200
                )
            if isinstance(payload, dict) and payload.get("method") == "tools/call":
                decision = pipeline.process_message(payload, session_id)
                _log_decision(decision, session_id)
                if not decision.allowed:
                    if _notification(payload):
                        return _denial_http_response(request, None, status_code=202)
                    return _denial_http_response(
                        request, denial_error_object(decision), status_code=200
                    )
            elif not isinstance(payload, (dict, list)):
                return _http_error(
                    -32600, "Invalid Request: expected object or array", status_code=400
                )

        headers: dict[str, str] = {}
        for key, value in request.headers.items():
            lower = key.lower()
            if lower in _HOP_BY_HOP_HEADERS:
                continue
            headers[lower] = value
        override_names = {name.lower() for name in operator_headers}
        for existing in list(headers):
            if existing.lower() in override_names:
                del headers[existing]
        headers.update(operator_headers)

        for header_name, header_value in headers.items():
            try:
                header_name.encode("ascii")
                header_value.encode("ascii")
            except UnicodeEncodeError:
                return _http_error(
                    -32600,
                    "Request headers must be ASCII-encodable",
                    status_code=400,
                )

        target_url = upstream_url
        if request.url.query:
            target_url += ("&" if "?" in target_url else "?") + request.url.query
        try:
            upstream_request = http_client.build_request(
                request.method,
                target_url,
                headers=headers,
                content=body,
            )
        except (UnicodeError, ValueError) as exc:
            return _http_error(-32600, f"Invalid request headers: {exc}", status_code=400)
        try:
            upstream_response = await http_client.send(upstream_request, stream=True)
        except httpx.HTTPError as exc:
            logger.error("upstream MCP server error: %s", exc)
            return _http_error(
                UPSTREAM_ERROR_CODE, "upstream MCP server unavailable", status_code=502
            )

        response_headers = {
            key: value
            for key, value in upstream_response.headers.items()
            if key.lower() not in _HOP_BY_HOP_HEADERS
        }

        if request.method == "HEAD":
            await upstream_response.aclose()
            return Response(status_code=upstream_response.status_code, headers=response_headers)

        async def stream_body() -> AsyncIterator[bytes]:
            try:
                async for chunk in upstream_response.aiter_raw():
                    yield chunk
            finally:
                await upstream_response.aclose()

        return StreamingResponse(
            stream_body(),
            status_code=upstream_response.status_code,
            headers=response_headers,
        )

    app = Starlette(
        routes=[
            Route(
                "/{path:path}",
                proxy_endpoint,
                methods=["GET", "POST", "DELETE", "PUT", "PATCH", "HEAD", "OPTIONS"],
            )
        ],
        lifespan=lifespan,
    )
    app.state.http_client = client
    return app


def run_http_server(
    app: Starlette,
    *,
    host: str = "127.0.0.1",
    port: int = 8787,
    log_level: str = "warning",
) -> None:
    config = uvicorn.Config(
        app,
        host=host,
        port=port,
        log_level=log_level,
        access_log=False,
        proxy_headers=False,
        server_header=False,
    )
    uvicorn.Server(config).run()


def is_loopback_host(host: str) -> bool:
    import ipaddress

    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False
