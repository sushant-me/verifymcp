"""Ed25519-signed, hash-chained, append-only JSONL execution receipts."""

from __future__ import annotations

import base64
import binascii
import contextlib
import hashlib
import json
import os
import re
import secrets
import threading
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import z3
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from . import __version__
from .errors import ReceiptIntegrityError

GENESIS_HASH = "0" * 64
RECEIPTS_FILENAME = "receipts.jsonl"
HEAD_FILENAME = "head.json"
PRIVATE_KEY_FILENAME = "signing_key.pem"
PUBLIC_KEY_FILENAME = "public_key.pem"

_REQUIRED_FIELDS = frozenset(
    {
        "schema_version",
        "receipt_id",
        "seq",
        "timestamp",
        "software_version",
        "z3_version",
        "session_id",
        "request_id",
        "method",
        "tool",
        "request_sha256",
        "policy_version",
        "policy_sha256",
        "verdict",
        "violated_rule",
        "violated_rules",
        "reason",
        "solver_status",
        "verification_ms",
        "taint_before",
        "taint_after",
        "prev_receipt_hash",
        "signature",
    }
)

_HEAD_REQUIRED_FIELDS = frozenset(
    {
        "schema_version",
        "count",
        "seq",
        "head_hash",
        "updated_at",
        "signature",
    }
)
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def canonical_json_bytes(value: Any) -> bytes:
    """Deterministic JSON encoding used for hashing and signatures."""

    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def receipt_payload(receipt: dict[str, Any]) -> dict[str, Any]:
    """Return the signed part of a receipt (everything except signature)."""

    return {key: value for key, value in receipt.items() if key != "signature"}


def receipt_payload_hash(receipt: dict[str, Any]) -> str:
    return sha256_hex(canonical_json_bytes(receipt_payload(receipt)))


def request_sha256(request: Any) -> str:
    """Hash the full canonical JSON-RPC request."""

    return sha256_hex(canonical_json_bytes(request))


def _head_payload(head: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in head.items() if key != "signature"}


def _decode_signature(value: Any) -> bytes | None:
    if not isinstance(value, str):
        return None
    try:
        return base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error):
        return None


def _read_head_checkpoint(
    path: Path, public_key: Ed25519PublicKey
) -> tuple[dict[str, Any] | None, list[str]]:
    """Validate a head checkpoint's structure and its own Ed25519 signature."""

    if not path.exists():
        return None, [f"head checkpoint not found: {path}"]
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return None, [f"cannot read head checkpoint {path}: {exc}"]
    if not isinstance(raw, dict):
        return None, ["head checkpoint must be a JSON object"]
    missing = _HEAD_REQUIRED_FIELDS - raw.keys()
    if missing:
        return None, [f"head checkpoint missing fields: {sorted(missing)}"]
    if raw.get("schema_version") != 1:
        return None, [f"unsupported head checkpoint schema_version: {raw.get('schema_version')!r}"]
    count = raw.get("count")
    seq = raw.get("seq")
    if isinstance(count, bool) or not isinstance(count, int) or count < 0:
        return None, ["head checkpoint count must be a non-negative integer"]
    if isinstance(seq, bool) or not isinstance(seq, int):
        return None, ["head checkpoint seq must be an integer"]
    head_hash = raw.get("head_hash")
    if not isinstance(head_hash, str) or not _HEX64_RE.fullmatch(head_hash):
        return None, ["head checkpoint head_hash must be 64 lowercase hex characters"]
    if not isinstance(raw.get("updated_at"), str):
        return None, ["head checkpoint updated_at must be a string"]
    if count == 0:
        if seq != -1 or head_hash != GENESIS_HASH:
            return None, ["invalid empty head checkpoint (expected seq=-1 and genesis hash)"]
    elif seq != count - 1:
        return None, ["head checkpoint seq must equal count - 1"]
    signature = _decode_signature(raw.get("signature"))
    if signature is None:
        return None, ["head checkpoint signature is not valid base64"]
    try:
        canonical = canonical_json_bytes(_head_payload(raw))
    except (TypeError, ValueError) as exc:
        return None, [f"head checkpoint is not canonical-JSON encodable: {exc}"]
    try:
        public_key.verify(signature, canonical)
    except InvalidSignature:
        return None, ["head checkpoint Ed25519 signature verification failed"]
    return raw, []


def _head_compare_errors(
    head: dict[str, Any], expected_count: int, expected_head_hash: str
) -> list[str]:
    errors: list[str] = []
    if head["count"] != expected_count:
        errors.append(
            f"head checkpoint count mismatch (checkpoint={head['count']}, "
            f"log={expected_count}); possible tail truncation or stale checkpoint"
        )
    if head["head_hash"] != expected_head_hash:
        errors.append("head checkpoint hash mismatch; possible tail truncation or divergent log")
    return errors


def _verified_prefix_hash(receipts_path: Path, count: int) -> str | None:
    """Return the payload hash of receipt ``count-1`` in an already-verified log."""

    if count == 0:
        return GENESIS_HASH
    try:
        lines = receipts_path.read_text(encoding="utf-8").splitlines()
        if len(lines) < count:
            return None
        receipt = json.loads(lines[count - 1])
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(receipt, dict):
        return None
    return receipt_payload_hash(receipt)


@dataclass(frozen=True)
class VerificationReport:
    valid: bool
    count: int
    head_hash: str
    errors: tuple[str, ...]
    last_receipt: dict[str, Any] | None = None


def load_private_key(path: Path) -> Ed25519PrivateKey:
    try:
        key_data = path.read_bytes()
    except OSError as exc:
        raise ReceiptIntegrityError(f"cannot read signing key {path}: {exc}") from exc
    try:
        key = serialization.load_pem_private_key(key_data, password=None)
    except Exception as exc:
        raise ReceiptIntegrityError(f"invalid Ed25519 signing key {path}: {exc}") from exc
    if not isinstance(key, Ed25519PrivateKey):
        raise ReceiptIntegrityError(f"signing key {path} is not an Ed25519 private key")
    return key


def load_public_key(path: Path) -> Ed25519PublicKey:
    try:
        key_data = path.read_bytes()
    except OSError as exc:
        raise ReceiptIntegrityError(f"cannot read public key {path}: {exc}") from exc
    try:
        key = serialization.load_pem_public_key(key_data)
    except Exception as exc:
        raise ReceiptIntegrityError(f"invalid Ed25519 public key {path}: {exc}") from exc
    if not isinstance(key, Ed25519PublicKey):
        raise ReceiptIntegrityError(f"public key {path} is not an Ed25519 public key")
    return key


def _private_pem(key: Ed25519PrivateKey) -> bytes:
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


def _public_pem(key: Ed25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def _write_private_file(path: Path, data: bytes, mode: int) -> None:
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    except OSError as exc:
        raise ReceiptIntegrityError(f"cannot create key file {path}: {exc}") from exc
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(path, mode)
    except OSError as exc:
        raise ReceiptIntegrityError(f"cannot write key file {path}: {exc}") from exc


def generate_keypair(
    out_dir: str | os.PathLike[str],
    *,
    overwrite: bool = False,
) -> tuple[Path, Path]:
    """Generate an Ed25519 receipt signing keypair in ``out_dir``."""

    directory = Path(out_dir)
    directory.mkdir(parents=True, exist_ok=True, mode=0o750)
    private_path = directory / PRIVATE_KEY_FILENAME
    public_path = directory / PUBLIC_KEY_FILENAME
    if (private_path.exists() or public_path.exists()) and not overwrite:
        raise ReceiptIntegrityError(
            f"key files already exist in {directory}; pass overwrite=True to replace them"
        )
    if overwrite:
        for path in (private_path, public_path):
            try:
                path.unlink()
            except FileNotFoundError:
                pass
            except OSError as exc:
                raise ReceiptIntegrityError(f"cannot replace key file {path}: {exc}") from exc
    key = Ed25519PrivateKey.generate()
    _write_private_file(private_path, _private_pem(key), 0o600)
    _write_private_file(public_path, _public_pem(key), 0o644)
    return private_path, public_path


def verify_receipts_file(
    receipts_path: str | os.PathLike[str],
    public_key_path: str | os.PathLike[str],
    *,
    allow_missing: bool = False,
    head_path: str | os.PathLike[str] | None = None,
    require_head: bool = True,
) -> VerificationReport:
    """Verify receipts, hash chain, and signed head checkpoint offline.

    The signed head checkpoint pins the exact log count and final payload hash,
    so truncating the tail of a valid receipt chain is detected. Pass
    ``require_head=False`` only for legacy logs or while reconciling a crash
    stale checkpoint in the writer.
    """

    path = Path(receipts_path)
    checkpoint_path = Path(head_path) if head_path is not None else path.parent / HEAD_FILENAME
    if not path.exists():
        if not allow_missing:
            return VerificationReport(
                valid=False,
                count=0,
                head_hash=GENESIS_HASH,
                errors=(f"receipt log not found: {path}",),
            )
        if not checkpoint_path.exists():
            return VerificationReport(valid=True, count=0, head_hash=GENESIS_HASH, errors=())
        try:
            empty_public_key = load_public_key(Path(public_key_path))
        except ReceiptIntegrityError as exc:
            return VerificationReport(
                valid=False,
                count=0,
                head_hash=GENESIS_HASH,
                errors=(f"cannot validate empty head checkpoint: {exc}",),
            )
        empty_head, empty_head_errors = _read_head_checkpoint(checkpoint_path, empty_public_key)
        if (
            empty_head is not None
            and empty_head["count"] == 0
            and empty_head["head_hash"] == GENESIS_HASH
        ):
            return VerificationReport(valid=True, count=0, head_hash=GENESIS_HASH, errors=())
        return VerificationReport(
            valid=False,
            count=0,
            head_hash=GENESIS_HASH,
            errors=(
                f"receipt log is missing while head checkpoint exists: {checkpoint_path}",
                *empty_head_errors,
            ),
        )
    public_key = load_public_key(Path(public_key_path))
    expected_prev = GENESIS_HASH
    count = 0
    last: dict[str, Any] | None = None
    errors: list[str] = []
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError) as exc:
        return VerificationReport(
            valid=False, count=0, head_hash=GENESIS_HASH, errors=(f"cannot read receipts: {exc}",)
        )

    for line_no, line in enumerate(lines, start=1):
        if not line.strip():
            errors.append(f"line {line_no}: unexpected blank line")
            break
        try:
            receipt = json.loads(line)
        except json.JSONDecodeError as exc:
            errors.append(f"line {line_no}: invalid JSON: {exc.msg}")
            break
        line_errors = _verify_one_receipt(
            receipt,
            public_key=public_key,
            expected_seq=line_no - 1,
            expected_prev=expected_prev,
            line_no=line_no,
        )
        if line_errors:
            errors.extend(line_errors)
            break
        count += 1
        last = receipt
        expected_prev = receipt_payload_hash(receipt)

    base_report = VerificationReport(
        valid=not errors,
        count=count,
        head_hash=expected_prev,
        errors=tuple(errors),
        last_receipt=last,
    )
    if not base_report.valid:
        return base_report
    if not require_head:
        return base_report
    head, head_errors = _read_head_checkpoint(checkpoint_path, public_key)
    if head is None:
        return VerificationReport(
            valid=False,
            count=base_report.count,
            head_hash=base_report.head_hash,
            errors=tuple(head_errors),
            last_receipt=base_report.last_receipt,
        )
    compare_errors = _head_compare_errors(head, base_report.count, base_report.head_hash)
    if compare_errors:
        return VerificationReport(
            valid=False,
            count=base_report.count,
            head_hash=base_report.head_hash,
            errors=tuple(compare_errors),
            last_receipt=base_report.last_receipt,
        )
    return base_report


def _verify_one_receipt(
    receipt: Any,
    *,
    public_key: Ed25519PublicKey,
    expected_seq: int,
    expected_prev: str,
    line_no: int,
) -> list[str]:
    if not isinstance(receipt, dict):
        return [f"line {line_no}: receipt must be a JSON object"]
    missing = _REQUIRED_FIELDS - receipt.keys()
    if missing:
        return [f"line {line_no}: missing receipt fields: {sorted(missing)}"]
    if receipt.get("schema_version") != 1:
        return [f"line {line_no}: unsupported schema_version {receipt.get('schema_version')!r}"]
    if receipt.get("seq") != expected_seq:
        return [
            f"line {line_no}: sequence gap (expected {expected_seq}, got {receipt.get('seq')!r})"
        ]
    if receipt.get("prev_receipt_hash") != expected_prev:
        return [f"line {line_no}: broken prev_receipt_hash chain"]
    if receipt.get("verdict") not in ("ALLOW", "DENY"):
        return [f"line {line_no}: invalid verdict {receipt.get('verdict')!r}"]
    signature_value = receipt.get("signature")
    if not isinstance(signature_value, str):
        return [f"line {line_no}: signature must be base64 text"]
    try:
        signature = base64.b64decode(signature_value, validate=True)
    except (ValueError, binascii.Error):
        return [f"line {line_no}: signature is not valid base64"]
    payload = receipt_payload(receipt)
    try:
        canonical = canonical_json_bytes(payload)
    except (TypeError, ValueError) as exc:
        return [f"line {line_no}: receipt is not canonical-JSON encodable: {exc}"]
    try:
        public_key.verify(signature, canonical)
    except InvalidSignature:
        return [f"line {line_no}: Ed25519 signature verification failed"]
    return []


class ReceiptWriter:
    """Appends signed receipts and refuses to touch an invalid chain."""

    def __init__(
        self,
        audit_dir: str | os.PathLike[str] = "audit",
        *,
        signing_key_path: str | os.PathLike[str] | None = None,
        private_key: Ed25519PrivateKey | None = None,
    ) -> None:
        self.audit_dir = Path(audit_dir)
        try:
            self.audit_dir.mkdir(parents=True, exist_ok=True, mode=0o750)
            os.chmod(self.audit_dir, 0o750)
        except OSError as exc:
            raise ReceiptIntegrityError(
                f"cannot use audit directory {self.audit_dir}: {exc}"
            ) from exc
        self.receipts_path = self.audit_dir / RECEIPTS_FILENAME
        self.head_path = self.audit_dir / HEAD_FILENAME
        self.public_key_path = self.audit_dir / PUBLIC_KEY_FILENAME
        self._lock = threading.Lock()
        self._seq = 0
        self._prev_hash = GENESIS_HASH

        explicit_key = signing_key_path is not None
        self.private_key_path = (
            Path(signing_key_path)
            if signing_key_path is not None
            else self.audit_dir / PRIVATE_KEY_FILENAME
        )
        if private_key is not None:
            self._private_key = private_key
        elif self.private_key_path.exists():
            self._private_key = load_private_key(self.private_key_path)
        elif explicit_key:
            raise ReceiptIntegrityError(
                f"signing key not found: {self.private_key_path} (run `verifymcp keygen`)"
            )
        else:
            private_path, _ = generate_keypair(self.audit_dir)
            self.private_key_path = private_path
            self._private_key = load_private_key(private_path)
            try:
                os.chmod(private_path, 0o600)
            except OSError as exc:
                raise ReceiptIntegrityError(
                    f"cannot set permissions on {private_path}: {exc}"
                ) from exc

        expected_public_pem = _public_pem(self._private_key)
        if self.public_key_path.exists():
            try:
                existing_public = self.public_key_path.read_bytes()
            except OSError as exc:
                raise ReceiptIntegrityError(
                    f"cannot read public key {self.public_key_path}: {exc}"
                ) from exc
            if existing_public != expected_public_pem:
                raise ReceiptIntegrityError(
                    f"public key {self.public_key_path} does not match signing key "
                    f"{self.private_key_path}"
                )
        else:
            _write_private_file(self.public_key_path, expected_public_pem, 0o644)

        chain_report = verify_receipts_file(
            self.receipts_path,
            self.public_key_path,
            allow_missing=True,
            require_head=False,
        )
        if not chain_report.valid:
            raise ReceiptIntegrityError(
                "existing receipt chain failed verification; refusing to append: "
                + "; ".join(chain_report.errors)
            )

        public_key = self._private_key.public_key()
        if chain_report.count == 0:
            if self.head_path.exists():
                head, head_errors = _read_head_checkpoint(self.head_path, public_key)
                if head is None:
                    raise ReceiptIntegrityError(
                        "existing head checkpoint is invalid; refusing to append: "
                        + "; ".join(head_errors)
                    )
                if head["count"] != 0 or head["head_hash"] != GENESIS_HASH:
                    raise ReceiptIntegrityError(
                        "head checkpoint describes receipts that are missing; refusing to append"
                    )
            else:
                # Establish the empty checkpoint immediately. A crash between
                # the first receipt fsync and the first head replace then has a
                # valid genesis head to recover from.
                self._write_head(count=0, seq=-1, head_hash=GENESIS_HASH)
        else:
            if not self.head_path.exists():
                raise ReceiptIntegrityError(
                    "head checkpoint is missing for a non-empty receipt log; "
                    "refusing to append (possible tail truncation)"
                )
            head, head_errors = _read_head_checkpoint(self.head_path, public_key)
            if head is None:
                raise ReceiptIntegrityError(
                    "existing head checkpoint is invalid; refusing to append: "
                    + "; ".join(head_errors)
                )
            if head["count"] == chain_report.count:
                compare_errors = _head_compare_errors(
                    head, chain_report.count, chain_report.head_hash
                )
                if compare_errors:
                    raise ReceiptIntegrityError(
                        "head checkpoint does not match receipt log; refusing to append: "
                        + "; ".join(compare_errors)
                    )
            elif head["count"] < chain_report.count:
                # A crash after receipt fsync but before the head replace leaves
                # a valid suffix beyond the checkpoint. Accept only if the
                # checkpointed prefix hash matches exactly, then advance head.
                prefix_hash = _verified_prefix_hash(self.receipts_path, head["count"])
                if prefix_hash != head["head_hash"]:
                    raise ReceiptIntegrityError(
                        "head checkpoint prefix does not match receipt log; refusing to append"
                    )
                self._write_head(
                    count=chain_report.count,
                    seq=chain_report.count - 1,
                    head_hash=chain_report.head_hash,
                )
            else:
                raise ReceiptIntegrityError(
                    "head checkpoint is ahead of the receipt log; refusing to append "
                    "(possible tail truncation)"
                )
        self._seq = chain_report.count
        self._prev_hash = chain_report.head_hash

    @property
    def public_key_path_str(self) -> str:
        return str(self.public_key_path)

    def _write_head(self, *, count: int, seq: int, head_hash: str) -> None:
        """Durably replace the signed head checkpoint."""

        payload: dict[str, Any] = {
            "schema_version": 1,
            "count": count,
            "seq": seq,
            "head_hash": head_hash,
            "updated_at": datetime.now(UTC)
            .isoformat(timespec="milliseconds")
            .replace("+00:00", "Z"),
        }
        signature = self._private_key.sign(canonical_json_bytes(payload))
        head = dict(payload)
        head["signature"] = base64.b64encode(signature).decode("ascii")
        data = canonical_json_bytes(head) + b"\n"
        temp_path = self.audit_dir / f".{HEAD_FILENAME}.{os.getpid()}.{secrets.token_hex(4)}.tmp"
        try:
            fd = os.open(temp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(temp_path, 0o644)
            os.replace(temp_path, self.head_path)
            directory_fd = os.open(self.audit_dir, os.O_RDONLY)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        except OSError as exc:
            with contextlib.suppress(OSError):
                temp_path.unlink()
            raise ReceiptIntegrityError(
                f"failed to write head checkpoint {self.head_path}: {exc}"
            ) from exc

    def append(
        self,
        *,
        request_hash: str,
        tool: str,
        session_id: str,
        request_id: Any,
        method: str,
        verdict: str,
        violated_rule: str | None,
        violated_rules: tuple[str, ...],
        reason: str,
        solver_status: str,
        verification_ms: float,
        policy_version: int,
        policy_sha256: str,
        taint_before: dict[str, bool],
        taint_after: dict[str, bool],
    ) -> dict[str, Any]:
        """Sign, append, fsync, and return one receipt."""

        with self._lock:
            payload: dict[str, Any] = {
                "schema_version": 1,
                "receipt_id": f"rcpt_{secrets.token_hex(16)}",
                "seq": self._seq,
                "timestamp": datetime.now(UTC)
                .isoformat(timespec="milliseconds")
                .replace("+00:00", "Z"),
                "software_version": __version__,
                "z3_version": z3.get_version_string(),
                "session_id": session_id[:256],
                "request_id": request_id
                if isinstance(request_id, (str, int, type(None)))
                else str(request_id),
                "method": method,
                "tool": tool,
                "request_sha256": request_hash,
                "policy_version": policy_version,
                "policy_sha256": policy_sha256,
                "verdict": verdict,
                "violated_rule": violated_rule,
                "violated_rules": list(violated_rules),
                "reason": reason[:1000],
                "solver_status": solver_status,
                "verification_ms": round(verification_ms, 6),
                "taint_before": taint_before,
                "taint_after": taint_after,
                "prev_receipt_hash": self._prev_hash,
            }
            canonical_payload = canonical_json_bytes(payload)
            signature = self._private_key.sign(canonical_payload)
            receipt = dict(payload)
            receipt["signature"] = base64.b64encode(signature).decode("ascii")
            line = canonical_json_bytes(receipt) + b"\n"

            try:
                existed = self.receipts_path.exists()
                previous_size = self.receipts_path.stat().st_size if existed else 0
            except OSError as exc:
                raise ReceiptIntegrityError(
                    f"failed to inspect receipt log {self.receipts_path}: {exc}"
                ) from exc

            try:
                fd = os.open(
                    self.receipts_path,
                    os.O_WRONLY | os.O_CREAT | os.O_APPEND,
                    0o640,
                )
                try:
                    with os.fdopen(fd, "ab", closefd=True) as handle:
                        handle.write(line)
                        handle.flush()
                        os.fsync(handle.fileno())
                    os.chmod(self.receipts_path, 0o640)
                except Exception:
                    # fd is owned by the file object once fdopen succeeds.
                    raise
            except OSError as exc:
                with contextlib.suppress(ReceiptIntegrityError):
                    self._rollback_append(previous_size, existed)
                raise ReceiptIntegrityError(
                    f"failed to append receipt {self.receipts_path}: {exc}"
                ) from exc

            new_head_hash = sha256_hex(canonical_payload)
            new_seq = self._seq
            old_prev_hash = self._prev_hash
            self._seq = new_seq + 1
            self._prev_hash = new_head_hash
            try:
                self._write_head(count=new_seq + 1, seq=new_seq, head_hash=new_head_hash)
            except Exception:
                try:
                    self._rollback_append(previous_size, existed)
                except ReceiptIntegrityError as rollback_exc:
                    raise ReceiptIntegrityError(
                        "head checkpoint update failed and the appended receipt "
                        "could not be rolled back safely"
                    ) from rollback_exc
                self._seq = new_seq
                self._prev_hash = old_prev_hash
                raise
            return receipt

    def _rollback_append(self, previous_size: int, existed: bool) -> None:
        """Undo an appended receipt line after a subsequent head-write failure."""

        try:
            if not existed:
                self.receipts_path.unlink(missing_ok=True)
                directory_fd = os.open(self.audit_dir, os.O_RDONLY)
                try:
                    os.fsync(directory_fd)
                finally:
                    os.close(directory_fd)
                return
            fd = os.open(self.receipts_path, os.O_WRONLY)
            try:
                os.ftruncate(fd, previous_size)
                os.fsync(fd)
            finally:
                os.close(fd)
        except OSError as exc:
            raise ReceiptIntegrityError(
                f"failed to roll back receipt append in {self.receipts_path}: {exc}"
            ) from exc
