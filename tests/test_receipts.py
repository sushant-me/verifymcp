from __future__ import annotations

import base64
import json
import os
from pathlib import Path
from typing import Any

import pytest

from verifymcp.errors import ReceiptIntegrityError
from verifymcp.receipts import (
    GENESIS_HASH,
    ReceiptWriter,
    canonical_json_bytes,
    generate_keypair,
    load_private_key,
    load_public_key,
    receipt_payload_hash,
    request_sha256,
    verify_receipts_file,
)


def _append(
    writer: ReceiptWriter, request_id: int = 1, verdict: str = "ALLOW", rule: str | None = None
) -> dict[str, Any]:
    return writer.append(
        request_hash="a" * 64,
        tool="read_file",
        session_id="session",
        request_id=request_id,
        method="tools/call",
        verdict=verdict,
        violated_rule=rule,
        violated_rules=(rule,) if rule else (),
        reason="test",
        solver_status="sat" if verdict == "ALLOW" else "unsat",
        verification_ms=1.0,
        policy_version=1,
        policy_sha256="b" * 64,
        taint_before={"secret": False, "untrusted": False},
        taint_after={"secret": False, "untrusted": False},
    )


def test_generate_keypair_and_permissions(tmp_path: Path) -> None:
    private_path, public_path = generate_keypair(tmp_path / "keys")
    assert private_path.exists() and public_path.exists()
    assert os.stat(private_path).st_mode & 0o777 == 0o600
    assert os.stat(public_path).st_mode & 0o777 == 0o644
    assert (
        load_private_key(private_path).public_key().public_bytes_raw()
        == load_public_key(public_path).public_bytes_raw()
    )
    with pytest.raises(ReceiptIntegrityError, match="already exist"):
        generate_keypair(tmp_path / "keys")
    generate_keypair(tmp_path / "keys", overwrite=True)


def test_receipt_chain_append_verify_and_reopen(tmp_path: Path) -> None:
    writer = ReceiptWriter(tmp_path)
    first = _append(writer, 1)
    second = _append(writer, 2, "DENY", "workspace_jail")
    assert first["seq"] == 0
    assert first["prev_receipt_hash"] == GENESIS_HASH
    assert second["seq"] == 1
    assert second["prev_receipt_hash"] == receipt_payload_hash(first)
    assert second["violated_rule"] == "workspace_jail"
    assert second["violated_rules"] == ["workspace_jail"]
    assert second["verdict"] == "DENY"
    assert os.stat(tmp_path / "receipts.jsonl").st_mode & 0o777 == 0o640
    assert os.stat(tmp_path / "signing_key.pem").st_mode & 0o777 == 0o600

    report = verify_receipts_file(tmp_path / "receipts.jsonl", tmp_path / "public_key.pem")
    assert report.valid and report.count == 2
    assert report.head_hash == receipt_payload_hash(second)
    assert report.last_receipt == second

    reopened = ReceiptWriter(tmp_path)
    third = _append(reopened, 3)
    assert third["seq"] == 2
    assert third["prev_receipt_hash"] == receipt_payload_hash(second)
    report = verify_receipts_file(tmp_path / "receipts.jsonl", tmp_path / "public_key.pem")
    assert report.valid and report.count == 3


def test_canonical_json_and_request_hash_are_stable() -> None:
    a = {"b": 1, "a": [2, {"d": 4, "c": 3}]}
    b = {"a": [2, {"c": 3, "d": 4}], "b": 1}
    assert canonical_json_bytes(a) == canonical_json_bytes(b)
    assert request_sha256(a) == request_sha256(b)
    assert len(request_sha256(a)) == 64


def test_tampering_any_signed_field_is_detected(tmp_path: Path) -> None:
    writer = ReceiptWriter(tmp_path)
    _append(writer, 1)
    _append(writer, 2)
    path = tmp_path / "receipts.jsonl"
    public = tmp_path / "public_key.pem"
    original = path.read_text(encoding="utf-8").splitlines()

    for field, value in (
        ("verdict", "DENY"),
        ("violated_rule", "workspace_jail"),
        ("tool", "run_shell"),
        ("seq", 5),
    ):
        receipt = json.loads(original[1])
        receipt[field] = value
        path.write_text(original[0] + "\n" + json.dumps(receipt) + "\n", encoding="utf-8")
        report = verify_receipts_file(path, public)
        assert not report.valid, field
        assert report.count == 1


def test_signature_tampering_and_wrong_key_are_detected(tmp_path: Path) -> None:
    writer = ReceiptWriter(tmp_path)
    _append(writer)
    path = tmp_path / "receipts.jsonl"
    receipt = json.loads(path.read_text())
    raw = bytearray(base64.b64decode(receipt["signature"]))
    raw[0] ^= 1
    receipt["signature"] = base64.b64encode(bytes(raw)).decode()
    path.write_text(json.dumps(receipt) + "\n", encoding="utf-8")
    assert not verify_receipts_file(path, tmp_path / "public_key.pem").valid

    _other_private, other_public = generate_keypair(tmp_path / "other")
    assert not verify_receipts_file(path, other_public).valid


def test_deleting_or_reordering_detected(tmp_path: Path) -> None:
    writer = ReceiptWriter(tmp_path)
    _append(writer, 1)
    _append(writer, 2)
    _append(writer, 3)
    path = tmp_path / "receipts.jsonl"
    public = tmp_path / "public_key.pem"
    lines = path.read_text().splitlines()

    path.write_text("\n".join([lines[0], lines[2]]) + "\n")
    report = verify_receipts_file(path, public)
    assert not report.valid and report.count == 1

    path.write_text("\n".join([lines[1], lines[0]]) + "\n")
    report = verify_receipts_file(path, public)
    assert not report.valid and report.count == 0

    path.write_text(lines[0] + "\nnot-json\n")
    report = verify_receipts_file(path, public)
    assert not report.valid and report.count == 1


def test_writer_refuses_to_append_to_invalid_chain(tmp_path: Path) -> None:
    writer = ReceiptWriter(tmp_path)
    _append(writer)
    path = tmp_path / "receipts.jsonl"
    path.write_text(path.read_text().replace("ALLOW", "DENY", 1), encoding="utf-8")
    with pytest.raises(ReceiptIntegrityError, match="refusing to append"):
        ReceiptWriter(tmp_path)


def test_public_key_mismatch_is_refused(tmp_path: Path) -> None:
    writer = ReceiptWriter(tmp_path)
    _append(writer)
    _, other_public = generate_keypair(tmp_path / "other")
    (tmp_path / "public_key.pem").write_bytes(other_public.read_bytes())
    with pytest.raises(ReceiptIntegrityError, match="does not match"):
        ReceiptWriter(tmp_path)


def test_explicit_missing_signing_key_is_refused(tmp_path: Path) -> None:
    with pytest.raises(ReceiptIntegrityError, match="signing key not found"):
        ReceiptWriter(tmp_path, signing_key_path=tmp_path / "missing.pem")


def test_verify_missing_file_and_malformed_shapes(tmp_path: Path) -> None:
    report = verify_receipts_file(tmp_path / "missing.jsonl", tmp_path / "public_key.pem")
    assert not report.valid and "not found" in report.errors[0]
    generate_keypair(tmp_path)
    path = tmp_path / "receipts.jsonl"
    path.write_text("{}\n", encoding="utf-8")
    report = verify_receipts_file(path, tmp_path / "public_key.pem")
    assert not report.valid and "missing receipt fields" in report.errors[0]


def test_head_checkpoint_detects_tail_truncation_and_deletion(tmp_path: Path) -> None:
    writer = ReceiptWriter(tmp_path)
    _append(writer, 1)
    _append(writer, 2)
    _append(writer, 3)
    receipts_path = tmp_path / "receipts.jsonl"
    public = tmp_path / "public_key.pem"
    head_path = tmp_path / "head.json"
    assert head_path.exists()
    assert verify_receipts_file(receipts_path, public).valid

    lines = receipts_path.read_text().splitlines()
    receipts_path.write_text("\n".join(lines[:2]) + "\n")
    report = verify_receipts_file(receipts_path, public)
    assert not report.valid
    assert report.count == 2
    assert "head checkpoint count mismatch" in report.errors[0]
    with pytest.raises(ReceiptIntegrityError, match="ahead of the receipt log"):
        ReceiptWriter(tmp_path)

    # Restoring all receipts but deleting the head must also fail closed.
    receipts_path.write_text("\n".join(lines) + "\n")
    head_path.unlink()
    report = verify_receipts_file(receipts_path, public)
    assert not report.valid
    assert "head checkpoint not found" in report.errors[0]
    assert verify_receipts_file(receipts_path, public, require_head=False).valid
    with pytest.raises(ReceiptIntegrityError, match="head checkpoint is missing"):
        ReceiptWriter(tmp_path)


def test_tampered_head_signature_or_hash_is_detected(tmp_path: Path) -> None:
    writer = ReceiptWriter(tmp_path)
    _append(writer)
    head_path = tmp_path / "head.json"
    public = tmp_path / "public_key.pem"
    original = json.loads(head_path.read_text())

    tampered_sig = dict(original)
    raw = bytearray(base64.b64decode(tampered_sig["signature"]))
    raw[0] ^= 1
    tampered_sig["signature"] = base64.b64encode(bytes(raw)).decode()
    head_path.write_text(json.dumps(tampered_sig) + "\n")
    report = verify_receipts_file(tmp_path / "receipts.jsonl", public)
    assert not report.valid
    assert "head checkpoint Ed25519 signature verification failed" in report.errors[0]
    with pytest.raises(ReceiptIntegrityError, match="head checkpoint is invalid"):
        ReceiptWriter(tmp_path)

    tampered_hash = dict(original)
    tampered_hash["head_hash"] = "f" * 64
    head_path.write_text(json.dumps(tampered_hash) + "\n")
    report = verify_receipts_file(tmp_path / "receipts.jsonl", public)
    assert not report.valid
    assert "head checkpoint Ed25519 signature verification failed" in report.errors[0]


def test_writer_recovers_crash_stale_head_only_when_prefix_matches(tmp_path: Path) -> None:
    writer = ReceiptWriter(tmp_path)
    _append(writer, 1)
    head_path = tmp_path / "head.json"
    stale_head = head_path.read_bytes()
    _append(writer, 2)
    head_path.write_bytes(stale_head)
    receipts_path = tmp_path / "receipts.jsonl"
    public = tmp_path / "public_key.pem"

    strict = verify_receipts_file(receipts_path, public)
    assert not strict.valid
    assert strict.count == 2

    recovered = ReceiptWriter(tmp_path)
    assert recovered._seq == 2
    rotated = _append(recovered, 3)
    assert rotated["seq"] == 2
    report = verify_receipts_file(receipts_path, public)
    assert report.valid and report.count == 3

    # A stale head whose hash does not match the checkpointed prefix must fail.
    head = json.loads(head_path.read_text())
    head["count"] = 1
    head["seq"] = 0
    head["head_hash"] = "1" * 64
    # Not re-signed: this is invalid anyway. A re-signed but wrong-prefix head
    # is covered by corrupting receipts; either way the writer must refuse.
    head_path.write_text(json.dumps(head) + "\n")
    with pytest.raises(ReceiptIntegrityError):
        ReceiptWriter(tmp_path)


def test_first_append_crash_between_receipt_and_head_recovers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    writer = ReceiptWriter(tmp_path)
    head_path = tmp_path / "head.json"
    assert head_path.exists()  # initial genesis checkpoint
    original_head = head_path.read_bytes()

    class SimulatedCrash(BaseException):
        pass

    def crash(**kwargs: object) -> None:
        # BaseException models process death: no rollback executes.
        raise SimulatedCrash("simulated power loss before head replace")

    monkeypatch.setattr(writer, "_write_head", crash)
    with pytest.raises(SimulatedCrash, match="simulated power loss"):
        _append(writer, 1)
    # Receipt is durable, head is still the genesis empty checkpoint.
    assert len((tmp_path / "receipts.jsonl").read_text().splitlines()) == 1
    assert head_path.read_bytes() == original_head

    recovered = ReceiptWriter(tmp_path)
    assert recovered._seq == 1
    second = _append(recovered, 2)
    assert second["seq"] == 1
    report = verify_receipts_file(tmp_path / "receipts.jsonl", tmp_path / "public_key.pem")
    assert report.valid and report.count == 2


def test_head_write_failure_rolls_back_unacknowledged_receipt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    writer = ReceiptWriter(tmp_path)
    _append(writer, 1)
    receipts_path = tmp_path / "receipts.jsonl"
    head_path = tmp_path / "head.json"
    lines_before = receipts_path.read_bytes()
    head_before = head_path.read_bytes()

    def fail_head(**kwargs: object) -> None:
        raise ReceiptIntegrityError("simulated head failure")

    original = writer._write_head
    monkeypatch.setattr(writer, "_write_head", fail_head)
    with pytest.raises(ReceiptIntegrityError, match="simulated head failure"):
        _append(writer, 2)
    assert receipts_path.read_bytes() == lines_before
    assert head_path.read_bytes() == head_before
    assert writer._seq == 1
    report = verify_receipts_file(receipts_path, tmp_path / "public_key.pem")
    assert report.valid and report.count == 1

    monkeypatch.setattr(writer, "_write_head", original)
    retry = _append(writer, 2)
    assert retry["seq"] == 1
    report = verify_receipts_file(receipts_path, tmp_path / "public_key.pem")
    assert report.valid and report.count == 2


def test_chmod_failure_after_receipt_append_rolls_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    writer = ReceiptWriter(tmp_path)
    _append(writer, 1)
    receipts_path = tmp_path / "receipts.jsonl"
    original_chmod = os.chmod

    def failing_chmod(path: object, mode: int, *args: object, **kwargs: object) -> None:
        if Path(path) == receipts_path:
            raise PermissionError("simulated chmod denial")
        original_chmod(path, mode, *args, **kwargs)

    monkeypatch.setattr(os, "chmod", failing_chmod)
    with pytest.raises(ReceiptIntegrityError, match="failed to append receipt"):
        _append(writer, 2)
    assert len(receipts_path.read_text().splitlines()) == 1
    assert writer._seq == 1
    report = verify_receipts_file(receipts_path, tmp_path / "public_key.pem")
    assert report.valid and report.count == 1

    monkeypatch.setattr(os, "chmod", original_chmod)
    retry = _append(writer, 2)
    assert retry["seq"] == 1
    report = verify_receipts_file(receipts_path, tmp_path / "public_key.pem")
    assert report.valid and report.count == 2
