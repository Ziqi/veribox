# SPDX-License-Identifier: Apache-2.0
"""veribox/v0.1 core sealing, hash-chain verification, checkpoints, and AF_UNIX sink client."""

from __future__ import annotations

import base64
import hashlib
import os
import re
import socket
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Iterable, List, Mapping, Optional, Sequence, Tuple, Union

from .ed25519 import Ed25519Backend, get_default_backend, is_small_order_or_non_canonical_point
from .jcs import (
    ERR_INVALID_JSON,
    MAX_SAFE_INT,
    JCSDecodeError,
    canonicalize,
    decode_strict_json,
)

SPEC_VERSION = "veribox/v0.1"
GENESIS_PREV_HASH = "0" * 64
RECEIPT_DOMAIN = b"veribox:v0.1:receipt\x00"
CHECKPOINT_DOMAIN = b"veribox:v0.1:checkpoint\x00"

# Normative error codes (SPEC_V0_1.md Section 7)
ERR_SCHEMA_INVALID = "ERR_SCHEMA_INVALID"
ERR_SEQ_MISMATCH = "ERR_SEQ_MISMATCH"
ERR_SESSION_MISMATCH = "ERR_SESSION_MISMATCH"
ERR_PREV_HASH_MISMATCH = "ERR_PREV_HASH_MISMATCH"
ERR_RECEIPT_HASH_MISMATCH = "ERR_RECEIPT_HASH_MISMATCH"
ERR_KEY_ID_MISMATCH = "ERR_KEY_ID_MISMATCH"
ERR_UNTRUSTED_KEY = "ERR_UNTRUSTED_KEY"
ERR_SIGNATURE_INVALID = "ERR_SIGNATURE_INVALID"
ERR_PROFILE_INVALID = "ERR_PROFILE_INVALID"
ERR_ARGS_DIGEST_MISMATCH = "ERR_ARGS_DIGEST_MISMATCH"
ERR_MANDATE_LIMIT_EXCEEDED = "ERR_MANDATE_LIMIT_EXCEEDED"
ERR_MANDATE_EXPIRED = "ERR_MANDATE_EXPIRED"
ERR_CHECKPOINT_INVALID = "ERR_CHECKPOINT_INVALID"
ERR_TRUNCATION_DETECTED = "ERR_TRUNCATION_DETECTED"
ERR_ROLLBACK_FORK_DETECTED = "ERR_ROLLBACK_FORK_DETECTED"

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_ISO4217_RE = re.compile(r"^[A-Z]{3}$")
_RFC3339_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$")


class VerifyError(Exception):
    """Deterministic verification failure carrying a normative veribox error code."""

    def __init__(self, code: str, message: str, seq: int = -1) -> None:
        self.code = code
        self.seq = seq
        self.message = message
        prefix = f"{code} (seq={seq})" if seq >= 0 else code
        super().__init__(f"{prefix}: {message}")

    def to_dict(self) -> dict[str, Any]:
        return {"code": self.code, "seq": self.seq, "message": self.message}


@dataclass(frozen=True)
class KeyPair:
    alg: str
    key_id: str
    public_key: str
    private_key: str  # 32-byte Ed25519 seed, unpadded base64url

    def to_dict(self) -> dict[str, str]:
        return {
            "alg": self.alg,
            "key_id": self.key_id,
            "public_key": self.public_key,
            "private_key": self.private_key,
        }


@dataclass(frozen=True)
class ReceiptSummary:
    seq: int
    session_id: str
    profile: str
    ts: str
    receipt_sha256: str
    key_id: str
    unpinned_signer: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "session_id": self.session_id,
            "profile": self.profile,
            "ts": self.ts,
            "receipt_sha256": self.receipt_sha256,
            "key_id": self.key_id,
            "unpinned_signer": self.unpinned_signer,
        }


@dataclass(frozen=True)
class ChainResult:
    ok: bool
    session_id: str
    count: int
    head_seq: int
    head_receipt_sha256: str
    checkpoint_verified: bool
    receipts: List[ReceiptSummary]
    unpinned_signer: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "session_id": self.session_id,
            "count": self.count,
            "head_seq": self.head_seq,
            "head_receipt_sha256": self.head_receipt_sha256,
            "checkpoint_verified": self.checkpoint_verified,
            "unpinned_signer": self.unpinned_signer,
            "receipts": [r.to_dict() for r in self.receipts],
        }


@dataclass(frozen=True)
class CheckpointInfo:
    session_id: str
    count: int
    head_seq: int
    head_receipt_sha256: str
    sealed_at: str
    key_id: str


def encode_b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def decode_b64url_strict(text: str, expected_len: int) -> bytes:
    if not isinstance(text, str) or "=" in text:
        raise ValueError("unpadded base64url string required")
    pad = "=" * ((4 - len(text) % 4) % 4)
    try:
        raw = base64.urlsafe_b64decode(text + pad)
    except Exception as exc:
        raise ValueError(f"invalid base64url: {exc}") from exc
    if len(raw) != expected_len:
        raise ValueError(f"expected {expected_len} bytes, got {len(raw)}")
    if encode_b64url(raw) != text:
        raise ValueError("non-canonical base64url encoding")
    return raw


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_sha256(value: Any) -> str:
    return sha256_hex(canonicalize(value))


def key_id(public_key_bytes: bytes) -> str:
    return "ed25519:" + sha256_hex(public_key_bytes)[:16]


def keypair_from_seed(seed: bytes, *, backend: Optional[Ed25519Backend] = None) -> KeyPair:
    be = backend or get_default_backend()
    pub = be.derive_public_key(seed)
    return KeyPair(
        alg="Ed25519",
        key_id=key_id(pub),
        public_key=encode_b64url(pub),
        private_key=encode_b64url(seed),
    )


def generate_keypair(*, backend: Optional[Ed25519Backend] = None) -> KeyPair:
    return keypair_from_seed(os.urandom(32), backend=backend)


def _resolve_seed(seed_or_b64: Union[bytes, str]) -> bytes:
    if isinstance(seed_or_b64, bytes):
        if len(seed_or_b64) != 32:
            raise ValueError(f"Ed25519 seed must be 32 bytes, got {len(seed_or_b64)}")
        return seed_or_b64
    return decode_b64url_strict(seed_or_b64, 32)


def seal_receipt(
    private_seed: Union[bytes, str],
    core: Mapping[str, Any],
    *,
    backend: Optional[Ed25519Backend] = None,
) -> dict[str, Any]:
    """Compute RFC 8785 receipt_sha256 and Ed25519 signature over core."""
    be = backend or get_default_backend()
    seed = _resolve_seed(private_seed)
    clean_core = {k: v for k, v in core.items() if k not in ("receipt_sha256", "signature")}
    core_bytes = canonicalize(clean_core)
    digest = sha256_hex(core_bytes)
    pub = be.derive_public_key(seed)
    sig = be.sign(seed, RECEIPT_DOMAIN + core_bytes)

    out = dict(clean_core)
    out["receipt_sha256"] = digest
    out["signature"] = {
        "alg": "Ed25519",
        "key_id": key_id(pub),
        "public_key": encode_b64url(pub),
        "sig": encode_b64url(sig),
    }
    return out


def seal_checkpoint(
    private_seed: Union[bytes, str],
    *,
    session_id: str,
    count: int,
    head_seq: int,
    head_receipt_sha256: str,
    sealed_at: str,
    backend: Optional[Ed25519Backend] = None,
) -> dict[str, Any]:
    """Create a signed checkpoint anchor for anti-truncation and rollback detection."""
    be = backend or get_default_backend()
    seed = _resolve_seed(private_seed)
    core: dict[str, Any] = {
        "spec": SPEC_VERSION,
        "type": "checkpoint",
        "session_id": session_id,
        "count": count,
        "head_seq": head_seq,
        "head_receipt_sha256": head_receipt_sha256,
        "sealed_at": sealed_at,
    }
    core_bytes = canonicalize(core)
    pub = be.derive_public_key(seed)
    sig = be.sign(seed, CHECKPOINT_DOMAIN + core_bytes)
    core["signature"] = {
        "alg": "Ed25519",
        "key_id": key_id(pub),
        "public_key": encode_b64url(pub),
        "sig": encode_b64url(sig),
    }
    return core


def _parse_safe_int(value: Any) -> Optional[int]:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    if value < -MAX_SAFE_INT or value > MAX_SAFE_INT:
        return None
    return value


def _parse_rfc3339_utc(value: Any) -> Optional[Tuple[datetime, int]]:
    """Parse strict RFC 3339 UTC string preserving full 9-digit nanosecond precision."""
    if not isinstance(value, str) or not _RFC3339_UTC_RE.match(value):
        return None
    base = value[:-1]
    if "." in base:
        sec, frac = base.split(".", 1)
        ns = int(frac.ljust(9, "0"))
    else:
        sec = base
        ns = 0
    try:
        dt = datetime.fromisoformat(f"{sec}+00:00").astimezone(timezone.utc)
    except ValueError:
        return None
    return (dt, ns)


def _is_hex64(value: Any) -> bool:
    return isinstance(value, str) and bool(_HEX64_RE.match(value))


def _verify_signature_obj(
    sig_obj: Mapping[str, Any],
    domain: bytes,
    core_bytes: bytes,
    trusted: Optional[set[str]],
    seq: int,
    backend: Ed25519Backend,
) -> str:
    alg = sig_obj.get("alg")
    if alg != "Ed25519":
        raise VerifyError(ERR_SIGNATURE_INVALID, f"unsupported signature algorithm {alg!r}", seq)
    kid = sig_obj.get("key_id")
    pub_str = sig_obj.get("public_key")
    sig_str = sig_obj.get("sig")
    if not isinstance(kid, str) or not isinstance(pub_str, str) or not isinstance(sig_str, str):
        raise VerifyError(ERR_SIGNATURE_INVALID, "malformed signature fields", seq)

    try:
        pub_bytes = decode_b64url_strict(pub_str, 32)
    except ValueError as exc:
        raise VerifyError(ERR_SIGNATURE_INVALID, f"invalid public_key: {exc}", seq) from exc
    try:
        sig_bytes = decode_b64url_strict(sig_str, 64)
    except ValueError as exc:
        raise VerifyError(ERR_SIGNATURE_INVALID, f"invalid sig: {exc}", seq) from exc

    if is_small_order_or_non_canonical_point(pub_bytes):
        raise VerifyError(ERR_SIGNATURE_INVALID, "small-order or non-canonical Ed25519 public key rejected", seq)
    if is_small_order_or_non_canonical_point(sig_bytes[:32]):
        raise VerifyError(ERR_SIGNATURE_INVALID, "small-order or non-canonical Ed25519 R point rejected", seq)

    expected_kid = key_id(pub_bytes)
    if kid != expected_kid:
        raise VerifyError(
            ERR_KEY_ID_MISMATCH,
            f"key_id {kid!r} does not match derived {expected_kid!r}",
            seq,
        )
    if trusted is not None and pub_str not in trusted:
        raise VerifyError(
            ERR_UNTRUSTED_KEY,
            f"public_key {kid} is not in trusted key set",
            seq,
        )
    if not backend.verify(pub_bytes, domain + core_bytes, sig_bytes):
        raise VerifyError(ERR_SIGNATURE_INVALID, "Ed25519 signature verification failed", seq)
    return kid


def validate_profile_body(profile: str, body: Mapping[str, Any], ts: str, seq: int = -1) -> None:
    """Validate normative profile invariants against an RFC 3339 UTC timestamp string."""
    receipt_time = _parse_rfc3339_utc(ts)
    if receipt_time is None:
        raise VerifyError(ERR_SCHEMA_INVALID, "invalid RFC 3339 UTC timestamp", seq)
    _validate_profile(profile, body, receipt_time, seq)


def _validate_profile(profile: str, body: Mapping[str, Any], receipt_time: Tuple[datetime, int], seq: int) -> None:
    if profile == "mcp.tool_call.v1":
        for field in ("mcp_protocol_version", "server_name", "tool_name", "call_id", "policy_id"):
            val = body.get(field)
            if not isinstance(val, str) or not val:
                raise VerifyError(ERR_PROFILE_INVALID, f"mcp.tool_call.v1 missing or empty string {field!r}", seq)
        args_hash = body.get("arguments_sha256")
        res_hash = body.get("result_sha256")
        if not _is_hex64(args_hash) or not _is_hex64(res_hash):
            raise VerifyError(
                ERR_PROFILE_INVALID, "mcp.tool_call.v1 requires 64-hex arguments_sha256 and result_sha256", seq
            )
        decision = body.get("decision")
        if decision not in ("allow", "deny", "require_approval"):
            raise VerifyError(ERR_PROFILE_INVALID, f"mcp.tool_call.v1 invalid decision {decision!r}", seq)
        if "is_error" in body and not isinstance(body["is_error"], bool):
            raise VerifyError(ERR_PROFILE_INVALID, "mcp.tool_call.v1 is_error must be boolean", seq)
        if "latency_ms" in body:
            lat = _parse_safe_int(body["latency_ms"])
            if lat is None or lat < 0:
                raise VerifyError(ERR_PROFILE_INVALID, "mcp.tool_call.v1 latency_ms must be non-negative integer", seq)
        if "arguments" in body:
            try:
                computed = canonical_sha256(body["arguments"])
            except JCSDecodeError as exc:
                raise VerifyError(ERR_PROFILE_INVALID, exc.message, seq) from exc
            if computed != args_hash:
                raise VerifyError(
                    ERR_ARGS_DIGEST_MISMATCH,
                    f"arguments digest {computed} does not match arguments_sha256 {args_hash}",
                    seq,
                )
    elif profile == "payment.mandate.v1":
        for field in ("mandate_id", "rail", "payee_id", "human_approval_ref"):
            val = body.get(field)
            if not isinstance(val, str) or not val:
                raise VerifyError(ERR_PROFILE_INVALID, f"payment.mandate.v1 missing or empty string {field!r}", seq)
        if not _is_hex64(body.get("payer_id_hash")) or not _is_hex64(body.get("intent_sha256")):
            raise VerifyError(
                ERR_PROFILE_INVALID, "payment.mandate.v1 requires 64-hex payer_id_hash and intent_sha256", seq
            )
        currency = body.get("currency")
        if not isinstance(currency, str) or not _ISO4217_RE.match(currency):
            raise VerifyError(ERR_PROFILE_INVALID, f"payment.mandate.v1 invalid currency {currency!r}", seq)
        amount = _parse_safe_int(body.get("amount_minor"))
        max_amount = _parse_safe_int(body.get("max_amount_minor"))
        if amount is None or max_amount is None or max_amount < 0:
            raise VerifyError(ERR_PROFILE_INVALID, "payment.mandate.v1 invalid amount_minor or max_amount_minor", seq)
        exp_time = _parse_rfc3339_utc(body.get("expires_at"))
        if exp_time is None:
            raise VerifyError(ERR_PROFILE_INVALID, "payment.mandate.v1 invalid expires_at timestamp", seq)
        if amount <= 0 or amount > max_amount:
            raise VerifyError(
                ERR_MANDATE_LIMIT_EXCEEDED,
                f"amount_minor {amount} violates mandate ceiling [1, {max_amount}]",
                seq,
            )
        if receipt_time > exp_time:
            raise VerifyError(
                ERR_MANDATE_EXPIRED,
                f"receipt ts is after mandate expires_at {body.get('expires_at')}",
                seq,
            )


def _verify_receipt_object(
    obj: Mapping[str, Any],
    *,
    expected_seq: int,
    expected_session: str,
    expected_prev_hash: str,
    trusted: Optional[set[str]],
    check_chain: bool,
    backend: Ed25519Backend,
) -> ReceiptSummary:
    err_seq = expected_seq
    spec = obj.get("spec")
    seq = _parse_safe_int(obj.get("seq"))
    if seq is not None and err_seq < 0:
        err_seq = seq
    ts_str = obj.get("ts")
    session_id = obj.get("session_id")
    profile = obj.get("profile")
    prev_hash = obj.get("prev_receipt_sha256")
    body = obj.get("body")
    receipt_hash = obj.get("receipt_sha256")
    sig_obj = obj.get("signature")

    if (
        spec != SPEC_VERSION
        or seq is None
        or seq < 0
        or not isinstance(ts_str, str)
        or not isinstance(session_id, str)
        or not session_id
        or not isinstance(profile, str)
        or not profile
        or not _is_hex64(prev_hash)
        or not isinstance(body, dict)
        or not _is_hex64(receipt_hash)
        or not isinstance(sig_obj, dict)
    ):
        raise VerifyError(ERR_SCHEMA_INVALID, "missing or invalid required receipt envelope field", err_seq)

    receipt_time = _parse_rfc3339_utc(ts_str)
    if receipt_time is None:
        raise VerifyError(ERR_SCHEMA_INVALID, "invalid RFC 3339 UTC timestamp", seq)

    for sfield in ("alg", "key_id", "public_key", "sig"):
        if not isinstance(sig_obj.get(sfield), str):
            raise VerifyError(ERR_SCHEMA_INVALID, f"signature.{sfield} missing", seq)

    if check_chain:
        if expected_session and session_id != expected_session:
            raise VerifyError(
                ERR_SESSION_MISMATCH,
                f"expected session_id {expected_session!r}, got {session_id!r}",
                seq,
            )
        if seq != expected_seq:
            raise VerifyError(ERR_SEQ_MISMATCH, f"expected seq {expected_seq}, got {seq}", seq)
        if prev_hash != expected_prev_hash:
            raise VerifyError(
                ERR_PREV_HASH_MISMATCH,
                f"expected prev_receipt_sha256 {expected_prev_hash}, got {prev_hash}",
                seq,
            )

    core = {k: v for k, v in obj.items() if k not in ("receipt_sha256", "signature")}
    try:
        core_bytes = canonicalize(core)
    except JCSDecodeError as exc:
        raise VerifyError(exc.code, exc.message, seq) from exc

    computed_hash = sha256_hex(core_bytes)
    if computed_hash != receipt_hash:
        raise VerifyError(
            ERR_RECEIPT_HASH_MISMATCH,
            f"computed receipt_sha256 {computed_hash} does not match {receipt_hash}",
            seq,
        )

    kid = _verify_signature_obj(sig_obj, RECEIPT_DOMAIN, core_bytes, trusted, seq, backend)
    _validate_profile(profile, body, receipt_time, seq)

    return ReceiptSummary(
        seq=seq,
        session_id=session_id,
        profile=profile,
        ts=ts_str,
        receipt_sha256=receipt_hash,
        key_id=kid,
        unpinned_signer=trusted is None,
    )


def verify_checkpoint_json(
    checkpoint_json: Union[str, bytes],
    *,
    trusted_public_keys: Optional[Iterable[str]] = None,
    backend: Optional[Ed25519Backend] = None,
) -> CheckpointInfo:
    be = backend or get_default_backend()
    trusted = _to_key_set(trusted_public_keys)
    try:
        obj = decode_strict_json(checkpoint_json)
    except JCSDecodeError as exc:
        raise VerifyError(ERR_CHECKPOINT_INVALID, exc.message, -1) from exc
    if not isinstance(obj, dict):
        raise VerifyError(ERR_CHECKPOINT_INVALID, "checkpoint must be a JSON object", -1)

    spec = obj.get("spec")
    cp_type = obj.get("type")
    session_id = obj.get("session_id")
    count = _parse_safe_int(obj.get("count"))
    head_seq = _parse_safe_int(obj.get("head_seq"))
    head_hash = obj.get("head_receipt_sha256")
    sealed_at = obj.get("sealed_at")
    sig_obj = obj.get("signature")

    if (
        spec != SPEC_VERSION
        or cp_type != "checkpoint"
        or not isinstance(session_id, str)
        or not session_id
        or count is None
        or head_seq is None
        or head_seq < 0
        or count != head_seq + 1
        or not _is_hex64(head_hash)
        or _parse_rfc3339_utc(sealed_at) is None
        or not isinstance(sig_obj, dict)
    ):
        raise VerifyError(ERR_CHECKPOINT_INVALID, "checkpoint schema invariant failed", -1)

    core = {k: v for k, v in obj.items() if k != "signature"}
    try:
        core_bytes = canonicalize(core)
        kid = _verify_signature_obj(sig_obj, CHECKPOINT_DOMAIN, core_bytes, trusted, -1, be)
    except (JCSDecodeError, VerifyError) as exc:
        raise VerifyError(ERR_CHECKPOINT_INVALID, str(exc), -1) from exc

    return CheckpointInfo(
        session_id=session_id,
        count=count,
        head_seq=head_seq,
        head_receipt_sha256=head_hash,
        sealed_at=sealed_at,
        key_id=kid,
    )


def verify_detached(
    receipt_json: Union[str, bytes],
    sig_json: Union[str, bytes],
    *,
    trusted_public_keys: Optional[Iterable[str]] = None,
    backend: Optional[Ed25519Backend] = None,
) -> ReceiptSummary:
    be = backend or get_default_backend()
    trusted = _to_key_set(trusted_public_keys)
    try:
        obj = decode_strict_json(receipt_json)
        sig_obj = decode_strict_json(sig_json)
    except JCSDecodeError as exc:
        raise VerifyError(exc.code, exc.message, -1) from exc

    if not isinstance(obj, dict):
        raise VerifyError(ERR_INVALID_JSON, "receipt must be a JSON object", -1)
    if not isinstance(sig_obj, dict):
        raise VerifyError(ERR_INVALID_JSON, "detached signature must be a JSON object", -1)

    merged = dict(obj)
    merged["signature"] = sig_obj
    if "receipt_sha256" not in merged:
        core = {k: v for k, v in obj.items() if k not in ("receipt_sha256", "signature")}
        try:
            merged["receipt_sha256"] = canonical_sha256(core)
        except JCSDecodeError as exc:
            raise VerifyError(exc.code, exc.message, -1) from exc

    return _verify_receipt_object(
        merged,
        expected_seq=-1,
        expected_session="",
        expected_prev_hash="",
        trusted=trusted,
        check_chain=False,
        backend=be,
    )


def verify_chain_raw(
    raw_receipts: Sequence[Union[str, bytes]],
    *,
    trusted_public_keys: Optional[Iterable[str]] = None,
    checkpoint_json: Optional[Union[str, bytes]] = None,
    backend: Optional[Ed25519Backend] = None,
) -> ChainResult:
    be = backend or get_default_backend()
    trusted = _to_key_set(trusted_public_keys)

    if not raw_receipts:
        if checkpoint_json is not None:
            cp = verify_checkpoint_json(checkpoint_json, trusted_public_keys=trusted, backend=be)
            raise VerifyError(ERR_TRUNCATION_DETECTED, f"empty log, checkpoint expects {cp.count} receipts", -1)
        raise VerifyError(ERR_SCHEMA_INVALID, "receipt log contains no entries", -1)

    summaries: List[ReceiptSummary] = []
    expected_session = ""
    expected_prev_hash = GENESIS_PREV_HASH

    for idx, raw in enumerate(raw_receipts):
        try:
            obj = decode_strict_json(raw)
        except JCSDecodeError as exc:
            raise VerifyError(exc.code, exc.message, idx) from exc
        if not isinstance(obj, dict):
            raise VerifyError(ERR_INVALID_JSON, "receipt must be a JSON object", idx)

        summary = _verify_receipt_object(
            obj,
            expected_seq=idx,
            expected_session=expected_session,
            expected_prev_hash=expected_prev_hash,
            trusted=trusted,
            check_chain=True,
            backend=be,
        )
        if idx == 0:
            expected_session = summary.session_id
        expected_prev_hash = summary.receipt_sha256
        summaries.append(summary)

    last = summaries[-1]
    cp_verified = False

    if checkpoint_json is not None:
        cp = verify_checkpoint_json(checkpoint_json, trusted_public_keys=trusted, backend=be)
        if cp.session_id != expected_session:
            raise VerifyError(
                ERR_CHECKPOINT_INVALID,
                f"checkpoint session_id {cp.session_id!r} does not match chain session_id {expected_session!r}",
                -1,
            )
        if len(summaries) < cp.count:
            raise VerifyError(
                ERR_TRUNCATION_DETECTED,
                (
                    f"log has {len(summaries)} receipts (head_seq={last.seq}), "
                    f"checkpoint requires at least {cp.count} (head_seq={cp.head_seq})"
                ),
                last.seq,
            )
        anchor = summaries[cp.head_seq]
        if anchor.receipt_sha256 != cp.head_receipt_sha256:
            raise VerifyError(
                ERR_ROLLBACK_FORK_DETECTED,
                (
                    f"receipt at seq={cp.head_seq} has hash {anchor.receipt_sha256}, "
                    f"checkpoint requires {cp.head_receipt_sha256}"
                ),
                cp.head_seq,
            )
        cp_verified = True

    return ChainResult(
        ok=True,
        session_id=expected_session,
        count=len(summaries),
        head_seq=last.seq,
        head_receipt_sha256=last.receipt_sha256,
        checkpoint_verified=cp_verified,
        unpinned_signer=trusted is None,
        receipts=summaries,
    )


def verify_chain_jsonl(
    jsonl_data: Union[str, bytes],
    *,
    trusted_public_keys: Optional[Iterable[str]] = None,
    checkpoint_json: Optional[Union[str, bytes]] = None,
    backend: Optional[Ed25519Backend] = None,
) -> ChainResult:
    lines: List[Union[str, bytes]]
    if isinstance(jsonl_data, bytes):
        lines = [trimmed for ln in jsonl_data.split(b"\n") if (trimmed := ln.strip(b" \t\r\v\f"))]
    else:
        lines = [trimmed for ln in jsonl_data.split("\n") if (trimmed := ln.strip(" \t\r\v\f"))]
    return verify_chain_raw(
        lines,
        trusted_public_keys=trusted_public_keys,
        checkpoint_json=checkpoint_json,
        backend=backend,
    )


class Recorder:
    """In-process hash-chain recorder for tests, offline demos, and local tooling."""

    def __init__(
        self,
        session_id: str,
        private_seed: Union[bytes, str],
        *,
        backend: Optional[Ed25519Backend] = None,
    ) -> None:
        self.session_id = session_id
        self._seed = _resolve_seed(private_seed)
        self._backend = backend or get_default_backend()
        self._prev_hash = GENESIS_PREV_HASH
        self._seq = 0
        self.receipts: List[dict[str, Any]] = []

    def append(self, profile: str, body: Mapping[str, Any], *, ts: Optional[str] = None) -> dict[str, Any]:
        stamp = ts or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        core = {
            "spec": SPEC_VERSION,
            "seq": self._seq,
            "ts": stamp,
            "session_id": self.session_id,
            "profile": profile,
            "prev_receipt_sha256": self._prev_hash,
            "body": dict(body),
        }
        sealed = seal_receipt(self._seed, core, backend=self._backend)
        self._prev_hash = sealed["receipt_sha256"]
        self._seq += 1
        self.receipts.append(sealed)
        return sealed

    def record_mcp_tool_call(
        self,
        *,
        server_name: str,
        tool_name: str,
        call_id: str,
        arguments: Any,
        result: Any,
        decision: str = "allow",
        policy_id: str = "default",
        mcp_protocol_version: str = "2026-07-28",
        include_arguments: bool = False,
        ts: Optional[str] = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "mcp_protocol_version": mcp_protocol_version,
            "server_name": server_name,
            "tool_name": tool_name,
            "call_id": call_id,
            "arguments_sha256": canonical_sha256(arguments),
            "result_sha256": canonical_sha256(result),
            "decision": decision,
            "policy_id": policy_id,
        }
        if include_arguments:
            body["arguments"] = arguments
        return self.append("mcp.tool_call.v1", body, ts=ts)

    def checkpoint(self, *, sealed_at: Optional[str] = None) -> dict[str, Any]:
        if not self.receipts:
            raise ValueError("cannot create checkpoint for empty session")
        last = self.receipts[-1]
        stamp = sealed_at or last["ts"]
        return seal_checkpoint(
            self._seed,
            session_id=self.session_id,
            count=len(self.receipts),
            head_seq=last["seq"],
            head_receipt_sha256=last["receipt_sha256"],
            sealed_at=stamp,
            backend=self._backend,
        )

    def to_jsonl(self) -> str:
        return "\n".join(canonicalize(r).decode("utf-8") for r in self.receipts) + ("\n" if self.receipts else "")


class SinkClient:
    """Write-only AF_UNIX client for submitting unsigned records to a cross-privilege veribox sink."""

    def __init__(self, socket_path: str, timeout: float = 10.0) -> None:
        self.socket_path = socket_path
        self.timeout = timeout

    def submit(self, session_id: str, profile: str, body: Mapping[str, Any]) -> dict[str, Any]:
        payload = canonicalize({"session_id": session_id, "profile": profile, "body": dict(body)}) + b"\n"
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(self.timeout)
            sock.connect(self.socket_path)
            sock.sendall(payload)
            chunks: List[bytes] = []
            while True:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                chunks.append(chunk)
                if b"\n" in chunk:
                    break
        line = b"".join(chunks).split(b"\n", 1)[0].strip()
        if not line:
            raise RuntimeError("sink closed connection without response")
        resp = decode_strict_json(line)
        if isinstance(resp, dict) and "error" in resp:
            raise RuntimeError(str(resp["error"]))
        if not isinstance(resp, dict):
            raise RuntimeError("unexpected non-object response from sink")
        return resp


def _to_key_set(keys: Optional[Iterable[str]]) -> Optional[set[str]]:
    if not keys:
        return None
    cleaned = {k for k in keys if k}
    return cleaned or None
