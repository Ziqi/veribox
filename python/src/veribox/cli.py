# SPDX-License-Identifier: Apache-2.0
"""Command-line interface for veribox."""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional

from .core import (
    GENESIS_PREV_HASH,
    SPEC_VERSION,
    VerifyError,
    generate_keypair,
    seal_checkpoint,
    seal_receipt,
    validate_profile_body,
    verify_chain_jsonl,
    verify_detached,
)
from .integrations.langextract import verify_annotated_document
from .jcs import canonicalize, decode_strict_json
from .mcp_server import serve_stdio

CLI_VERSION = "0.1.1"


def _write_atomic(target: Path, data: bytes, mode: int = 0o600) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".veribox-tmp-", suffix=".tmp", dir=str(target.parent))
    try:
        try:
            os.fchmod(fd, mode)
        except OSError:
            pass
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, target)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _cmd_keygen(args: argparse.Namespace) -> int:
    kp = generate_keypair()
    payload = json.dumps(kp.to_dict(), indent=2) + "\n"
    if args.out:
        out_path = Path(args.out)
        _write_atomic(out_path, payload.encode("utf-8"), mode=0o600)
        print(f"key_id={kp.key_id} public_key={kp.public_key} wrote={args.out}")
        return 0
    sys.stdout.write(payload)
    return 0


def _cmd_seal(args: argparse.Namespace) -> int:
    kp = decode_strict_json(Path(args.key).read_bytes())
    seed_b64 = kp["private_key"]
    body_raw = Path(args.body[1:]).read_bytes() if args.body.startswith("@") else args.body.encode("utf-8")
    body = decode_strict_json(body_raw)
    if not isinstance(body, dict):
        print("error: --body must be a JSON object", file=sys.stderr)
        return 1

    log_path = Path(args.log)
    cp_path = Path(args.checkpoint) if args.checkpoint else None
    cp_bytes = cp_path.read_bytes() if (cp_path and cp_path.exists()) else None
    existing = log_path.read_bytes() if log_path.exists() else b""
    seq = 0
    prev_hash = GENESIS_PREV_HASH
    if existing.strip() or cp_bytes is not None:
        try:
            res = verify_chain_jsonl(
                existing,
                trusted_public_keys=[kp["public_key"]],
                checkpoint_json=cp_bytes,
            )
        except VerifyError as err:
            print(f"error: existing log failed fail-closed verification: {err}", file=sys.stderr)
            return 1
        if res.session_id != args.session:
            print(f"error: existing log session {res.session_id!r} != {args.session!r}", file=sys.stderr)
            return 1
        seq = res.head_seq + 1
        prev_hash = res.head_receipt_sha256

    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    try:
        validate_profile_body(args.profile, body, ts, seq)
    except VerifyError as err:
        print(f"error: {err}", file=sys.stderr)
        return 1

    sealed = seal_receipt(
        seed_b64,
        {
            "spec": SPEC_VERSION,
            "seq": seq,
            "ts": ts,
            "session_id": args.session,
            "profile": args.profile,
            "prev_receipt_sha256": prev_hash,
            "body": body,
        },
    )
    line = canonicalize(sealed) + b"\n"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with log_path.open("ab") as fh:
        fh.write(line)
        fh.flush()
        os.fsync(fh.fileno())

    if cp_path is not None:
        cp = seal_checkpoint(
            seed_b64,
            session_id=args.session,
            count=seq + 1,
            head_seq=seq,
            head_receipt_sha256=sealed["receipt_sha256"],
            sealed_at=ts,
        )
        _write_atomic(cp_path, canonicalize(cp) + b"\n", mode=0o600)

    sys.stdout.buffer.write(line)
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    log_bytes = Path(args.log).read_bytes()
    cp_bytes = Path(args.checkpoint).read_bytes() if args.checkpoint else None
    trusted = [k for k in args.trusted_key.split(",") if k] if args.trusted_key else None
    try:
        res = verify_chain_jsonl(log_bytes, trusted_public_keys=trusted, checkpoint_json=cp_bytes)
    except VerifyError as err:
        if args.json:
            print(json.dumps({"ok": False, "error": err.to_dict()}))
        else:
            print(f"FAIL {err}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(res.to_dict(), indent=2))
    else:
        print(
            f"OK session={res.session_id} receipts={res.count} head_seq={res.head_seq} "
            f"head_sha256={res.head_receipt_sha256} checkpoint={str(res.checkpoint_verified).lower()} "
            f"unpinned_signer={str(res.unpinned_signer).lower()}"
        )
    return 0


def _cmd_verify_detached(args: argparse.Namespace) -> int:
    r_bytes = Path(args.receipt).read_bytes()
    s_bytes = Path(args.sig).read_bytes()
    trusted = [k for k in args.trusted_key.split(",") if k] if args.trusted_key else None
    try:
        summary = verify_detached(r_bytes, s_bytes, trusted_public_keys=trusted)
    except VerifyError as err:
        if args.json:
            print(json.dumps({"ok": False, "error": err.to_dict()}))
        else:
            print(f"FAIL {err}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps({"ok": True, "receipt": summary.to_dict()}, indent=2))
    else:
        print(
            f"OK session={summary.session_id} seq={summary.seq} "
            f"receipt_sha256={summary.receipt_sha256} key_id={summary.key_id} "
            f"unpinned_signer={str(summary.unpinned_signer).lower()}"
        )
    return 0


def _cmd_verify_grounding(args: argparse.Namespace) -> int:
    try:
        doc = json.loads(Path(args.input).read_text(encoding="utf-8"))
        report = verify_annotated_document(
            doc,
            parser_ref=args.parser_ref,
            strict_verbatim=args.strict_verbatim,
        )
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    envelope = report.to_receipt_envelope(session_id=args.session_id or None)
    sys.stdout.write(json.dumps(envelope, sort_keys=True, ensure_ascii=False) + "\n")
    if report.verdict == "valid":
        return 0
    if report.verdict == "warning":
        return 2
    return 1


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="veribox",
        description=f"Append-only receipt recorder and offline verifier ({SPEC_VERSION})",
    )
    parser.add_argument(
        "-V",
        "--version",
        action="version",
        version=f"veribox {CLI_VERSION} (spec {SPEC_VERSION})",
    )
    sub = parser.add_subparsers(dest="command")

    p_kg = sub.add_parser("keygen", help="Generate an Ed25519 keypair JSON")
    p_kg.add_argument("--out", default="", help="Optional output file path (0600)")
    p_kg.set_defaults(func=_cmd_keygen)

    p_seal = sub.add_parser("seal", help="Seal and append a receipt to a .vbox.jsonl log")
    p_seal.add_argument("--key", required=True, help="Path to Ed25519 keypair JSON")
    p_seal.add_argument("--log", required=True, help="Path to .vbox.jsonl log")
    p_seal.add_argument("--checkpoint", default="", help="Optional path to signed checkpoint JSON")
    p_seal.add_argument("--session", required=True, help="Session identifier")
    p_seal.add_argument("--profile", default="mcp.tool_call.v1", help="Payload profile")
    p_seal.add_argument("--body", required=True, help="JSON body object or @path/to/body.json")
    p_seal.set_defaults(func=_cmd_seal)

    p_ver = sub.add_parser("verify", help="Verify a .vbox.jsonl receipt log chain")
    p_ver.add_argument("--log", required=True, help="Path to .vbox.jsonl log")
    p_ver.add_argument("--checkpoint", default="", help="Optional path to signed checkpoint JSON")
    p_ver.add_argument("--trusted-key", default="", help="Optional comma-separated base64url Ed25519 public keys")
    p_ver.add_argument("--json", action="store_true", help="Output structured JSON")
    p_ver.set_defaults(func=_cmd_verify)

    p_det = sub.add_parser("verify-detached", help="Verify a receipt against a detached signature file")
    p_det.add_argument("--receipt", required=True, help="Path to receipt JSON")
    p_det.add_argument("--sig", required=True, help="Path to detached signature JSON")
    p_det.add_argument("--trusted-key", default="", help="Optional comma-separated base64url Ed25519 public keys")
    p_det.add_argument("--json", action="store_true", help="Output structured JSON")
    p_det.set_defaults(func=_cmd_verify_detached)

    p_grd = sub.add_parser(
        "verify-grounding",
        help="Verify langextract character-offset groundings into a zero-PII wire.evidence.v1 payload",
    )
    p_grd.add_argument("input", type=Path, help="Path to annotated document JSON file")
    p_grd.add_argument("--session-id", default="", help="Optional veribox session_id")
    p_grd.add_argument("--parser-ref", default="google/langextract@1.7.3", help="Extraction parser reference")
    p_grd.add_argument("--strict-verbatim", action="store_true", help="Fail non-verbatim spans as invalid")
    p_grd.set_defaults(func=_cmd_verify_grounding)

    p_mcp = sub.add_parser("mcp", help="Run strictly read-only offline stdio MCP verifier server")
    p_mcp.set_defaults(func=lambda _: serve_stdio())

    p_ver_cmd = sub.add_parser("version", help="Print veribox CLI and spec version")
    p_ver_cmd.set_defaults(func=lambda _: (print(f"veribox {CLI_VERSION} (spec {SPEC_VERSION})"), 0)[1])

    ns = parser.parse_args(argv)
    if not hasattr(ns, "func"):
        parser.print_help(sys.stderr)
        return 2
    return int(ns.func(ns))


if __name__ == "__main__":
    raise SystemExit(main())
