# SPDX-License-Identifier: Apache-2.0
"""Read-only stdio MCP server for offline veribox verification."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, BinaryIO, Optional

from .core import (
    SPEC_VERSION,
    VerifyError,
    verify_chain_jsonl,
    verify_detached,
)
from .integrations.langextract import verify_annotated_document

MCP_PROTOCOL_VERSION = "2025-11-25"
SERVER_NAME = "veribox"
SERVER_VERSION = "0.1.1"
MAX_FRAME_BYTES = 4 * 1024 * 1024

_TOOLS = [
    {
        "name": "veribox_verify_chain",
        "description": (
            "Offline verify a veribox (.vbox.jsonl) hash-chained receipt log "
            "against RFC 8785 JCS, SHA-256 chain continuity, Ed25519 signatures, "
            "payload profiles (mcp.tool_call.v1 / payment.mandate.v1), and an optional signed checkpoint."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "log_jsonl": {
                    "type": "string",
                    "description": "Raw LF-delimited .vbox.jsonl content (mutually exclusive with log_path).",
                },
                "log_path": {
                    "type": "string",
                    "description": "Path to a local .vbox.jsonl file (mutually exclusive with log_jsonl).",
                },
                "checkpoint_json": {
                    "type": "string",
                    "description": "Optional raw signed checkpoint JSON for anti-truncation/rollback verification.",
                },
                "checkpoint_path": {
                    "type": "string",
                    "description": "Optional path to a local signed checkpoint JSON file.",
                },
                "trusted_public_keys": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional pinned base64url-encoded 32-byte Ed25519 public keys.",
                },
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "veribox_verify_detached",
        "description": (
            "Offline verify a standalone veribox receipt JSON against an external detached Ed25519 signature JSON."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "receipt_json": {"type": "string", "description": "Raw receipt JSON string."},
                "sig_json": {"type": "string", "description": "Raw detached signature JSON string."},
                "trusted_public_keys": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional pinned base64url-encoded 32-byte Ed25519 public keys.",
                },
            },
            "required": ["receipt_json", "sig_json"],
            "additionalProperties": False,
        },
    },
    {
        "name": "veribox_verify_grounding",
        "description": (
            "Deterministically verify character-offset groundings in a google/langextract "
            "annotated document JSON and emit a zero-PII wire.evidence.v1 envelope."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "document_json": {"type": "string", "description": "Annotated document JSON string."},
                "session_id": {"type": "string", "description": "Optional veribox session_id."},
                "parser_ref": {"type": "string", "description": "Optional extraction parser reference."},
                "strict_verbatim": {"type": "boolean", "description": "Mark non-verbatim spans invalid."},
            },
            "required": ["document_json"],
            "additionalProperties": False,
        },
    },
]


def _read_bounded_file(path_str: str, label: str) -> bytes:
    path = Path(path_str)
    if not path.is_file():
        raise ValueError(f"{label} not found or is not a regular file")
    size = path.stat().st_size
    if size > MAX_FRAME_BYTES:
        raise ValueError(f"{label} exceeds {MAX_FRAME_BYTES} byte safety limit")
    return path.read_bytes()


def _call_tool(name: str, arguments: Any) -> dict[str, Any]:
    if not isinstance(arguments, dict):
        return _tool_result(
            {"ok": False, "error": {"code": "ERR_INVALID_ARGS", "message": "arguments must be an object"}},
            is_error=True,
        )

    trusted = arguments.get("trusted_public_keys")
    if trusted is not None and (not isinstance(trusted, list) or not all(isinstance(k, str) for k in trusted)):
        return _tool_result(
            {
                "ok": False,
                "error": {"code": "ERR_INVALID_ARGS", "message": "trusted_public_keys must be a list of strings"},
            },
            is_error=True,
        )

    if name == "veribox_verify_chain":
        log_jsonl = arguments.get("log_jsonl")
        log_path = arguments.get("log_path")
        if bool(log_jsonl) == bool(log_path):
            return _tool_result(
                {
                    "ok": False,
                    "error": {"code": "ERR_INVALID_ARGS", "message": "provide exactly one of log_jsonl or log_path"},
                },
                is_error=True,
            )
        try:
            if isinstance(log_jsonl, str):
                log_bytes = log_jsonl.encode("utf-8")
                if len(log_bytes) > MAX_FRAME_BYTES:
                    raise ValueError(f"log_jsonl exceeds {MAX_FRAME_BYTES} byte safety limit")
            else:
                log_bytes = _read_bounded_file(str(log_path), "log_path")
            cp_bytes: Optional[bytes] = None
            if arguments.get("checkpoint_json") is not None:
                cp_bytes = str(arguments["checkpoint_json"]).encode("utf-8")
            elif arguments.get("checkpoint_path") is not None:
                cp_bytes = _read_bounded_file(str(arguments["checkpoint_path"]), "checkpoint_path")
        except (OSError, ValueError) as exc:
            return _tool_result({"ok": False, "error": {"code": "ERR_INPUT_IO", "message": str(exc)}}, is_error=True)

        try:
            res = verify_chain_jsonl(log_bytes, trusted_public_keys=trusted, checkpoint_json=cp_bytes)
            return _tool_result(res.to_dict(), is_error=False)
        except VerifyError as verr:
            return _tool_result({"ok": False, "error": verr.to_dict()}, is_error=True)
        except Exception:
            return _tool_result(
                {"ok": False, "error": {"code": "ERR_INTERNAL", "message": "internal verification error"}},
                is_error=True,
            )

    if name == "veribox_verify_detached":
        r_json = arguments.get("receipt_json")
        s_json = arguments.get("sig_json")
        if not isinstance(r_json, str) or not isinstance(s_json, str):
            return _tool_result(
                {
                    "ok": False,
                    "error": {"code": "ERR_INVALID_ARGS", "message": "receipt_json and sig_json must be strings"},
                },
                is_error=True,
            )
        try:
            summary = verify_detached(r_json, s_json, trusted_public_keys=trusted)
            return _tool_result({"ok": True, "receipt": summary.to_dict()}, is_error=False)
        except VerifyError as verr:
            return _tool_result({"ok": False, "error": verr.to_dict()}, is_error=True)
        except Exception:
            return _tool_result(
                {"ok": False, "error": {"code": "ERR_INTERNAL", "message": "internal verification error"}},
                is_error=True,
            )

    if name == "veribox_verify_grounding":
        doc_json = arguments.get("document_json")
        if not isinstance(doc_json, str):
            return _tool_result(
                {
                    "ok": False,
                    "error": {"code": "ERR_INVALID_ARGS", "message": "document_json must be a string"},
                },
                is_error=True,
            )
        if len(doc_json.encode("utf-8")) > MAX_FRAME_BYTES:
            return _tool_result(
                {
                    "ok": False,
                    "error": {"code": "ERR_INPUT_IO", "message": f"document_json exceeds {MAX_FRAME_BYTES} bytes"},
                },
                is_error=True,
            )
        session_id = arguments.get("session_id")
        if session_id is not None and not isinstance(session_id, str):
            return _tool_result(
                {"ok": False, "error": {"code": "ERR_INVALID_ARGS", "message": "session_id must be a string"}},
                is_error=True,
            )
        parser_ref = arguments.get("parser_ref", "google/langextract@1.7.3")
        if not isinstance(parser_ref, str) or not parser_ref:
            return _tool_result(
                {
                    "ok": False,
                    "error": {
                        "code": "ERR_INVALID_ARGS",
                        "message": "parser_ref must be a non-empty string",
                    },
                },
                is_error=True,
            )
        strict_verbatim = arguments.get("strict_verbatim", False)
        if not isinstance(strict_verbatim, bool):
            return _tool_result(
                {"ok": False, "error": {"code": "ERR_INVALID_ARGS", "message": "strict_verbatim must be boolean"}},
                is_error=True,
            )
        try:
            doc = json.loads(doc_json)
            report = verify_annotated_document(doc, parser_ref=parser_ref, strict_verbatim=strict_verbatim)
            envelope = report.to_receipt_envelope(session_id=session_id)
            return _tool_result(
                {"ok": report.verdict == "valid", "envelope": envelope},
                is_error=report.verdict == "invalid",
            )
        except ValueError:
            return _tool_result(
                {"ok": False, "error": {"code": "ERR_INVALID_ARGS", "message": "invalid annotated document JSON"}},
                is_error=True,
            )
        except Exception:
            return _tool_result(
                {"ok": False, "error": {"code": "ERR_INTERNAL", "message": "internal verification error"}},
                is_error=True,
            )

    return _tool_result(
        {"ok": False, "error": {"code": "ERR_UNKNOWN_TOOL", "message": f"unknown tool {name!r}"}}, is_error=True
    )


def _tool_result(payload: dict[str, Any], *, is_error: bool) -> dict[str, Any]:
    return {
        "content": [{"type": "text", "text": json.dumps(payload, separators=(",", ":"))}],
        "isError": is_error,
    }


def handle_jsonrpc_message(raw_line: bytes) -> Optional[dict[str, Any]]:
    if len(raw_line) > MAX_FRAME_BYTES:
        return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "frame exceeds 4 MiB limit"}}
    try:
        req = json.loads(raw_line.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}}

    if not isinstance(req, dict) or req.get("jsonrpc") != "2.0":
        return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "invalid JSON-RPC 2.0 request"}}

    method = req.get("method")
    req_id = req.get("id")
    is_notification = "id" not in req

    if method == "notifications/initialized":
        return None
    if not isinstance(method, str):
        return (
            None
            if is_notification
            else {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32600, "message": "missing method"}}
        )

    if method == "initialize":
        params = req.get("params") if isinstance(req.get("params"), dict) else {}
        client_ver = params.get("protocolVersion")
        proto = client_ver if isinstance(client_ver, str) and client_ver else MCP_PROTOCOL_VERSION
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": proto,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                "instructions": f"Read-only offline veribox verifier ({SPEC_VERSION}).",
            },
        }
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": _TOOLS}}
    if method == "tools/call":
        params = req.get("params") if isinstance(req.get("params"), dict) else {}
        tool_name = params.get("name", "")
        tool_args = params.get("arguments", {})
        return {"jsonrpc": "2.0", "id": req_id, "result": _call_tool(str(tool_name), tool_args)}

    if is_notification:
        return None
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"method not found: {method}"}}


def serve_stdio(stdin: Optional[BinaryIO] = None, stdout: Optional[BinaryIO] = None) -> int:
    """Serve newline-delimited JSON-RPC 2.0 requests on stdin/stdout."""
    in_stream = stdin or sys.stdin.buffer
    out_stream = stdout or sys.stdout.buffer
    while True:
        line = in_stream.readline(MAX_FRAME_BYTES + 1)
        if not line:
            break
        if len(line) > MAX_FRAME_BYTES and not line.endswith(b"\n"):
            while True:
                chunk = in_stream.readline(65536)
                if not chunk or chunk.endswith(b"\n"):
                    break
            resp: Optional[dict[str, Any]] = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32600, "message": "frame exceeds 4 MiB limit"},
            }
        else:
            stripped = line.strip()
            if not stripped:
                continue
            resp = handle_jsonrpc_message(stripped)
        if resp is not None:
            out_stream.write((json.dumps(resp, separators=(",", ":")) + "\n").encode("utf-8"))
            out_stream.flush()
    return 0
