# SPDX-License-Identifier: Apache-2.0
"""veribox Python test suite: RFC 8032 Ed25519, RFC 8785 JCS, CLI, MCP, ADK, and 24 golden vectors."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

import veribox
from veribox import (
    ERR_DUPLICATE_KEY,
    ERR_TRUNCATION_DETECTED,
    PurePythonEd25519,
    Recorder,
    VerifyError,
    canonicalize,
    canonicalize_json,
    generate_keypair,
    verify_chain_jsonl,
    verify_chain_raw,
    verify_detached,
)
from veribox.cli import main as cli_main
from veribox.jcs import JCSDecodeError, decode_strict_json

GOLDEN_PATH = Path(__file__).resolve().parents[2] / "vectors" / "golden_vectors.json"


def _load_golden_vectors() -> list[dict[str, Any]]:
    data = json.loads(GOLDEN_PATH.read_text(encoding="utf-8"))
    assert len(data["vectors"]) == 24
    return data["vectors"]


def test_rfc8032_ed25519_official_vectors() -> None:
    """Verify pure-Python Ed25519 against official RFC 8032 Section 7.1 test vectors 1-3."""
    be = PurePythonEd25519()

    sk1 = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    pk1 = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    sig1 = bytes.fromhex(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    )
    assert be.derive_public_key(sk1) == pk1
    assert be.sign(sk1, b"") == sig1
    assert be.verify(pk1, b"", sig1) is True
    assert be.verify(pk1, b"x", sig1) is False

    sk2 = bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
    pk2 = bytes.fromhex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
    sig2 = bytes.fromhex(
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
    )
    assert be.derive_public_key(sk2) == pk2
    assert be.sign(sk2, b"\x72") == sig2
    assert be.verify(pk2, b"\x72", sig2) is True

    sk3 = bytes.fromhex("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7")
    pk3 = bytes.fromhex("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025")
    sig3 = bytes.fromhex(
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
        "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"
    )
    assert be.derive_public_key(sk3) == pk3
    assert be.sign(sk3, b"\xaf\x82") == sig3
    assert be.verify(pk3, b"\xaf\x82", sig3) is True


def test_jcs_rfc8785_utf16_and_es6_numbers() -> None:
    raw = '{"\\ufb33":"hebrew","😀":"emoji","€":"euro","\\u00f6":"o-umlaut","\\u0080":"ctrl","1":"one","\\r":"cr"}'
    got = canonicalize_json(raw).decode("utf-8")
    want = '{"\\r":"cr","1":"one","\u0080":"ctrl","\u00f6":"o-umlaut","€":"euro","😀":"emoji","\ufb33":"hebrew"}'
    assert got == want

    num_in = (
        '{"negZero":-0.0,"e20":1e20,"e21":1e21,"eMinus6":0.000001,'
        '"eMinus7":0.0000001,"subnormal":5e-324,"roundtrip":333333333.33333329,'
        '"frac":4.50,"slashHtml":"a/b<c>&d"}'
    )
    got_num = canonicalize_json(num_in).decode("utf-8")
    want_num = (
        '{"e20":100000000000000000000,"e21":1e+21,"eMinus6":0.000001,'
        '"eMinus7":1e-7,"frac":4.5,"negZero":0,"roundtrip":333333333.3333333,'
        '"slashHtml":"a/b<c>&d","subnormal":5e-324}'
    )
    assert got_num == want_num

    with pytest.raises(veribox.JCSDecodeError) as exc_info:
        canonicalize_json('{"k":1,"k":2}')
    assert exc_info.value.code == ERR_DUPLICATE_KEY


def test_recorder_and_cli_roundtrip(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    kp = generate_keypair()
    rec = Recorder("sess-demo", kp.private_key)
    rec.record_mcp_tool_call(
        server_name="git-mcp",
        tool_name="read_diff",
        call_id="c1",
        arguments={"repo": "veribox", "ref": "HEAD"},
        result={"files": 2},
        decision="allow",
        policy_id="cedar:readonly",
        include_arguments=True,
    )
    rec.record_mcp_tool_call(
        server_name="git-mcp",
        tool_name="force_push",
        call_id="c2",
        arguments={"branch": "main"},
        result={"blocked": True},
        decision="deny",
        policy_id="cedar:readonly",
    )

    log_path = tmp_path / "session.vbox.jsonl"
    cp_path = tmp_path / "checkpoint.json"
    log_path.write_text(rec.to_jsonl(), encoding="utf-8")
    cp_path.write_bytes(canonicalize(rec.checkpoint()) + b"\n")

    rc = cli_main(["verify", "--log", str(log_path), "--checkpoint", str(cp_path), "--trusted-key", kp.public_key])
    assert rc == 0
    out = capsys.readouterr().out
    assert "OK session=sess-demo receipts=2 head_seq=1" in out
    assert "checkpoint=true" in out

    lines = log_path.read_text(encoding="utf-8").splitlines()
    log_path.write_text(lines[0] + "\n", encoding="utf-8")
    with pytest.raises(VerifyError) as verr:
        verify_chain_jsonl(
            log_path.read_bytes(), trusted_public_keys=[kp.public_key], checkpoint_json=cp_path.read_bytes()
        )
    assert verr.value.code == ERR_TRUNCATION_DETECTED


def test_mcp_stdio_server_readonly_and_guards(tmp_path: Path) -> None:
    import io

    from veribox.mcp_server import MAX_FRAME_BYTES, handle_jsonrpc_message, serve_stdio

    kp = generate_keypair()
    rec = Recorder("sess-mcp-srv", kp.private_key)
    rec.record_mcp_tool_call(
        server_name="vault-mcp",
        tool_name="read",
        call_id="c-1",
        arguments={"id": 7},
        result={"ok": True},
        decision="allow",
        policy_id="cedar:v1",
        include_arguments=True,
    )
    jsonl = rec.to_jsonl()
    cp_json = canonicalize(rec.checkpoint()).decode("utf-8")

    req_lines = [
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}}),
        json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "veribox_verify_chain",
                    "arguments": {
                        "log_jsonl": jsonl,
                        "checkpoint_json": cp_json,
                        "trusted_public_keys": [kp.public_key],
                    },
                },
            }
        ),
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "veribox_verify_chain",
                    "arguments": {
                        "log_jsonl": jsonl.replace('"decision":"allow"', '"decision":"deny"'),
                    },
                },
            }
        ),
        "{malformed-json",
    ]
    in_buf = io.BytesIO(("\n".join(req_lines) + "\n").encode("utf-8"))
    out_buf = io.BytesIO()
    assert serve_stdio(in_buf, out_buf) == 0

    responses = [json.loads(ln) for ln in out_buf.getvalue().decode("utf-8").splitlines() if ln.strip()]
    assert len(responses) == 5
    assert responses[0]["result"]["serverInfo"]["name"] == "veribox"
    tool_names = [t["name"] for t in responses[1]["result"]["tools"]]
    assert tool_names == ["veribox_verify_chain", "veribox_verify_detached", "veribox_verify_grounding"]
    assert responses[2]["result"]["isError"] is False
    ok_payload = json.loads(responses[2]["result"]["content"][0]["text"])
    assert ok_payload["ok"] is True and ok_payload["checkpoint_verified"] is True
    assert responses[3]["result"]["isError"] is True
    err_payload = json.loads(responses[3]["result"]["content"][0]["text"])
    assert err_payload["error"]["code"] == "ERR_RECEIPT_HASH_MISMATCH"
    assert responses[4]["error"]["code"] == -32700

    huge_resp = handle_jsonrpc_message(b" " * (MAX_FRAME_BYTES + 1))
    assert huge_resp is not None and huge_resp["error"]["code"] == -32600

    secret_file = tmp_path / "secret.txt"
    secret_file.write_text("TOP_SECRET_CANARY_TOKEN_9981", encoding="utf-8")
    resp_io = handle_jsonrpc_message(
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {"name": "veribox_verify_chain", "arguments": {"log_path": str(secret_file)}},
            }
        ).encode("utf-8")
    )
    assert resp_io is not None
    assert "TOP_SECRET_CANARY_TOKEN_9981" not in json.dumps(resp_io)

    huge_int_receipt = jsonl.replace('"id":7', '"id":' + ("9" * 400))
    resp_big = handle_jsonrpc_message(
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {"name": "veribox_verify_chain", "arguments": {"log_jsonl": huge_int_receipt}},
            }
        ).encode("utf-8")
    )
    assert resp_big is not None
    assert resp_big["result"]["isError"] is True
    err_big = json.loads(resp_big["result"]["content"][0]["text"])
    assert err_big["error"]["code"] == "ERR_SCHEMA_INVALID"

    resp_unpinned = handle_jsonrpc_message(
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {"name": "veribox_verify_chain", "arguments": {"log_jsonl": jsonl}},
            }
        ).encode("utf-8")
    )
    assert resp_unpinned is not None
    unpinned_payload = json.loads(resp_unpinned["result"]["content"][0]["text"])
    assert unpinned_payload["ok"] is True
    assert unpinned_payload["unpinned_signer"] is True


def test_small_order_ed25519_all_torsion_points_rejected() -> None:
    """All 8 canonical Edwards25519 torsion points and non-canonical twins must be rejected."""
    from veribox.ed25519 import _SMALL_ORDER_POINTS

    be = PurePythonEd25519()
    for pt in _SMALL_ORDER_POINTS:
        assert be.verify(pt, b"any message", pt + (b"\x00" * 32)) is False


def test_google_adk_zero_dependency_callbacks() -> None:
    """Verify veribox.integrations.google_adk seals tool calls and errors cleanly."""
    from types import SimpleNamespace

    from veribox.integrations.google_adk import VeriboxADKCallbacks

    kp = generate_keypair()
    rec = Recorder("sess-adk-demo", kp.private_key)
    hooks = VeriboxADKCallbacks(recorder=rec, policy_id="adk:prod-v1", include_arguments=True)

    tool = SimpleNamespace(name="search_orders")
    ctx1 = SimpleNamespace(function_call_id="fc-01")
    assert hooks.before_tool_callback(tool, {"customer_id": 42}, ctx1) is None
    assert hooks.after_tool_callback(tool, {"customer_id": 42}, ctx1, {"orders": 3}) is None

    ctx2 = SimpleNamespace(function_call_id="fc-02")
    assert hooks.before_tool_callback(tool, {"customer_id": -1}, ctx2) is None
    assert hooks.on_tool_error_callback(tool, {"customer_id": -1}, ctx2, ValueError("not found")) is None

    cp = canonicalize(rec.checkpoint())
    res = verify_chain_jsonl(rec.to_jsonl(), trusted_public_keys=[kp.public_key], checkpoint_json=cp)
    assert res.ok is True
    assert res.count == 2
    assert res.checkpoint_verified is True
    assert res.unpinned_signer is False


@pytest.mark.parametrize("vec", _load_golden_vectors(), ids=lambda v: v["id"])
def test_golden_24_vectors(vec: dict[str, Any]) -> None:
    trusted = vec.get("trusted_keys") or None
    cp_raw = vec.get("checkpoint_raw") or None
    be = PurePythonEd25519()

    if vec["mode"] == "detached":
        if vec["expect_ok"]:
            summary = verify_detached(
                vec["detached_receipt_raw"],
                vec["detached_sig_raw"],
                trusted_public_keys=trusted,
                backend=be,
            )
            if vec.get("expect_head_sha256"):
                assert summary.receipt_sha256 == vec["expect_head_sha256"]
        else:
            with pytest.raises(VerifyError) as exc_info:
                verify_detached(
                    vec["detached_receipt_raw"],
                    vec["detached_sig_raw"],
                    trusted_public_keys=trusted,
                    backend=be,
                )
            assert exc_info.value.code == vec["expect_error_code"]
    else:
        if vec["expect_ok"]:
            res = verify_chain_raw(
                vec["receipts_raw"],
                trusted_public_keys=trusted,
                checkpoint_json=cp_raw,
                backend=be,
            )
            assert res.ok is True
            if vec.get("expect_head_sha256"):
                assert res.head_receipt_sha256 == vec["expect_head_sha256"]
        else:
            with pytest.raises(VerifyError) as exc_info:
                verify_chain_raw(
                    vec["receipts_raw"],
                    trusted_public_keys=trusted,
                    checkpoint_json=cp_raw,
                    backend=be,
                )
            assert exc_info.value.code == vec["expect_error_code"]


def test_google_adk_multiverse_demo_benchmark() -> None:
    import importlib.util
    import sys

    demo_path = Path(__file__).resolve().parents[2] / "examples" / "google_adk_multiverse_demo.py"
    spec = importlib.util.spec_from_file_location("google_adk_multiverse_demo", demo_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)

    report = mod.run_demo(use_go_sink=False)
    assert report["ok"] is True
    assert report["receipt_count"] == 5
    assert report["checkpoint_verified"] is True
    assert report["unpinned_signer"] is False
    assert report["attacks_blocked"] == "5/5"


def test_decode_strict_json_and_signature_extra_reject_lone_surrogate() -> None:
    with pytest.raises(JCSDecodeError) as exc_info:
        decode_strict_json('{"a":"\\ud800"}')
    assert exc_info.value.code == "ERR_INVALID_JSON"

    kp = generate_keypair()
    rec = Recorder("sess-surr", kp.private_key)
    receipt = rec.append("custom.audit.v1", {"ok": True}, ts="2026-12-27T00:00:00Z")
    raw = canonicalize(receipt).decode("utf-8")
    # Inject a lone surrogate inside the stripped "signature" object.
    injected = raw.replace('"alg":"Ed25519"', '"alg":"Ed25519","extra":"\\ud800"', 1)
    with pytest.raises(VerifyError) as verr:
        verify_chain_jsonl(injected, trusted_public_keys=[kp.public_key])
    assert verr.value.code == "ERR_INVALID_JSON"


def test_verify_chain_jsonl_rejects_non_lf_framing() -> None:
    kp = generate_keypair()
    rec = Recorder("sess-lf", kp.private_key)
    rec.append("custom.audit.v1", {"step": 1}, ts="2026-12-27T00:00:00Z")
    rec.append("custom.audit.v1", {"step": 2}, ts="2026-12-27T00:00:01Z")
    lines = [canonicalize(r).decode("utf-8") for r in rec.receipts]

    # Valid LF and CRLF framing pass.
    assert verify_chain_jsonl("\n".join(lines) + "\n", trusted_public_keys=[kp.public_key]).count == 2
    assert verify_chain_jsonl("\r\n".join(lines) + "\r\n", trusted_public_keys=[kp.public_key]).count == 2

    # Non-LF separators must fail identically to Go VerifyChainJSONL.
    for sep in ("\r", "\u2028", "\u2029"):
        with pytest.raises(VerifyError) as verr:
            verify_chain_jsonl(sep.join(lines), trusted_public_keys=[kp.public_key])
        assert verr.value.code == "ERR_INVALID_JSON"
        with pytest.raises(VerifyError) as verr_b:
            verify_chain_jsonl(sep.join(lines).encode("utf-8"), trusted_public_keys=[kp.public_key])
        assert verr_b.value.code == "ERR_INVALID_JSON"


def test_mandate_nanosecond_expiration_precision() -> None:
    kp = generate_keypair()
    base_body = {
        "mandate_id": "mnd-ns-01",
        "rail": "apop",
        "payer_id_hash": "a" * 64,
        "payee_id": "merchant:ns",
        "currency": "USD",
        "amount_minor": 100,
        "max_amount_minor": 1000,
        "expires_at": "2026-01-01T00:00:00.00000009Z",
        "intent_sha256": "b" * 64,
        "human_approval_ref": "passkey:ns-01",
    }

    # Exact boundary (ts == expires_at at 90 ns) passes.
    rec_ok = Recorder("sess-ns-ok", kp.private_key)
    rec_ok.append("payment.mandate.v1", base_body, ts="2026-01-01T00:00:00.00000009Z")
    assert verify_chain_jsonl(rec_ok.to_jsonl(), trusted_public_keys=[kp.public_key]).ok is True

    # 10 ns past expiration (100 ns > 90 ns) must fail ERR_MANDATE_EXPIRED.
    rec_exp = Recorder("sess-ns-exp", kp.private_key)
    rec_exp.append("payment.mandate.v1", base_body, ts="2026-01-01T00:00:00.00000010Z")
    with pytest.raises(VerifyError) as verr:
        verify_chain_jsonl(rec_exp.to_jsonl(), trusted_public_keys=[kp.public_key])
    assert verr.value.code == "ERR_MANDATE_EXPIRED"


def test_verify_chain_generator_trusted_keys_pins_checkpoint() -> None:
    kp_trusted = generate_keypair()
    kp_attacker = generate_keypair()

    rec = Recorder("sess-gen-pin", kp_trusted.private_key)
    receipt = rec.append("custom.audit.v1", {"ok": True}, ts="2026-12-27T00:00:00Z")
    good_cp = canonicalize(rec.checkpoint())
    forged_cp = canonicalize(
        veribox.seal_checkpoint(
            kp_attacker.private_key,
            session_id="sess-gen-pin",
            count=1,
            head_seq=0,
            head_receipt_sha256=receipt["receipt_sha256"],
            sealed_at="2026-12-27T00:00:00Z",
        )
    )

    # Single-pass generator succeeds when both chain and checkpoint match trusted key.
    res = verify_chain_jsonl(
        rec.to_jsonl(),
        trusted_public_keys=(k for k in [kp_trusted.public_key]),
        checkpoint_json=good_cp,
    )
    assert res.ok is True
    assert res.checkpoint_verified is True
    assert res.unpinned_signer is False

    # Single-pass generator must still reject an attacker-signed checkpoint.
    with pytest.raises(VerifyError) as verr:
        verify_chain_jsonl(
            rec.to_jsonl(),
            trusted_public_keys=(k for k in [kp_trusted.public_key]),
            checkpoint_json=forged_cp,
        )
    assert verr.value.code == "ERR_CHECKPOINT_INVALID"

    # Empty log with attacker-signed checkpoint must also enforce generator-pinned key.
    with pytest.raises(VerifyError) as verr_empty:
        verify_chain_raw(
            [],
            trusted_public_keys=(k for k in [kp_trusted.public_key]),
            checkpoint_json=forged_cp,
        )
    assert verr_empty.value.code == "ERR_CHECKPOINT_INVALID"


def test_cli_keygen_overwrites_world_readable_file_with_0600(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    import os
    import stat

    key_path = tmp_path / "existing.key.json"
    key_path.write_text("placeholder\n", encoding="utf-8")
    os.chmod(key_path, 0o644)

    assert cli_main(["keygen", "--out", str(key_path)]) == 0
    _ = capsys.readouterr()
    if os.name != "nt":
        assert stat.S_IMODE(key_path.stat().st_mode) == 0o600
    data = json.loads(key_path.read_text(encoding="utf-8"))
    assert data["alg"] == "Ed25519"
    assert len(data["private_key"]) == 43


def test_empty_checkpoint_fails_closed(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from veribox.mcp_server import handle_jsonrpc_message

    kp = generate_keypair()
    rec = Recorder("sess-empty-cp", kp.private_key)
    rec.append("custom.audit.v1", {"ok": True}, ts="2026-12-27T00:00:00Z")
    log_text = rec.to_jsonl()

    for empty_cp in (b"", ""):
        with pytest.raises(VerifyError) as verr:
            verify_chain_jsonl(log_text, trusted_public_keys=[kp.public_key], checkpoint_json=empty_cp)
        assert verr.value.code == "ERR_CHECKPOINT_INVALID"

    log_path = tmp_path / "valid.vbox.jsonl"
    cp_path = tmp_path / "empty.cp.json"
    key_path = tmp_path / "sink.key.json"
    log_path.write_text(log_text, encoding="utf-8")
    cp_path.write_bytes(b"")
    key_path.write_text(json.dumps(kp.to_dict()), encoding="utf-8")

    rc_verify = cli_main(
        ["verify", "--log", str(log_path), "--checkpoint", str(cp_path), "--trusted-key", kp.public_key]
    )
    assert rc_verify == 1
    assert "ERR_CHECKPOINT_INVALID" in capsys.readouterr().err

    assert (
        cli_main(
            [
                "seal",
                "--key",
                str(key_path),
                "--log",
                str(tmp_path / "fresh.vbox.jsonl"),
                "--checkpoint",
                str(cp_path),
                "--session",
                "sess-empty-cp",
                "--profile",
                "custom.audit.v1",
                "--body",
                '{"ok":true}',
            ]
        )
        == 1
    )
    _ = capsys.readouterr()

    mcp_resp = handle_jsonrpc_message(
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 21,
                "method": "tools/call",
                "params": {
                    "name": "veribox_verify_chain",
                    "arguments": {
                        "log_jsonl": log_text,
                        "checkpoint_json": "",
                        "trusted_public_keys": [kp.public_key],
                    },
                },
            }
        ).encode("utf-8")
    )
    assert mcp_resp is not None
    assert mcp_resp["result"]["isError"] is True
    err_payload = json.loads(mcp_resp["result"]["content"][0]["text"])
    assert err_payload["error"]["code"] == "ERR_CHECKPOINT_INVALID"
