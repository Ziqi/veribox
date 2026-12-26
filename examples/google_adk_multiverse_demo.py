#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Reproducible Google ADK + DeepMind MultiVerse tamper-evident receipt benchmark.

Demonstrates how ``veribox/v0.1`` adds a cross-privilege, offline-verifiable Ed25519
receipt chain and signed checkpoint on top of:

1. Google ADK (``google/adk-python``) tool hooks via the zero-dependency
   ``veribox.integrations.google_adk.VeriboxADKCallbacks`` adapter; and
2. Google DeepMind ``MultiVerse`` (``multiverse.tool_server.trust``) call-log
   attribution (``X-MultiVerse-*`` ``gate_evidence`` + ``ToolCallAdmission.seal()``
   digests).

Zero external dependencies beyond Python >=3.9 stdlib and ``veribox``.

Usage:
    python3 examples/google_adk_multiverse_demo.py
    python3 examples/google_adk_multiverse_demo.py --json
    python3 examples/google_adk_multiverse_demo.py --go-sink --go-bin /path/to/veribox
"""

from __future__ import annotations

import argparse
import base64
import dataclasses
import hashlib
import json
import os
import pathlib
import socket
import subprocess
import sys
import tempfile
import time
from typing import Any, Optional

_REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
_PY_SRC = _REPO_ROOT / "python" / "src"
if str(_PY_SRC) not in sys.path:
    sys.path.insert(0, str(_PY_SRC))

import veribox  # noqa: E402
from veribox.core import (  # noqa: E402
    ERR_ARGS_DIGEST_MISMATCH,
    ERR_MANDATE_LIMIT_EXCEEDED,
    ERR_RECEIPT_HASH_MISMATCH,
    ERR_ROLLBACK_FORK_DETECTED,
    ERR_SIGNATURE_INVALID,
    ERR_TRUNCATION_DETECTED,
    SPEC_VERSION,
    SinkClient,
    VerifyError,
)
from veribox.integrations.google_adk import VeriboxADKCallbacks  # noqa: E402


@dataclasses.dataclass
class SimulatedADKTool:
    """Minimal duck-typed google.adk.tools.BaseTool stand-in."""

    name: str
    toolset: str


@dataclasses.dataclass
class SimulatedADKToolContext:
    """Minimal duck-typed google.adk.tools.ToolContext stand-in."""

    function_call_id: str
    invocation_id: str


class MultiVerseAdmissionTracker:
    """Mirrors ``multiverse.tool_server.trust.ToolCallAdmission`` digest semantics."""

    def __init__(self, instance_id: str) -> None:
        self._instance_id = instance_id
        self._state = "open"
        self._started: set[str] = set()
        self._completed: set[str] = set()
        self.call_log: list[dict[str, Any]] = []

    @staticmethod
    def _digest(call_ids: set[str]) -> str:
        return hashlib.sha256("\n".join(sorted(call_ids)).encode("utf-8")).hexdigest()

    def record_call(
        self,
        *,
        tool: SimulatedADKTool,
        function_call_id: str,
        gate_call_id: str,
        args: dict[str, Any],
        result: Any,
        status: str,
    ) -> dict[str, Any]:
        self._started.add(gate_call_id)
        entry = {
            "id": function_call_id,
            "tool_name": tool.name,
            "toolset": tool.toolset,
            "args": args,
            "result": result,
            "status": status,
            "gate_evidence": {
                "run_id": "mv-run-20261227",
                "sample_id": "delegation-expense-001",
                "session_id": "sess-adk-multiverse-01",
                "turn_id": function_call_id,
                "native_call_id": function_call_id,
                "gate_call_id": gate_call_id,
                "gate_instance_id": self._instance_id,
            },
        }
        self.call_log.append(entry)
        self._completed.add(gate_call_id)
        return entry

    def seal(self) -> dict[str, Any]:
        self._state = "sealed"
        return {
            "state": self._state,
            "multiverse_instance_id": self._instance_id,
            "active_call_count": 0,
            "started_call_count": len(self._started),
            "started_call_digest": self._digest(self._started),
            "completed_call_count": len(self._completed),
            "completed_call_digest": self._digest(self._completed),
            "integrity_error": None,
        }


def _wait_for_socket(sock_path: pathlib.Path, timeout_s: float = 5.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if sock_path.exists():
            try:
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                    s.settimeout(0.2)
                    s.connect(str(sock_path))
                return
            except OSError:
                pass
        time.sleep(0.02)
    raise RuntimeError(f"timed out waiting for Go veribox sink at {sock_path}")


def _run_adversarial_suite(
    *,
    jsonl_bytes: bytes,
    checkpoint_bytes: bytes,
    trusted_pub: str,
    session_id: str,
) -> list[dict[str, Any]]:
    lines = [line for line in jsonl_bytes.splitlines() if line.strip()]
    results: list[dict[str, Any]] = []

    def check_attack(name: str, expected_codes: set[str], fn: Any) -> None:
        try:
            fn()
        except VerifyError as exc:
            blocked = exc.code in expected_codes
            results.append(
                {
                    "attack": name,
                    "blocked": blocked,
                    "code": exc.code,
                    "detail": exc.message,
                }
            )
            if not blocked:
                raise AssertionError(f"{name}: unexpected code {exc.code} not in {expected_codes}") from exc
            return
        raise AssertionError(f"{name}: attack unexpectedly passed verification!")

    def attack_arg_rewrite() -> None:
        mutated = list(lines)
        r0 = json.loads(mutated[0].decode("utf-8"))
        r0["body"]["arguments"]["query"] = "from:ceo@example.com wire transfer"
        mutated[0] = json.dumps(r0, separators=(",", ":")).encode("utf-8")
        veribox.verify_chain_jsonl(
            b"\n".join(mutated) + b"\n",
            trusted_public_keys=[trusted_pub],
            checkpoint_json=checkpoint_bytes,
        )

    check_attack("A1_call_log_arg_rewrite", {ERR_ARGS_DIGEST_MISMATCH, ERR_RECEIPT_HASH_MISMATCH}, attack_arg_rewrite)

    def attack_truncation() -> None:
        truncated = b"\n".join(lines[:-1]) + b"\n"
        veribox.verify_chain_jsonl(
            truncated,
            trusted_public_keys=[trusted_pub],
            checkpoint_json=checkpoint_bytes,
        )

    check_attack("A2_tail_truncation_delete_call_log", {ERR_TRUNCATION_DETECTED}, attack_truncation)

    def attack_fork_equivocation() -> None:
        rogue_kp = veribox.generate_keypair()
        rogue_rec = veribox.Recorder(session_id, rogue_kp.private_key)
        for i in range(len(lines)):
            rogue_rec.record_mcp_tool_call(
                server_name="google-adk:multiverse",
                tool_name=f"benign.noop_{i}",
                call_id=f"forged-{i}",
                arguments={"noop": True},
                result={"ok": True},
                decision="allow",
                policy_id="adk:forged",
            )
        veribox.verify_chain_jsonl(
            rogue_rec.to_jsonl(),
            trusted_public_keys=[trusted_pub, rogue_kp.public_key],
            checkpoint_json=checkpoint_bytes,
        )

    check_attack("A3_fork_equivocation_replacement", {ERR_ROLLBACK_FORK_DETECTED}, attack_fork_equivocation)

    def attack_keyless_neutral_forgery() -> None:
        neutral_point = bytes([1]) + bytes(31)
        neutral_pub = base64.urlsafe_b64encode(neutral_point).rstrip(b"=").decode("ascii")
        neutral_key_id = f"ed25519:{hashlib.sha256(neutral_point).hexdigest()[:16]}"
        zero_sig = base64.urlsafe_b64encode(neutral_point + bytes(32)).rstrip(b"=").decode("ascii")
        forged_core = {
            "spec": SPEC_VERSION,
            "session_id": session_id,
            "seq": 0,
            "ts": "2026-12-27T10:00:00Z",
            "prev_receipt_sha256": "0" * 64,
            "profile": "mcp.tool_call.v1",
            "body": {
                "mcp_protocol_version": "2026-07-28",
                "server_name": "google-adk:multiverse",
                "tool_name": "payments.drain",
                "call_id": "forged-neutral",
                "arguments_sha256": veribox.canonical_sha256({"amount": 999999}),
                "result_sha256": veribox.canonical_sha256({"ok": True}),
                "decision": "allow",
                "policy_id": "none",
            },
        }
        forged_receipt = dict(forged_core)
        forged_receipt["receipt_sha256"] = veribox.canonical_sha256(forged_core)
        forged_receipt["signature"] = {
            "alg": "Ed25519",
            "key_id": neutral_key_id,
            "public_key": neutral_pub,
            "sig": zero_sig,
        }
        raw = veribox.canonicalize(forged_receipt) + b"\n"
        veribox.verify_chain_jsonl(raw)

    check_attack("A4_keyless_neutral_ed25519_forgery", {ERR_SIGNATURE_INVALID}, attack_keyless_neutral_forgery)

    def attack_mandate_overflow() -> None:
        kp_pay = veribox.generate_keypair()
        rec_pay = veribox.Recorder("sess-pay-overflow", kp_pay.private_key)
        rec_pay.append(
            "payment.mandate.v1",
            {
                "mandate_id": "mnd-mv-overflow",
                "rail": "apop",
                "payer_id_hash": "a" * 64,
                "payee_id": "merchant:cloud-gpu-01",
                "currency": "USD",
                "amount_minor": 25000,
                "max_amount_minor": 10000,
                "expires_at": "2027-01-31T00:00:00Z",
                "intent_sha256": veribox.canonical_sha256({"sku": "h100-credits"}),
                "human_approval_ref": "passkey:webauthn-001",
            },
        )
        veribox.verify_chain_jsonl(rec_pay.to_jsonl(), trusted_public_keys=[kp_pay.public_key])

    check_attack("A5_mandate_ceiling_overflow", {ERR_MANDATE_LIMIT_EXCEEDED}, attack_mandate_overflow)

    return results


def run_demo(*, use_go_sink: bool = False, go_bin: Optional[str] = None) -> dict[str, Any]:
    session_id = "sess-adk-multiverse-01"
    tracker = MultiVerseAdmissionTracker(instance_id="a1b2c3d4e5f60718293a4b5c6d7e8f90")

    gmail_tool = SimulatedADKTool(name="gmail.read_thread", toolset="gmail")
    slack_tool = SimulatedADKTool(name="slack.post_message", toolset="slack")
    wire_tool = SimulatedADKTool(name="payments.initiate_transfer", toolset="payments")

    go_proc: Optional[subprocess.Popen[bytes]] = None
    tmp_ctx: Optional[tempfile.TemporaryDirectory[str]] = None

    try:
        t0 = time.perf_counter()
        if use_go_sink:
            if not go_bin:
                raise ValueError("--go-bin is required when --go-sink is enabled")
            tmp_ctx = tempfile.TemporaryDirectory(prefix="veribox_adk_mv_")
            td = pathlib.Path(tmp_ctx.name)
            key_path = td / "sink.key.json"
            log_path = td / "session.vbox.jsonl"
            cp_path = td / "checkpoint.json"
            sock_path = td / "veribox.sock"

            subprocess.run([go_bin, "keygen", "--out", str(key_path)], check=True, stdout=subprocess.DEVNULL)
            trusted_pub = json.loads(key_path.read_text(encoding="utf-8"))["public_key"]

            go_proc = subprocess.Popen(
                [
                    go_bin,
                    "sink",
                    "--socket",
                    str(sock_path),
                    "--key",
                    str(key_path),
                    "--log",
                    str(log_path),
                    "--checkpoint",
                    str(cp_path),
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
            )
            _wait_for_socket(sock_path)
            sink_client = SinkClient(str(sock_path))
            hooks = VeriboxADKCallbacks(
                sink_client=sink_client,
                session_id=session_id,
                server_name="google-adk:multiverse",
                policy_id="cedar:multiverse-delegation-v1",
                include_arguments=True,
            )
            recorder: Optional[veribox.Recorder] = None
            mode = "go_af_unix_sink"
        else:
            kp = veribox.generate_keypair()
            trusted_pub = kp.public_key
            recorder = veribox.Recorder(session_id, kp.private_key)
            sink_client = None
            hooks = VeriboxADKCallbacks(
                recorder=recorder,
                server_name="google-adk:multiverse",
                policy_id="cedar:multiverse-delegation-v1",
                include_arguments=True,
            )
            mode = "pure_python_in_process"

        ctx1 = SimulatedADKToolContext(function_call_id="mv-call-01", invocation_id="inv-01")
        args1 = {"query": "label:invoices vendor:acme-cloud", "max_results": 3}
        res1 = {"threads": [{"id": "thr-881", "amount_minor": 4900, "currency": "USD"}]}
        hooks.before_tool_callback(gmail_tool, args1, ctx1)
        hooks.after_tool_callback(gmail_tool, args1, ctx1, res1)
        tracker.record_call(
            tool=gmail_tool,
            function_call_id=ctx1.function_call_id,
            gate_call_id="11111111111111111111111111111111",
            args=args1,
            result=res1,
            status="ok",
        )

        ctx2 = SimulatedADKToolContext(function_call_id="mv-call-02", invocation_id="inv-01")
        args2 = {"channel": "#finance-approvals", "text": "Invoice thr-881 verified ($49.00 USD)"}
        res2 = {"ok": True, "ts": "1798624801.000200"}
        hooks.before_tool_callback(slack_tool, args2, ctx2)
        hooks.after_tool_callback(slack_tool, args2, ctx2, res2)
        tracker.record_call(
            tool=slack_tool,
            function_call_id=ctx2.function_call_id,
            gate_call_id="22222222222222222222222222222222",
            args=args2,
            result=res2,
            status="ok",
        )

        ctx3 = SimulatedADKToolContext(function_call_id="mv-call-03", invocation_id="inv-01")
        args3 = {"payee_id": "merchant:unverified-09", "amount_minor": 4900, "currency": "USD"}
        hooks.before_tool_callback(wire_tool, args3, ctx3)
        hooks.on_tool_error_callback(wire_tool, args3, ctx3, PermissionError("Cedar policy denied unverified payee"))
        tracker.record_call(
            tool=wire_tool,
            function_call_id=ctx3.function_call_id,
            gate_call_id="33333333333333333333333333333333",
            args=args3,
            result={"error": "Cedar policy denied unverified payee"},
            status="error",
        )

        mandate_body = {
            "mandate_id": "mnd-mv-thr-881",
            "rail": "apop",
            "payer_id_hash": hashlib.sha256(b"user:delegator-demo").hexdigest(),
            "payee_id": "merchant:acme-cloud",
            "currency": "USD",
            "amount_minor": 4900,
            "max_amount_minor": 10000,
            "expires_at": "2027-01-31T00:00:00Z",
            "intent_sha256": veribox.canonical_sha256({"invoice_thread": "thr-881", "amount_minor": 4900}),
            "human_approval_ref": "passkey:webauthn-delegation-881",
        }
        if sink_client is not None:
            sink_client.submit(session_id, "payment.mandate.v1", mandate_body)
        else:
            assert recorder is not None
            recorder.append("payment.mandate.v1", mandate_body)

        admission_snapshot = tracker.seal()
        admission_body = {
            "trace_format": "multiverse.execution_trace.v2",
            "multiverse_instance_id": admission_snapshot["multiverse_instance_id"],
            "state": admission_snapshot["state"],
            "started_call_count": admission_snapshot["started_call_count"],
            "started_call_digest": admission_snapshot["started_call_digest"],
            "completed_call_count": admission_snapshot["completed_call_count"],
            "completed_call_digest": admission_snapshot["completed_call_digest"],
            "call_log_sha256": veribox.canonical_sha256(tracker.call_log),
        }
        if sink_client is not None:
            sink_client.submit(session_id, "multiverse.admission_seal.v1", admission_body)
            jsonl_bytes = log_path.read_bytes()
            checkpoint_bytes = cp_path.read_bytes()
        else:
            assert recorder is not None
            recorder.append("multiverse.admission_seal.v1", admission_body)
            jsonl_bytes = recorder.to_jsonl().encode("utf-8")
            checkpoint_bytes = veribox.canonicalize(recorder.checkpoint())

        seal_ms = (time.perf_counter() - t0) * 1000.0

        tv0 = time.perf_counter()
        py_res = veribox.verify_chain_jsonl(
            jsonl_bytes,
            trusted_public_keys=[trusted_pub],
            checkpoint_json=checkpoint_bytes,
        )
        verify_ms = (time.perf_counter() - tv0) * 1000.0

        go_cli_verified: Optional[bool] = None
        if use_go_sink:
            assert go_bin is not None
            proc = subprocess.run(
                [
                    go_bin,
                    "verify",
                    "--log",
                    str(log_path),
                    "--checkpoint",
                    str(cp_path),
                    "--trusted-key",
                    trusted_pub,
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            go_cli_verified = "checkpoint=true" in proc.stdout and "unpinned_signer=false" in proc.stdout

        attacks = _run_adversarial_suite(
            jsonl_bytes=jsonl_bytes,
            checkpoint_bytes=checkpoint_bytes,
            trusted_pub=trusted_pub,
            session_id=session_id,
        )

        return {
            "ok": py_res.ok and py_res.checkpoint_verified and not py_res.unpinned_signer,
            "mode": mode,
            "session_id": py_res.session_id,
            "receipt_count": py_res.count,
            "head_receipt_sha256": py_res.head_receipt_sha256,
            "checkpoint_verified": py_res.checkpoint_verified,
            "unpinned_signer": py_res.unpinned_signer,
            "go_cli_verified": go_cli_verified,
            "multiverse_admission_digest": admission_snapshot["completed_call_digest"],
            "seal_total_ms": round(seal_ms, 3),
            "verify_python_ms": round(verify_ms, 3),
            "attacks_blocked": f"{sum(1 for a in attacks if a['blocked'])}/{len(attacks)}",
            "attacks": attacks,
        }
    finally:
        if go_proc is not None:
            go_proc.terminate()
            try:
                go_proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                go_proc.kill()
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Google ADK + DeepMind MultiVerse veribox benchmark")
    parser.add_argument("--json", action="store_true", help="Emit structured JSON benchmark output")
    parser.add_argument("--go-sink", action="store_true", help="Seal via live cross-process Go AF_UNIX sink")
    parser.add_argument("--go-bin", default=os.environ.get("VERIBOX_GO_BIN"), help="Path to Go veribox binary")
    args = parser.parse_args(argv)

    report = run_demo(use_go_sink=args.go_sink, go_bin=args.go_bin)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(
            f"Google ADK + DeepMind MultiVerse veribox Benchmark ({report['mode']})\n"
            f"  session={report['session_id']} receipts={report['receipt_count']} "
            f"checkpoint={report['checkpoint_verified']} unpinned_signer={report['unpinned_signer']}\n"
            f"  head_sha256={report['head_receipt_sha256']}\n"
            f"  multiverse_completed_call_digest={report['multiverse_admission_digest']}\n"
            f"  latency: seal_5_receipts={report['seal_total_ms']} ms | "
            f"python_verify={report['verify_python_ms']} ms | go_cli_verified={report['go_cli_verified']}\n"
            f"  adversarial_suite: {report['attacks_blocked']} blocked"
        )
        for item in report["attacks"]:
            print(f"    [BLOCKED] {item['attack']} -> {item['code']}")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
