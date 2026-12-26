# SPDX-License-Identifier: Apache-2.0
"""Unit tests for veribox.integrations.langextract character-offset grounding verification."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

import veribox
from veribox.cli import main as cli_main
from veribox.integrations.langextract import (
    PROFILE_WIRE_EVIDENCE_V1,
    RAIL_TYPE_LANGEXTRACT_DOSSIER,
    seal_annotated_document,
    verify_annotated_document,
)
from veribox.mcp_server import handle_jsonrpc_message


def test_valid_verbatim_receipt_emits_zero_pii_wire_evidence_v1() -> None:
    source = "Wire Ref: ACH-20261224-001 | Amount: USD 12,500.00 | Counterparty: Synthetic Corp"
    amt_start = source.index("USD 12,500.00")
    amt_end = amt_start + len("USD 12,500.00")
    ref_start = source.index("ACH-20261224-001")
    ref_end = ref_start + len("ACH-20261224-001")

    doc = SimpleNamespace(
        text=source,
        extractions=[
            SimpleNamespace(
                extraction_class="amount",
                extraction_text="USD 12,500.00",
                char_interval=SimpleNamespace(start_pos=amt_start, end_pos=amt_end),
                alignment_status=SimpleNamespace(value="match_exact"),
            ),
            SimpleNamespace(
                extraction_class="wire_ref",
                extraction_text="ACH-20261224-001",
                char_interval=SimpleNamespace(start_pos=ref_start, end_pos=ref_end),
                alignment_status=SimpleNamespace(value="match_exact"),
            ),
        ],
    )

    report = verify_annotated_document(doc)
    assert report.verdict == "valid"
    assert report.total_extractions == 2
    assert report.grounded_count == 2
    assert report.verbatim_count == 2

    env = report.to_receipt_envelope(session_id="sess-wire-01")
    assert env["profile"] == PROFILE_WIRE_EVIDENCE_V1
    assert env["session_id"] == "sess-wire-01"
    body = env["body"]
    assert body["rail_type"] == RAIL_TYPE_LANGEXTRACT_DOSSIER
    assert body["payload_sha256"] == hashlib.sha256(source.encode("utf-8")).hexdigest()
    assert body["verdict"] == "valid"
    assert len(body["char_spans"]) == 2

    dumped = json.dumps(env, sort_keys=True)
    assert "Synthetic Corp" not in dumped
    assert "12,500.00" not in dumped
    assert "ACH-20261224-001" not in dumped


def test_tampered_exact_alignment_text_flagged_invalid() -> None:
    source = "Invoice Total: USD 500.00"
    start = source.index("USD 500.00")
    end = start + len("USD 500.00")
    doc = {
        "text": source,
        "extractions": [
            {
                "extraction_class": "amount",
                "extraction_text": "USD 5000.00",
                "alignment_status": "match_exact",
                "char_interval": {"start_pos": start, "end_pos": end},
            }
        ],
    }
    report = verify_annotated_document(doc)
    assert report.verdict == "invalid"
    assert report.spans[0].verbatim_ok is False
    assert report.spans[0].issue == "exact_alignment_text_mismatch"


def test_out_of_bounds_and_reversed_intervals_flagged_invalid() -> None:
    doc = {
        "text": "Short text",
        "extractions": [
            {
                "extraction_class": "bad_oob",
                "extraction_text": "Short",
                "alignment_status": "match_exact",
                "char_interval": {"start_pos": 0, "end_pos": 999},
            },
            {
                "extraction_class": "bad_rev",
                "extraction_text": "Short",
                "alignment_status": "match_exact",
                "char_interval": {"start_pos": 5, "end_pos": 2},
            },
            {
                "extraction_class": "bad_bool",
                "extraction_text": "S",
                "alignment_status": "match_exact",
                "char_interval": {"start_pos": False, "end_pos": True},
            },
        ],
    }
    report = verify_annotated_document(doc)
    assert report.verdict == "invalid"
    assert report.grounded_count == 0
    for span in report.spans:
        assert span.issue == "out_of_bounds_interval"


def test_fuzzy_verbatim_and_missing_interval_verdicts() -> None:
    source = "Clause A: Alpha; Clause B: Beta."
    start = source.index("Beta")
    end = start + len("Beta")
    doc = {
        "text": source,
        "extractions": [
            {
                "extraction_class": "party",
                "extraction_text": "Beta",
                "alignment_status": "match_fuzzy",
                "char_interval": {"start_pos": start, "end_pos": end},
            }
        ],
    }
    report = verify_annotated_document(doc, strict_verbatim=True)
    assert report.verdict == "valid"
    assert report.spans[0].verbatim_ok is True

    warn_doc = {
        "text": "Contract #42",
        "extractions": [
            {
                "extraction_class": "contract_id",
                "extraction_text": "42",
                "alignment_status": None,
                "char_interval": None,
            }
        ],
    }
    warn_report = verify_annotated_document(warn_doc)
    assert warn_report.verdict == "warning"
    assert warn_report.spans[0].issue == "missing_char_interval"


def test_cli_verify_grounding_exit_codes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    source = "Receipt #999 Amount $10"
    valid_path = tmp_path / "valid.json"
    valid_path.write_text(
        json.dumps(
            {
                "text": source,
                "extractions": [
                    {
                        "extraction_class": "amount",
                        "extraction_text": "$10",
                        "alignment_status": "match_exact",
                        "char_interval": {"start_pos": source.index("$10"), "end_pos": len(source)},
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    assert cli_main(["verify-grounding", str(valid_path), "--session-id", "sess-cli-1"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["profile"] == PROFILE_WIRE_EVIDENCE_V1
    assert out["body"]["verdict"] == "valid"

    warn_path = tmp_path / "warn.json"
    warn_path.write_text(
        json.dumps(
            {
                "text": source,
                "extractions": [
                    {
                        "extraction_class": "amount",
                        "extraction_text": "$10",
                        "alignment_status": None,
                        "char_interval": None,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    assert cli_main(["verify-grounding", str(warn_path)]) == 2
    warn_out = json.loads(capsys.readouterr().out)
    assert warn_out["body"]["verdict"] == "warning"

    bad_path = tmp_path / "bad.json"
    bad_path.write_text(
        json.dumps(
            {
                "text": source,
                "extractions": [
                    {
                        "extraction_class": "amount",
                        "extraction_text": "$999",
                        "alignment_status": "match_exact",
                        "char_interval": {"start_pos": source.index("$10"), "end_pos": len(source)},
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    assert cli_main(["verify-grounding", str(bad_path)]) == 1
    bad_out = json.loads(capsys.readouterr().out)
    assert bad_out["body"]["verdict"] == "invalid"


def test_seal_annotated_document_and_mcp_grounding_roundtrip() -> None:
    source = "Settlement Batch #77 | Total: 4200 cents"
    s = source.index("4200 cents")
    e = s + len("4200 cents")
    doc = {
        "text": source,
        "extractions": [
            {
                "extraction_class": "settlement_total",
                "extraction_text": "4200 cents",
                "alignment_status": "match_exact",
                "char_interval": {"start_pos": s, "end_pos": e},
            }
        ],
    }

    kp = veribox.generate_keypair()
    rec = veribox.Recorder("sess-langextract-01", kp.private_key)
    report, receipt = seal_annotated_document(doc, recorder=rec)
    assert report.verdict == "valid"
    assert receipt["profile"] == PROFILE_WIRE_EVIDENCE_V1

    cp = veribox.canonicalize(rec.checkpoint())
    res = veribox.verify_chain_jsonl(
        rec.to_jsonl(),
        trusted_public_keys=[kp.public_key],
        checkpoint_json=cp,
    )
    assert res.ok is True
    assert res.count == 1
    assert res.checkpoint_verified is True

    mcp_resp = handle_jsonrpc_message(
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 9,
                "method": "tools/call",
                "params": {
                    "name": "veribox_verify_grounding",
                    "arguments": {"document_json": json.dumps(doc), "session_id": "sess-mcp-grd"},
                },
            }
        ).encode("utf-8")
    )
    assert mcp_resp is not None
    assert mcp_resp["result"]["isError"] is False
    payload = json.loads(mcp_resp["result"]["content"][0]["text"])
    assert payload["ok"] is True
    assert payload["envelope"]["profile"] == PROFILE_WIRE_EVIDENCE_V1
    assert "4200 cents" not in json.dumps(payload)


@pytest.mark.parametrize("bad_extractions", [1, "abc", {"extraction_class": "amount"}, True])
def test_malformed_extractions_rejected_safely_in_api_cli_and_mcp(
    bad_extractions: object,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    doc = {"text": "Invoice #1", "extractions": bad_extractions}

    with pytest.raises(ValueError, match="extractions"):
        verify_annotated_document(doc)

    bad_file = tmp_path / "malformed.json"
    bad_file.write_text(json.dumps(doc), encoding="utf-8")
    assert cli_main(["verify-grounding", str(bad_file)]) == 1
    _ = capsys.readouterr()

    mcp_resp = handle_jsonrpc_message(
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {
                    "name": "veribox_verify_grounding",
                    "arguments": {"document_json": json.dumps(doc)},
                },
            }
        ).encode("utf-8")
    )
    assert mcp_resp is not None
    assert mcp_resp["result"]["isError"] is True
    err_payload = json.loads(mcp_resp["result"]["content"][0]["text"])
    assert err_payload["ok"] is False
    assert err_payload["error"]["code"] == "ERR_INVALID_ARGS"
