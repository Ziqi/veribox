# SPDX-License-Identifier: Apache-2.0
"""Character-offset grounding verifier for google/langextract.

Checks each CharInterval(start_pos, end_pos) against source text and emits
digest-only wire.evidence.v1 payloads without embedding raw source spans.
"""

from __future__ import annotations

import dataclasses
import hashlib
import unicodedata
from collections.abc import Iterable as AbcIterable
from collections.abc import Mapping as AbcMapping
from typing import Any, Iterable, Optional, Tuple

from ..core import Recorder, SinkClient, canonical_sha256

PROFILE_WIRE_EVIDENCE_V1 = "wire.evidence.v1"
RAIL_TYPE_LANGEXTRACT_DOSSIER = "langextract_dossier"


@dataclasses.dataclass(frozen=True)
class VerifiedSpan:
    """Digest-only verification result for one grounded extraction span."""

    extraction_class: str
    start_pos: Optional[int]
    end_pos: Optional[int]
    alignment: str
    grounded: bool
    verbatim_ok: bool
    normalized_ok: bool
    span_sha256: Optional[str]
    issue: Optional[str] = None

    def to_wire_dict(self) -> dict[str, Any]:
        entry: dict[str, Any] = {
            "class": self.extraction_class,
            "start": self.start_pos,
            "end": self.end_pos,
            "alignment": self.alignment,
            "verbatim_ok": self.verbatim_ok,
            "span_sha256": self.span_sha256,
        }
        if self.issue is not None:
            entry["issue"] = self.issue
        return entry


@dataclasses.dataclass(frozen=True)
class GroundingReport:
    """Grounding verification report for one source document."""

    payload_sha256: str
    parser_ref: str
    verdict: str  # "valid" | "warning" | "invalid"
    total_extractions: int
    grounded_count: int
    verbatim_count: int
    spans: Tuple[VerifiedSpan, ...]

    def to_veribox_body(self) -> dict[str, Any]:
        char_spans = [s.to_wire_dict() for s in self.spans]
        canonical_facts = {
            "total_extractions": self.total_extractions,
            "grounded_count": self.grounded_count,
            "verbatim_count": self.verbatim_count,
            "char_spans": char_spans,
        }
        return {
            "rail_type": RAIL_TYPE_LANGEXTRACT_DOSSIER,
            "payload_sha256": self.payload_sha256,
            "canonical_facts_sha256": canonical_sha256(canonical_facts),
            "parser_ref": self.parser_ref,
            "verdict": self.verdict,
            "char_spans": char_spans,
        }

    def to_receipt_envelope(self, *, session_id: Optional[str] = None) -> dict[str, Any]:
        env: dict[str, Any] = {
            "profile": PROFILE_WIRE_EVIDENCE_V1,
            "body": self.to_veribox_body(),
        }
        if session_id is not None:
            env["session_id"] = session_id
        return env


def _sha256_utf8(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _normalize_ws_nfkc(text: str) -> str:
    return " ".join(unicodedata.normalize("NFKC", text).split())


def _extract_attr(obj: Any, key: str, default: Any = None) -> Any:
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _alignment_name(raw: Any) -> str:
    if raw is None:
        return "unaligned"
    val = getattr(raw, "value", raw)
    return str(val)


def verify_annotated_document(
    document: Any,
    *,
    parser_ref: str = "google/langextract@1.7.3",
    strict_verbatim: bool = False,
) -> GroundingReport:
    """Verify character-offset groundings on a duck-typed AnnotatedDocument or dict."""
    text = _extract_attr(document, "text")
    if not isinstance(text, str):
        raise ValueError("document.text must be a string")

    raw_extractions_val = _extract_attr(document, "extractions")
    if raw_extractions_val is None:
        raw_extractions: Iterable[Any] = ()
    elif isinstance(raw_extractions_val, (str, bytes, bytearray, AbcMapping)) or not isinstance(
        raw_extractions_val, AbcIterable
    ):
        raise ValueError("document.extractions must be a list or iterable of extraction items")
    else:
        raw_extractions = raw_extractions_val
    text_len = len(text)
    payload_sha256 = _sha256_utf8(text)

    verified: list[VerifiedSpan] = []
    has_invalid = False
    has_warning = False

    for item in raw_extractions:
        ext_class = str(_extract_attr(item, "extraction_class", "") or "")
        ext_text = _extract_attr(item, "extraction_text")
        alignment = _alignment_name(_extract_attr(item, "alignment_status"))
        interval = _extract_attr(item, "char_interval")

        start_pos = _extract_attr(interval, "start_pos") if interval is not None else None
        end_pos = _extract_attr(interval, "end_pos") if interval is not None else None

        if start_pos is None or end_pos is None:
            has_warning = True
            verified.append(
                VerifiedSpan(
                    extraction_class=ext_class,
                    start_pos=start_pos if isinstance(start_pos, int) and not isinstance(start_pos, bool) else None,
                    end_pos=end_pos if isinstance(end_pos, int) and not isinstance(end_pos, bool) else None,
                    alignment=alignment,
                    grounded=False,
                    verbatim_ok=False,
                    normalized_ok=False,
                    span_sha256=None,
                    issue="missing_char_interval",
                )
            )
            continue

        if (
            not isinstance(start_pos, int)
            or isinstance(start_pos, bool)
            or not isinstance(end_pos, int)
            or isinstance(end_pos, bool)
            or start_pos < 0
            or end_pos <= start_pos
            or end_pos > text_len
        ):
            has_invalid = True
            verified.append(
                VerifiedSpan(
                    extraction_class=ext_class,
                    start_pos=start_pos if isinstance(start_pos, int) and not isinstance(start_pos, bool) else None,
                    end_pos=end_pos if isinstance(end_pos, int) and not isinstance(end_pos, bool) else None,
                    alignment=alignment,
                    grounded=False,
                    verbatim_ok=False,
                    normalized_ok=False,
                    span_sha256=None,
                    issue="out_of_bounds_interval",
                )
            )
            continue

        slice_text = text[start_pos:end_pos]
        span_hash = _sha256_utf8(slice_text)
        ext_str = ext_text if isinstance(ext_text, str) else ""
        verbatim_ok = slice_text == ext_str
        normalized_ok = _normalize_ws_nfkc(slice_text) == _normalize_ws_nfkc(ext_str)

        issue: Optional[str] = None
        if alignment == "match_exact" and not verbatim_ok:
            if normalized_ok:
                has_warning = True
                issue = "exact_alignment_normalized_drift"
            else:
                has_invalid = True
                issue = "exact_alignment_text_mismatch"
        elif not verbatim_ok:
            if strict_verbatim:
                has_invalid = True
                issue = "non_verbatim_span"
            elif not normalized_ok:
                has_warning = True
                issue = "fuzzy_text_divergence"
            else:
                has_warning = True
                issue = "whitespace_or_unicode_drift"

        verified.append(
            VerifiedSpan(
                extraction_class=ext_class,
                start_pos=start_pos,
                end_pos=end_pos,
                alignment=alignment,
                grounded=True,
                verbatim_ok=verbatim_ok,
                normalized_ok=normalized_ok,
                span_sha256=span_hash,
                issue=issue,
            )
        )

    if has_invalid:
        verdict = "invalid"
    elif has_warning:
        verdict = "warning"
    else:
        verdict = "valid"

    return GroundingReport(
        payload_sha256=payload_sha256,
        parser_ref=parser_ref,
        verdict=verdict,
        total_extractions=len(verified),
        grounded_count=sum(1 for s in verified if s.grounded),
        verbatim_count=sum(1 for s in verified if s.verbatim_ok),
        spans=tuple(verified),
    )


def seal_annotated_document(
    document: Any,
    *,
    recorder: Optional[Recorder] = None,
    sink_client: Optional[SinkClient] = None,
    session_id: Optional[str] = None,
    parser_ref: str = "google/langextract@1.7.3",
    strict_verbatim: bool = False,
) -> Tuple[GroundingReport, dict[str, Any]]:
    """Verify character-offset groundings and seal the zero-PII ``wire.evidence.v1`` receipt."""
    if (recorder is None) == (sink_client is None):
        raise ValueError("provide exactly one of recorder or sink_client")
    if sink_client is not None and not session_id:
        raise ValueError("session_id is required when using sink_client")

    report = verify_annotated_document(
        document,
        parser_ref=parser_ref,
        strict_verbatim=strict_verbatim,
    )
    body = report.to_veribox_body()
    if sink_client is not None:
        assert session_id is not None
        receipt = sink_client.submit(session_id, PROFILE_WIRE_EVIDENCE_V1, body)
    else:
        assert recorder is not None
        receipt = recorder.append(PROFILE_WIRE_EVIDENCE_V1, body)
    return report, receipt
