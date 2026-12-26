# SPDX-License-Identifier: Apache-2.0
"""Zero-dependency ecosystem integrations for veribox."""

from .google_adk import VeriboxADKCallbacks
from .langextract import (
    PROFILE_WIRE_EVIDENCE_V1,
    RAIL_TYPE_LANGEXTRACT_DOSSIER,
    GroundingReport,
    VerifiedSpan,
    seal_annotated_document,
    verify_annotated_document,
)

__all__ = [
    "VeriboxADKCallbacks",
    "PROFILE_WIRE_EVIDENCE_V1",
    "RAIL_TYPE_LANGEXTRACT_DOSSIER",
    "GroundingReport",
    "VerifiedSpan",
    "verify_annotated_document",
    "seal_annotated_document",
]
