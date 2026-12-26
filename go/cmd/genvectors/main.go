// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"

	"github.com/Ziqi/veribox/go/pkg/veribox"
)

type goldenFile struct {
	Spec    string         `json:"spec"`
	Vectors []goldenVector `json:"vectors"`
}

type goldenVector struct {
	ID              string   `json:"id"`
	Category        string   `json:"category"`
	Description     string   `json:"description"`
	Mode            string   `json:"mode"`
	TrustedKeys     []string `json:"trusted_keys,omitempty"`
	ReceiptsRaw     []string `json:"receipts_raw,omitempty"`
	DetachedReceipt string   `json:"detached_receipt_raw,omitempty"`
	DetachedSig     string   `json:"detached_sig_raw,omitempty"`
	CheckpointRaw   string   `json:"checkpoint_raw,omitempty"`
	ExpectOK        bool     `json:"expect_ok"`
	ExpectErrorCode string   `json:"expect_error_code,omitempty"`
	ExpectHeadHash  string   `json:"expect_head_sha256,omitempty"`
}

func mustCanon(v any) string {
	b, err := veribox.Canonicalize(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func mustSeal(priv ed25519.PrivateKey, core map[string]any) (map[string]any, string) {
	m, err := veribox.SealReceipt(priv, core)
	if err != nil {
		panic(err)
	}
	return m, mustCanon(m)
}

func mustHash(v any) string {
	h, err := veribox.CanonicalSHA256(v)
	if err != nil {
		panic(err)
	}
	return h
}

func mcpBody(callID, tool string, args any, res any, decision string, includeArgs bool) map[string]any {
	b := map[string]any{
		"mcp_protocol_version": "2026-07-28",
		"server_name":          "vault-mcp",
		"tool_name":            tool,
		"call_id":              callID,
		"arguments_sha256":     mustHash(args),
		"result_sha256":        mustHash(res),
		"decision":             decision,
		"policy_id":            "cedar:prod-mcp-v1",
		"is_error":             false,
		"latency_ms":           int64(12),
	}
	if includeArgs {
		b["arguments"] = args
	}
	return b
}

func paymentBody(rail, currency string, amount, maxAmount int64, expiresAt string) map[string]any {
	return map[string]any{
		"mandate_id":         "mnd-20261224-001",
		"rail":               rail,
		"payer_id_hash":      mustHash(map[string]any{"token": "pan_tok_9821", "salt": "s1"}),
		"payee_id":           "merchant:cloud-compute-01",
		"currency":           currency,
		"amount_minor":       amount,
		"max_amount_minor":   maxAmount,
		"expires_at":         expiresAt,
		"intent_sha256":      mustHash(map[string]any{"sku": "gpu-hr", "qty": int64(2), "currency": currency}),
		"human_approval_ref": "webauthn:sha256:9f86d081884c7d65",
	}
}

func main() {
	// Deterministic Ed25519 seeds for reproducible test vectors only.
	seedPrimary := make([]byte, 32)
	for i := range seedPrimary {
		seedPrimary[i] = byte(0x10 + i)
	}
	privPrimary := ed25519.NewKeyFromSeed(seedPrimary)
	pubPrimaryB64 := veribox.EncodeB64URL(privPrimary.Public().(ed25519.PublicKey))

	seedRogue := make([]byte, 32)
	for i := range seedRogue {
		seedRogue[i] = byte(0xA0 + i)
	}
	privRogue := ed25519.NewKeyFromSeed(seedRogue)

	var vectors []goldenVector

	// V01: Valid single MCP tool_call receipt with inline arguments & pinned key.
	v01Map, v01Raw := mustSeal(privPrimary, map[string]any{
		"spec":                veribox.SpecVersion,
		"seq":                 int64(0),
		"ts":                  "2026-12-24T08:00:00Z",
		"session_id":          "sess-v01",
		"profile":             "mcp.tool_call.v1",
		"prev_receipt_sha256": veribox.GenesisPrevHash,
		"body":                mcpBody("call-001", "ledger_query", map[string]any{"query": "SELECT count(*) FROM invoices", "readonly": true}, map[string]any{"rows": int64(42)}, "allow", true),
	})
	vectors = append(vectors, goldenVector{
		ID:             "V01_valid_mcp_single",
		Category:       "valid",
		Description:    "Valid single genesis mcp.tool_call.v1 receipt with inline arguments digest verification and pinned key",
		Mode:           "chain",
		TrustedKeys:    []string{pubPrimaryB64},
		ReceiptsRaw:    []string{v01Raw},
		ExpectOK:       true,
		ExpectHeadHash: v01Map["receipt_sha256"].(string),
	})

	// V02: Valid 3-receipt MCP hash chain + matching signed checkpoint.
	c0, c0Raw := mustSeal(privPrimary, map[string]any{
		"spec":                veribox.SpecVersion,
		"seq":                 int64(0),
		"ts":                  "2026-12-24T08:01:00Z",
		"session_id":          "sess-v02",
		"profile":             "mcp.tool_call.v1",
		"prev_receipt_sha256": veribox.GenesisPrevHash,
		"body":                mcpBody("call-1", "list_files", map[string]any{"dir": "/workspace"}, map[string]any{"count": int64(3)}, "allow", true),
	})
	c1, c1Raw := mustSeal(privPrimary, map[string]any{
		"spec":                veribox.SpecVersion,
		"seq":                 int64(1),
		"ts":                  "2026-12-24T08:01:02Z",
		"session_id":          "sess-v02",
		"profile":             "mcp.tool_call.v1",
		"prev_receipt_sha256": c0["receipt_sha256"].(string),
		"body":                mcpBody("call-2", "read_file", map[string]any{"path": "/workspace/invoice.pdf"}, map[string]any{"bytes": int64(12048)}, "allow", true),
	})
	c2, c2Raw := mustSeal(privPrimary, map[string]any{
		"spec":                veribox.SpecVersion,
		"seq":                 int64(2),
		"ts":                  "2026-12-24T08:01:05Z",
		"session_id":          "sess-v02",
		"profile":             "mcp.tool_call.v1",
		"prev_receipt_sha256": c1["receipt_sha256"].(string),
		"body":                mcpBody("call-3", "delete_database", map[string]any{"target": "prod"}, map[string]any{"blocked": true}, "deny", true),
	})
	cpV02, err := veribox.SealCheckpoint(privPrimary, "sess-v02", 3, 2, c2["receipt_sha256"].(string), "2026-12-24T08:01:05Z")
	if err != nil {
		panic(err)
	}
	cpV02Raw := mustCanon(cpV02)
	vectors = append(vectors, goldenVector{
		ID:             "V02_valid_mcp_3chain",
		Category:       "valid",
		Description:    "Valid 3-receipt MCP hash chain (allow, allow, deny) verified against signed checkpoint",
		Mode:           "chain",
		TrustedKeys:    []string{pubPrimaryB64},
		ReceiptsRaw:    []string{c0Raw, c1Raw, c2Raw},
		CheckpointRaw:  cpV02Raw,
		ExpectOK:       true,
		ExpectHeadHash: c2["receipt_sha256"].(string),
	})

	// V03: Valid payment.mandate.v1 with UnionPay APOP four-element commitment.
	apopBody := paymentBody("apop", "CNY", 12800, 50000, "2026-12-24T09:00:00Z")
	apopBody["apop_elements"] = map[string]any{
		"agent_id":     "agent-procurement-07",
		"merchant_id":  "898310158120001",
		"order_hash":   mustHash(map[string]any{"order_no": "ORD-20261224-88"}),
		"auth_channel": "unionpay_apop_fido2",
	}
	v03Map, v03Raw := mustSeal(privPrimary, map[string]any{
		"spec":                veribox.SpecVersion,
		"seq":                 int64(0),
		"ts":                  "2026-12-24T08:10:00Z",
		"session_id":          "sess-v03-apop",
		"profile":             "payment.mandate.v1",
		"prev_receipt_sha256": veribox.GenesisPrevHash,
		"body":                apopBody,
	})
	vectors = append(vectors, goldenVector{
		ID:             "V03_valid_payment_apop",
		Category:       "valid",
		Description:    "Valid payment.mandate.v1 receipt with UnionPay APOP four-element evidence within ceiling and expiry",
		Mode:           "chain",
		TrustedKeys:    []string{pubPrimaryB64},
		ReceiptsRaw:    []string{v03Raw},
		ExpectOK:       true,
		ExpectHeadHash: v03Map["receipt_sha256"].(string),
	})

	// V04: Valid payment.mandate.v1 with Visa CE 3.0 offline dispute evidence at exact ceiling.
	ce3Body := paymentBody("visa_ce3", "USD", 5000, 5000, "2026-12-24T08:15:00Z")
	ce3Body["ce3_evidence"] = map[string]any{
		"device_fingerprint_sha256": mustHash("dev-fp-992"),
		"ip_hash":                   mustHash("203.0.113.42"),
		"prior_txn_ids":             []any{"txn_20260701_a", "txn_20260819_b"},
	}
	v04Map, v04Raw := mustSeal(privPrimary, map[string]any{
		"spec":                veribox.SpecVersion,
		"seq":                 int64(0),
		"ts":                  "2026-12-24T08:15:00Z",
		"session_id":          "sess-v04-ce3",
		"profile":             "payment.mandate.v1",
		"prev_receipt_sha256": veribox.GenesisPrevHash,
		"body":                ce3Body,
	})
	vectors = append(vectors, goldenVector{
		ID:             "V04_valid_payment_visa_ce3",
		Category:       "valid",
		Description:    "Valid payment.mandate.v1 receipt with Visa CE 3.0 evidence at exact amount ceiling and expiry boundary",
		Mode:           "chain",
		TrustedKeys:    []string{pubPrimaryB64},
		ReceiptsRaw:    []string{v04Raw},
		ExpectOK:       true,
		ExpectHeadHash: v04Map["receipt_sha256"].(string),
	})

	// V05: Valid mixed-profile chain (MCP -> Payment -> MCP) verified against an older checkpoint.
	m0, m0Raw := mustSeal(privPrimary, map[string]any{
		"spec":                veribox.SpecVersion,
		"seq":                 int64(0),
		"ts":                  "2026-12-24T08:20:00Z",
		"session_id":          "sess-v05-mixed",
		"profile":             "mcp.tool_call.v1",
		"prev_receipt_sha256": veribox.GenesisPrevHash,
		"body":                mcpBody("call-quote", "fetch_quote", map[string]any{"sku": "gpu-hr"}, map[string]any{"price_minor": int64(4999)}, "allow", false),
	})
	m1, m1Raw := mustSeal(privPrimary, map[string]any{
		"spec":                veribox.SpecVersion,
		"seq":                 int64(1),
		"ts":                  "2026-12-24T08:20:03Z",
		"session_id":          "sess-v05-mixed",
		"profile":             "payment.mandate.v1",
		"prev_receipt_sha256": m0["receipt_sha256"].(string),
		"body":                paymentBody("visa_ce3", "USD", 4999, 10000, "2026-12-24T09:00:00Z"),
	})
	m2, m2Raw := mustSeal(privPrimary, map[string]any{
		"spec":                veribox.SpecVersion,
		"seq":                 int64(2),
		"ts":                  "2026-12-24T08:20:06Z",
		"session_id":          "sess-v05-mixed",
		"profile":             "mcp.tool_call.v1",
		"prev_receipt_sha256": m1["receipt_sha256"].(string),
		"body":                mcpBody("call-confirm", "send_receipt", map[string]any{"ok": true}, map[string]any{"sent": true}, "allow", true),
	})
	cpV05Older, err := veribox.SealCheckpoint(privPrimary, "sess-v05-mixed", 2, 1, m1["receipt_sha256"].(string), "2026-12-24T08:20:03Z")
	if err != nil {
		panic(err)
	}
	vectors = append(vectors, goldenVector{
		ID:             "V05_valid_mixed_chain_prefix_continuity",
		Category:       "valid",
		Description:    "Valid 3-receipt mixed-profile chain (MCP -> Payment -> MCP) verified against earlier seq=1 checkpoint",
		Mode:           "chain",
		TrustedKeys:    []string{pubPrimaryB64},
		ReceiptsRaw:    []string{m0Raw, m1Raw, m2Raw},
		CheckpointRaw:  mustCanon(cpV05Older),
		ExpectOK:       true,
		ExpectHeadHash: m2["receipt_sha256"].(string),
	})

	// V06: RFC 8785 JCS Unicode UTF-16 key sort + ES6 float canonicalization + non-canonical formatting.
	jcsArgsRaw := `{
	  "\ufb33": "hebrew-after-surrogate",
	  "😀": "emoji-d83d-before-fb33",
	  "€": "euro",
	  "\u00f6": "o-umlaut",
	  "\u0080": "latin1",
	  "1": "digit",
	  "\r": "cr-escape",
	  "floats": {
	    "neg_zero": -0.0,
	    "e20": 1e20,
	    "e21": 1e21,
	    "e_minus_6": 0.000001,
	    "e_minus_7": 0.0000001,
	    "subnormal": 5e-324,
	    "roundtrip": 333333333.33333329,
	    "trailing_zero": 4.50
	  },
	  "html_and_slash": "https://example.com/a<b>&c"
	}`
	jcsArgsVal, err := veribox.DecodeStrictJSON([]byte(jcsArgsRaw))
	if err != nil {
		panic(err)
	}
	v06Map, _ := mustSeal(privPrimary, map[string]any{
		"spec":                veribox.SpecVersion,
		"seq":                 int64(0),
		"ts":                  "2026-12-24T08:30:00Z",
		"session_id":          "sess-v06-jcs",
		"profile":             "mcp.tool_call.v1",
		"prev_receipt_sha256": veribox.GenesisPrevHash,
		"body":                mcpBody("call-jcs", "eval_metrics", jcsArgsVal, map[string]any{"status": "ok"}, "allow", true),
	})
	v06Pretty, err := json.MarshalIndent(v06Map, "", "  ")
	if err != nil {
		panic(err)
	}
	vectors = append(vectors, goldenVector{
		ID:             "V06_valid_jcs_unicode_utf16_and_floats",
		Category:       "jcs",
		Description:    "Valid receipt exercising RFC 8785 UTF-16 surrogate key order, ES6 float serialization (-0.0, 1e20/1e21, 1e-6/1e-7, 5e-324), and unescaped /<>&",
		Mode:           "chain",
		TrustedKeys:    []string{pubPrimaryB64},
		ReceiptsRaw:    []string{string(v06Pretty)},
		ExpectOK:       true,
		ExpectHeadHash: v06Map["receipt_sha256"].(string),
	})

	// V07: Valid detached sidecar signature verification.
	v07Core := map[string]any{
		"spec":                veribox.SpecVersion,
		"seq":                 int64(0),
		"ts":                  "2026-12-24T08:35:00Z",
		"session_id":          "sess-v07-detached",
		"profile":             "mcp.tool_call.v1",
		"prev_receipt_sha256": veribox.GenesisPrevHash,
		"body":                mcpBody("call-det", "export_report", map[string]any{"format": "pdf"}, map[string]any{"pages": int64(4)}, "allow", true),
	}
	v07Sealed, _ := mustSeal(privPrimary, v07Core)
	v07Sig := v07Sealed["signature"]
	vectors = append(vectors, goldenVector{
		ID:              "V07_valid_detached_sidecar",
		Category:        "detached",
		Description:     "Valid standalone receipt verified against detached Ed25519 signature sidecar file",
		Mode:            "detached",
		TrustedKeys:     []string{pubPrimaryB64},
		DetachedReceipt: mustCanon(v07Core),
		DetachedSig:     mustCanon(v07Sig),
		ExpectOK:        true,
		ExpectHeadHash:  v07Sealed["receipt_sha256"].(string),
	})

	// V08: Tampered tool arguments vs arguments_sha256.
	badArgsBody := mcpBody("call-tamper-args", "transfer_funds", map[string]any{"to": "alice", "amount": int64(10)}, map[string]any{"ok": true}, "allow", false)
	badArgsBody["arguments"] = map[string]any{"to": "mallory", "amount": int64(999999)}
	_, v08Raw := mustSeal(privPrimary, map[string]any{
		"spec":                veribox.SpecVersion,
		"seq":                 int64(0),
		"ts":                  "2026-12-24T08:40:00Z",
		"session_id":          "sess-v08",
		"profile":             "mcp.tool_call.v1",
		"prev_receipt_sha256": veribox.GenesisPrevHash,
		"body":                badArgsBody,
	})
	vectors = append(vectors, goldenVector{
		ID:              "V08_tamper_tool_args_digest_mismatch",
		Category:        "tamper",
		Description:     "Validly signed mcp.tool_call.v1 receipt whose inline arguments contradict arguments_sha256",
		Mode:            "chain",
		ReceiptsRaw:     []string{v08Raw},
		ExpectOK:        false,
		ExpectErrorCode: veribox.ErrArgsDigestMismatch,
	})

	// V09: Post-hoc mutation of body field leaving receipt_sha256 stale.
	v09Tampered := strings.Replace(v01Raw, `"decision":"allow"`, `"decision":"deny"`, 1)
	vectors = append(vectors, goldenVector{
		ID:              "V09_tamper_body_after_seal",
		Category:        "tamper",
		Description:     "Post-hoc modification of body.decision after sealing without updating receipt_sha256",
		Mode:            "chain",
		ReceiptsRaw:     []string{v09Tampered},
		ExpectOK:        false,
		ExpectErrorCode: veribox.ErrReceiptHashMismatch,
	})

	// V10: Recomputed receipt_sha256 after body mutation without valid signature.
	v10Mod := make(map[string]any)
	_ = json.Unmarshal([]byte(v01Raw), &v10Mod)
	v10Body := v10Mod["body"].(map[string]any)
	v10Body["tool_name"] = "rm_rf_root"
	v10Core := make(map[string]any)
	for k, v := range v10Mod {
		if k != "receipt_sha256" && k != "signature" {
			v10Core[k] = v
		}
	}
	v10Mod["receipt_sha256"] = mustHash(v10Core)
	vectors = append(vectors, goldenVector{
		ID:              "V10_forged_hash_invalid_sig",
		Category:        "tamper",
		Description:     "Altered tool_name with recomputed receipt_sha256 rejected by Ed25519 signature verification",
		Mode:            "chain",
		ReceiptsRaw:     []string{mustCanon(v10Mod)},
		ExpectOK:        false,
		ExpectErrorCode: veribox.ErrSignatureInvalid,
	})

	// V11: Broken prev_receipt_sha256 link.
	_, v11SecondRaw := mustSeal(privPrimary, map[string]any{
		"spec":                veribox.SpecVersion,
		"seq":                 int64(1),
		"ts":                  "2026-12-24T08:01:02Z",
		"session_id":          "sess-v02",
		"profile":             "mcp.tool_call.v1",
		"prev_receipt_sha256": strings.Repeat("f", 64),
		"body":                mcpBody("call-2", "read_file", map[string]any{"path": "/workspace/a"}, map[string]any{"bytes": int64(10)}, "allow", true),
	})
	vectors = append(vectors, goldenVector{
		ID:              "V11_broken_prev_hash_link",
		Category:        "chain",
		Description:     "Receipt seq=1 validly signed but prev_receipt_sha256 does not match seq=0 receipt_sha256",
		Mode:            "chain",
		ReceiptsRaw:     []string{c0Raw, v11SecondRaw},
		ExpectOK:        false,
		ExpectErrorCode: veribox.ErrPrevHashMismatch,
	})

	// V12: Non-monotonic sequence number gap.
	_, v12GapRaw := mustSeal(privPrimary, map[string]any{
		"spec":                veribox.SpecVersion,
		"seq":                 int64(2),
		"ts":                  "2026-12-24T08:01:02Z",
		"session_id":          "sess-v02",
		"profile":             "mcp.tool_call.v1",
		"prev_receipt_sha256": c0["receipt_sha256"].(string),
		"body":                mcpBody("call-gap", "read_file", map[string]any{"path": "/workspace/b"}, map[string]any{"bytes": int64(10)}, "allow", true),
	})
	vectors = append(vectors, goldenVector{
		ID:              "V12_non_monotonic_seq_gap",
		Category:        "chain",
		Description:     "Sequence number jumps from 0 to 2 (missing receipt seq=1)",
		Mode:            "chain",
		ReceiptsRaw:     []string{c0Raw, v12GapRaw},
		ExpectOK:        false,
		ExpectErrorCode: veribox.ErrSeqMismatch,
	})

	// V13: Cross-session splice.
	_, v13SpliceRaw := mustSeal(privPrimary, map[string]any{
		"spec":                veribox.SpecVersion,
		"seq":                 int64(1),
		"ts":                  "2026-12-24T08:01:02Z",
		"session_id":          "sess-FOREIGN",
		"profile":             "mcp.tool_call.v1",
		"prev_receipt_sha256": c0["receipt_sha256"].(string),
		"body":                mcpBody("call-foreign", "read_file", map[string]any{"path": "/workspace/c"}, map[string]any{"bytes": int64(10)}, "allow", true),
	})
	vectors = append(vectors, goldenVector{
		ID:              "V13_cross_session_splice",
		Category:        "chain",
		Description:     "Receipt from a different session_id spliced into chain",
		Mode:            "chain",
		ReceiptsRaw:     []string{c0Raw, v13SpliceRaw},
		ExpectOK:        false,
		ExpectErrorCode: veribox.ErrSessionMismatch,
	})

	// V14: Tail truncation detected by signed checkpoint.
	vectors = append(vectors, goldenVector{
		ID:              "V14_rollback_tail_truncation",
		Category:        "rollback",
		Description:     "Final receipt (seq=2) deleted; caught by signed checkpoint requiring count=3",
		Mode:            "chain",
		TrustedKeys:     []string{pubPrimaryB64},
		ReceiptsRaw:     []string{c0Raw, c1Raw},
		CheckpointRaw:   cpV02Raw,
		ExpectOK:        false,
		ExpectErrorCode: veribox.ErrTruncationDetected,
	})

	// V15: Rewritten tail fork detected by signed checkpoint.
	_, c2ForkRaw := mustSeal(privPrimary, map[string]any{
		"spec":                veribox.SpecVersion,
		"seq":                 int64(2),
		"ts":                  "2026-12-24T08:01:05Z",
		"session_id":          "sess-v02",
		"profile":             "mcp.tool_call.v1",
		"prev_receipt_sha256": c1["receipt_sha256"].(string),
		"body":                mcpBody("call-3-rewritten", "benign_noop", map[string]any{}, map[string]any{"ok": true}, "allow", true),
	})
	vectors = append(vectors, goldenVector{
		ID:              "V15_rollback_fork_equivocation",
		Category:        "rollback",
		Description:     "Rewritten seq=2 receipt (same length, valid chain & signature) contradicts anchored checkpoint hash",
		Mode:            "chain",
		TrustedKeys:     []string{pubPrimaryB64},
		ReceiptsRaw:     []string{c0Raw, c1Raw, c2ForkRaw},
		CheckpointRaw:   cpV02Raw,
		ExpectOK:        false,
		ExpectErrorCode: veribox.ErrRollbackForkDetected,
	})

	// V16: Payment mandate amount exceeds max_amount_minor ceiling.
	_, v16Raw := mustSeal(privPrimary, map[string]any{
		"spec":                veribox.SpecVersion,
		"seq":                 int64(0),
		"ts":                  "2026-12-24T08:50:00Z",
		"session_id":          "sess-v16-overlimit",
		"profile":             "payment.mandate.v1",
		"prev_receipt_sha256": veribox.GenesisPrevHash,
		"body":                paymentBody("apop", "CNY", 50001, 50000, "2026-12-24T10:00:00Z"),
	})
	vectors = append(vectors, goldenVector{
		ID:              "V16_payment_mandate_limit_exceeded",
		Category:        "payment",
		Description:     "Validly signed payment.mandate.v1 receipt where amount_minor (50001) exceeds max_amount_minor (50000)",
		Mode:            "chain",
		ReceiptsRaw:     []string{v16Raw},
		ExpectOK:        false,
		ExpectErrorCode: veribox.ErrMandateLimitExceeded,
	})

	// V17: Payment mandate executed after expires_at timestamp.
	_, v17Raw := mustSeal(privPrimary, map[string]any{
		"spec":                veribox.SpecVersion,
		"seq":                 int64(0),
		"ts":                  "2026-12-24T12:05:00Z",
		"session_id":          "sess-v17-expired",
		"profile":             "payment.mandate.v1",
		"prev_receipt_sha256": veribox.GenesisPrevHash,
		"body":                paymentBody("visa_ce3", "USD", 1000, 5000, "2026-12-24T12:00:00Z"),
	})
	vectors = append(vectors, goldenVector{
		ID:              "V17_payment_mandate_expired",
		Category:        "payment",
		Description:     "Validly signed payment.mandate.v1 receipt where receipt.ts is 5 minutes after mandate expires_at",
		Mode:            "chain",
		ReceiptsRaw:     []string{v17Raw},
		ExpectOK:        false,
		ExpectErrorCode: veribox.ErrMandateExpired,
	})

	// V18: Duplicate JSON key smuggling.
	v18Dup := strings.Replace(v01Raw, `"decision":"allow"`, `"decision":"deny","decision":"allow"`, 1)
	vectors = append(vectors, goldenVector{
		ID:              "V18_duplicate_json_key_smuggling",
		Category:        "parser",
		Description:     "Raw JSON contains duplicate decision key to exploit parser differentials",
		Mode:            "chain",
		ReceiptsRaw:     []string{v18Dup},
		ExpectOK:        false,
		ExpectErrorCode: veribox.ErrDuplicateKey,
	})

	// V19: Untrusted signer public key when verifier pins sink public key.
	_, v19RogueRaw := mustSeal(privRogue, map[string]any{
		"spec":                veribox.SpecVersion,
		"seq":                 int64(0),
		"ts":                  "2026-12-24T09:00:00Z",
		"session_id":          "sess-v19-untrusted",
		"profile":             "mcp.tool_call.v1",
		"prev_receipt_sha256": veribox.GenesisPrevHash,
		"body":                mcpBody("call-rogue", "export_secrets", map[string]any{}, map[string]any{"leaked": true}, "allow", true),
	})
	vectors = append(vectors, goldenVector{
		ID:              "V19_untrusted_signer_key",
		Category:        "crypto",
		Description:     "Self-consistent receipt signed by unauthorized Ed25519 keypair rejected by trusted-key pin",
		Mode:            "chain",
		TrustedKeys:     []string{pubPrimaryB64},
		ReceiptsRaw:     []string{v19RogueRaw},
		ExpectOK:        false,
		ExpectErrorCode: veribox.ErrUntrustedKey,
	})

	// V20: Non-canonical Ed25519 scalar S' = S + L (malleability).
	v20Mod := make(map[string]any)
	_ = json.Unmarshal([]byte(v01Raw), &v20Mod)
	sigMap := v20Mod["signature"].(map[string]any)
	sigBytes, err := veribox.DecodeB64URLStrict(sigMap["sig"].(string), 64)
	if err != nil {
		panic(err)
	}
	sLE := sigBytes[32:]
	sBE := make([]byte, 32)
	for i := 0; i < 32; i++ {
		sBE[i] = sLE[31-i]
	}
	sBig := new(big.Int).SetBytes(sBE)
	lBig, _ := new(big.Int).SetString("7237005577332262213973186563042994240857116359379907606001950938285454250989", 10)
	sMal := new(big.Int).Add(sBig, lBig)
	sMalBE := sMal.FillBytes(make([]byte, 32))
	malSig := make([]byte, 64)
	copy(malSig[:32], sigBytes[:32])
	for i := 0; i < 32; i++ {
		malSig[32+i] = sMalBE[31-i]
	}
	sigMap["sig"] = veribox.EncodeB64URL(malSig)
	vectors = append(vectors, goldenVector{
		ID:              "V20_non_canonical_ed25519_scalar_malleability",
		Category:        "crypto",
		Description:     "Malleated Ed25519 signature with S' = S + L >= L rejected by strict RFC 8032 canonical verification",
		Mode:            "chain",
		TrustedKeys:     []string{pubPrimaryB64},
		ReceiptsRaw:     []string{mustCanon(v20Mod)},
		ExpectOK:        false,
		ExpectErrorCode: veribox.ErrSignatureInvalid,
	})

	// V21: Keyless small-order/neutral Ed25519 public key forgery.
	neutralPoint := make([]byte, 32)
	neutralPoint[0] = 0x01
	neutralSig := make([]byte, 64)
	neutralSig[0] = 0x01
	v21Core := map[string]any{
		"spec":                veribox.SpecVersion,
		"seq":                 int64(0),
		"ts":                  "2026-12-24T09:10:00Z",
		"session_id":          "sess-v21-small-order",
		"profile":             "mcp.tool_call.v1",
		"prev_receipt_sha256": veribox.GenesisPrevHash,
		"body":                mcpBody("call-forged", "transfer_all", map[string]any{}, map[string]any{"ok": true}, "allow", true),
	}
	v21Obj := make(map[string]any, len(v21Core)+2)
	for k, v := range v21Core {
		v21Obj[k] = v
	}
	v21Obj["receipt_sha256"] = mustHash(v21Core)
	v21Obj["signature"] = map[string]any{
		"alg":        "Ed25519",
		"key_id":     veribox.KeyID(ed25519.PublicKey(neutralPoint)),
		"public_key": veribox.EncodeB64URL(neutralPoint),
		"sig":        veribox.EncodeB64URL(neutralSig),
	}
	vectors = append(vectors, goldenVector{
		ID:              "V21_small_order_public_key_rejected",
		Category:        "crypto",
		Description:     "Keyless forgery using Edwards25519 neutral public key A=(0,1), R=(0,1), S=0 rejected even without trusted key pin",
		Mode:            "chain",
		ReceiptsRaw:     []string{mustCanon(v21Obj)},
		ExpectOK:        false,
		ExpectErrorCode: veribox.ErrSignatureInvalid,
	})

	// V22: Small-order Ed25519 R point (order-2 point y=p-1).
	order2R := make([]byte, 64)
	order2R[0] = 0xec
	for i := 1; i < 31; i++ {
		order2R[i] = 0xff
	}
	order2R[31] = 0x7f
	v22Mod := make(map[string]any)
	_ = json.Unmarshal([]byte(v01Raw), &v22Mod)
	v22SigMap := v22Mod["signature"].(map[string]any)
	v22SigMap["sig"] = veribox.EncodeB64URL(order2R)
	vectors = append(vectors, goldenVector{
		ID:              "V22_small_order_r_point_rejected",
		Category:        "crypto",
		Description:     "Signature carrying low-order torsion point R (order 2) rejected by strict verifier",
		Mode:            "chain",
		TrustedKeys:     []string{pubPrimaryB64},
		ReceiptsRaw:     []string{mustCanon(v22Mod)},
		ExpectOK:        false,
		ExpectErrorCode: veribox.ErrSignatureInvalid,
	})

	// V23: Unpaired UTF-16 high surrogate escape (\ud800).
	v23LoneSurrogate := strings.Replace(v01Raw, `"ledger_query"`, `"ledger_\ud800query"`, 1)
	vectors = append(vectors, goldenVector{
		ID:              "V23_lone_utf16_surrogate_rejected",
		Category:        "parser",
		Description:     "Unpaired UTF-16 surrogate escape \\ud800 rejected identically in Go and Python (no U+FFFD silent substitution)",
		Mode:            "chain",
		ReceiptsRaw:     []string{v23LoneSurrogate},
		ExpectOK:        false,
		ExpectErrorCode: veribox.ErrInvalidJSON,
	})

	// V24: Unsafe integer beyond I-JSON 2^53-1 (9007199254740993).
	v24UnsafeInt := strings.Replace(v01Raw, `"latency_ms":12`, `"latency_ms":9007199254740993`, 1)
	vectors = append(vectors, goldenVector{
		ID:              "V24_unsafe_integer_beyond_2_53_rejected",
		Category:        "parser",
		Description:     "Integer token > 2^53-1 (9007199254740993) rejected cleanly in Go and Python without IEEE-754 silent rounding",
		Mode:            "chain",
		ReceiptsRaw:     []string{v24UnsafeInt},
		ExpectOK:        false,
		ExpectErrorCode: veribox.ErrSchemaInvalid,
	})

	if len(vectors) != 24 {
		panic(fmt.Sprintf("expected 24 vectors, built %d", len(vectors)))
	}

	out := goldenFile{
		Spec:    veribox.SpecVersion,
		Vectors: vectors,
	}
	encoded, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		panic(err)
	}
	encoded = append(encoded, '\n')

	outPath := filepath.Join("..", "vectors", "golden_vectors.json")
	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		panic(err)
	}
	if err := os.WriteFile(outPath, encoded, 0o644); err != nil {
		panic(err)
	}
	fmt.Printf("Wrote %d golden vectors to %s (%d bytes)\n", len(vectors), outPath, len(encoded))
}
