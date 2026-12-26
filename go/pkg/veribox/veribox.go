// SPDX-License-Identifier: Apache-2.0

package veribox

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var rfc3339UTCRe = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$`)

const (
	SpecVersion      = "veribox/v0.1"
	GenesisPrevHash  = "0000000000000000000000000000000000000000000000000000000000000000"
	ReceiptDomain    = "veribox:v0.1:receipt\x00"
	CheckpointDomain = "veribox:v0.1:checkpoint\x00"
	MaxSafeInt       = int64(9007199254740991) // 2^53 - 1
)

// Normative verification error codes (SPEC_V0_1.md Section 7).
const (
	ErrInvalidJSON          = "ERR_INVALID_JSON"
	ErrDuplicateKey         = "ERR_DUPLICATE_KEY"
	ErrSchemaInvalid        = "ERR_SCHEMA_INVALID"
	ErrSeqMismatch          = "ERR_SEQ_MISMATCH"
	ErrSessionMismatch      = "ERR_SESSION_MISMATCH"
	ErrPrevHashMismatch     = "ERR_PREV_HASH_MISMATCH"
	ErrReceiptHashMismatch  = "ERR_RECEIPT_HASH_MISMATCH"
	ErrKeyIDMismatch        = "ERR_KEY_ID_MISMATCH"
	ErrUntrustedKey         = "ERR_UNTRUSTED_KEY"
	ErrSignatureInvalid     = "ERR_SIGNATURE_INVALID"
	ErrProfileInvalid       = "ERR_PROFILE_INVALID"
	ErrArgsDigestMismatch   = "ERR_ARGS_DIGEST_MISMATCH"
	ErrMandateLimitExceeded = "ERR_MANDATE_LIMIT_EXCEEDED"
	ErrMandateExpired       = "ERR_MANDATE_EXPIRED"
	ErrCheckpointInvalid    = "ERR_CHECKPOINT_INVALID"
	ErrTruncationDetected   = "ERR_TRUNCATION_DETECTED"
	ErrRollbackForkDetected = "ERR_ROLLBACK_FORK_DETECTED"
)

// VerifyError represents a deterministic verification failure.
type VerifyError struct {
	Code    string `json:"code"`
	Seq     int64  `json:"seq"`
	Message string `json:"message"`
}

func (e *VerifyError) Error() string {
	if e.Seq >= 0 {
		return fmt.Sprintf("%s (seq=%d): %s", e.Code, e.Seq, e.Message)
	}
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

// KeyPair represents an Ed25519 keypair serialized with unpadded base64url.
type KeyPair struct {
	Alg        string `json:"alg"`
	KeyID      string `json:"key_id"`
	PublicKey  string `json:"public_key"`
	PrivateKey string `json:"private_key"` // 32-byte seed, base64url unpadded
}

// GenerateKeyPair creates a fresh Ed25519 keypair.
func GenerateKeyPair() (*KeyPair, ed25519.PrivateKey, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	return KeyPairFromSeed(priv.Seed()), priv, nil
}

// KeyPairFromSeed derives a KeyPair from a 32-byte Ed25519 seed.
func KeyPairFromSeed(seed []byte) *KeyPair {
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	return &KeyPair{
		Alg:        "Ed25519",
		KeyID:      KeyID(pub),
		PublicKey:  EncodeB64URL(pub),
		PrivateKey: EncodeB64URL(seed),
	}
}

// PrivateKeyFromB64Seed decodes a base64url-encoded 32-byte Ed25519 seed.
func PrivateKeyFromB64Seed(seedB64 string) (ed25519.PrivateKey, error) {
	seed, err := DecodeB64URLStrict(seedB64, ed25519.SeedSize)
	if err != nil {
		return nil, err
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// KeyID computes "ed25519:" + lower_hex(SHA-256(pub))[:16].
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return "ed25519:" + hex.EncodeToString(sum[:8])
}

// EncodeB64URL encodes raw bytes as unpadded base64url (RFC 4648 Section 5).
func EncodeB64URL(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

// DecodeB64URLStrict decodes an unpadded base64url string of exact expected byte length.
func DecodeB64URLStrict(s string, expectedLen int) ([]byte, error) {
	if strings.ContainsRune(s, '=') {
		return nil, fmt.Errorf("padding not permitted in base64url")
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, err
	}
	if len(raw) != expectedLen {
		return nil, fmt.Errorf("expected %d bytes, got %d", expectedLen, len(raw))
	}
	return raw, nil
}

// SHA256Hex computes lowercase 64-character hex SHA-256 of b.
func SHA256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// CanonicalSHA256 computes SHA256Hex(JCS(v)).
func CanonicalSHA256(v any) (string, error) {
	canon, err := Canonicalize(v)
	if err != nil {
		return "", err
	}
	return SHA256Hex(canon), nil
}

// SignatureObject represents the detached-semantic Ed25519 signature envelope.
type SignatureObject struct {
	Alg       string `json:"alg"`
	KeyID     string `json:"key_id"`
	PublicKey string `json:"public_key"`
	Sig       string `json:"sig"`
}

// SealReceipt computes receipt_sha256 and Ed25519 signature over JCS(core) and
// returns a new map containing all core fields plus receipt_sha256 and signature.
func SealReceipt(priv ed25519.PrivateKey, core map[string]any) (map[string]any, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("invalid Ed25519 private key length %d", len(priv))
	}
	cleanCore := make(map[string]any, len(core))
	for k, v := range core {
		if k == "receipt_sha256" || k == "signature" {
			continue
		}
		cleanCore[k] = v
	}
	coreBytes, err := Canonicalize(cleanCore)
	if err != nil {
		return nil, err
	}
	digest := SHA256Hex(coreBytes)
	pub := priv.Public().(ed25519.PublicKey)

	signingInput := make([]byte, 0, len(ReceiptDomain)+len(coreBytes))
	signingInput = append(signingInput, ReceiptDomain...)
	signingInput = append(signingInput, coreBytes...)
	sig := ed25519.Sign(priv, signingInput)

	out := make(map[string]any, len(cleanCore)+2)
	for k, v := range cleanCore {
		out[k] = v
	}
	out["receipt_sha256"] = digest
	out["signature"] = map[string]any{
		"alg":        "Ed25519",
		"key_id":     KeyID(pub),
		"public_key": EncodeB64URL(pub),
		"sig":        EncodeB64URL(sig),
	}
	return out, nil
}

// SealCheckpoint creates a signed checkpoint anchor for anti-truncation and rollback detection.
func SealCheckpoint(priv ed25519.PrivateKey, sessionID string, count, headSeq int64, headHash, sealedAt string) (map[string]any, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("invalid Ed25519 private key length %d", len(priv))
	}
	core := map[string]any{
		"spec":                SpecVersion,
		"type":                "checkpoint",
		"session_id":          sessionID,
		"count":               count,
		"head_seq":            headSeq,
		"head_receipt_sha256": headHash,
		"sealed_at":           sealedAt,
	}
	coreBytes, err := Canonicalize(core)
	if err != nil {
		return nil, err
	}
	pub := priv.Public().(ed25519.PublicKey)
	signingInput := make([]byte, 0, len(CheckpointDomain)+len(coreBytes))
	signingInput = append(signingInput, CheckpointDomain...)
	signingInput = append(signingInput, coreBytes...)
	sig := ed25519.Sign(priv, signingInput)

	core["signature"] = map[string]any{
		"alg":        "Ed25519",
		"key_id":     KeyID(pub),
		"public_key": EncodeB64URL(pub),
		"sig":        EncodeB64URL(sig),
	}
	return core, nil
}

// VerifyOptions configures chain and receipt verification.
type VerifyOptions struct {
	TrustedPublicKeys []string
	CheckpointJSON    []byte
}

// ReceiptSummary summarizes one verified receipt.
type ReceiptSummary struct {
	Seq            int64  `json:"seq"`
	SessionID      string `json:"session_id"`
	Profile        string `json:"profile"`
	Timestamp      string `json:"ts"`
	ReceiptSHA256  string `json:"receipt_sha256"`
	KeyID          string `json:"key_id"`
	UnpinnedSigner bool   `json:"unpinned_signer"`
}

// ChainResult summarizes a verified receipt chain.
type ChainResult struct {
	OK               bool             `json:"ok"`
	SessionID        string           `json:"session_id"`
	Count            int64            `json:"count"`
	HeadSeq          int64            `json:"head_seq"`
	HeadReceiptHash  string           `json:"head_receipt_sha256"`
	CheckpointPassed bool             `json:"checkpoint_verified"`
	UnpinnedSigner   bool             `json:"unpinned_signer"`
	Receipts         []ReceiptSummary `json:"receipts"`
}

// CheckpointInfo holds parsed, verified checkpoint fields.
type CheckpointInfo struct {
	SessionID         string `json:"session_id"`
	Count             int64  `json:"count"`
	HeadSeq           int64  `json:"head_seq"`
	HeadReceiptSHA256 string `json:"head_receipt_sha256"`
	SealedAt          string `json:"sealed_at"`
	KeyID             string `json:"key_id"`
}

// VerifyChainJSONL splits LF-delimited JSONL bytes (ignoring empty lines) and verifies the chain.
func VerifyChainJSONL(jsonlBytes []byte, opts VerifyOptions) (*ChainResult, error) {
	lines := bytes.Split(jsonlBytes, []byte{'\n'})
	rawReceipts := make([][]byte, 0, len(lines))
	for _, line := range lines {
		trimmed := bytes.Trim(line, " \t\r\v\f")
		if len(trimmed) == 0 {
			continue
		}
		rawReceipts = append(rawReceipts, trimmed)
	}
	return VerifyChainRaw(rawReceipts, opts)
}

// VerifyChainRaw verifies an ordered slice of raw JSON receipt documents.
func VerifyChainRaw(rawReceipts [][]byte, opts VerifyOptions) (*ChainResult, error) {
	if len(rawReceipts) == 0 {
		if opts.CheckpointJSON != nil {
			cp, err := VerifyCheckpointJSON(opts.CheckpointJSON, opts)
			if err != nil {
				return nil, err
			}
			return nil, &VerifyError{Code: ErrTruncationDetected, Seq: -1, Message: fmt.Sprintf("empty log, checkpoint expects %d receipts", cp.Count)}
		}
		return nil, &VerifyError{Code: ErrSchemaInvalid, Seq: -1, Message: "receipt log contains no entries"}
	}

	trusted := makeKeySet(opts.TrustedPublicKeys)
	summaries := make([]ReceiptSummary, 0, len(rawReceipts))
	var expectedSession string
	expectedPrevHash := GenesisPrevHash

	for idx, raw := range rawReceipts {
		expectedSeq := int64(idx)
		sum, err := verifySingleReceipt(raw, expectedSeq, expectedSession, expectedPrevHash, trusted, true)
		if err != nil {
			return nil, err
		}
		if idx == 0 {
			expectedSession = sum.SessionID
		}
		expectedPrevHash = sum.ReceiptSHA256
		summaries = append(summaries, *sum)
	}

	last := summaries[len(summaries)-1]
	res := &ChainResult{
		OK:              true,
		SessionID:       expectedSession,
		Count:           int64(len(summaries)),
		HeadSeq:         last.Seq,
		HeadReceiptHash: last.ReceiptSHA256,
		UnpinnedSigner:  len(trusted) == 0,
		Receipts:        summaries,
	}

	if opts.CheckpointJSON != nil {
		cp, err := VerifyCheckpointJSON(opts.CheckpointJSON, opts)
		if err != nil {
			return nil, err
		}
		if cp.SessionID != expectedSession {
			return nil, &VerifyError{
				Code:    ErrCheckpointInvalid,
				Seq:     -1,
				Message: fmt.Sprintf("checkpoint session_id %q does not match chain session_id %q", cp.SessionID, expectedSession),
			}
		}
		if int64(len(summaries)) < cp.Count {
			return nil, &VerifyError{
				Code:    ErrTruncationDetected,
				Seq:     last.Seq,
				Message: fmt.Sprintf("log has %d receipts (head_seq=%d), checkpoint requires at least %d (head_seq=%d)", len(summaries), last.Seq, cp.Count, cp.HeadSeq),
			}
		}
		anchorReceipt := summaries[cp.HeadSeq]
		if anchorReceipt.ReceiptSHA256 != cp.HeadReceiptSHA256 {
			return nil, &VerifyError{
				Code:    ErrRollbackForkDetected,
				Seq:     cp.HeadSeq,
				Message: fmt.Sprintf("receipt at seq=%d has hash %s, checkpoint requires %s", cp.HeadSeq, anchorReceipt.ReceiptSHA256, cp.HeadReceiptSHA256),
			}
		}
		res.CheckpointPassed = true
	}

	return res, nil
}

// VerifyDetached verifies a standalone receipt JSON (which may omit signature and
// optionally receipt_sha256) against an external detached signature JSON object.
func VerifyDetached(receiptJSON, sigJSON []byte, opts VerifyOptions) (*ReceiptSummary, error) {
	val, err := DecodeStrictJSON(receiptJSON)
	if err != nil {
		return nil, err
	}
	obj, ok := val.(map[string]any)
	if !ok {
		return nil, &VerifyError{Code: ErrInvalidJSON, Seq: -1, Message: "receipt must be a JSON object"}
	}
	sigVal, err := DecodeStrictJSON(sigJSON)
	if err != nil {
		return nil, err
	}
	sigObj, ok := sigVal.(map[string]any)
	if !ok {
		return nil, &VerifyError{Code: ErrInvalidJSON, Seq: -1, Message: "detached signature must be a JSON object"}
	}

	merged := make(map[string]any, len(obj)+2)
	for k, v := range obj {
		merged[k] = v
	}
	merged["signature"] = sigObj
	if _, hasHash := merged["receipt_sha256"]; !hasHash {
		core := make(map[string]any, len(obj))
		for k, v := range obj {
			if k == "receipt_sha256" || k == "signature" {
				continue
			}
			core[k] = v
		}
		h, err := CanonicalSHA256(core)
		if err != nil {
			return nil, err
		}
		merged["receipt_sha256"] = h
	}
	trusted := makeKeySet(opts.TrustedPublicKeys)
	return verifyReceiptObject(merged, -1, "", "", trusted, false)
}

// VerifyCheckpointJSON parses and cryptographically verifies a signed checkpoint JSON document.
func VerifyCheckpointJSON(cpBytes []byte, opts VerifyOptions) (*CheckpointInfo, error) {
	val, err := DecodeStrictJSON(cpBytes)
	if err != nil {
		return nil, &VerifyError{Code: ErrCheckpointInvalid, Seq: -1, Message: err.Error()}
	}
	obj, ok := val.(map[string]any)
	if !ok {
		return nil, &VerifyError{Code: ErrCheckpointInvalid, Seq: -1, Message: "checkpoint must be a JSON object"}
	}
	spec, _ := obj["spec"].(string)
	cpType, _ := obj["type"].(string)
	sessionID, _ := obj["session_id"].(string)
	headHash, _ := obj["head_receipt_sha256"].(string)
	sealedAt, _ := obj["sealed_at"].(string)
	count, okCount := parseSafeInt(obj["count"])
	headSeq, okHead := parseSafeInt(obj["head_seq"])
	sigObj, okSig := obj["signature"].(map[string]any)

	if spec != SpecVersion || cpType != "checkpoint" || sessionID == "" ||
		!isLowerHex64(headHash) || !okCount || !okHead || headSeq < 0 ||
		count != headSeq+1 || !okSig {
		return nil, &VerifyError{Code: ErrCheckpointInvalid, Seq: -1, Message: "checkpoint schema invariant failed"}
	}
	if _, err := parseRFC3339UTC(sealedAt); err != nil {
		return nil, &VerifyError{Code: ErrCheckpointInvalid, Seq: -1, Message: "invalid checkpoint sealed_at timestamp"}
	}

	core := make(map[string]any, len(obj)-1)
	for k, v := range obj {
		if k == "signature" {
			continue
		}
		core[k] = v
	}
	coreBytes, err := Canonicalize(core)
	if err != nil {
		return nil, &VerifyError{Code: ErrCheckpointInvalid, Seq: -1, Message: err.Error()}
	}
	trusted := makeKeySet(opts.TrustedPublicKeys)
	keyID, err := verifySignatureObj(sigObj, CheckpointDomain, coreBytes, trusted, -1)
	if err != nil {
		return nil, &VerifyError{Code: ErrCheckpointInvalid, Seq: -1, Message: err.Error()}
	}
	return &CheckpointInfo{
		SessionID:         sessionID,
		Count:             count,
		HeadSeq:           headSeq,
		HeadReceiptSHA256: headHash,
		SealedAt:          sealedAt,
		KeyID:             keyID,
	}, nil
}

func verifySingleReceipt(raw []byte, expectedSeq int64, expectedSession, expectedPrevHash string, trusted map[string]struct{}, checkChain bool) (*ReceiptSummary, error) {
	val, err := DecodeStrictJSON(raw)
	if err != nil {
		if ve, ok := err.(*VerifyError); ok {
			ve.Seq = expectedSeq
		}
		return nil, err
	}
	obj, ok := val.(map[string]any)
	if !ok {
		return nil, &VerifyError{Code: ErrInvalidJSON, Seq: expectedSeq, Message: "receipt must be a JSON object"}
	}
	return verifyReceiptObject(obj, expectedSeq, expectedSession, expectedPrevHash, trusted, checkChain)
}

func verifyReceiptObject(obj map[string]any, expectedSeq int64, expectedSession, expectedPrevHash string, trusted map[string]struct{}, checkChain bool) (*ReceiptSummary, error) {
	errSeq := expectedSeq
	spec, okSpec := obj["spec"].(string)
	seq, okSeq := parseSafeInt(obj["seq"])
	if okSeq && errSeq < 0 {
		errSeq = seq
	}
	tsStr, okTS := obj["ts"].(string)
	sessionID, okSess := obj["session_id"].(string)
	profile, okProf := obj["profile"].(string)
	prevHash, okPrev := obj["prev_receipt_sha256"].(string)
	body, okBody := obj["body"].(map[string]any)
	receiptHash, okHash := obj["receipt_sha256"].(string)
	sigObj, okSig := obj["signature"].(map[string]any)

	if !okSpec || spec != SpecVersion || !okSeq || seq < 0 || !okTS || !okSess || sessionID == "" ||
		!okProf || profile == "" || !okPrev || !isLowerHex64(prevHash) || !okBody ||
		!okHash || !isLowerHex64(receiptHash) || !okSig {
		return nil, &VerifyError{Code: ErrSchemaInvalid, Seq: errSeq, Message: "missing or invalid required receipt envelope field"}
	}
	receiptTime, err := parseRFC3339UTC(tsStr)
	if err != nil {
		return nil, &VerifyError{Code: ErrSchemaInvalid, Seq: seq, Message: "invalid RFC 3339 UTC timestamp"}
	}
	for _, field := range []string{"alg", "key_id", "public_key", "sig"} {
		if _, ok := sigObj[field].(string); !ok {
			return nil, &VerifyError{Code: ErrSchemaInvalid, Seq: seq, Message: "signature." + field + " missing"}
		}
	}

	if checkChain {
		if expectedSession != "" && sessionID != expectedSession {
			return nil, &VerifyError{
				Code:    ErrSessionMismatch,
				Seq:     seq,
				Message: fmt.Sprintf("expected session_id %q, got %q", expectedSession, sessionID),
			}
		}
		if seq != expectedSeq {
			return nil, &VerifyError{
				Code:    ErrSeqMismatch,
				Seq:     seq,
				Message: fmt.Sprintf("expected seq %d, got %d", expectedSeq, seq),
			}
		}
		if prevHash != expectedPrevHash {
			return nil, &VerifyError{
				Code:    ErrPrevHashMismatch,
				Seq:     seq,
				Message: fmt.Sprintf("expected prev_receipt_sha256 %s, got %s", expectedPrevHash, prevHash),
			}
		}
	}

	core := make(map[string]any, len(obj))
	for k, v := range obj {
		if k == "receipt_sha256" || k == "signature" {
			continue
		}
		core[k] = v
	}
	coreBytes, err := Canonicalize(core)
	if err != nil {
		if ve, ok := err.(*VerifyError); ok {
			ve.Seq = seq
		}
		return nil, err
	}
	computedHash := SHA256Hex(coreBytes)
	if computedHash != receiptHash {
		return nil, &VerifyError{
			Code:    ErrReceiptHashMismatch,
			Seq:     seq,
			Message: fmt.Sprintf("computed receipt_sha256 %s does not match %s", computedHash, receiptHash),
		}
	}

	keyID, err := verifySignatureObj(sigObj, ReceiptDomain, coreBytes, trusted, seq)
	if err != nil {
		return nil, err
	}

	if err := validateProfile(profile, body, receiptTime, seq); err != nil {
		return nil, err
	}

	return &ReceiptSummary{
		Seq:            seq,
		SessionID:      sessionID,
		Profile:        profile,
		Timestamp:      tsStr,
		ReceiptSHA256:  receiptHash,
		KeyID:          keyID,
		UnpinnedSigner: len(trusted) == 0,
	}, nil
}

func verifySignatureObj(sigObj map[string]any, domain string, coreBytes []byte, trusted map[string]struct{}, seq int64) (string, error) {
	alg, _ := sigObj["alg"].(string)
	if alg != "Ed25519" {
		return "", &VerifyError{Code: ErrSignatureInvalid, Seq: seq, Message: fmt.Sprintf("unsupported signature algorithm %q", alg)}
	}
	keyID, _ := sigObj["key_id"].(string)
	pubStr, _ := sigObj["public_key"].(string)
	sigStr, _ := sigObj["sig"].(string)

	pubBytes, err := DecodeB64URLStrict(pubStr, ed25519.PublicKeySize)
	if err != nil {
		return "", &VerifyError{Code: ErrSignatureInvalid, Seq: seq, Message: fmt.Sprintf("invalid public_key: %v", err)}
	}
	sigBytes, err := DecodeB64URLStrict(sigStr, ed25519.SignatureSize)
	if err != nil {
		return "", &VerifyError{Code: ErrSignatureInvalid, Seq: seq, Message: fmt.Sprintf("invalid sig: %v", err)}
	}

	if isSmallOrderOrNonCanonicalPoint(pubBytes) {
		return "", &VerifyError{Code: ErrSignatureInvalid, Seq: seq, Message: "small-order or non-canonical Ed25519 public key rejected"}
	}
	if isSmallOrderOrNonCanonicalPoint(sigBytes[:32]) {
		return "", &VerifyError{Code: ErrSignatureInvalid, Seq: seq, Message: "small-order or non-canonical Ed25519 R point rejected"}
	}

	expectedKeyID := KeyID(ed25519.PublicKey(pubBytes))
	if keyID != expectedKeyID {
		return "", &VerifyError{Code: ErrKeyIDMismatch, Seq: seq, Message: fmt.Sprintf("key_id %q does not match derived %q", keyID, expectedKeyID)}
	}
	if len(trusted) > 0 {
		if _, ok := trusted[pubStr]; !ok {
			return "", &VerifyError{Code: ErrUntrustedKey, Seq: seq, Message: fmt.Sprintf("public_key %s is not in trusted key set", keyID)}
		}
	}

	signingInput := make([]byte, 0, len(domain)+len(coreBytes))
	signingInput = append(signingInput, domain...)
	signingInput = append(signingInput, coreBytes...)

	if !ed25519.Verify(ed25519.PublicKey(pubBytes), signingInput, sigBytes) {
		return "", &VerifyError{Code: ErrSignatureInvalid, Seq: seq, Message: "Ed25519 signature verification failed"}
	}
	return keyID, nil
}

// smallOrderPoints enumerates all 8 canonical Edwards25519 torsion points
// (orders 1, 2, 4, 8 where [8]P == Neutral) plus non-canonical x=0, sign=1 twins.
var smallOrderPoints = [][32]byte{
	{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
	{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80},
	{0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
	{0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80},
	{0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98, 0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x05},
	{0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98, 0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x85},
	{0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67, 0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0x7a},
	{0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67, 0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0xfa},
	{0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f},
	{0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
}

func isSmallOrderOrNonCanonicalPoint(b []byte) bool {
	if len(b) != 32 {
		return true
	}
	// Reject non-canonical y >= p = 2^255 - 19 (little-endian: bytes 1..30 == 0xff, byte 31&0x7f == 0x7f, byte 0 >= 0xed).
	if (b[31] & 0x7f) == 0x7f {
		allFF := true
		for i := 1; i < 31; i++ {
			if b[i] != 0xff {
				allFF = false
				break
			}
		}
		if allFF && b[0] >= 0xed {
			return true
		}
	}
	var arr [32]byte
	copy(arr[:], b)
	for i := range smallOrderPoints {
		if arr == smallOrderPoints[i] {
			return true
		}
	}
	return false
}

func validateProfile(profile string, body map[string]any, receiptTime time.Time, seq int64) error {
	switch profile {
	case "mcp.tool_call.v1":
		return validateMCPToolCall(body, seq)
	case "payment.mandate.v1":
		return validatePaymentMandate(body, receiptTime, seq)
	default:
		return nil
	}
}

func validateMCPToolCall(body map[string]any, seq int64) error {
	for _, field := range []string{"mcp_protocol_version", "server_name", "tool_name", "call_id", "policy_id"} {
		s, ok := body[field].(string)
		if !ok || s == "" {
			return &VerifyError{Code: ErrProfileInvalid, Seq: seq, Message: fmt.Sprintf("mcp.tool_call.v1 missing or empty string %q", field)}
		}
	}
	argsHash, okArgs := body["arguments_sha256"].(string)
	resHash, okRes := body["result_sha256"].(string)
	if !okArgs || !isLowerHex64(argsHash) || !okRes || !isLowerHex64(resHash) {
		return &VerifyError{Code: ErrProfileInvalid, Seq: seq, Message: "mcp.tool_call.v1 requires 64-hex arguments_sha256 and result_sha256"}
	}
	decision, _ := body["decision"].(string)
	if decision != "allow" && decision != "deny" && decision != "require_approval" {
		return &VerifyError{Code: ErrProfileInvalid, Seq: seq, Message: fmt.Sprintf("mcp.tool_call.v1 invalid decision %q", decision)}
	}
	if rawErr, exists := body["is_error"]; exists {
		if _, ok := rawErr.(bool); !ok {
			return &VerifyError{Code: ErrProfileInvalid, Seq: seq, Message: "mcp.tool_call.v1 is_error must be boolean"}
		}
	}
	if rawLat, exists := body["latency_ms"]; exists {
		lat, ok := parseSafeInt(rawLat)
		if !ok || lat < 0 {
			return &VerifyError{Code: ErrProfileInvalid, Seq: seq, Message: "mcp.tool_call.v1 latency_ms must be non-negative integer"}
		}
	}
	if args, exists := body["arguments"]; exists {
		computed, err := CanonicalSHA256(args)
		if err != nil {
			return &VerifyError{Code: ErrProfileInvalid, Seq: seq, Message: err.Error()}
		}
		if computed != argsHash {
			return &VerifyError{
				Code:    ErrArgsDigestMismatch,
				Seq:     seq,
				Message: fmt.Sprintf("arguments digest %s does not match arguments_sha256 %s", computed, argsHash),
			}
		}
	}
	return nil
}

func validatePaymentMandate(body map[string]any, receiptTime time.Time, seq int64) error {
	for _, field := range []string{"mandate_id", "rail", "payee_id", "human_approval_ref"} {
		s, ok := body[field].(string)
		if !ok || s == "" {
			return &VerifyError{Code: ErrProfileInvalid, Seq: seq, Message: fmt.Sprintf("payment.mandate.v1 missing or empty string %q", field)}
		}
	}
	payerHash, okPayer := body["payer_id_hash"].(string)
	intentHash, okIntent := body["intent_sha256"].(string)
	if !okPayer || !isLowerHex64(payerHash) || !okIntent || !isLowerHex64(intentHash) {
		return &VerifyError{Code: ErrProfileInvalid, Seq: seq, Message: "payment.mandate.v1 requires 64-hex payer_id_hash and intent_sha256"}
	}
	currency, okCurr := body["currency"].(string)
	if !okCurr || !isISO4217(currency) {
		return &VerifyError{Code: ErrProfileInvalid, Seq: seq, Message: fmt.Sprintf("payment.mandate.v1 invalid currency %q", currency)}
	}
	amount, okAmt := parseSafeInt(body["amount_minor"])
	maxAmount, okMax := parseSafeInt(body["max_amount_minor"])
	if !okAmt || !okMax || maxAmount < 0 {
		return &VerifyError{Code: ErrProfileInvalid, Seq: seq, Message: "payment.mandate.v1 invalid amount_minor or max_amount_minor"}
	}
	expStr, okExp := body["expires_at"].(string)
	if !okExp {
		return &VerifyError{Code: ErrProfileInvalid, Seq: seq, Message: "payment.mandate.v1 missing expires_at"}
	}
	expTime, err := parseRFC3339UTC(expStr)
	if err != nil {
		return &VerifyError{Code: ErrProfileInvalid, Seq: seq, Message: "payment.mandate.v1 invalid expires_at timestamp"}
	}

	if amount <= 0 || amount > maxAmount {
		return &VerifyError{
			Code:    ErrMandateLimitExceeded,
			Seq:     seq,
			Message: fmt.Sprintf("amount_minor %d violates mandate ceiling [1, %d]", amount, maxAmount),
		}
	}
	if receiptTime.After(expTime) {
		return &VerifyError{
			Code:    ErrMandateExpired,
			Seq:     seq,
			Message: fmt.Sprintf("receipt ts %s is after mandate expires_at %s", receiptTime.Format(time.RFC3339Nano), expStr),
		}
	}
	return nil
}

func makeKeySet(keys []string) map[string]struct{} {
	if len(keys) == 0 {
		return nil
	}
	m := make(map[string]struct{}, len(keys))
	for _, k := range keys {
		if k != "" {
			m[k] = struct{}{}
		}
	}
	return m
}

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < 64; i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func isISO4217(s string) bool {
	if len(s) != 3 {
		return false
	}
	for i := 0; i < 3; i++ {
		if s[i] < 'A' || s[i] > 'Z' {
			return false
		}
	}
	return true
}

func parseSafeInt(v any) (int64, bool) {
	switch n := v.(type) {
	case json.Number:
		s := string(n)
		if strings.ContainsAny(s, ".eE") {
			return 0, false
		}
		iv, err := strconv.ParseInt(s, 10, 64)
		if err != nil || iv > MaxSafeInt || iv < -MaxSafeInt {
			return 0, false
		}
		return iv, true
	case int:
		iv := int64(n)
		if iv > MaxSafeInt || iv < -MaxSafeInt {
			return 0, false
		}
		return iv, true
	case int64:
		if n > MaxSafeInt || n < -MaxSafeInt {
			return 0, false
		}
		return n, true
	default:
		return 0, false
	}
}

func parseRFC3339UTC(s string) (time.Time, error) {
	if !rfc3339UTCRe.MatchString(s) {
		return time.Time{}, fmt.Errorf("timestamp must match RFC 3339 UTC YYYY-MM-DDTHH:MM:SS(.frac)?Z")
	}
	return time.Parse(time.RFC3339Nano, s)
}
