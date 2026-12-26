# veribox Specification v0.1 (`veribox/v0.1`)

- **Status**: Draft Standard (`v0.1.0`)
- **License**: Apache-2.0
- **Format Identifier**: `veribox/v0.1`

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHALL NOT**, **SHOULD**, **SHOULD NOT**, **RECOMMENDED**, **MAY**, and **OPTIONAL** in this document are to be interpreted as described in RFC 2119.

---

## 1. Purpose and Threat Model

Autonomous AI agents execute tool calls, extract structured facts from unstructured documents, mutate external state, and initiate delegated financial transactions. Conventional application logs fail under two real-world adversarial conditions:

1. **Same-Privilege Agent Tampering**: If an agent writes its own audit trail under the same OS UID/GID (or holds its own signing key in process memory), a prompt-injected or compromised agent can delete (`unlink`), truncate (`ftruncate`), or re-sign a fabricated history.
2. **Offline Dispute Ambiguity**: When an MCP tool call, document grounding claim, or delegated agent payment is disputed days or months later, parties need a self-contained, offline-verifiable cryptographic receipt proving *what* was executed, *in what order*, *under what policy or payment mandate ceiling*, and *without silent truncation*.

`veribox` specifies:
- A deterministic receipt envelope using **RFC 8785 (JCS) Canonical JSON**, **SHA-256** hash chaining, and **Ed25519 (RFC 8032)** detached-semantic signatures.
- A **Signed Checkpoint** anchor to detect tail truncation and equivocation (rollback/fork).
- A **Cross-Privilege Append-Only Sink** architecture separating the untrusted agent from the signing key and append-only log store.
- Normative payload profiles (`mcp.tool_call.v1` and `payment.mandate.v1`) plus a zero-PII extraction grounding profile (`wire.evidence.v1`).

---

## 2. Cryptographic Primitives & Encoding

| Primitive | Standard | Encoding / Rules |
| :--- | :--- | :--- |
| Canonicalization | RFC 8785 (JCS) | UTF-8 bytes; object keys sorted by **UTF-16 code unit order**; ECMAScript ES6 `Number::toString`; no insignificant whitespace; reject `NaN`/`Infinity`, unpaired UTF-16 surrogates (`\uD800..\uDFFF`), and duplicate keys. |
| Hash | SHA-256 (FIPS 180-4) | 64-character lowercase hexadecimal string (`[0-9a-f]{64}`). |
| Signature | Ed25519 (RFC 8032 PureEdDSA) | Raw 32-byte public key and raw 64-byte signature encoded as unpadded **base64url** (RFC 4648 §5, no `=`). Verifiers **MUST** reject signatures where scalar `S >= L` (canonical check), non-canonical point encodings (`y >= p` or `x=0, sign=1`), or any of the 8 low-order Edwards25519 torsion points (`[8]A == Neutral` or `[8]R == Neutral`). |
| Key Identifier | `key_id` | `"ed25519:" + hex(SHA-256(raw_32_byte_public_key))[:16]`. |
| Timestamps | RFC 3339 UTC | Strings matching `YYYY-MM-DDTHH:MM:SS(.frac)?Z` (UTC `Z` suffix). |
| Integers | I-JSON (RFC 7493) | Integer fields (`seq`, `amount_minor`, `max_amount_minor`, `count`, `head_seq`, `latency_ms`) **MUST** be exact integers within `[-(2^53-1), +(2^53-1)]`. |

### 2.1 Domain Separation

To prevent cross-object signature substitution:

- **Receipt signing input**:
  ```
  signing_input = "veribox:v0.1:receipt\x00" || JCS(receipt_core)
  ```
- **Checkpoint signing input**:
  ```
  signing_input = "veribox:v0.1:checkpoint\x00" || JCS(checkpoint_core)
  ```

Where `||` denotes raw byte concatenation and `\x00` is a single NUL byte (`0x00`).

---

## 3. Receipt Envelope & Hash Chain

A receipt log (`.vbox.jsonl`) is a sequence of UTF-8 LF-delimited (`\n`) JSON objects. Blank lines **MAY** be ignored by stream readers; every non-empty line **MUST** parse as a single JSON object without duplicate keys at any nesting level.

### 3.1 Receipt Core (`receipt_core`)

`receipt_core` is the receipt JSON object with the top-level keys `"receipt_sha256"` and `"signature"` omitted:

```json
{
  "spec": "veribox/v0.1",
  "seq": 0,
  "ts": "2026-12-27T00:00:00Z",
  "session_id": "sess-001",
  "profile": "mcp.tool_call.v1",
  "prev_receipt_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
  "body": { }
}
```

Required fields in `receipt_core`:
- `spec` (string): MUST equal `"veribox/v0.1"`.
- `seq` (integer >= 0): Strictly monotonic 0-based sequence number within a session.
- `ts` (string): Valid RFC 3339 UTC timestamp (`Z` suffix).
- `session_id` (string): Non-empty session identifier; MUST remain constant across all receipts in a chain.
- `profile` (string): Non-empty profile identifier (e.g., `mcp.tool_call.v1`, `payment.mandate.v1`, `wire.evidence.v1`, or custom reverse-DNS profile).
- `prev_receipt_sha256` (string): 64-char lowercase hex.
  - For `seq == 0` (genesis), MUST equal `GENESIS_PREV_HASH` (`"0"` repeated 64 times).
  - For `seq == i` (`i >= 1`), MUST equal the `receipt_sha256` of receipt `i - 1`.
- `body` (object): Profile-specific JSON object.

Additional top-level extension fields inside `receipt_core` (for example, `sink_peer`) are **INCLUDED** in `JCS(receipt_core)` and therefore covered by both `receipt_sha256` and `signature`.

### 3.2 Receipt Digest and Detached-Semantic Signature

```
core_bytes     = JCS(receipt_core)
receipt_sha256 = lower_hex(SHA-256(core_bytes))
sig            = Ed25519.Sign(private_key, "veribox:v0.1:receipt\x00" || core_bytes)
```

Signature object (`signature`):
```json
{
  "alg": "Ed25519",
  "key_id": "ed25519:a1b2c3d4e5f60718",
  "public_key": "<base64url-unpadded-32-bytes>",
  "sig": "<base64url-unpadded-64-bytes>"
}
```

**Detached Sidecar Form**: Because `"receipt_sha256"` and `"signature"` are always stripped before JCS canonicalization, the exact same `signature` object can be stored either inline inside the `.vbox.jsonl` envelope or externally in a detached sidecar file (`<receipt>.sig.json`) and verified with identical mathematics.

---

## 4. Signed Checkpoint (Truncation & Rollback Detection)

A hash chain alone cannot detect tail truncation (deleting the last `k` receipts from a log). To detect both **truncation** and **history rewrite (rollback/fork)**, the sink (or an external witness) emits a signed `Checkpoint`:

```json
{
  "spec": "veribox/v0.1",
  "type": "checkpoint",
  "session_id": "sess-001",
  "count": 3,
  "head_seq": 2,
  "head_receipt_sha256": "<64-char lowercase hex>",
  "sealed_at": "2026-12-27T00:00:05Z",
  "signature": {
    "alg": "Ed25519",
    "key_id": "ed25519:...",
    "public_key": "...",
    "sig": "..."
  }
}
```

Invariants:
- `count == head_seq + 1` (for a contiguous 0-indexed session).
- `signature` signs `"veribox:v0.1:checkpoint\x00" || JCS(checkpoint_without("signature"))`.
- When verifying a chain against a verified `Checkpoint`:
  - If `len(receipts) < checkpoint.count` (or `last.seq < checkpoint.head_seq`), the verifier **MUST** fail with `ERR_TRUNCATION_DETECTED`.
  - If receipt at index `checkpoint.head_seq` has `receipt_sha256 != checkpoint.head_receipt_sha256`, the verifier **MUST** fail with `ERR_ROLLBACK_FORK_DETECTED`.
  - Note: A chain that has legitimately grown *past* an older checkpoint (`len(receipts) > checkpoint.count`) is valid **if and only if** the receipt at `checkpoint.head_seq` matches `checkpoint.head_receipt_sha256` (prefix continuity).

---

## 5. Cross-Privilege Append-Only Sink Architecture

To defeat same-UID compromise:

```
+----------------------------+       AF_UNIX (0620) / Pipe       +-------------------------------+
| Untrusted Agent Process    | ---- write-only Submission -----> | veribox sink Daemon           |
| UID: agent                 | <---- ACK {seq, sha256} --------- | UID: veribox (isolated)       |
| NO access to key or logdir |                                   | Key: 0400 (Ed25519 privkey)   |
+----------------------------+                                   | Log: 0700 dir, O_APPEND+fsync |
                                                                 | Checkpoint: atomic rename     |
                                                                 +-------------------------------+
```

Normative requirements for a conformant sink:
1. **Privilege Boundary**: The sink process **MUST** execute under a separate OS identity (UID or container/VM security boundary) from the agent. The agent **MUST NOT** have read, write, rename, or unlink permissions on the storage directory or private key.
2. **Write-Only Ingress Protocol**: Over a Unix Domain Socket (`AF_UNIX`, `SOCK_STREAM`, mode `0620`) or unidirectional pipe, the agent transmits newline-delimited JSON submissions:
   ```json
   {"session_id": "sess-001", "profile": "mcp.tool_call.v1", "body": { ... }}
   ```
   The sink rejects client-supplied `seq`, `prev_receipt_sha256`, or `signature`; the sink authoritatively assigns `seq`, UTC `ts`, `prev_receipt_sha256`, computes `receipt_sha256`, signs with its isolated Ed25519 private key, appends with `O_APPEND` + `fsync`, atomically updates `checkpoint.json`, and replies with the sealed receipt JSON line (or `{"error": "..."}`).
3. **Kernel Peer Credential Binding, Fail-Closed Restart & Session Isolation**: Where supported by the host OS (`SO_PEERCRED` on Linux via Go stdlib; optional `PeerCredFunc` resolver hook on macOS/BSD), the sink **MAY** stamp an optional `sink_peer` object (`{"uid": <int>, "gid": <int>[, "pid": <int>]}`) into `receipt_core` before hashing and signing so peer identity is bound cryptographically to the event. On daemon restart, if an existing log or checkpoint is present, the sink **MUST** fail closed by verifying chain continuity, signature trust against its own public key, and checkpoint anti-truncation before appending any new receipt. A single `SinkServer` instance locks to one `session_id`; multi-session deployments **MUST** isolate one socket/log pair per session.
4. **OS Append-Only Hardening (Defense-in-Depth)**: Deployments **SHOULD** enable immutable append-only file attributes where supported (`chattr +a` / `FS_APPEND_FL` on Linux, `chflags uappend` / `UF_APPEND` on macOS/BSD) and **MAY** periodically mirror signed `Checkpoint` objects to remote WORM storage or a transparency log.
5. **Unpinned Signer Visibility**: Verifiers **MUST** surface `unpinned_signer: true` in structured results whenever `trusted_public_keys` is omitted.

---

## 6. Payload Profiles

### 6.1 Normative Profile: `mcp.tool_call.v1`

Records an MCP (Model Context Protocol) tool invocation together with policy authorization metadata.

Required fields in `body`:
- `mcp_protocol_version` (string, non-empty, e.g. `"2025-11-25"`)
- `server_name` (string, non-empty)
- `tool_name` (string, non-empty)
- `call_id` (string, non-empty)
- `arguments_sha256` (string, 64-char lowercase hex): `lower_hex(SHA-256(JCS(arguments)))`
- `result_sha256` (string, 64-char lowercase hex): `lower_hex(SHA-256(JCS(result)))`
- `decision` (string): MUST be one of `"allow"`, `"deny"`, `"require_approval"`.
- `policy_id` (string, non-empty)

Optional fields in `body`:
- `arguments` (any JSON value): When present, verifiers **MUST** recompute `lower_hex(SHA-256(JCS(body.arguments)))` and fail with `ERR_ARGS_DIGEST_MISMATCH` if it differs from `body.arguments_sha256`.
- `is_error` (boolean)
- `latency_ms` (integer >= 0)

### 6.2 Normative Profile: `payment.mandate.v1`

Records a delegated AI agent payment execution bound to an explicit human mandate, designed for offline dispute and chargeback arbitration (compatible with UnionPay APOP four-element commitments and Visa Compelling Evidence 3.0 offline records).

Required fields in `body`:
- `mandate_id` (string, non-empty)
- `rail` (string, non-empty, e.g. `"apop"`, `"visa_ce3"`, `"sepa"`, `"ach"`, `"generic"`)
- `payer_id_hash` (string, 64-char lowercase hex): salted digest of payer/PAN token (no raw PAN)
- `payee_id` (string, non-empty): merchant or beneficiary ID
- `currency` (string): 3 uppercase ASCII letters (`[A-Z]{3}`, ISO 4217)
- `amount_minor` (integer): Payment amount in currency minor units (e.g., cents/fen). **MUST** be `> 0`.
- `max_amount_minor` (integer): Mandate ceiling in currency minor units. **MUST** be `>= 0`.
- `expires_at` (string): RFC 3339 UTC timestamp (`Z` suffix) after which the mandate is invalid.
- `intent_sha256` (string, 64-char lowercase hex): SHA-256 digest of the canonical human-approved intent / APOP four-element payload.
- `human_approval_ref` (string, non-empty): Opaque reference to human authorization proof (e.g., WebAuthn/FIDO2 assertion digest, APOP auth token ID, or Visa CE 3.0 prior-transaction binding ID).

Optional rail-specific evidence fields in `body`:
- `apop_elements` (object): e.g. `agent_id`, `merchant_id`, `order_hash`, `auth_channel`
- `ce3_evidence` (object): e.g. `device_fingerprint_sha256`, `ip_hash`, `prior_txn_ids`

Normative verification checks for `payment.mandate.v1`:
1. If `amount_minor <= 0` or `amount_minor > max_amount_minor`, fail with `ERR_MANDATE_LIMIT_EXCEEDED`.
2. If `receipt.ts > body.expires_at` (compared as UTC instants), fail with `ERR_MANDATE_EXPIRED`.

### 6.3 Extension Profile: `wire.evidence.v1` (Zero-PII Extraction Grounding)

Records deterministic character-offset grounding verification of structured document extractions (such as `google/langextract` `AnnotatedDocument` outputs) without embedding raw source text or extracted PII in the receipt chain.

Fields in `body`:
- `rail_type` (string): e.g. `"langextract_dossier"`
- `payload_sha256` (string, 64-char lowercase hex): `SHA-256(UTF-8(source_document_text))`
- `canonical_facts_sha256` (string, 64-char lowercase hex): `SHA-256(JCS({"total_extractions", "grounded_count", "verbatim_count", "char_spans"}))`
- `parser_ref` (string): extraction parser reference (e.g. `"google/langextract@1.7.3"`)
- `verdict` (string): `"valid"`, `"warning"`, or `"invalid"`
- `char_spans` (array of objects): each entry contains `class`, `start`, `end`, `alignment`, `verbatim_ok`, `span_sha256` (`SHA-256(UTF-8(text[start:end]))` or `null`), and optional `issue`.

---

## 7. Normative Verification Order & Error Codes

Verifiers **MUST** return deterministic machine-readable error codes matching the table below:

| Error Code | Trigger Condition |
| :--- | :--- |
| `ERR_INVALID_JSON` | Malformed JSON syntax or non-object receipt/checkpoint |
| `ERR_DUPLICATE_KEY` | Duplicate key encountered inside any JSON object |
| `ERR_SCHEMA_INVALID` | Missing/invalid required envelope field, wrong `spec`, invalid timestamp/hex, lone surrogate, or unsafe integer |
| `ERR_SEQ_MISMATCH` | Genesis `seq != 0` or `receipt[i].seq != receipt[i-1].seq + 1` |
| `ERR_SESSION_MISMATCH` | `receipt[i].session_id != receipt[0].session_id` |
| `ERR_PREV_HASH_MISMATCH` | Genesis `prev_receipt_sha256 != 0^64` or `receipt[i].prev_receipt_sha256 != receipt[i-1].receipt_sha256` |
| `ERR_RECEIPT_HASH_MISMATCH` | `lower_hex(SHA-256(JCS(receipt_core))) != receipt_sha256` |
| `ERR_KEY_ID_MISMATCH` | `signature.key_id != "ed25519:" + lower_hex(SHA-256(public_key))[:16]` |
| `ERR_UNTRUSTED_KEY` | `signature.public_key` not present in caller-pinned trusted key set |
| `ERR_SIGNATURE_INVALID` | Bad base64url/length, non-canonical `S >= L`, invalid/small-order point, or Ed25519 verification failure |
| `ERR_PROFILE_INVALID` | Missing or malformed required field for `mcp.tool_call.v1` or `payment.mandate.v1` |
| `ERR_ARGS_DIGEST_MISMATCH` | `mcp.tool_call.v1`: `SHA-256(JCS(body.arguments)) != body.arguments_sha256` |
| `ERR_MANDATE_LIMIT_EXCEEDED` | `payment.mandate.v1`: `amount_minor <= 0` or `amount_minor > max_amount_minor` |
| `ERR_MANDATE_EXPIRED` | `payment.mandate.v1`: `receipt.ts > body.expires_at` |
| `ERR_CHECKPOINT_INVALID` | Checkpoint JSON/schema/signature/key/session validation failure |
| `ERR_TRUNCATION_DETECTED` | Log ends before `checkpoint.count` / `checkpoint.head_seq` |
| `ERR_ROLLBACK_FORK_DETECTED` | Hash at `checkpoint.head_seq` does not equal `checkpoint.head_receipt_sha256` |

---

## 8. Conformance Suite

Every conformant implementation **MUST** pass 100% of the 24 cross-language golden vectors in `vectors/golden_vectors.json`, covering:
- Valid single & multi-receipt chains (`mcp.tool_call.v1`, `payment.mandate.v1`, mixed-profile sessions, detached signature sidecar verification, prefix continuity past an older checkpoint)
- RFC 8785 JCS edge cases (UTF-16 surrogate pair vs BMP key ordering, ES6 float formatting including `-0.0`, `1e20` vs `1e+21`, `1e-6` vs `1e-7`, subnormals, control-char escaping, raw UTF-8 preservation, lone UTF-16 surrogates, unsafe integers beyond `±(2^53-1)`)
- Integrity & tamper attacks (mutated `arguments` vs `arguments_sha256`, mutated body with stale hash, forged hash with stale signature, duplicate JSON object key smuggling, broken `prev_receipt_sha256`, non-monotonic `seq`, cross-session splice, wrong `key_id`, untrusted key, non-canonical Ed25519 scalar `S >= L`, small-order public key and `R` torsion points)
- Rollback/truncation attacks (tail truncation vs signed checkpoint, equivocation/rewritten tail fork vs signed checkpoint)
- Delegated payment mandate policy violations (`amount_minor > max_amount_minor`, `receipt.ts > expires_at`)
