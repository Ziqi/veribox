<!-- SPDX-License-Identifier: Apache-2.0 -->

# Security Policy & Threat Model (`veribox`)

## Threat Model

`veribox` targets a **same-UID agent compromise** threat model where an unprivileged agent process cannot be trusted to preserve its own audit log.

- **In Scope**:
  - A compromised agent running under an unprivileged OS UID attempts to `unlink`, `ftruncate`, alter, splice, or re-sign earlier log entries.
  - A remote or local party submits altered MCP tool arguments, forged document character offsets, or payment mandates exceeding their ceiling or expiry window.
  - Parser-differential inputs: duplicate JSON object keys, unpaired UTF-16 surrogates, non-LF JSONL framing, comma fractional seconds, or integers outside `±(2^53-1)`.
  - Cryptographic malleability and forgery: non-canonical Ed25519 scalars (`S >= L`), low-order Edwards25519 torsion points, and cross-object signature replay between receipts and checkpoints.
  - Silent restart recovery over a truncated or tampered log (`SinkServer` verifies the existing chain and checkpoint against its own public key before appending).

- **Out of Scope**:
  - Blocking a compromised agent from issuing an authorized tool call inside its granted OS or API permissions (authorization belongs to a policy engine such as Cedar).
  - Host `root` / kernel privilege escalation, or compromise of the isolated `veribox` sink UID and its `0400` Ed25519 private key.
  - Truncation of events written *after* the last persisted or externally anchored signed `Checkpoint`.

## Deployment Hardening Requirements

1. Run `veribox sink` under a dedicated OS user separate from the agent UID; keep the log directory `0700` and private key `0400`.
2. Run one `SinkServer` socket/log pair per session (`SinkServer` locks to the first `session_id` observed on startup).
3. Pass `--trusted-key <base64url-pubkey>` and `--checkpoint <checkpoint.json>` in production verification; unpinned calls emit `unpinned_signer=true`.

Note: `veribox mcp` exposes read-only verification tools only (`4 MiB` frame cap, no signing key access).

## Reporting a Vulnerability

Report security issues privately via GitHub Security Advisories on `https://github.com/Ziqi/veribox/security/advisories/new` instead of opening a public issue.
