<!-- mcp-name: io.github.Ziqi/veribox -->

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/Ziqi/veribox/main/assets/veribox-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/Ziqi/veribox/main/assets/veribox-light.svg" />
    <img alt="veribox" src="https://raw.githubusercontent.com/Ziqi/veribox/main/assets/veribox-light.svg" width="360" />
  </picture>
</p>

<p align="center">
  <strong>Append-only Ed25519 receipt log and offline verifier for AI agents in Go and Python, with zero required external dependencies.</strong>
</p>

<p align="center">
  <a href="https://github.com/Ziqi/veribox/blob/main/LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-111827?style=flat-square" /></a>
  <a href="https://pypi.org/project/veribox/"><img alt="PyPI" src="https://img.shields.io/badge/pypi-veribox-111827?style=flat-square" /></a>
  <img alt="Dependencies: 0" src="https://img.shields.io/badge/dependencies-0%20core%20deps-0F766E?style=flat-square" />
</p>

<p align="center">
  <a href="https://github.com/Ziqi/veribox/blob/main/README.zh-CN.md">简体中文</a> ·
  <a href="https://github.com/Ziqi/veribox/blob/main/SPEC_V0_1.md">Spec v0.1</a> ·
  <a href="https://github.com/Ziqi/veribox/tree/main/vectors">24 Golden Vectors</a> ·
  <a href="https://github.com/Ziqi/veribox/blob/main/SECURITY.md">Security</a>
</p>

---

An agent that writes its own audit log under the same OS UID can truncate or rewrite that log. `veribox` separates recording from execution with a cross-privilege Go `AF_UNIX` sink daemon, chains receipts with RFC 8785 (JCS) + SHA-256 + Ed25519 signatures, and verifies logs offline in Go (`go 1.24` stdlib) or Python (`>=3.9`, pure stdlib).

## Install

```bash
pip install veribox
# Optional OpenSSL acceleration via cryptography>=41.0:
pip install "veribox[fast]"
```

```bash
go get github.com/Ziqi/veribox/go@v0.1.1
```

## Quickstart

Seal a receipt chain in Python and verify it offline against a pinned Ed25519 public key and signed checkpoint:

```python
import veribox

kp = veribox.generate_keypair()
rec = veribox.Recorder("sess-prod-01", kp.private_key)
rec.record_mcp_tool_call(
    server_name="postgres-mcp", tool_name="query", call_id="c-1",
    arguments={"sql": "SELECT count(*) FROM orders"}, result={"count": 128},
    decision="allow", policy_id="cedar:readonly-v1", include_arguments=True,
)
cp = veribox.canonicalize(rec.checkpoint())
res = veribox.verify_chain_jsonl(rec.to_jsonl(), trusted_public_keys=[kp.public_key], checkpoint_json=cp)
print(f"OK session={res.session_id} receipts={res.count} checkpoint={res.checkpoint_verified} unpinned={res.unpinned_signer}")
```

```text
OK session=sess-prod-01 receipts=1 checkpoint=True unpinned=False
```

### CLI & Cross-Privilege Go Sink

The Go binary (`veribox`) and Python entrypoint (`veribox` / `python3 -m veribox`) share the same CLI flags; the Go binary also provides the `sink` daemon.

```text
$ veribox keygen --out sink.key.json
key_id=ed25519:b9c2a1e55328c2a8 public_key=cXo1ECDwyWaEH1Ny3IrC-0bynipg1XComeMz1K69FRQ wrote=sink.key.json

$ veribox sink --socket /var/run/veribox.sock --key sink.key.json --log session.vbox.jsonl --checkpoint checkpoint.json

$ veribox verify --log session.vbox.jsonl --checkpoint checkpoint.json --trusted-key cXo1ECDwyWaEH1Ny3IrC-0bynipg1XComeMz1K69FRQ
OK session=sess-xlang receipts=1 head_seq=0 head_sha256=e82d47ed6074771c9d9ff410f3c84845777fbdc926edd68c25a1d1d9f412bb50 checkpoint=true unpinned_signer=false
```

Always pass `--trusted-key` in production verification. Omitting it sets `unpinned_signer=true` in the result.

```text
+--------------------------+  AF_UNIX SOCK_STREAM (0620,       +-----------------------------+
| Agent / MCP Client       |  write-only, Linux SO_PEERCRED    | veribox sink (Go, isolated) |
| UID: agent               |  or custom PeerCredFunc)          | UID: veribox (0700 / 0400)  |
+--------------------------+ --------------------------------> +-------------+---------------+
                                session_id + profile + body                  |
                                                                             v
                  receipt_core (prev_receipt_sha256) -> RFC 8785 JCS -> SHA-256 + Ed25519
                                                                             |
                                                                             v
                                                               +-----------------------------+
                                                               | .vbox.jsonl + checkpoint    |
                                                               | Offline verify (Go/Python)  |
                                                               +-----------------------------+
```

The sink runs under a separate OS UID owning the `0700` log directory and `0400` signing key. On restart, it verifies the existing chain and checkpoint against its own public key before appending new receipts with `O_APPEND` + `fsync`.

## Integrations

- **Document grounding (`google/langextract` -> `wire.evidence.v1`)**: `veribox.integrations.langextract` verifies `CharInterval(start_pos, end_pos)` slices on `AnnotatedDocument` objects or plain JSON dicts without importing `langextract`, emitting digest-only `wire.evidence.v1` bodies (no raw source text). CLI exit codes: `0` valid, `2` warning, `1` invalid or I/O error:
  ```bash
  veribox verify-grounding annotated_doc.json --session-id sess-doc-01
  ```
- **Google ADK callbacks**: `veribox.integrations.google_adk.VeriboxADKCallbacks` implements `before_tool_callback`, `after_tool_callback`, and `on_tool_error_callback` without importing `google.adk`, writing to either a local `Recorder` or a `SinkClient`. Run the end-to-end ADK + DeepMind MultiVerse example (pure Python or live Go sink via `--go-sink --go-bin /path/to/veribox`):
  ```bash
  python3 examples/google_adk_multiverse_demo.py
  ```
- **Read-only local MCP server (`stdio`)**: `veribox mcp` (or `uvx --from veribox veribox mcp`) runs a JSON-RPC 2.0 `stdio` server with a `4 MiB` frame limit and no signing key access. Tools: `veribox_verify_chain`, `veribox_verify_detached`, and `veribox_verify_grounding`.

## Wire Format, Vectors & Security Boundaries

See [`SPEC_V0_1.md`](https://github.com/Ziqi/veribox/blob/main/SPEC_V0_1.md) for the full `veribox/v0.1` format. Key invariants enforced identically in Go and Python:

- **Canonicalization**: strict JSON decoding (rejects duplicate keys, unpaired UTF-16 surrogates, non-LF JSONL framing, comma fractional seconds, and integers outside `±(2^53-1)`) plus RFC 8785 (JCS).
- **Signatures & checkpoints**: RFC 8032 Ed25519 with domain separation (`veribox:v0.1:receipt\x00` and `veribox:v0.1:checkpoint\x00`), rejecting non-canonical scalars (`S >= L`), non-canonical points, and all 8 low-order Edwards25519 torsion points. Signed checkpoints detect tail truncation and fork equivocation.
- **Profiles**: built-in checks for `mcp.tool_call.v1` and `payment.mandate.v1` (amount ceiling and nanosecond expiry; optional fields support APOP and CE 3.0 offline records, unaffiliated with any card network), plus `wire.evidence.v1` and custom profiles.
- **Conformance & benchmarks**: both implementations verify against all 24 vectors in [`vectors/golden_vectors.json`](https://github.com/Ziqi/veribox/blob/main/vectors/golden_vectors.json). Single-core measurements on Apple M5 Pro (`darwin/arm64`): Go `SealReceipt` `16.6 us/op`, Go `VerifyReceipt` `33.3 us/op`; pure-Python `verify_chain_jsonl` with signed checkpoint `4.13 ms/op` (install `veribox[fast]` for OpenSSL speed).

Run local tests:

```bash
cd go && go test -count=1 -race ./...
cd ../python && PYTHONPATH=src pytest -q
```

Security boundaries (details in [`SECURITY.md`](https://github.com/Ziqi/veribox/blob/main/SECURITY.md)):
- `veribox` records and proves execution traces offline; it does not enforce tool authorization (use a policy engine such as Cedar).
- A sink signature proves the sink observed the record; user authorization requires an issuer-signed mandate referenced in the payload.
- Host `root` compromise, sink UID/key compromise, and events written after the last persisted or externally anchored checkpoint are out of scope. Run one `SinkServer` socket/log pair per session.

## License & Citation

Licensed under the [Apache License 2.0](https://github.com/Ziqi/veribox/blob/main/LICENSE).

```bibtex
@software{xiao2026veribox,
  author  = {Xiao, Ziqi},
  title   = {veribox: Append-Only Ed25519 Receipt Log and Offline Verifier for AI Agents},
  year    = {2026},
  url     = {https://github.com/Ziqi/veribox},
  license = {Apache-2.0}
}
```
