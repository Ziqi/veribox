// SPDX-License-Identifier: Apache-2.0

package veribox

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func shortUnixSocketTempDir(t *testing.T, pattern string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("POSIX AF_UNIX cross-UID sink test skipped on Windows")
	}
	base := ""
	if runtime.GOOS == "darwin" {
		base = "/tmp"
	}
	dir, err := os.MkdirTemp(base, pattern)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func TestJCSRFC8785SortingAndNumbers(t *testing.T) {
	in := `{"\ufb33":"hebrew","😀":"emoji","€":"euro","\u00f6":"o-umlaut","\u0080":"ctrl","1":"one","\r":"cr"}`
	got, err := CanonicalizeJSON([]byte(in))
	if err != nil {
		t.Fatalf("CanonicalizeJSON failed: %v", err)
	}
	want := "{\"\\r\":\"cr\",\"1\":\"one\",\"\u0080\":\"ctrl\",\"\u00f6\":\"o-umlaut\",\"€\":\"euro\",\"😀\":\"emoji\",\"\ufb33\":\"hebrew\"}"
	if string(got) != want {
		t.Fatalf("JCS UTF-16 sort mismatch:\n got: %s\nwant: %s", got, want)
	}

	numIn := `{
		"negZero": -0.0,
		"e20": 1e20,
		"e21": 1e21,
		"eMinus6": 0.000001,
		"eMinus7": 0.0000001,
		"subnormal": 5e-324,
		"roundtrip": 333333333.33333329,
		"frac": 4.50,
		"slashHtml": "a/b<c>&d"
	}`
	gotNum, err := CanonicalizeJSON([]byte(numIn))
	if err != nil {
		t.Fatalf("CanonicalizeJSON numbers failed: %v", err)
	}
	wantNum := `{"e20":100000000000000000000,"e21":1e+21,"eMinus6":0.000001,"eMinus7":1e-7,"frac":4.5,"negZero":0,"roundtrip":333333333.3333333,"slashHtml":"a/b<c>&d","subnormal":5e-324}`
	if string(gotNum) != wantNum {
		t.Fatalf("JCS number mismatch:\n got: %s\nwant: %s", gotNum, wantNum)
	}
}

func TestJCSRejectsDuplicateKeys(t *testing.T) {
	_, err := CanonicalizeJSON([]byte(`{"a":1,"a":2}`))
	if err == nil {
		t.Fatal("expected duplicate key error, got nil")
	}
	ve, ok := err.(*VerifyError)
	if !ok || ve.Code != ErrDuplicateKey {
		t.Fatalf("expected %s, got %v", ErrDuplicateKey, err)
	}
}

func TestAppendOnlySinkUnixSocketAndTruncationDetection(t *testing.T) {
	tmpDir := shortUnixSocketTempDir(t, "vbox-sink-*")

	sockPath := filepath.Join(tmpDir, "sink.sock")
	logPath := filepath.Join(tmpDir, "vault", "session.vbox.jsonl")
	cpPath := filepath.Join(tmpDir, "vault", "checkpoint.json")

	seed := bytes.Repeat([]byte{0x42}, ed25519.SeedSize)
	priv := ed25519.NewKeyFromSeed(seed)
	pubB64 := EncodeB64URL(priv.Public().(ed25519.PublicKey))

	baseTime := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	step := 0
	srv, err := NewSinkServer(SinkConfig{
		SocketPath:     sockPath,
		SocketMode:     0o600,
		LogPath:        logPath,
		CheckpointPath: cpPath,
		PrivateKey:     priv,
		Clock: func() time.Time {
			ts := baseTime.Add(time.Duration(step) * time.Second)
			step++
			return ts
		},
	})
	if err != nil {
		t.Fatalf("NewSinkServer: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Serve(ctx) }()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(sockPath); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	client := &SinkClient{SocketPath: sockPath}
	args1 := map[string]any{"path": "/etc/hosts", "read_only": true}
	args1Hash, _ := CanonicalSHA256(args1)
	res1Hash, _ := CanonicalSHA256(map[string]any{"bytes": 214})

	for i := 0; i < 3; i++ {
		_, err := client.Submit(SinkSubmission{
			SessionID: "sess-sink-e2e",
			Profile:   "mcp.tool_call.v1",
			Body: map[string]any{
				"mcp_protocol_version": "2026-07-28",
				"server_name":          "fs-readonly",
				"tool_name":            "read_file",
				"call_id":              "call-" + string(rune('a'+i)),
				"arguments":            args1,
				"arguments_sha256":     args1Hash,
				"result_sha256":        res1Hash,
				"decision":             "allow",
				"policy_id":            "cedar:mcp-readonly-v1",
			},
		})
		if err != nil {
			t.Fatalf("Submit %d failed: %v", i, err)
		}
	}

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("Serve shutdown: %v", err)
	}

	logBytes, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	cpBytes, err := os.ReadFile(cpPath)
	if err != nil {
		t.Fatal(err)
	}
	res, err := VerifyChainJSONL(logBytes, VerifyOptions{
		TrustedPublicKeys: []string{pubB64},
		CheckpointJSON:    cpBytes,
	})
	if err != nil {
		t.Fatalf("VerifyChainJSONL failed: %v", err)
	}
	if res.Count != 3 || res.HeadSeq != 2 || !res.CheckpointPassed {
		t.Fatalf("unexpected chain result: %+v", res)
	}

	// Tail truncation must trigger ERR_TRUNCATION_DETECTED.
	lines := bytes.Split(bytes.TrimSpace(logBytes), []byte{'\n'})
	truncated := bytes.Join(lines[:2], []byte{'\n'})
	_, err = VerifyChainJSONL(truncated, VerifyOptions{
		TrustedPublicKeys: []string{pubB64},
		CheckpointJSON:    cpBytes,
	})
	ve, ok := err.(*VerifyError)
	if !ok || ve.Code != ErrTruncationDetected {
		t.Fatalf("expected %s on truncated log, got %v", ErrTruncationDetected, err)
	}

	// Sink restart resumes at seq=3 cleanly.
	srv2, err := NewSinkServer(SinkConfig{
		SocketPath:     sockPath,
		SocketMode:     0o600,
		LogPath:        logPath,
		CheckpointPath: cpPath,
		PrivateKey:     priv,
		Clock:          func() time.Time { return baseTime.Add(10 * time.Second) },
	})
	if err != nil {
		t.Fatalf("NewSinkServer resume failed: %v", err)
	}
	defer srv2.Close()
	if _, err := srv2.Append(SinkSubmission{
		SessionID: "sess-sink-e2e",
		Profile:   "mcp.tool_call.v1",
		Body: map[string]any{
			"mcp_protocol_version": "2026-07-28",
			"server_name":          "fs-readonly",
			"tool_name":            "read_file",
			"call_id":              "call-resumed",
			"arguments_sha256":     args1Hash,
			"result_sha256":        res1Hash,
			"decision":             "allow",
			"policy_id":            "cedar:mcp-readonly-v1",
		},
	}); err != nil {
		t.Fatalf("resumed Append failed: %v", err)
	}
	logBytes2, _ := os.ReadFile(logPath)
	res2, err := VerifyChainJSONL(logBytes2, VerifyOptions{
		TrustedPublicKeys: []string{pubB64},
		CheckpointJSON:    cpBytes,
	})
	if err != nil {
		t.Fatalf("prefix continuity past older checkpoint failed: %v", err)
	}
	if res2.Count != 4 || res2.HeadSeq != 3 {
		t.Fatalf("expected 4 receipts after resume, got %d", res2.Count)
	}

	// Fail-closed startup checks: truncated log, deleted log, and foreign signing key.
	lines2 := bytes.Split(bytes.TrimSpace(logBytes2), []byte{'\n'})
	if err := os.WriteFile(logPath, append(bytes.Join(lines2[:2], []byte{'\n'}), '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewSinkServer(SinkConfig{
		SocketPath:     sockPath,
		LogPath:        logPath,
		CheckpointPath: cpPath,
		PrivateKey:     priv,
	}); err == nil {
		t.Fatal("NewSinkServer must fail closed when log was truncated before restart")
	}

	if err := os.Remove(logPath); err != nil {
		t.Fatal(err)
	}
	if _, err := NewSinkServer(SinkConfig{
		SocketPath:     sockPath,
		LogPath:        logPath,
		CheckpointPath: cpPath,
		PrivateKey:     priv,
	}); err == nil {
		t.Fatal("NewSinkServer must fail closed when log was deleted while checkpoint exists")
	}

	if err := os.WriteFile(logPath, logBytes2, 0o600); err != nil {
		t.Fatal(err)
	}
	otherPriv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x99}, ed25519.SeedSize))
	if _, err := NewSinkServer(SinkConfig{
		SocketPath:     sockPath,
		LogPath:        logPath,
		CheckpointPath: cpPath,
		PrivateKey:     otherPriv,
	}); err == nil {
		t.Fatal("NewSinkServer must fail closed when existing log/checkpoint was signed by another key")
	}

	// PeerCred stamps canonical sink_peer {uid, gid} into signed receipt_core.
	peerLog := filepath.Join(tmpDir, "vault", "peer.vbox.jsonl")
	srvPeer, err := NewSinkServer(SinkConfig{
		SocketPath: sockPath,
		LogPath:    peerLog,
		PrivateKey: priv,
		Clock:      func() time.Time { return baseTime },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srvPeer.Close()
	sealedPeer, err := srvPeer.AppendWithPeerCred(SinkSubmission{
		SessionID: "sess-peer",
		Profile:   "mcp.tool_call.v1",
		Body: map[string]any{
			"mcp_protocol_version": "2026-07-28",
			"server_name":          "fs-readonly",
			"tool_name":            "read_file",
			"call_id":              "call-peer",
			"arguments_sha256":     args1Hash,
			"result_sha256":        res1Hash,
			"decision":             "allow",
			"policy_id":            "cedar:mcp-readonly-v1",
		},
	}, &PeerCred{UID: 1001, GID: 1001})
	if err != nil {
		t.Fatalf("AppendWithPeerCred: %v", err)
	}
	if !bytes.Contains(sealedPeer, []byte(`"sink_peer":{"gid":1001,"uid":1001}`)) {
		t.Fatalf("expected canonical sink_peer object in sealed receipt, got %s", sealedPeer)
	}
	if _, err := VerifyChainRaw([][]byte{sealedPeer}, VerifyOptions{TrustedPublicKeys: []string{pubB64}}); err != nil {
		t.Fatalf("VerifyChainRaw on receipt with sink_peer failed: %v", err)
	}
}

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

func TestJCSRejectsLoneSurrogatesAndUnsafeIntegers(t *testing.T) {
	for _, bad := range []string{`{"a":"\ud800"}`, `{"a":"\udfff"}`, `{"a":"\ud83d"}`, `{"a":"\ud83d\u0041"}`} {
		_, err := CanonicalizeJSON([]byte(bad))
		ve, ok := err.(*VerifyError)
		if !ok || ve.Code != ErrInvalidJSON {
			t.Fatalf("input %s: expected %s, got %v", bad, ErrInvalidJSON, err)
		}
	}
	if _, err := CanonicalizeJSON([]byte(`{"a":"\\ud800","b":"\ud83d\ude00"}`)); err != nil {
		t.Fatalf("valid string with escaped backslash and surrogate pair failed: %v", err)
	}
	for _, badInt := range []string{`{"x":9007199254740993}`, `{"x":-9007199254740993}`, `{"x":` + string(bytes.Repeat([]byte{'9'}, 400)) + `}`} {
		_, err := CanonicalizeJSON([]byte(badInt))
		ve, ok := err.(*VerifyError)
		if !ok || ve.Code != ErrSchemaInvalid {
			t.Fatalf("unsafe int %s: expected %s, got %v", badInt[:24], ErrSchemaInvalid, err)
		}
	}
}

func TestSmallOrderEd25519KeylessForgeryRejected(t *testing.T) {
	for idx, pt := range smallOrderPoints {
		sig := make([]byte, 64)
		copy(sig[:32], pt[:])
		core := map[string]any{
			"spec":                SpecVersion,
			"seq":                 int64(0),
			"ts":                  "2026-12-24T00:00:00Z",
			"session_id":          "sess-torsion",
			"profile":             "custom.v1",
			"prev_receipt_sha256": GenesisPrevHash,
			"body":                map[string]any{"forged": true},
		}
		h, _ := CanonicalSHA256(core)
		core["receipt_sha256"] = h
		core["signature"] = map[string]any{
			"alg":        "Ed25519",
			"key_id":     KeyID(ed25519.PublicKey(pt[:])),
			"public_key": EncodeB64URL(pt[:]),
			"sig":        EncodeB64URL(sig),
		}
		raw, _ := Canonicalize(core)
		_, err := VerifyChainRaw([][]byte{raw}, VerifyOptions{})
		ve, ok := err.(*VerifyError)
		if !ok || ve.Code != ErrSignatureInvalid {
			t.Fatalf("torsion point #%d: expected %s, got %v", idx, ErrSignatureInvalid, err)
		}
	}
}

func TestSinkOversizedFrameReturnsErrorNotSilentEOF(t *testing.T) {
	tmpDir := shortUnixSocketTempDir(t, "vbox-big-*")

	sockPath := filepath.Join(tmpDir, "sink.sock")
	logPath := filepath.Join(tmpDir, "session.vbox.jsonl")
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x55}, ed25519.SeedSize))
	srv, err := NewSinkServer(SinkConfig{
		SocketPath: sockPath,
		SocketMode: 0o600,
		LogPath:    logPath,
		PrivateKey: priv,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Serve(ctx) }()
	for i := 0; i < 50; i++ {
		if _, err := os.Stat(sockPath); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	client := &SinkClient{SocketPath: sockPath}
	_, err = client.Submit(SinkSubmission{
		SessionID: "sess-big",
		Profile:   "custom.v1",
		Body:      map[string]any{"blob": string(bytes.Repeat([]byte{'A'}, 4*1024*1024+1024))},
	})
	cancel()
	<-errCh
	if err == nil || !bytes.Contains([]byte(err.Error()), []byte("frame read error")) {
		t.Fatalf("expected explicit frame read error for >4MiB frame, got %v", err)
	}
}

func TestGolden24Vectors(t *testing.T) {
	vecPath := filepath.Join("..", "..", "..", "vectors", "golden_vectors.json")
	raw, err := os.ReadFile(vecPath)
	if os.IsNotExist(err) {
		t.Skip("vectors/golden_vectors.json not generated yet")
	}
	if err != nil {
		t.Fatalf("read golden_vectors.json: %v", err)
	}
	var gf goldenFile
	if err := json.Unmarshal(raw, &gf); err != nil {
		t.Fatalf("unmarshal golden_vectors.json: %v", err)
	}
	if len(gf.Vectors) != 24 {
		t.Fatalf("expected 24 golden vectors, got %d", len(gf.Vectors))
	}

	for _, v := range gf.Vectors {
		v := v
		t.Run(v.ID, func(t *testing.T) {
			opts := VerifyOptions{
				TrustedPublicKeys: v.TrustedKeys,
			}
			if v.CheckpointRaw != "" {
				opts.CheckpointJSON = []byte(v.CheckpointRaw)
			}

			switch v.Mode {
			case "detached":
				sum, err := VerifyDetached([]byte(v.DetachedReceipt), []byte(v.DetachedSig), opts)
				if v.ExpectOK {
					if err != nil {
						t.Fatalf("expected OK, got error: %v", err)
					}
					if v.ExpectHeadHash != "" && sum.ReceiptSHA256 != v.ExpectHeadHash {
						t.Fatalf("receipt hash mismatch: got %s, want %s", sum.ReceiptSHA256, v.ExpectHeadHash)
					}
				} else {
					if err == nil {
						t.Fatalf("expected error %s, got OK", v.ExpectErrorCode)
					}
					ve, ok := err.(*VerifyError)
					if !ok || ve.Code != v.ExpectErrorCode {
						t.Fatalf("error code mismatch: got %v, want %s", err, v.ExpectErrorCode)
					}
				}
			default:
				raws := make([][]byte, len(v.ReceiptsRaw))
				for i, s := range v.ReceiptsRaw {
					raws[i] = []byte(s)
				}
				res, err := VerifyChainRaw(raws, opts)
				if v.ExpectOK {
					if err != nil {
						t.Fatalf("expected OK, got error: %v", err)
					}
					if v.ExpectHeadHash != "" && res.HeadReceiptHash != v.ExpectHeadHash {
						t.Fatalf("head hash mismatch: got %s, want %s", res.HeadReceiptHash, v.ExpectHeadHash)
					}
				} else {
					if err == nil {
						t.Fatalf("expected error %s, got OK", v.ExpectErrorCode)
					}
					ve, ok := err.(*VerifyError)
					if !ok || ve.Code != v.ExpectErrorCode {
						t.Fatalf("error code mismatch: got %v, want %s", err, v.ExpectErrorCode)
					}
				}
			}
		})
	}
}

func BenchmarkSealReceipt(b *testing.B) {
	seed := bytes.Repeat([]byte{0x11}, ed25519.SeedSize)
	priv := ed25519.NewKeyFromSeed(seed)
	argsHash, _ := CanonicalSHA256(map[string]any{"query": "SELECT 1", "limit": 10})
	resHash, _ := CanonicalSHA256(map[string]any{"rows": 1})
	core := map[string]any{
		"spec":                SpecVersion,
		"seq":                 int64(0),
		"ts":                  "2026-12-24T00:00:00Z",
		"session_id":          "bench-sess",
		"profile":             "mcp.tool_call.v1",
		"prev_receipt_sha256": GenesisPrevHash,
		"body": map[string]any{
			"mcp_protocol_version": "2026-07-28",
			"server_name":          "ledger-mcp",
			"tool_name":            "query",
			"call_id":              "call-1",
			"arguments_sha256":     argsHash,
			"result_sha256":        resHash,
			"decision":             "allow",
			"policy_id":            "cedar:prod-v1",
		},
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := SealReceipt(priv, core); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVerifyReceipt(b *testing.B) {
	seed := bytes.Repeat([]byte{0x11}, ed25519.SeedSize)
	priv := ed25519.NewKeyFromSeed(seed)
	argsHash, _ := CanonicalSHA256(map[string]any{"query": "SELECT 1", "limit": 10})
	resHash, _ := CanonicalSHA256(map[string]any{"rows": 1})
	sealed, _ := SealReceipt(priv, map[string]any{
		"spec":                SpecVersion,
		"seq":                 int64(0),
		"ts":                  "2026-12-24T00:00:00Z",
		"session_id":          "bench-sess",
		"profile":             "mcp.tool_call.v1",
		"prev_receipt_sha256": GenesisPrevHash,
		"body": map[string]any{
			"mcp_protocol_version": "2026-07-28",
			"server_name":          "ledger-mcp",
			"tool_name":            "query",
			"call_id":              "call-1",
			"arguments_sha256":     argsHash,
			"result_sha256":        resHash,
			"decision":             "allow",
			"policy_id":            "cedar:prod-v1",
		},
	})
	raw, _ := Canonicalize(sealed)
	raws := [][]byte{raw}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := VerifyChainRaw(raws, VerifyOptions{}); err != nil {
			b.Fatal(err)
		}
	}
}

func TestRFC3339UTCRejectsCommaFractionalSeconds(t *testing.T) {
	if _, err := parseRFC3339UTC("2026-01-01T00:00:00,5Z"); err == nil {
		t.Fatalf("expected comma fractional seconds timestamp to be rejected")
	}
	if _, err := parseRFC3339UTC("2026-01-01T00:00:00.5Z"); err != nil {
		t.Fatalf("expected dot fractional seconds timestamp to pass: %v", err)
	}

	kp, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := SealReceipt(priv, map[string]any{
		"spec":                SpecVersion,
		"seq":                 int64(0),
		"ts":                  "2026-01-01T00:00:00,5Z",
		"session_id":          "sess-comma-ts",
		"profile":             "custom.audit.v1",
		"prev_receipt_sha256": GenesisPrevHash,
		"body":                map[string]any{"ok": true},
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := Canonicalize(sealed)
	if err != nil {
		t.Fatal(err)
	}
	_, verr := VerifyChainRaw([][]byte{raw}, VerifyOptions{TrustedPublicKeys: []string{kp.PublicKey}})
	if verr == nil {
		t.Fatalf("expected VerifyChainRaw to reject comma fractional seconds timestamp")
	}
	if ve, ok := verr.(*VerifyError); !ok || ve.Code != ErrSchemaInvalid {
		t.Fatalf("expected %s, got %v", ErrSchemaInvalid, verr)
	}
}

func TestSinkServerGracefulShutdownWithIdleClient(t *testing.T) {
	dir, err := os.MkdirTemp("", "vb-idle-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)

	_, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	sockPath := filepath.Join(dir, "sink.sock")
	srv, err := NewSinkServer(SinkConfig{
		SocketPath:     sockPath,
		LogPath:        filepath.Join(dir, "flight.vbox.jsonl"),
		CheckpointPath: filepath.Join(dir, "cp.json"),
		PrivateKey:     priv,
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- srv.Serve(ctx)
	}()

	var idleConn net.Conn
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		c, dialErr := net.DialTimeout("unix", sockPath, 200*time.Millisecond)
		if dialErr == nil {
			idleConn = c
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if idleConn == nil {
		cancel()
		t.Fatalf("failed to connect idle client to SinkServer")
	}
	defer idleConn.Close()

	// Cancel context while the idle client remains connected without sending EOF.
	cancel()
	select {
	case err := <-serveDone:
		if err != nil {
			t.Fatalf("SinkServer.Serve returned error on graceful shutdown: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("SinkServer.Serve hung on shutdown while idle client remained connected")
	}
}

func TestEmptyCheckpointFailsClosed(t *testing.T) {
	kp, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := SealReceipt(priv, map[string]any{
		"spec":                SpecVersion,
		"seq":                 int64(0),
		"ts":                  "2026-12-27T00:00:00Z",
		"session_id":          "sess-empty-cp",
		"profile":             "custom.audit.v1",
		"prev_receipt_sha256": GenesisPrevHash,
		"body":                map[string]any{"ok": true},
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := Canonicalize(sealed)
	if err != nil {
		t.Fatal(err)
	}

	_, verr := VerifyChainJSONL(append(raw, '\n'), VerifyOptions{
		TrustedPublicKeys: []string{kp.PublicKey},
		CheckpointJSON:    []byte{},
	})
	if verr == nil {
		t.Fatalf("expected 0-byte checkpoint slice to fail closed")
	}
	if ve, ok := verr.(*VerifyError); !ok || ve.Code != ErrCheckpointInvalid {
		t.Fatalf("expected %s, got %v", ErrCheckpointInvalid, verr)
	}

	dir := t.TempDir()
	cpPath := filepath.Join(dir, "empty.cp.json")
	if err := os.WriteFile(cpPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewSinkServer(SinkConfig{
		SocketPath:     filepath.Join(dir, "sink.sock"),
		LogPath:        filepath.Join(dir, "session.vbox.jsonl"),
		CheckpointPath: cpPath,
		PrivateKey:     priv,
	}); err == nil {
		t.Fatalf("expected NewSinkServer to fail closed on existing 0-byte checkpoint file")
	}
}
