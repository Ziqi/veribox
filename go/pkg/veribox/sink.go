// SPDX-License-Identifier: Apache-2.0

package veribox

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// SinkSubmission is the untrusted agent's write-only payload sent over AF_UNIX.
// The sink authoritatively assigns seq, ts, prev_receipt_sha256, receipt_sha256, and signature.
type SinkSubmission struct {
	SessionID string         `json:"session_id"`
	Profile   string         `json:"profile"`
	Body      map[string]any `json:"body"`
}

// PeerCred represents kernel-verified OS credentials of the AF_UNIX peer process.
// PID is optional because macOS LOCAL_PEERCRED provides UID/GID only.
type PeerCred struct {
	UID int64
	GID int64
	PID *int64
}

// SinkConfig configures a SinkServer.
type SinkConfig struct {
	SocketPath     string
	SocketMode     os.FileMode                       // Defaults to 0620 (group write-only for agent group).
	LogPath        string
	CheckpointPath string
	PrivateKey     ed25519.PrivateKey
	Clock          func() time.Time                  // Optional clock override for deterministic tests.
	PeerCredFunc   func(net.Conn) (*PeerCred, error) // Defaults to Linux SO_PEERCRED.
}

// SinkServer seals AF_UNIX submissions under an isolated signing key and appends with O_APPEND+fsync.
type SinkServer struct {
	cfg      SinkConfig
	mu       sync.Mutex
	session  string
	nextSeq  int64
	lastHash string
	logFile  *os.File
	ln       net.Listener

	connMu  sync.Mutex
	conns   map[net.Conn]struct{}
	closing bool
}

// NewSinkServer opens or resumes an append-only log, failing closed if existing records do not verify.
func NewSinkServer(cfg SinkConfig) (*SinkServer, error) {
	if len(cfg.PrivateKey) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid Ed25519 private key")
	}
	if cfg.SocketPath == "" || cfg.LogPath == "" {
		return nil, errors.New("SocketPath and LogPath are required")
	}
	if cfg.SocketMode == 0 {
		cfg.SocketMode = 0o620
	}
	if cfg.Clock == nil {
		cfg.Clock = func() time.Time { return time.Now().UTC() }
	}
	if cfg.PeerCredFunc == nil {
		cfg.PeerCredFunc = defaultPeerCred
	}
	if err := os.MkdirAll(filepath.Dir(cfg.LogPath), 0o700); err != nil {
		return nil, err
	}

	s := &SinkServer{
		cfg:      cfg,
		nextSeq:  0,
		lastHash: GenesisPrevHash,
	}

	// Fail-closed resume: verify existing log and checkpoint against this sink's
	// own public key so pre-restart truncation, rollback, or key swap refuses startup.
	selfPubB64 := EncodeB64URL(cfg.PrivateKey.Public().(ed25519.PublicKey))
	var cpBytes []byte
	if cfg.CheckpointPath != "" {
		rawCP, cpErr := os.ReadFile(cfg.CheckpointPath)
		if cpErr == nil {
			if rawCP == nil {
				rawCP = []byte{}
			}
			cpBytes = rawCP
		} else if !os.IsNotExist(cpErr) {
			return nil, fmt.Errorf("failed to read existing checkpoint on sink startup: %w", cpErr)
		}
	}

	existing, readErr := os.ReadFile(cfg.LogPath)
	if readErr != nil && !os.IsNotExist(readErr) {
		return nil, fmt.Errorf("failed to read existing log on sink startup: %w", readErr)
	}
	trimmed := bytes.TrimSpace(existing)
	if len(trimmed) > 0 || cpBytes != nil {
		res, verr := VerifyChainJSONL(trimmed, VerifyOptions{
			TrustedPublicKeys: []string{selfPubB64},
			CheckpointJSON:    cpBytes,
		})
		if verr != nil {
			return nil, fmt.Errorf("existing log failed fail-closed verification on sink startup: %w", verr)
		}
		s.session = res.SessionID
		s.nextSeq = res.HeadSeq + 1
		s.lastHash = res.HeadReceiptHash
	}

	f, err := os.OpenFile(cfg.LogPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	s.logFile = f
	return s, nil
}

// Append seals a single submission, fsyncs the append-only log, and updates the checkpoint.
func (s *SinkServer) Append(sub SinkSubmission) ([]byte, error) {
	return s.AppendWithPeerCred(sub, nil)
}

// AppendWithPeerCred seals a submission while optionally stamping kernel-verified
// peer credentials (sink_peer: {uid, gid, [pid]}) into receipt_core before hashing and signing.
func (s *SinkServer) AppendWithPeerCred(sub SinkSubmission, cred *PeerCred) ([]byte, error) {
	if sub.SessionID == "" || sub.Profile == "" || sub.Body == nil {
		return nil, &VerifyError{Code: ErrSchemaInvalid, Seq: -1, Message: "submission requires session_id, profile, and body object"}
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.session != "" && sub.SessionID != s.session {
		return nil, &VerifyError{
			Code:    ErrSessionMismatch,
			Seq:     s.nextSeq,
			Message: fmt.Sprintf("sink locked to session %q, rejecting %q", s.session, sub.SessionID),
		}
	}

	ts := s.cfg.Clock().UTC().Format(time.RFC3339)
	core := map[string]any{
		"spec":                SpecVersion,
		"seq":                 s.nextSeq,
		"ts":                  ts,
		"session_id":          sub.SessionID,
		"profile":             sub.Profile,
		"prev_receipt_sha256": s.lastHash,
		"body":                sub.Body,
	}
	if cred != nil {
		peerMap := map[string]any{
			"uid": cred.UID,
			"gid": cred.GID,
		}
		if cred.PID != nil {
			peerMap["pid"] = *cred.PID
		}
		core["sink_peer"] = peerMap
	}

	receiptTime, _ := parseRFC3339UTC(ts)
	if err := validateProfile(sub.Profile, sub.Body, receiptTime, s.nextSeq); err != nil {
		return nil, err
	}

	sealed, err := SealReceipt(s.cfg.PrivateKey, core)
	if err != nil {
		return nil, err
	}
	line, err := Canonicalize(sealed)
	if err != nil {
		return nil, err
	}
	lineWithNL := append(append([]byte(nil), line...), '\n')
	digest, _ := sealed["receipt_sha256"].(string)
	headSeq := s.nextSeq
	nextCount := s.nextSeq + 1

	var stagedCP string
	if s.cfg.CheckpointPath != "" {
		cp, err := SealCheckpoint(s.cfg.PrivateKey, sub.SessionID, nextCount, headSeq, digest, ts)
		if err != nil {
			return nil, err
		}
		cpBytes, err := Canonicalize(cp)
		if err != nil {
			return nil, err
		}
		stagedCP, err = stageTempFile(s.cfg.CheckpointPath, append(cpBytes, '\n'), 0o600)
		if err != nil {
			return nil, fmt.Errorf("failed to stage checkpoint before log append: %w", err)
		}
	}

	if _, err := s.logFile.Write(lineWithNL); err != nil {
		if stagedCP != "" {
			_ = os.Remove(stagedCP)
		}
		return nil, err
	}
	if err := s.logFile.Sync(); err != nil {
		if stagedCP != "" {
			_ = os.Remove(stagedCP)
		}
		return nil, err
	}

	s.session = sub.SessionID
	s.nextSeq = nextCount
	s.lastHash = digest

	if stagedCP != "" {
		if err := os.Rename(stagedCP, s.cfg.CheckpointPath); err != nil {
			_ = os.Remove(stagedCP)
			return nil, fmt.Errorf("receipt committed to log at seq=%d, checkpoint rename failed: %w", headSeq, err)
		}
	}

	return line, nil
}

// Serve binds the AF_UNIX socket and serves submissions until ctx is cancelled.
func (s *SinkServer) Serve(ctx context.Context) error {
	if err := os.MkdirAll(filepath.Dir(s.cfg.SocketPath), 0o750); err != nil {
		return err
	}
	_ = os.Remove(s.cfg.SocketPath)
	ln, err := net.Listen("unix", s.cfg.SocketPath)
	if err != nil {
		return err
	}
	if err := os.Chmod(s.cfg.SocketPath, s.cfg.SocketMode); err != nil {
		ln.Close()
		return err
	}
	s.mu.Lock()
	s.ln = ln
	s.mu.Unlock()

	s.connMu.Lock()
	s.closing = false
	s.conns = make(map[net.Conn]struct{})
	s.connMu.Unlock()

	go func() {
		<-ctx.Done()
		_ = ln.Close()
		s.closeAllConns()
	}()

	var wg sync.WaitGroup
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				break
			}
			continue
		}
		s.connMu.Lock()
		if s.closing {
			s.connMu.Unlock()
			_ = conn.Close()
			break
		}
		s.conns[conn] = struct{}{}
		s.connMu.Unlock()

		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			defer func() {
				s.connMu.Lock()
				delete(s.conns, c)
				s.connMu.Unlock()
				_ = c.Close()
			}()
			s.handleConn(c)
		}(conn)
	}
	s.closeAllConns()
	wg.Wait()
	return s.Close()
}

func (s *SinkServer) closeAllConns() {
	s.connMu.Lock()
	s.closing = true
	active := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		active = append(active, c)
	}
	s.connMu.Unlock()
	for _, c := range active {
		_ = c.Close()
	}
}

func (s *SinkServer) handleConn(c net.Conn) {
	var cred *PeerCred
	if s.cfg.PeerCredFunc != nil {
		if resolved, err := s.cfg.PeerCredFunc(c); err == nil {
			cred = resolved
		}
	}
	scanner := bufio.NewScanner(c)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		raw := bytes.TrimSpace(scanner.Bytes())
		if len(raw) == 0 {
			continue
		}
		val, err := DecodeStrictJSON(raw)
		if err != nil {
			writeSinkErr(c, err)
			continue
		}
		obj, ok := val.(map[string]any)
		if !ok {
			writeSinkErr(c, &VerifyError{Code: ErrInvalidJSON, Seq: -1, Message: "submission must be a JSON object"})
			continue
		}
		sessionID, _ := obj["session_id"].(string)
		profile, _ := obj["profile"].(string)
		body, _ := obj["body"].(map[string]any)
		sealedLine, err := s.AppendWithPeerCred(SinkSubmission{
			SessionID: sessionID,
			Profile:   profile,
			Body:      body,
		}, cred)
		if err != nil {
			writeSinkErr(c, err)
			continue
		}
		_, _ = c.Write(append(sealedLine, '\n'))
	}
	if err := scanner.Err(); err != nil && !errors.Is(err, net.ErrClosed) {
		writeSinkErr(c, fmt.Errorf("frame read error: %w", err))
	}
}

func writeSinkErr(c net.Conn, err error) {
	payload, _ := json.Marshal(map[string]any{"ok": false, "error": err.Error()})
	_, _ = c.Write(append(payload, '\n'))
}

// Close releases active connections, the Unix socket, and the log file.
func (s *SinkServer) Close() error {
	s.closeAllConns()
	s.mu.Lock()
	defer s.mu.Unlock()
	var firstErr error
	if s.ln != nil {
		if err := s.ln.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			firstErr = err
		}
		_ = os.Remove(s.cfg.SocketPath)
		s.ln = nil
	}
	if s.logFile != nil {
		if err := s.logFile.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		s.logFile = nil
	}
	return firstErr
}

// SinkClient submits unsigned event records to a cross-privilege SinkServer over AF_UNIX.
type SinkClient struct {
	SocketPath string
}

// Submit sends one event to the sink and returns the sealed receipt JSON bytes.
func (c *SinkClient) Submit(sub SinkSubmission) ([]byte, error) {
	conn, err := net.DialTimeout("unix", c.SocketPath, 5*time.Second)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	raw, err := Canonicalize(map[string]any{
		"session_id": sub.SessionID,
		"profile":    sub.Profile,
		"body":       sub.Body,
	})
	if err != nil {
		return nil, err
	}
	_, writeErr := conn.Write(append(raw, '\n'))
	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	if !scanner.Scan() {
		if writeErr != nil {
			return nil, writeErr
		}
		if err := scanner.Err(); err != nil {
			return nil, err
		}
		return nil, errors.New("sink closed connection without response")
	}
	resp := append([]byte(nil), scanner.Bytes()...)
	var errCheck map[string]any
	if err := json.Unmarshal(resp, &errCheck); err == nil {
		if errMsg, ok := errCheck["error"].(string); ok {
			return nil, errors.New(errMsg)
		}
	}
	if writeErr != nil {
		return nil, writeErr
	}
	return resp, nil
}

func stageTempFile(targetPath string, data []byte, perm os.FileMode) (string, error) {
	dir := filepath.Dir(targetPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	tmp, err := os.CreateTemp(dir, ".veribox-cp-*.tmp")
	if err != nil {
		return "", err
	}
	tmpName := tmp.Name()
	cleanup := func(cause error) (string, error) {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return "", cause
	}
	if err := tmp.Chmod(perm); err != nil {
		return cleanup(err)
	}
	if _, err := tmp.Write(data); err != nil {
		return cleanup(err)
	}
	if err := tmp.Sync(); err != nil {
		return cleanup(err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return "", err
	}
	return tmpName, nil
}
