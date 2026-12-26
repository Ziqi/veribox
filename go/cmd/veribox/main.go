// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/Ziqi/veribox/go/pkg/veribox"
)

const cliVersion = "0.1.0"

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}
	cmd := os.Args[1]
	args := os.Args[2:]

	switch cmd {
	case "keygen":
		runKeygen(args)
	case "seal":
		runSeal(args)
	case "verify":
		runVerify(args)
	case "verify-detached":
		runVerifyDetached(args)
	case "sink":
		runSink(args)
	case "version", "--version", "-v":
		fmt.Printf("veribox %s (spec %s)\n", cliVersion, veribox.SpecVersion)
	case "help", "-h", "--help":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n", cmd)
		printUsage()
		os.Exit(2)
	}
}

func printUsage() {
	fmt.Fprintf(os.Stderr, `veribox: append-only receipt recorder and verifier (%s)

Usage:
  veribox keygen [--out key.json]
  veribox seal --key key.json --log session.vbox.jsonl [--checkpoint cp.json] --session ID --profile NAME --body JSON|@file
  veribox verify --log session.vbox.jsonl [--checkpoint cp.json] [--trusted-key B64URL] [--json]
  veribox verify-detached --receipt receipt.json --sig receipt.sig.json [--trusted-key B64URL] [--json]
  veribox sink --socket /var/run/veribox.sock --key key.json --log session.vbox.jsonl [--checkpoint cp.json] [--socket-mode 0620]
  veribox version
`, veribox.SpecVersion)
}

func runKeygen(args []string) {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	outPath := fs.String("out", "", "optional file path to write keypair JSON (0600)")
	_ = fs.Parse(args)

	kp, _, err := veribox.GenerateKeyPair()
	if err != nil {
		fatal(err)
	}
	raw, _ := json.MarshalIndent(kp, "", "  ")
	raw = append(raw, '\n')
	if *outPath != "" {
		if err := writeFileAtomic0600(*outPath, raw); err != nil {
			fatal(err)
		}
		fmt.Printf("key_id=%s public_key=%s wrote=%s\n", kp.KeyID, kp.PublicKey, *outPath)
		return
	}
	os.Stdout.Write(raw)
}

func writeFileAtomic0600(targetPath string, data []byte) error {
	dir := filepath.Dir(targetPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".veribox-key-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := func(cause error) error {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return cause
	}
	if err := tmp.Chmod(0o600); err != nil {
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
		return err
	}
	if err := os.Rename(tmpName, targetPath); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

func runSeal(args []string) {
	fs := flag.NewFlagSet("seal", flag.ExitOnError)
	keyPath := fs.String("key", "", "path to keypair JSON")
	logPath := fs.String("log", "", "path to .vbox.jsonl log")
	cpPath := fs.String("checkpoint", "", "optional path to signed checkpoint JSON")
	sessionID := fs.String("session", "", "session identifier")
	profile := fs.String("profile", "mcp.tool_call.v1", "payload profile")
	bodyArg := fs.String("body", "", "JSON body object or @path/to/body.json")
	_ = fs.Parse(args)

	if *keyPath == "" || *logPath == "" || *sessionID == "" || *bodyArg == "" {
		fmt.Fprintln(os.Stderr, "seal requires --key, --log, --session, and --body")
		os.Exit(2)
	}
	priv := mustLoadKey(*keyPath)
	bodyBytes := []byte(*bodyArg)
	if strings.HasPrefix(*bodyArg, "@") {
		var err error
		bodyBytes, err = os.ReadFile(strings.TrimPrefix(*bodyArg, "@"))
		if err != nil {
			fatal(err)
		}
	}
	val, err := veribox.DecodeStrictJSON(bodyBytes)
	if err != nil {
		fatal(err)
	}
	bodyObj, ok := val.(map[string]any)
	if !ok {
		fatal(fmt.Errorf("--body must be a JSON object"))
	}

	sink, err := veribox.NewSinkServer(veribox.SinkConfig{
		SocketPath:     "unused",
		LogPath:        *logPath,
		CheckpointPath: *cpPath,
		PrivateKey:     priv,
	})
	if err != nil {
		fatal(err)
	}
	defer sink.Close()

	sealed, err := sink.Append(veribox.SinkSubmission{
		SessionID: *sessionID,
		Profile:   *profile,
		Body:      bodyObj,
	})
	if err != nil {
		fatal(err)
	}
	os.Stdout.Write(append(sealed, '\n'))
}

func runVerify(args []string) {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	logPath := fs.String("log", "", "path to .vbox.jsonl log")
	cpPath := fs.String("checkpoint", "", "optional path to signed checkpoint JSON")
	trustedKey := fs.String("trusted-key", "", "optional comma-separated base64url Ed25519 public keys")
	asJSON := fs.Bool("json", false, "output structured JSON")
	_ = fs.Parse(args)

	if *logPath == "" {
		fmt.Fprintln(os.Stderr, "verify requires --log")
		os.Exit(2)
	}
	logBytes, err := os.ReadFile(*logPath)
	if err != nil {
		fatal(err)
	}
	opts := veribox.VerifyOptions{}
	if *cpPath != "" {
		cpBytes, err := os.ReadFile(*cpPath)
		if err != nil {
			fatal(err)
		}
		if cpBytes == nil {
			cpBytes = []byte{}
		}
		opts.CheckpointJSON = cpBytes
	}
	if *trustedKey != "" {
		opts.TrustedPublicKeys = strings.Split(*trustedKey, ",")
	}

	res, err := veribox.VerifyChainJSONL(logBytes, opts)
	if err != nil {
		if *asJSON {
			out, _ := json.Marshal(map[string]any{"ok": false, "error": err})
			fmt.Println(string(out))
		} else {
			fmt.Fprintf(os.Stderr, "FAIL %s\n", err.Error())
		}
		os.Exit(1)
	}
	if *asJSON {
		out, _ := json.MarshalIndent(res, "", "  ")
		fmt.Println(string(out))
		return
	}
	fmt.Printf("OK session=%s receipts=%d head_seq=%d head_sha256=%s checkpoint=%v unpinned_signer=%v\n",
		res.SessionID, res.Count, res.HeadSeq, res.HeadReceiptHash, res.CheckpointPassed, res.UnpinnedSigner)
}

func runVerifyDetached(args []string) {
	fs := flag.NewFlagSet("verify-detached", flag.ExitOnError)
	receiptPath := fs.String("receipt", "", "path to receipt JSON")
	sigPath := fs.String("sig", "", "path to detached signature JSON")
	trustedKey := fs.String("trusted-key", "", "optional comma-separated base64url Ed25519 public keys")
	asJSON := fs.Bool("json", false, "output structured JSON")
	_ = fs.Parse(args)

	if *receiptPath == "" || *sigPath == "" {
		fmt.Fprintln(os.Stderr, "verify-detached requires --receipt and --sig")
		os.Exit(2)
	}
	rBytes, err := os.ReadFile(*receiptPath)
	if err != nil {
		fatal(err)
	}
	sBytes, err := os.ReadFile(*sigPath)
	if err != nil {
		fatal(err)
	}
	opts := veribox.VerifyOptions{}
	if *trustedKey != "" {
		opts.TrustedPublicKeys = strings.Split(*trustedKey, ",")
	}
	sum, err := veribox.VerifyDetached(rBytes, sBytes, opts)
	if err != nil {
		if *asJSON {
			out, _ := json.Marshal(map[string]any{"ok": false, "error": err})
			fmt.Println(string(out))
		} else {
			fmt.Fprintf(os.Stderr, "FAIL %s\n", err.Error())
		}
		os.Exit(1)
	}
	if *asJSON {
		out, _ := json.MarshalIndent(map[string]any{"ok": true, "receipt": sum}, "", "  ")
		fmt.Println(string(out))
		return
	}
	fmt.Printf("OK session=%s seq=%d receipt_sha256=%s key_id=%s unpinned_signer=%v\n",
		sum.SessionID, sum.Seq, sum.ReceiptSHA256, sum.KeyID, sum.UnpinnedSigner)
}

func runSink(args []string) {
	fs := flag.NewFlagSet("sink", flag.ExitOnError)
	sockPath := fs.String("socket", "", "AF_UNIX socket path")
	sockMode := fs.String("socket-mode", "0620", "octal Unix socket permissions")
	keyPath := fs.String("key", "", "path to Ed25519 keypair JSON")
	logPath := fs.String("log", "", "path to append-only .vbox.jsonl log")
	cpPath := fs.String("checkpoint", "", "optional path to signed checkpoint JSON")
	_ = fs.Parse(args)

	if *sockPath == "" || *keyPath == "" || *logPath == "" {
		fmt.Fprintln(os.Stderr, "sink requires --socket, --key, and --log")
		os.Exit(2)
	}
	modeVal, err := strconv.ParseUint(*sockMode, 8, 32)
	if err != nil {
		fatal(fmt.Errorf("invalid --socket-mode %q: %w", *sockMode, err))
	}
	priv := mustLoadKey(*keyPath)
	srv, err := veribox.NewSinkServer(veribox.SinkConfig{
		SocketPath:     *sockPath,
		SocketMode:     os.FileMode(modeVal),
		LogPath:        *logPath,
		CheckpointPath: *cpPath,
		PrivateKey:     priv,
	})
	if err != nil {
		fatal(err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	fmt.Fprintf(os.Stderr, "veribox sink listening socket=%s log=%s\n", *sockPath, *logPath)
	if err := srv.Serve(ctx); err != nil {
		fatal(err)
	}
}

func mustLoadKey(path string) ed25519.PrivateKey {
	raw, err := os.ReadFile(path)
	if err != nil {
		fatal(err)
	}
	var kp veribox.KeyPair
	if err := json.Unmarshal(raw, &kp); err != nil {
		fatal(err)
	}
	priv, err := veribox.PrivateKeyFromB64Seed(kp.PrivateKey)
	if err != nil {
		fatal(err)
	}
	return priv
}

func fatal(err error) {
	fmt.Fprintf(os.Stderr, "error: %v\n", err)
	os.Exit(1)
}
