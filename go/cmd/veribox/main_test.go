// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestWriteFileAtomic0600OverwritesPreexisting0644(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "sink.key.json")

	if err := os.WriteFile(target, []byte("placeholder\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(target, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	payload := []byte(`{"alg":"Ed25519","private_key":"secret"}` + "\n")
	if err := writeFileAtomic0600(target, payload); err != nil {
		t.Fatalf("writeFileAtomic0600 failed: %v", err)
	}

	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(payload) {
		t.Fatalf("content mismatch: got %q, want %q", got, payload)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(target)
		if err != nil {
			t.Fatal(err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("expected 0600 permissions after atomic overwrite, got %04o", perm)
		}
	}
}
