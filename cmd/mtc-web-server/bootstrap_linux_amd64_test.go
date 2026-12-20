// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func TestBootstrapRefusesUnpinnedOrOpenPolicy(t *testing.T) {
	if _, err := parseBootstrap(nil); err == nil {
		t.Fatal("missing bootstrap inputs accepted")
	}
	configDir := t.TempDir()
	anchorDir := t.TempDir()
	policyDir := t.TempDir()
	for _, path := range []string{configDir, anchorDir, policyDir} {
		if err := os.Chmod(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	policyPath := filepath.Join(policyDir, "public.json")
	if err := os.WriteFile(policyPath, []byte(`{"formatVersion":2}`), 0600); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("different policy"))
	args := []string{
		"--trust-config", filepath.Join(configDir, "trust.db"),
		"--trust-anchor", filepath.Join(anchorDir, "anchor.db"),
		"--trust-identity", "pinned-log",
		"--policy-file", policyPath,
		"--policy-version", "1",
		"--policy-digest", hex.EncodeToString(digest[:]),
		"--max-policy-bytes", "4096",
	}
	if err := runBootstrap(args); err == nil {
		t.Fatal("wrong out-of-band policy digest accepted")
	}
	if err := os.Chmod(policyPath, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := readSecureFile(policyPath, 4096); err == nil {
		t.Fatal("world-readable policy file accepted")
	}
}
