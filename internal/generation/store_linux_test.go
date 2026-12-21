// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package generation

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/BorealCryptosystems/mtc-https/internal/pathguard"
)

func testStore(t *testing.T) *Store {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(root, "state")
	anchorDir := filepath.Join(root, "anchor")
	for _, path := range []string{state, anchorDir} {
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	store, err := Open(state, filepath.Join(anchorDir, "high-water.json"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close credential store: %v", err)
		}
	})
	return store
}

func testAnchorPath(store *Store) string {
	return filepath.Join(filepath.Dir(store.stateDir.Name()),
		"anchor", store.anchorName)
}

func testRecord(index uint64, stage Stage) Record {
	operation := []byte("0123456789abcdef")
	operation[0] = byte('a' + index)
	key := []byte("private-key-generation-1")
	standalone := []byte("standalone-generation-1")
	relative := []byte(nil)
	landmark := ""
	if stage == Relative {
		relative = []byte("relative-generation-1")
		landmark = "ca.1.1.4"
	}
	return Record{
		FormatVersion: 1,
		LogNumber:     1,
		Index:         index,
		Stage:         stage,
		Serial:        strconv.FormatUint(1<<48|index, 10),
		TBSDigest:     hex.EncodeToString(bytes.Repeat([]byte{1}, 32)),
		PolicyDigest:  hex.EncodeToString(bytes.Repeat([]byte{2}, 32)),
		LandmarkID:    landmark,
		OperationID:   base64.RawURLEncoding.EncodeToString(operation),
		RequestDigest: hex.EncodeToString(bytes.Repeat([]byte{3}, 32)),
		KeyPEM:        key,
		StandalonePEM: standalone,
		RelativePEM:   relative,
	}
}

func TestGenerationAdvanceAndRecovery(t *testing.T) {
	store := testStore(t)
	standalone := testRecord(4, Standalone)
	firstDigest, err := store.Commit(standalone)
	if err != nil {
		t.Fatal(err)
	}
	read, digest, exists, err := store.Recover()
	if err != nil || !exists || digest != firstDigest ||
		!bytes.Equal(read.StandalonePEM, standalone.StandalonePEM) {
		t.Fatalf("standalone recovery: %v, %t", err, exists)
	}
	if err := os.Remove(filepath.Join(store.stateDir.Name(), "current")); err != nil {
		t.Fatal(err)
	}
	_, repaired, exists, err := store.Recover()
	if err != nil || !exists || repaired != firstDigest {
		t.Fatalf("interrupted pointer recovery: %v, %t", err, exists)
	}
	relative := testRecord(4, Relative)
	relative.OperationID = base64.RawURLEncoding.EncodeToString([]byte("fedcba9876543210"))
	relative.RequestDigest = hex.EncodeToString(bytes.Repeat([]byte{4}, 32))
	secondDigest, err := store.Commit(relative)
	if err != nil || secondDigest == firstDigest {
		t.Fatalf("relative attachment: %v", err)
	}
	_, digest, exists, err = store.Recover()
	if err != nil || !exists || digest != secondDigest {
		t.Fatalf("relative recovery: %v, %t", err, exists)
	}
	if _, err := store.Commit(standalone); !errors.Is(err, ErrRollback) {
		t.Fatalf("old generation accepted: %v", err)
	}
	if _, err := store.Commit(relative); err != nil {
		t.Fatalf("idempotent retry rejected: %v", err)
	}
}

func TestMissingAnchorDoesNotTurnActiveGenerationIntoFreshState(t *testing.T) {
	store := testStore(t)
	if _, err := store.Commit(testRecord(4, Standalone)); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(testAnchorPath(store)); err != nil {
		t.Fatal(err)
	}
	if _, _, exists, err := store.Recover(); !errors.Is(err, ErrState) || exists {
		t.Fatalf("lost anchor accepted as new trust domain: %v, %v", exists, err)
	}
}

func TestGenerationRejectsChangedSameEmission(t *testing.T) {
	store := testStore(t)
	first := testRecord(4, Standalone)
	if _, err := store.Commit(first); err != nil {
		t.Fatal(err)
	}
	changed := testRecord(4, Relative)
	changed.OperationID = base64.RawURLEncoding.EncodeToString([]byte("fedcba9876543210"))
	changed.KeyPEM = []byte("different-key")
	if _, err := store.Commit(changed); !errors.Is(err, ErrRollback) {
		t.Fatalf("mixed key and relative accepted: %v", err)
	}
	changed = testRecord(4, Standalone)
	changed.KeyPEM = []byte("different-key")
	if _, err := store.Commit(changed); !errors.Is(err, ErrRollback) {
		t.Fatalf("reused operation ID with changed bytes accepted: %v", err)
	}
}

func TestNewEmissionReplacesAnchoredRelativeWithoutRollback(t *testing.T) {
	store := testStore(t)
	old := testRecord(4, Relative)
	if _, err := store.Commit(old); err != nil {
		t.Fatal(err)
	}
	newer := testRecord(5, Standalone)
	newer.KeyPEM = []byte("private-key-generation-2")
	newer.StandalonePEM = []byte("standalone-generation-2")
	newDigest, err := store.Commit(newer)
	if err != nil {
		t.Fatalf("new emission refused after relative generation: %v", err)
	}
	current, digest, found, err := store.Recover()
	if err != nil || !found || digest != newDigest ||
		current.Index != newer.Index || current.Stage != Standalone {
		t.Fatalf("new emission was not anchored: %v, %t", err, found)
	}
	if _, err := store.Commit(old); !errors.Is(err, ErrRollback) {
		t.Fatalf("old relative generation regained authority: %v", err)
	}
}

func TestGenerationRejectsTamperingAndSymlink(t *testing.T) {
	store := testStore(t)
	first := testRecord(4, Standalone)
	digest, err := store.Commit(first)
	if err != nil {
		t.Fatal(err)
	}
	version := filepath.Join(store.stateDir.Name(), "versions",
		store.versionName(digest))
	data, err := os.ReadFile(version)
	if err != nil {
		t.Fatal(err)
	}
	data[len(data)-2] ^= 1
	if err := os.WriteFile(version, data, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Commit(first); err == nil {
		t.Fatal("idempotent commit acknowledged a corrupted file")
	}
	if _, _, _, err := store.Recover(); !errors.Is(err, ErrState) {
		t.Fatalf("tampered generation accepted: %v", err)
	}
	if err := os.Remove(version); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(testAnchorPath(store), version); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := store.Recover(); err == nil {
		t.Fatal("symlinked generation accepted")
	}
}

func TestGenerationRefusesUnprotectedDirectory(t *testing.T) {
	for _, exposed := range []string{"state", "anchor"} {
		t.Run(exposed, func(t *testing.T) {
			root := t.TempDir()
			state := filepath.Join(root, "state")
			anchor := filepath.Join(root, "anchor")
			for _, path := range []string{state, anchor} {
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
			}
			// Set the unsafe mode explicitly so a restrictive umask cannot mask it.
			if err := os.Chmod(filepath.Join(root, exposed), 0755); err != nil {
				t.Fatal(err)
			}
			store, err := Open(state, filepath.Join(anchor, "high-water.json"))
			if store != nil {
				if closeErr := store.Close(); closeErr != nil {
					t.Errorf("close unexpected store: %v", closeErr)
				}
			}
			if store != nil || !errors.Is(err, pathguard.ErrPath) {
				t.Fatalf("expected refusal of unprotected %s directory, got %v", exposed, err)
			}
		})
	}
}

func TestGenerationRefusesSecondOwner(t *testing.T) {
	store := testStore(t)
	if _, err := Open(store.stateDir.Name(), testAnchorPath(store)); err == nil {
		t.Fatal("second credential writer acquired the same state")
	}
}
