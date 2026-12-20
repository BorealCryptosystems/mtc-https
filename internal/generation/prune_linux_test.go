// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package generation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func versionPath(s *Store, digest string) string {
	return filepath.Join(s.stateDir.Name(), "versions", s.versionName(digest))
}

func TestRetireOnlyAfterDurableAdvance(t *testing.T) {
	s := testStore(t)
	initial := testRecord(1, Standalone)
	first, err := s.Commit(initial)
	if err != nil {
		t.Fatal(err)
	}
	relative := testRecord(1, Relative)
	relative.OperationID = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 16))
	second, err := s.Commit(relative)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(versionPath(s, first)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("standalone retained")
	}
	next := testRecord(2, Standalone)
	next.KeyPEM = []byte("replacement fixture")
	current := filepath.Join(s.stateDir.Name(), "current")
	if err := os.Remove(current); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(current, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Commit(next); err == nil {
		t.Fatal("current pointer unexpectedly replaced a directory")
	}
	if _, err := os.Stat(versionPath(s, second)); err != nil {
		t.Fatal("purged before current was durable")
	}
	if err := os.Remove(current); err != nil {
		t.Fatal(err)
	}
	got, digest, ok, err := s.Recover()
	if err != nil || !ok || !bytes.Equal(got.KeyPEM, next.KeyPEM) {
		t.Fatal("anchored recovery failed")
	}
	if _, err := os.Stat(versionPath(s, second)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("superseded key retained")
	}
	if _, err := s.Commit(relative); !errors.Is(err, ErrRollback) {
		t.Fatal("rollback allowed after purge")
	}
	if _, err := os.Stat(versionPath(s, digest)); err != nil {
		t.Fatal(err)
	}
	third, err := s.Commit(testRecord(3, Standalone))
	if err != nil {
		t.Fatal(err)
	}
	files, err := os.ReadDir(filepath.Dir(versionPath(s, third)))
	if err != nil || len(files) != 1 || files[0].Name() != s.versionName(third) {
		t.Fatal("unexpected versions after rekey")
	}
}

func TestRecoverySweepConfined(t *testing.T) {
	s := testStore(t)
	active, err := s.Commit(testRecord(10, Standalone))
	if err != nil {
		t.Fatal(err)
	}
	write := func(index uint64) string {
		raw, err := json.Marshal(testRecord(index, Standalone))
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(raw)
		path := versionPath(s, hex.EncodeToString(sum[:]))
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	old, future := write(3), write(11)
	dir := filepath.Dir(old)
	unrelated := filepath.Join(dir, "notes.json")
	malformed := versionPath(s, strings.Repeat("b", 64))
	for _, path := range []string{unrelated, malformed} {
		if err := os.WriteFile(path, []byte("unrelated"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	link := versionPath(s, strings.Repeat("a", 64))
	if err := os.Symlink(future, link); err != nil {
		t.Fatal(err)
	}
	if _, got, ok, err := s.Recover(); err != nil || !ok || got != active {
		t.Fatal("cleanup changed recovery result")
	}
	if _, err := os.Stat(old); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("old version retained")
	}
	for _, path := range []string{versionPath(s, active), unrelated, future, link, malformed} {
		if _, err := os.Lstat(path); err != nil {
			t.Fatal("unexpected deletion", err)
		}
	}
	state := s.stateDir.Name()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if other, err := Open(state, filepath.Join(dir, "anchor")); err == nil {
		other.Close()
		t.Fatal("anchor inside version directory allowed")
	}
}

func TestCancelBeforeAnchorRename(t *testing.T) {
	s := testStore(t)
	first, err := s.Commit(testRecord(1, Standalone))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := s.CommitContext(ctx, testRecord(2, Standalone)); !errors.Is(err, context.Canceled) {
		t.Fatal("canceled commit accepted")
	}
	if err := writeAtomicAtContext(ctx, s.anchorDir, s.anchorName, []byte("invalid")); !errors.Is(err, context.Canceled) {
		t.Fatal("canceled rename accepted")
	}
	if _, got, exists, err := s.Recover(); err != nil || !exists || got != first {
		t.Fatal("anchor changed on cancellation")
	}
	entries, err := os.ReadDir(filepath.Dir(testAnchorPath(s)))
	if err != nil || len(entries) != 1 {
		t.Fatal("temporary file retained")
	}
}
