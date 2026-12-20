// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package generation

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// O_PATH permits real openat and renameat operations but rejects fsync.
// This interrupts the production commit immediately after a chosen rename
// without depending on timing, privileged mounts or a test hook in Store.
func failDirectorySync(t *testing.T, slot **os.File) {
	t.Helper()
	original := *slot
	fd, err := unix.Openat(int(original.Fd()), ".", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	*slot = os.NewFile(uintptr(fd), original.Name())
	if err := original.Close(); err != nil {
		t.Fatal(err)
	}
}

func recordDigest(t *testing.T, record Record) string {
	t.Helper()
	raw, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(raw)
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:])
}

func reopenStore(t *testing.T, s *Store) *Store {
	t.Helper()
	state, anchor := s.stateDir.Name(), testAnchorPath(s)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(state, anchor)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := reopened.Close(); err != nil {
			t.Error(err)
		}
	})
	return reopened
}

func TestReopenAfterInterruptedPublication(t *testing.T) {
	for _, phase := range []string{"version", "anchor", "current"} {
		t.Run(phase, func(t *testing.T) {
			s := testStore(t)
			old := testRecord(1, Standalone)
			previous, err := s.Commit(old)
			if err != nil {
				t.Fatal(err)
			}
			next := testRecord(2, Standalone)
			expected := recordDigest(t, next)
			wantAnchor, wantPointer := previous, previous
			switch phase {
			case "version":
				failDirectorySync(t, &s.versions)
			case "anchor":
				wantAnchor = expected
				failDirectorySync(t, &s.anchorDir)
			case "current":
				wantAnchor, wantPointer = expected, expected
				failDirectorySync(t, &s.stateDir)
			}
			if got, err := s.Commit(next); got != "" || !errors.Is(err, unix.EBADF) {
				t.Fatalf("expected interrupted directory sync, got %v", err)
			}
			// Inspect before recovery. No failed sync may trigger retirement.
			for _, digest := range []string{previous, expected} {
				if _, err := os.Stat(versionPath(s, digest)); err != nil {
					t.Fatal(err)
				}
			}
			anchor, exists, err := s.readAnchor()
			if err != nil || !exists || anchor.Digest != wantAnchor {
				t.Fatal("wrong anchor at interruption")
			}
			pointer := filepath.Join(s.stateDir.Name(), "current")
			raw, err := os.ReadFile(pointer)
			if err != nil || string(raw) != wantPointer {
				t.Fatal("wrong pointer at interruption")
			}
			reopened := reopenStore(t, s)
			record, digest, ok, err := reopened.Recover()
			defer clear(record.KeyPEM)
			if err != nil || !ok || digest != wantAnchor || recordDigest(t, record) != digest {
				t.Fatal("recovery departed from the independent anchor")
			}
			raw, err = os.ReadFile(pointer)
			if err != nil || string(raw) != wantAnchor {
				t.Fatal("current was not reconciled")
			}
			// Retry must complete an unanchored proposal or acknowledge an
			// anchored operation without changing its identity.
			if got, err := reopened.Commit(next); err != nil || got != expected {
				t.Fatal("retry failed", err)
			}
			if _, err := reopened.Commit(old); !errors.Is(err, ErrRollback) {
				t.Fatal("rollback accepted")
			}
			if _, err := os.Stat(versionPath(reopened, previous)); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("old generation survived confirmed recovery")
			}
		})
	}
}

func TestInterruptedFirstInstallDoesNotPromoteOrphan(t *testing.T) {
	s := testStore(t)
	first := testRecord(3, Standalone)
	failDirectorySync(t, &s.versions)
	if _, err := s.Commit(first); !errors.Is(err, unix.EBADF) {
		t.Fatal("version sync was not interrupted")
	}
	reopened := reopenStore(t, s)
	if _, digest, exists, err := reopened.Recover(); err != nil || exists || digest != "" {
		t.Fatal("unanchored first install was published")
	}
	if got, err := reopened.Commit(first); err != nil || got != recordDigest(t, first) {
		t.Fatal("first install retry failed")
	}
}

func TestInterruptedAnchorNeverFallsBackToOldPointer(t *testing.T) {
	for _, damage := range []string{"missing", "truncated"} {
		t.Run(damage, func(t *testing.T) {
			s := testStore(t)
			previous, err := s.Commit(testRecord(1, Standalone))
			if err != nil {
				t.Fatal(err)
			}
			next := testRecord(2, Standalone)
			failDirectorySync(t, &s.anchorDir)
			if _, err := s.Commit(next); !errors.Is(err, unix.EBADF) {
				t.Fatal("anchor sync was not interrupted")
			}
			target := versionPath(s, recordDigest(t, next))
			if damage == "missing" {
				err = os.Remove(target)
			} else {
				err = os.Truncate(target, 1)
			}
			if err != nil {
				t.Fatal(err)
			}
			reopened := reopenStore(t, s)
			if _, digest, exists, err := reopened.Recover(); err == nil || exists || digest != "" {
				t.Fatal("recovered from old pointer after anchored version damage")
			}
			if _, err := os.Stat(versionPath(reopened, previous)); err != nil {
				t.Fatal("cleanup ran on ambiguous state")
			}
			if _, err := reopened.Commit(testRecord(1, Standalone)); !errors.Is(err, ErrRollback) {
				t.Fatal("damaged version allowed rollback")
			}
		})
	}
}
