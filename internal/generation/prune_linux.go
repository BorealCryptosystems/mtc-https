// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package generation

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"os"
	"strings"
	"syscall"
)

// Cleanup is maintenance under the store lock. Its failure cannot undo a
// durable commit or turn an acknowledged anchor into a rollback.
func (s *Store) cleanupFailed() {
	s.swept = false
	log.Print("MTC credential cleanup incomplete, retry on recovery")
}

func (s *Store) discardVersion(name string) {
	if syscall.Unlinkat(int(s.versions.Fd()), name) != nil || s.versions.Sync() != nil {
		s.cleanupFailed()
	}
}

func (s *Store) prunePrevious(digest string, active anchor) {
	if err := s.prune(digest, active); err != nil || s.versions.Sync() != nil {
		s.cleanupFailed()
	}
}

// Sweep once on recovery to handle crashes and versions from older servers.
// Reconfirm durability before retiring anything, including after a repair.
func (s *Store) sweep(active anchor) {
	if s.anchorDir.Sync() != nil || s.stateDir.Sync() != nil || s.versions.Sync() != nil {
		s.cleanupFailed()
		return
	}
	fd, err := syscall.Openat(int(s.versions.Fd()), ".", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		s.cleanupFailed()
		return
	}
	dir := os.NewFile(uintptr(fd), "versions")
	defer dir.Close()
	failed := false
	for {
		names, err := dir.Readdirnames(32)
		for _, name := range names {
			digest, ok := strings.CutSuffix(name, ".json")
			if ok && validDigest(digest) && s.prune(digest, active) != nil {
				failed = true
			}
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			failed = true
			break
		}
	}
	if s.versions.Sync() != nil || failed {
		s.cleanupFailed()
		return
	}
	s.swept = true
}

func (s *Store) prune(digest string, active anchor) error {
	if digest == active.Digest {
		return nil
	}
	name := s.versionName(digest)
	data, err := readRegularAt(s.versions, name, MaxGenerationBytes)
	if err != nil {
		return err
	}
	defer clear(data)
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != digest {
		return ErrState
	}
	var old Record
	err = json.Unmarshal(data, &old)
	defer clear(old.KeyPEM)
	if err != nil || !validRecord(old) {
		return ErrState
	}
	if old.LogNumber != active.LogNumber || old.Index > active.Index ||
		(old.Index == active.Index && (old.Stage != Standalone || active.Stage != Relative)) {
		return nil
	}
	return syscall.Unlinkat(int(s.versions.Fd()), name)
}
