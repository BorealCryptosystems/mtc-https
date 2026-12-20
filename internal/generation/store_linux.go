// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package generation persists one validated MTC credential generation and
// an independent high-water anchor. It never decides whether a certificate
// is trusted; callers must verify a recovered generation before serving it.
package generation

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"

	"github.com/BorealCryptosystems/mtc-https/internal/pathguard"
)

const (
	MaxGenerationBytes = 3 << 20
	maxAnchorBytes     = 2048
	MaxIndex           = 1<<48 - 1
)

var ErrState = errors.New("invalid or incomplete MTC credential state")
var ErrRollback = errors.New("MTC credential generation rollback")

type Stage string

const (
	Standalone Stage = "standalone"
	Relative   Stage = "relative"
)

// Record is a complete, previously validated credential candidate. The
// caller is responsible for proof, name, key and policy verification before
// Commit, and must repeat validation of Recover's result before activation.
type Record struct {
	FormatVersion int    `json:"formatVersion"`
	LogNumber     uint16 `json:"logNumber"`
	Index         uint64 `json:"index"`
	Stage         Stage  `json:"stage"`
	Serial        string `json:"serial"`
	TBSDigest     string `json:"tbsDigest"`
	PolicyDigest  string `json:"policyDigest"`
	LandmarkID    string `json:"landmarkID,omitempty"`
	OperationID   string `json:"operationID"`
	RequestDigest string `json:"requestDigest"`
	KeyPEM        []byte `json:"keyPEM"`
	StandalonePEM []byte `json:"standalonePEM"`
	RelativePEM   []byte `json:"relativePEM,omitempty"`
}

type anchor struct {
	FormatVersion int    `json:"formatVersion"`
	LogNumber     uint16 `json:"logNumber"`
	Index         uint64 `json:"index"`
	Stage         Stage  `json:"stage"`
	Digest        string `json:"digest"`
	OperationID   string `json:"operationID"`
	RequestDigest string `json:"requestDigest"`
}

// Store owns a state directory and an anchor file in a separate directory.
// Both directories must already exist with 0700 permissions and the service
// UID as owner. The operator backs them up in distinct restoration domains.
type Store struct {
	stateDir   *os.File
	versions   *os.File
	anchorDir  *os.File
	anchorName string
	lockFile   *os.File
	mu         sync.Mutex
	swept      bool
}

func Open(stateDir, anchorPath string) (*Store, error) {
	if !filepath.IsAbs(stateDir) || !filepath.IsAbs(anchorPath) ||
		filepath.Clean(anchorPath) != anchorPath ||
		!pathguard.SafeName(filepath.Base(anchorPath)) {
		return nil, ErrState
	}
	state, err := pathguard.OpenPrivateDirectory(stateDir)
	if err != nil {
		return nil, err
	}
	defer func() {
		if state != nil {
			_ = state.Close()
		}
	}()
	anchorDir, err := pathguard.OpenPrivateDirectory(filepath.Dir(anchorPath))
	if err != nil {
		return nil, err
	}
	defer func() {
		if anchorDir != nil {
			_ = anchorDir.Close()
		}
	}()
	stateInfo, stateErr := state.Stat()
	anchorInfo, anchorErr := anchorDir.Stat()
	if stateErr != nil || anchorErr != nil || os.SameFile(stateInfo, anchorInfo) {
		return nil, ErrState
	}
	if err := syscall.Mkdirat(int(state.Fd()), "versions", 0700); err != nil && !errors.Is(err, syscall.EEXIST) {
		return nil, err
	}
	versions, err := pathguard.OpenPrivateChild(state, "versions")
	if err != nil {
		return nil, err
	}
	defer func() {
		if versions != nil {
			_ = versions.Close()
		}
	}()
	versionsInfo, err := versions.Stat()
	if err != nil || os.SameFile(versionsInfo, anchorInfo) {
		return nil, ErrState
	}
	if err := state.Sync(); err != nil {
		return nil, err
	}
	fd, err := syscall.Openat(int(state.Fd()), ".lock",
		syscall.O_RDWR|syscall.O_CREAT|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return nil, err
	}
	lockFile := os.NewFile(uintptr(fd), ".lock")
	info, err := lockFile.Stat()
	if err != nil || !info.Mode().IsRegular() ||
		info.Mode().Perm()&0077 != 0 || !ownedFile(info) {
		_ = lockFile.Close()
		return nil, ErrState
	}
	if err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = lockFile.Close()
		return nil, err
	}
	store := &Store{
		stateDir: state, versions: versions, anchorDir: anchorDir,
		anchorName: filepath.Base(anchorPath), lockFile: lockFile,
	}
	state, versions, anchorDir = nil, nil, nil
	return store, nil
}

func (s *Store) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lockFile == nil {
		return nil
	}
	err := s.lockFile.Close()
	s.lockFile = nil
	for _, directory := range []*os.File{s.versions, s.anchorDir, s.stateDir} {
		if closeErr := directory.Close(); err == nil {
			err = closeErr
		}
	}
	return err
}

func validDigest(value string) bool {
	if len(value) != 64 {
		return false
	}
	decoded, err := hex.DecodeString(value)
	return err == nil && hex.EncodeToString(decoded) == value
}

func validRecord(record Record) bool {
	if record.FormatVersion != 1 || record.LogNumber == 0 ||
		record.Index > MaxIndex ||
		(record.Stage != Standalone && record.Stage != Relative) ||
		record.Serial == "" || len(record.Serial) > 24 ||
		!validDigest(record.TBSDigest) || !validDigest(record.PolicyDigest) ||
		!validDigest(record.RequestDigest) ||
		!validOperationID(record.OperationID) ||
		len(record.KeyPEM) == 0 || len(record.KeyPEM) > 64<<10 ||
		len(record.StandalonePEM) == 0 || len(record.StandalonePEM) > 1<<20 ||
		len(record.RelativePEM) > 1<<20 {
		return false
	}
	serial, err := strconv.ParseUint(record.Serial, 10, 64)
	if err != nil || uint16(serial>>48) != record.LogNumber ||
		serial&(1<<48-1) != record.Index {
		return false
	}
	if record.Stage == Standalone {
		return len(record.RelativePEM) == 0 && record.LandmarkID == ""
	}
	return len(record.RelativePEM) != 0 && record.LandmarkID != ""
}

func validOperationID(value string) bool {
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	return err == nil && len(decoded) == 16 &&
		base64.RawURLEncoding.EncodeToString(decoded) == value
}

func makeAnchor(record Record, digest string) anchor {
	return anchor{
		FormatVersion: 1, LogNumber: record.LogNumber, Index: record.Index,
		Stage: record.Stage, Digest: digest, OperationID: record.OperationID,
		RequestDigest: record.RequestDigest,
	}
}

// Commit durably records a complete candidate. It preserves the previous
// generation on validation refusal. A write error after the anchor advance
// is an uncertain result; the caller must Recover before further installs.
func (s *Store) Commit(record Record) (string, error) {
	return s.CommitContext(context.Background(), record)
}

// CommitContext honors cancellation until the anchor rename. After that
// boundary current must be reconciled even if the client has gone away.
func (s *Store) CommitContext(ctx context.Context, record Record) (string, error) {
	if ctx == nil || s == nil || !validRecord(record) {
		return "", ErrState
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lockFile == nil {
		return "", ErrState
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	encoded, err := json.Marshal(record)
	if err != nil || len(encoded) > MaxGenerationBytes {
		return "", ErrState
	}
	defer clear(encoded)
	digestBytes := sha256.Sum256(encoded)
	digest := hex.EncodeToString(digestBytes[:])
	previous, exists, err := s.readAnchor()
	if err != nil {
		return "", err
	}
	if exists {
		if previous.OperationID == record.OperationID {
			if previous.RequestDigest == record.RequestDigest &&
				previous.Digest == digest {
				stored, err := readRegularAt(s.versions, s.versionName(digest),
					MaxGenerationBytes)
				if err != nil {
					return "", err
				}
				matches := bytes.Equal(stored, encoded)
				clear(stored)
				if !matches {
					return "", ErrState
				}
				return digest, nil
			}
			return "", ErrRollback
		}
		if record.LogNumber != previous.LogNumber ||
			record.Index < previous.Index ||
			record.Index == previous.Index &&
				(previous.Stage != Standalone || record.Stage != Relative) {
			return "", ErrRollback
		}
		if record.Index == previous.Index {
			oldBytes, err := readRegularAt(s.versions, s.versionName(previous.Digest),
				MaxGenerationBytes)
			if err != nil {
				return "", err
			}
			var old Record
			err = json.Unmarshal(oldBytes, &old)
			defer clear(old.KeyPEM)
			if err != nil ||
				old.Serial != record.Serial ||
				old.TBSDigest != record.TBSDigest ||
				old.PolicyDigest != record.PolicyDigest ||
				!bytes.Equal(old.KeyPEM, record.KeyPEM) ||
				!bytes.Equal(old.StandalonePEM, record.StandalonePEM) {
				clear(oldBytes)
				return "", ErrRollback
			}
			clear(oldBytes)
		}
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	created := false
	versionName := s.versionName(digest)
	if prior, err := readRegularAt(s.versions, versionName, MaxGenerationBytes); err == nil {
		matches := bytes.Equal(prior, encoded)
		clear(prior)
		if !matches {
			return "", ErrState
		}
		if err := s.versions.Sync(); err != nil {
			return "", err
		}
	} else if errors.Is(err, os.ErrNotExist) {
		if err := writeAtomicAtContext(ctx, s.versions, versionName, encoded); err != nil {
			return "", err
		}
		created = true
	} else {
		return "", err
	}
	anchorBytes, err := json.Marshal(makeAnchor(record, digest))
	if err != nil || len(anchorBytes) > maxAnchorBytes {
		return "", ErrState
	}
	if err := writeAtomicAtContext(ctx, s.anchorDir, s.anchorName, anchorBytes); err != nil {
		if created && (errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)) {
			s.discardVersion(versionName)
		}
		return "", err
	}
	if err := writeAtomicAt(s.stateDir, "current", []byte(digest)); err != nil {
		return "", err
	}
	if exists {
		s.prunePrevious(previous.Digest, makeAnchor(record, digest))
	}
	return digest, nil
}

func (s *Store) versionName(digest string) string {
	return digest + ".json"
}

func (s *Store) readAnchor() (anchor, bool, error) {
	data, err := readRegularAt(s.anchorDir, s.anchorName, maxAnchorBytes)
	if errors.Is(err, os.ErrNotExist) {
		return anchor{}, false, nil
	}
	if err != nil {
		return anchor{}, false, err
	}
	var value anchor
	if json.Unmarshal(data, &value) != nil || value.FormatVersion != 1 ||
		value.LogNumber == 0 || value.Index > MaxIndex ||
		(value.Stage != Standalone && value.Stage != Relative) ||
		!validDigest(value.Digest) || !validDigest(value.RequestDigest) ||
		!validOperationID(value.OperationID) {
		return anchor{}, false, ErrState
	}
	return value, true, nil
}

// Recover reconciles a pointer interrupted after the anchor advance. The
// returned bytes are still untrusted: a caller must reverify them against the
// pinned policy and live public distribution before HTTPS activation.
func (s *Store) Recover() (Record, string, bool, error) {
	if s == nil {
		return Record{}, "", false, ErrState
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lockFile == nil {
		return Record{}, "", false, ErrState
	}
	value, exists, err := s.readAnchor()
	if err != nil {
		return Record{}, "", false, err
	}
	if !exists {
		current, readErr := readRegularAt(s.stateDir, "current", 64)
		clear(current)
		if readErr == nil || !errors.Is(readErr, os.ErrNotExist) {
			return Record{}, "", false, ErrState
		}
		return Record{}, "", false, nil
	}
	data, err := readRegularAt(s.versions, s.versionName(value.Digest), MaxGenerationBytes)
	if err != nil {
		return Record{}, "", false, err
	}
	defer clear(data)
	digest := sha256.Sum256(data)
	if hex.EncodeToString(digest[:]) != value.Digest {
		return Record{}, "", false, ErrState
	}
	var record Record
	recovered := false
	defer func() {
		if !recovered {
			clear(record.KeyPEM)
		}
	}()
	if json.Unmarshal(data, &record) != nil || !validRecord(record) ||
		makeAnchor(record, value.Digest) != value {
		return Record{}, "", false, ErrState
	}
	current, err := readRegularAt(s.stateDir, "current", 64)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return Record{}, "", false, err
	}
	if !bytes.Equal(current, []byte(value.Digest)) {
		if err := writeAtomicAt(s.stateDir, "current", []byte(value.Digest)); err != nil {
			return Record{}, "", false, err
		}
	}
	if !s.swept {
		s.sweep(value)
	}
	recovered = true
	return record, value.Digest, true, nil
}

func readRegularAt(directory *os.File, name string, maximum int) ([]byte, error) {
	if directory == nil || !pathguard.SafeName(name) {
		return nil, ErrState
	}
	fd, err := syscall.Openat(int(directory.Fd()), name,
		syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), name)
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 ||
		!ownedFile(info) {
		return nil, ErrState
	}
	data, err := io.ReadAll(io.LimitReader(file, int64(maximum)+1))
	if err != nil || len(data) > maximum {
		clear(data)
		return nil, ErrState
	}
	return data, nil
}

func ownedFile(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == uint32(os.Getuid())
}

func writeAtomicAt(directory *os.File, name string, data []byte) error {
	return writeAtomicAtContext(context.Background(), directory, name, data)
}

func writeAtomicAtContext(ctx context.Context, directory *os.File, name string, data []byte) error {
	if directory == nil || !pathguard.SafeName(name) {
		return ErrState
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	temporary := ".tmp-" + hex.EncodeToString(nonce[:])
	fd, err := syscall.Openat(int(directory.Fd()), temporary,
		syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC,
		0600)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), temporary)
	remove := true
	defer func() {
		_ = file.Close()
		if remove {
			_ = syscall.Unlinkat(int(directory.Fd()), temporary)
		}
	}()
	for len(data) != 0 {
		count, err := file.Write(data)
		if err != nil {
			return err
		}
		if count <= 0 {
			return io.ErrShortWrite
		}
		data = data[count:]
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := syscall.Renameat(int(directory.Fd()), temporary,
		int(directory.Fd()), name); err != nil {
		return err
	}
	remove = false
	if err := directory.Sync(); err != nil {
		return fmt.Errorf("sync MTC credential directory: %w", err)
	}
	return nil
}
