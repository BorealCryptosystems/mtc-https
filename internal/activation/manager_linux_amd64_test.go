// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package activation

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/mtc-https/internal/control"
	"github.com/BorealCryptosystems/mtc-https/internal/credential"
	"github.com/BorealCryptosystems/mtc-https/internal/generation"
)

func TestUnconfiguredStatusAndMalformedInstall(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "state")
	anchorDir := filepath.Join(t.TempDir(), "anchor")
	for _, directory := range []string{stateDir, anchorDir} {
		if err := os.Mkdir(directory, 0700); err != nil {
			t.Fatal(err)
		}
	}
	store, err := generation.Open(stateDir,
		filepath.Join(anchorDir, "credential-anchor"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	manager := &Manager{Store: store, state: activationReady}
	response, err := manager.Status(context.Background())
	if err != nil || response.Code != "unconfigured" {
		t.Fatalf("empty durable state status: %#v, %v", response, err)
	}
	id := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 16))
	handler := control.Handler{Installer: manager, OperationTimeout: time.Second}
	status := handler.Handle(context.Background(), control.Request{
		Version: control.Version, OperationID: id, Operation: "status",
	})
	if status.Code != "unconfigured" || status.OperationID != id {
		t.Fatalf("unconfigured status was rewritten: %#v", status)
	}
	manager.state = activationUnavailable
	status = handler.Handle(context.Background(), control.Request{
		Version: control.Version, OperationID: id, Operation: "status",
	})
	if status.Code != "unavailable" {
		t.Fatalf("blocked recovery state was hidden: %#v", status)
	}
	for _, operation := range []string{"installStandalone", "attachRelative"} {
		refused := handler.Handle(context.Background(), control.Request{
			Version: control.Version, OperationID: id, Operation: operation,
		})
		if refused.Code != "unavailable" {
			t.Fatalf("blocked %s returned %#v", operation, refused)
		}
	}
	manager.state = activationReplaceable
	if _, err := manager.InstallStandalone(context.Background(), control.Request{
		Version: control.Version, OperationID: id,
		PrivateKey: "%%%", Standalone: "%%%",
	}); !errors.Is(err, ErrActivation) {
		t.Fatalf("malformed replacement accepted: %v", err)
	}
	manager.state = activationReady
	if _, err := manager.InstallStandalone(context.Background(), control.Request{
		Version: control.Version, OperationID: id,
		PrivateKey: "%%%", Standalone: "%%%",
	}); !errors.Is(err, ErrActivation) {
		t.Fatalf("malformed install accepted: %v", err)
	}
	if _, _, found, err := store.Recover(); err != nil || found {
		t.Fatalf("malformed install changed durable state: %v, %v", found, err)
	}
}

func TestLocalPayloadBounds(t *testing.T) {
	for _, input := range []string{"", "%%%",
		base64.RawURLEncoding.EncodeToString([]byte{1, 2, 3}),
	} {
		if _, err := decode(input, 2); !errors.Is(err, ErrActivation) {
			t.Fatalf("invalid local data accepted: %q", input)
		}
	}
	valid := base64.RawURLEncoding.EncodeToString([]byte{1, 2})
	if result, err := decode(valid, 2); err != nil ||
		!bytes.Equal(result, []byte{1, 2}) {
		t.Fatalf("bounded data rejected: %v", err)
	}
}

func TestFailureSignalIsBoundedAndDelivered(t *testing.T) {
	manager := &Manager{failures: make(chan error, 1)}
	manager.reportFailure(ErrActivation)
	manager.reportFailure(ErrActivation)
	select {
	case err := <-manager.Failures():
		if !errors.Is(err, ErrActivation) {
			t.Fatalf("unexpected failure signal: %v", err)
		}
	default:
		t.Fatal("unexpected HTTPS failure was not reported")
	}
}

func TestCertainReplacementRefusalPreservesRecovery(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "state")
	anchorDir := filepath.Join(t.TempDir(), "anchor")
	for _, directory := range []string{stateDir, anchorDir} {
		if err := os.Mkdir(directory, 0700); err != nil {
			t.Fatal(err)
		}
	}
	store, err := generation.Open(stateDir, filepath.Join(anchorDir, "highwater"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	record := generation.Record{
		FormatVersion: 1,
		LogNumber:     1,
		Index:         4,
		Stage:         generation.Standalone,
		Serial:        "281474976710660",
		TBSDigest:     strings.Repeat("a", 64),
		PolicyDigest:  strings.Repeat("b", 64),
		OperationID:   base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef")),
		RequestDigest: strings.Repeat("c", 64),
		KeyPEM:        []byte("test-key"),
		StandalonePEM: []byte("test-certificate"),
	}
	request := control.Request{
		Version: control.Version, Operation: "installStandalone",
		OperationID:  record.OperationID,
		PrivateKey:   base64.RawURLEncoding.EncodeToString(record.KeyPEM),
		Standalone:   base64.RawURLEncoding.EncodeToString(record.StandalonePEM),
		PolicyDigest: record.PolicyDigest, ExpectedSerial: record.Serial,
		ExpectedTBSDigest: record.TBSDigest,
	}
	record.RequestDigest, err = digestRequest(request)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := store.Commit(record)
	if err != nil {
		t.Fatal(err)
	}
	manager := &Manager{Store: store, state: activationPending,
		failures: make(chan error, 1)}
	if err := manager.Restore(context.Background()); !errors.Is(err, credential.ErrCredential) ||
		manager.state != activationReplaceable ||
		manager.recoveryDigest != digest ||
		manager.recoveryOperationID != record.OperationID ||
		manager.recoveryRequestDigest != record.RequestDigest {
		t.Fatalf("intact but unverifiable anchor lost: %v", err)
	}
	if _, err := manager.InstallStandalone(context.Background(), request); !errors.Is(err, control.ErrUnavailable) {
		t.Fatalf("anchored retry was falsely rejected or acknowledged: %v", err)
	}
	changed := request
	changed.PrivateKey = base64.RawURLEncoding.EncodeToString([]byte("other-key"))
	if _, err := manager.InstallStandalone(context.Background(), changed); !errors.Is(err, ErrActivation) {
		t.Fatalf("changed anchored request was not rejected: %v", err)
	}
	rejected := record
	rejected.Index = 3
	rejected.Serial = "281474976710659"
	rejected.OperationID = base64.RawURLEncoding.EncodeToString([]byte("1111111111111111"))
	if _, err := store.Commit(rejected); !errors.Is(err, generation.ErrRollback) {
		t.Fatalf("older emission was not refused before commit: %v", err)
	}
	manager.reconcile(context.Background())
	if manager.state != activationReplaceable || len(manager.Failures()) != 0 {
		t.Fatal("certain unchanged anchor interrupted recovery")
	}
	newer := record
	newer.Index = 5
	newer.Serial = "281474976710661"
	newer.OperationID = base64.RawURLEncoding.EncodeToString([]byte("fedcba9876543210"))
	newer.RequestDigest = strings.Repeat("d", 64)
	newer.KeyPEM = []byte("new-test-key")
	newer.StandalonePEM = []byte("new-test-certificate")
	if _, err := store.Commit(newer); err != nil {
		t.Fatal(err)
	}
	manager.reconcile(context.Background())
	if manager.state != activationUnavailable || len(manager.Failures()) != 1 {
		t.Fatal("changed anchor was not treated as uncertain")
	}
}
