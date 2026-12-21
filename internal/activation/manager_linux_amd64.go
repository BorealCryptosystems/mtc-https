// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package activation serializes verified local credential installation,
// durable generation changes and in-memory TLS activation.
package activation

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
	"github.com/BorealCryptosystems/mtc-https/internal/control"
	"github.com/BorealCryptosystems/mtc-https/internal/credential"
	"github.com/BorealCryptosystems/mtc-https/internal/demohttps"
	"github.com/BorealCryptosystems/mtc-https/internal/generation"
)

var ErrActivation = errors.New("MTC credential activation refused")

type activationState uint8

const (
	activationPending activationState = iota
	activationUnavailable
	activationReplaceable
	activationReady
)

type Manager struct {
	Verifier            credential.Verifier
	Store               *generation.Store
	HTTPSListen         string
	site                *demohttps.Site
	maxHTTPSConnections int
	OnMetric            func(demohttps.HandshakeMetric)

	mu          contextMutex
	current     atomic.Pointer[truststate.CRLHighWater]
	checking    atomic.Bool
	server      *demohttps.Server
	listener    net.Listener
	record      *generation.Record
	validated   credential.Validated
	digest      string
	activatedAt string
	state       activationState
	failures    chan error
	// These identify an intact anchor that failed live reverification. They
	// distinguish a certain pre-commit refusal from an uncertain write.
	recoveryDigest        string
	recoveryOperationID   string
	recoveryRequestDigest string
}

// New begins in a recovery-pending state. Installations are refused until
// Restore has inspected the durable anchor and any prior generation.
func New(verifier credential.Verifier, store *generation.Store,
	httpsListen string, maxConnections int, site *demohttps.Site,
	onMetric func(demohttps.HandshakeMetric),
) (*Manager, error) {
	if store == nil || verifier.State == nil || verifier.Domain == "" ||
		httpsListen == "" || !site.Ready() ||
		maxConnections < 1 || maxConnections > demohttps.MaxConnections {
		return nil, ErrActivation
	}
	return &Manager{
		Verifier:            verifier,
		Store:               store,
		HTTPSListen:         httpsListen,
		maxHTTPSConnections: maxConnections,
		site:                site,
		OnMetric:            onMetric,
		state:               activationPending,
		failures:            make(chan error, 1),
	}, nil
}

// Failures reports an unexpected HTTPS listener failure or an uncertain
// post-commit activation. The process supervisor must restart the service.
func (m *Manager) Failures() <-chan error {
	if m == nil {
		return nil
	}
	return m.failures
}

func (m *Manager) reportFailure(err error) {
	if m.failures == nil || err == nil {
		return
	}
	select {
	case m.failures <- err:
	default:
	}
}

// Restore may run while the control socket is accepting connections. The
// pending state rejects installs until an intact anchor has been inspected;
// a recovered generation is never served before live public reverification.
func (m *Manager) Restore(ctx context.Context) error {
	if m == nil || m.Store == nil || ctx == nil {
		return ErrActivation
	}
	if !m.mu.lock(ctx) {
		return ctx.Err()
	}
	defer m.mu.unlock()
	if m.server != nil || m.record != nil {
		if m.state == activationReady {
			return nil
		}
		return ErrActivation
	}
	record, digest, exists, err := m.Store.Recover()
	defer func() {
		if m.record != &record {
			clear(record.KeyPEM)
		}
	}()
	if err != nil {
		m.state = activationUnavailable
		m.clearRecovery()
		return err
	}
	if !exists {
		m.state = activationReady
		m.clearRecovery()
		return nil
	}
	// The intact anchor remains the antirollback floor even if its credential
	// cannot be served. Only a newer independently verified emission can replace it.
	m.state = activationReplaceable
	m.recoveryDigest = digest
	m.recoveryOperationID = record.OperationID
	m.recoveryRequestDigest = record.RequestDigest
	validated, err := m.Verifier.Standalone(ctx, record.KeyPEM,
		record.StandalonePEM, credential.Assertions{
			PolicyDigest: record.PolicyDigest, Serial: record.Serial,
			TBSDigest: record.TBSDigest,
		})
	if err != nil {
		return err
	}
	if record.Stage == generation.Relative {
		validated, err = m.Verifier.Relative(ctx, validated, record.KeyPEM,
			record.RelativePEM, credential.Assertions{
				PolicyDigest: record.PolicyDigest, Serial: record.Serial,
				TBSDigest: record.TBSDigest, LandmarkID: record.LandmarkID,
			})
		if err != nil {
			return err
		}
	}
	prepared, listener, err := m.prepare(validated)
	if err != nil {
		return err
	}
	now := time.Now()
	if ctx.Err() != nil || !m.matches(validated.Water) || !standaloneWindowValid(now, validated) ||
		(validated.Relative != nil &&
			!now.Before(validated.LandmarkExpires)) {
		if listener != nil {
			_ = listener.Close()
		}
		return ErrActivation
	}
	m.record = &record
	m.validated = validated
	m.digest = digest
	m.activatedAt = time.Now().UTC().Format(time.RFC3339)
	m.state = activationReady
	m.clearRecovery()
	m.current.Store(validated.Water)
	m.start(prepared, listener)
	return nil
}

func (m *Manager) InstallStandalone(ctx context.Context,
	request control.Request,
) (control.Response, error) {
	if m == nil || ctx == nil || m.Store == nil {
		return control.Response{}, ErrActivation
	}
	if !m.mu.lock(ctx) {
		return control.Response{}, control.ErrUnavailable
	}
	defer m.mu.unlock()
	if m.state != activationReady && m.state != activationReplaceable {
		return control.Response{}, control.ErrUnavailable
	}
	requestDigest, err := digestRequest(request)
	if err != nil {
		return control.Response{}, ErrActivation
	}
	anchoredRetry := m.state == activationReplaceable &&
		request.OperationID == m.recoveryOperationID
	if anchoredRetry && requestDigest != m.recoveryRequestDigest {
		return control.Response{}, ErrActivation
	}
	if response, done, err := m.retry(request.OperationID, requestDigest); done {
		return response, err
	}
	key, err := decode(request.PrivateKey, control.MaxKeyBytes)
	if err != nil {
		return control.Response{}, ErrActivation
	}
	defer func() { clear(key) }()
	standalone, err := decode(request.Standalone, control.MaxBundle)
	if err != nil {
		return control.Response{}, ErrActivation
	}
	var verified credential.Validated
	err = m.withEvidence(func(v credential.Verifier) error {
		var verifyErr error
		verified, verifyErr = v.Standalone(ctx, key, standalone,
			credential.Assertions{
				PolicyDigest: request.PolicyDigest,
				Serial:       request.ExpectedSerial,
				TBSDigest:    request.ExpectedTBSDigest,
			})
		return verifyErr
	})
	if ctx.Err() != nil {
		return control.Response{}, control.ErrUnavailable
	}
	if err != nil {
		if anchoredRetry {
			return control.Response{}, control.ErrUnavailable
		}
		return control.Response{}, err
	}
	prepared, listener, err := m.prepare(verified)
	if err != nil {
		return control.Response{}, control.ErrUnavailable
	}
	if listener != nil {
		defer func() {
			if m.server == nil {
				_ = listener.Close()
			}
		}()
	}
	record := generation.Record{
		FormatVersion: 1, LogNumber: verified.LogNumber,
		Index: verified.Index, Stage: generation.Standalone,
		Serial: verified.Serial, TBSDigest: verified.TBSDigest,
		PolicyDigest: verified.PolicyDigest,
		OperationID:  request.OperationID, RequestDigest: requestDigest,
		KeyPEM:        key,
		StandalonePEM: append([]byte(nil), standalone...),
	}
	if err := m.commit(ctx, record, verified, prepared); err != nil {
		return control.Response{}, err
	}
	key = nil // The committed record now owns the decoded key.
	if listener != nil {
		m.start(prepared, listener)
	}
	return m.status(), nil
}

func (m *Manager) AttachRelative(ctx context.Context,
	request control.Request,
) (control.Response, error) {
	if m == nil || ctx == nil || m.Store == nil {
		return control.Response{}, ErrActivation
	}
	if !m.mu.lock(ctx) {
		return control.Response{}, control.ErrUnavailable
	}
	defer m.mu.unlock()
	if m.state != activationReady || m.record == nil || m.server == nil {
		return control.Response{}, control.ErrUnavailable
	}
	requestDigest, err := digestRequest(request)
	if err != nil {
		return control.Response{}, ErrActivation
	}
	if response, done, err := m.retry(request.OperationID, requestDigest); done {
		return response, err
	}
	if m.record.Stage != generation.Standalone ||
		request.ExpectedGeneration != m.digest ||
		request.ExpectedSerial != m.record.Serial ||
		request.ExpectedTBSDigest != m.record.TBSDigest {
		return control.Response{}, ErrActivation
	}
	relative, err := decode(request.Relative, control.MaxBundle)
	if err != nil {
		return control.Response{}, ErrActivation
	}
	var verified credential.Validated
	err = m.withEvidence(func(v credential.Verifier) error {
		var verifyErr error
		verified, verifyErr = v.Relative(ctx, m.validated, m.record.KeyPEM,
			relative, credential.Assertions{
				PolicyDigest: m.record.PolicyDigest,
				Serial:       request.ExpectedSerial,
				TBSDigest:    request.ExpectedTBSDigest,
				LandmarkID:   request.ExpectedLandmarkID,
			})
		return verifyErr
	})
	if ctx.Err() != nil {
		return control.Response{}, control.ErrUnavailable
	}
	if err != nil {
		return control.Response{}, err
	}
	prepared, _, err := m.prepare(verified)
	if err != nil {
		return control.Response{}, control.ErrUnavailable
	}
	record := *m.record
	record.Stage = generation.Relative
	record.RelativePEM = append([]byte(nil), relative...)
	record.LandmarkID = verified.LandmarkID
	record.OperationID = request.OperationID
	record.RequestDigest = requestDigest
	if err := m.commit(ctx, record, verified, prepared); err != nil {
		return control.Response{}, err
	}
	return m.status(), nil
}

// The manager lock spans verification, durable publication and activation.
// A context error from CommitContext is only possible before anchor rename.
func (m *Manager) commit(ctx context.Context, record generation.Record,
	verified credential.Validated, prepared *demohttps.Server,
) error {
	if ctx.Err() != nil || !m.matches(verified.Water) {
		return control.ErrUnavailable
	}
	digest, err := m.Store.CommitContext(ctx, record)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return control.ErrUnavailable
		}
		m.reconcile(ctx)
		if errors.Is(err, generation.ErrRollback) {
			return err
		}
		return control.ErrUnavailable
	}
	if err := m.activate(verified, prepared); err != nil {
		m.state = activationUnavailable
		m.closeHTTPS()
		m.reportFailure(err)
		return control.ErrUnavailable
	}
	if record.Stage == generation.Standalone && m.record != nil {
		clear(m.record.KeyPEM)
	}
	m.record = &record
	m.validated = verified
	m.digest = digest
	m.activatedAt = time.Now().UTC().Format(time.RFC3339)
	m.state = activationReady
	m.clearRecovery()
	return nil
}

func (m *Manager) Status(ctx context.Context) (control.Response, error) {
	if m == nil || m.Store == nil || ctx == nil {
		return control.Response{}, ErrActivation
	}
	if !m.mu.lock(ctx) {
		return control.Response{}, control.ErrUnavailable
	}
	defer m.mu.unlock()
	if m.state != activationReady {
		return control.Response{Code: "unavailable"}, nil
	}
	if m.record != nil && (m.current.Load() == nil || !standaloneWindowValid(time.Now(), m.validated)) {
		return control.Response{Code: "unavailable"}, nil
	}
	return m.status(), nil
}

func (m *Manager) status() control.Response {
	if m.record == nil {
		return control.Response{Code: "unconfigured"}
	}
	return control.Response{
		Generation: m.digest, Serial: m.record.Serial,
		TBSDigest: m.record.TBSDigest, LandmarkID: m.record.LandmarkID,
		Stage: string(m.record.Stage), ActivatedAt: m.activatedAt,
	}
}

func (m *Manager) retry(id, requestDigest string) (control.Response, bool, error) {
	if m.record == nil || m.record.OperationID != id {
		return control.Response{}, false, nil
	}
	if m.record.RequestDigest != requestDigest {
		return control.Response{}, true, ErrActivation
	}
	now := time.Now()
	if m.state != activationReady || m.server == nil || m.current.Load() == nil ||
		!standaloneWindowValid(now, m.validated) ||
		(m.record.Stage == generation.Relative &&
			!now.Before(m.validated.LandmarkExpires)) {
		return control.Response{}, true, control.ErrUnavailable
	}
	// An active in-memory generation does not prove that its anchored version
	// remains intact on disk. A repeated install acknowledges that durable
	// operation, so verify the anchor and version before returning success.
	stored, digest, exists, err := m.Store.Recover()
	clear(stored.KeyPEM)
	if err != nil || !exists || digest != m.digest ||
		stored.OperationID != id || stored.RequestDigest != requestDigest {
		return control.Response{}, true, control.ErrUnavailable
	}
	return m.status(), true, nil
}

func (m *Manager) prepare(verified credential.Validated) (
	*demohttps.Server, net.Listener, error,
) {
	if m.HTTPSListen == "" {
		return nil, nil, ErrActivation
	}
	water := verified.Water
	admit := func() bool { return m.permits(water) }
	var server *demohttps.Server
	var err error
	if verified.Relative == nil {
		server, err = demohttps.NewStandalone(m.Verifier.Domain,
			verified.Standalone, verified.Trust, verified.ValidUntil,
			m.site, m.OnMetric, admit)
	} else {
		server, err = demohttps.NewBoth(m.Verifier.Domain,
			verified.Standalone, *verified.Relative, verified.LandmarkNumber,
			verified.Trust, verified.ValidUntil, verified.LandmarkExpires,
			m.site, m.OnMetric, admit)
	}
	if err != nil || m.server != nil {
		return server, nil, err
	}
	listener, err := net.Listen("tcp", m.HTTPSListen)
	return server, listener, err
}

func (m *Manager) activate(verified credential.Validated,
	prepared *demohttps.Server,
) error {
	now := time.Now()
	if !standaloneWindowValid(now, verified) ||
		(verified.Relative != nil &&
			!now.Before(verified.LandmarkExpires)) {
		return ErrActivation
	}
	if prepared == nil || !m.matches(verified.Water) {
		return ErrActivation
	}
	if m.server != nil {
		if err := m.server.Replace(prepared); err != nil {
			return err
		}
	}
	m.current.Store(verified.Water)
	return nil
}

func standaloneWindowValid(now time.Time, verified credential.Validated) bool {
	return verified.Leaf != nil && !now.Before(verified.Leaf.NotBefore) &&
		now.Before(verified.ValidUntil)
}

func (m *Manager) start(prepared *demohttps.Server, listener net.Listener) {
	m.server = prepared
	m.listener = listener
	go func() {
		if err := prepared.Serve(listener, m.maxHTTPSConnections); err != nil &&
			!errors.Is(err, http.ErrServerClosed) {
			m.mu.lock(context.Background())
			m.current.Store(nil)
			m.state = activationUnavailable
			m.reportFailure(err)
			m.mu.unlock()
		}
	}()
}

func (m *Manager) reconcile(_ context.Context) {
	stored, digest, exists, err := m.Store.Recover()
	clear(stored.KeyPEM)
	if err == nil && (!exists && m.record == nil ||
		exists && m.record != nil && digest == m.digest ||
		exists && m.state == activationReplaceable &&
			m.record == nil && digest == m.recoveryDigest) {
		return
	}
	m.state = activationUnavailable
	m.clearRecovery()
	m.closeHTTPS()
	m.reportFailure(ErrActivation)
}

func (m *Manager) clearRecovery() {
	m.recoveryDigest = ""
	m.recoveryOperationID = ""
	m.recoveryRequestDigest = ""
}

func (m *Manager) closeHTTPS() {
	m.current.Store(nil)
	if m.server == nil {
		return
	}
	if m.listener != nil {
		_ = m.listener.Close()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = m.server.Shutdown(ctx)
}

func (m *Manager) Shutdown(ctx context.Context) error {
	if m == nil || ctx == nil {
		return ErrActivation
	}
	if !m.mu.lock(ctx) {
		return ctx.Err()
	}
	defer m.mu.unlock()
	m.current.Store(nil)
	m.state = activationUnavailable
	if m.server == nil {
		return nil
	}
	return m.server.Shutdown(ctx)
}

func digestRequest(request control.Request) (string, error) {
	data, err := json.Marshal(request)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(data)
	clear(data)
	return hex.EncodeToString(digest[:]), nil
}

func decode(value string, maximum int) ([]byte, error) {
	if len(value) == 0 || len(value) > base64.RawURLEncoding.EncodedLen(maximum) {
		return nil, ErrActivation
	}
	data, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(data) == 0 || len(data) > maximum ||
		base64.RawURLEncoding.EncodeToString(data) != value {
		clear(data)
		return nil, ErrActivation
	}
	return data, nil
}
