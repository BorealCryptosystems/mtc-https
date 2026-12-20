// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package activation

import (
	"context"
	"sync"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
	"github.com/BorealCryptosystems/mtc-https/internal/control"
	"github.com/BorealCryptosystems/mtc-https/internal/credential"
)

type contextMutex struct {
	once sync.Once
	held chan struct{}
}

func (mu *contextMutex) lock(ctx context.Context) bool {
	mu.once.Do(func() { mu.held = make(chan struct{}, 1) })
	select {
	case <-ctx.Done():
		return false
	case mu.held <- struct{}{}:
		if ctx.Err() != nil {
			mu.unlock()
			return false
		}
		return true
	}
}

func (mu *contextMutex) unlock() { <-mu.held }

func (m *Manager) matches(water *truststate.CRLHighWater) bool {
	if water == nil {
		return false
	}
	_, current, err := m.Verifier.State.PublicSnapshot()
	return err == nil && *water == current
}

// Each configuration owns a distinct token, even across rekeys using the
// same CRL. While a reader can advance the floor, check the paired durable
// records too. No disk access is needed on the steady-state handshake path.
func (m *Manager) permits(water *truststate.CRLHighWater) bool {
	if water == nil || m.current.Load() != water {
		return false
	}
	if m.checking.Load() && !m.matches(water) {
		return false
	}
	return m.current.Load() == water
}

// The caller holds the manager lock. A subtree fetch may advance the CRL
// and then fail before returning a usable trust object. Never leave the old
// configuration enabled in that case.
func (m *Manager) withEvidence(fn func(credential.Verifier) error) error {
	m.checking.Store(true)
	defer func() {
		if current := m.current.Load(); current != nil && !m.matches(current) {
			m.current.Store(nil)
		}
		m.checking.Store(false)
	}()
	verifier := m.Verifier
	verifier.OnEvidence = m.applyEvidence
	return fn(verifier)
}

func (m *Manager) applyEvidence(e credential.Evidence) {
	if m.server == nil || m.record == nil || e.Matches(m.current.Load()) {
		return
	}
	m.current.Store(nil)
	checked, err := e.Recheck(m.validated)
	if err != nil {
		return
	}
	prepared, _, err := m.prepare(checked)
	if err != nil || m.activate(checked, prepared) != nil {
		return
	}
	m.validated = checked
}

// Refresh rechecks an installed credential without writing a generation.
// A transport failure alone does not invalidate still-current evidence.
func (m *Manager) Refresh(ctx context.Context) error {
	if m == nil || ctx == nil || !m.mu.lock(ctx) {
		return control.ErrUnavailable
	}
	defer m.mu.unlock()
	if m.state != activationReady || m.record == nil || m.server == nil {
		return nil
	}
	err := m.withEvidence(func(v credential.Verifier) error { return v.Refresh(ctx) })
	if err != nil {
		return err
	}
	if m.current.Load() == nil || !standaloneWindowValid(time.Now(), m.validated) {
		return control.ErrUnavailable
	}
	return nil
}
