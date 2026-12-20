// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package credential

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
)

// Evidence binds a reader-authenticated CRL to the exact pinned policy.
// Its contents are independent of any certificate supplied by the caller.
type Evidence struct {
	policy transport.PublicTrustPolicyV2
	trust  certificate.Trust
	digest string
	water  truststate.CRLHighWater
}

func (v Verifier) observe(policy transport.PublicTrustPolicyV2, digest string, trust certificate.Trust) (Evidence, error) {
	_, water, err := v.State.PublicSnapshot()
	if err != nil || policy.PolicyVersion != water.PolicyVersion || hex.EncodeToString(water.PolicyDigest[:]) != digest ||
		len(trust.CRLDER) == 0 || sha256.Sum256(trust.CRLDER) != water.DERHash {
		return Evidence{}, ErrCredential
	}
	e := Evidence{policy: policy, trust: trust, digest: digest, water: water}
	if v.OnEvidence != nil {
		v.OnEvidence(e)
	}
	return e, nil
}

// Refresh fetches only the pinned public CRL. It does not fetch a new
// checkpoint, change the policy or extend any landmark lifetime.
func (v Verifier) Refresh(ctx context.Context) error {
	policy, pinned, digest, err := v.policy()
	if err != nil {
		return err
	}
	public, err := v.Distribution.OpenTrust(ctx)
	if err != nil {
		return err
	}
	current, err := public.CurrentTrust()
	if err != nil || !sameTrustIdentity(pinned, current) {
		return ErrCredential
	}
	_, err = v.observe(policy, digest, current)
	return err
}

// Recheck verifies the active signed standalone representation. Any attached
// relative proof was already authenticated for the same TBS and policy.
func (e Evidence) Recheck(prior Validated) (Validated, error) {
	if prior.Leaf == nil || len(prior.Standalone.Certificate) == 0 || prior.PolicyDigest != e.digest ||
		!sameTrustIdentity(prior.Trust, e.trust) {
		return Validated{}, ErrCredential
	}
	e.trust.Now = time.Now().UTC()
	leaf, err := certificate.VerifyStandalone(prior.Standalone.Certificate[0], e.trust)
	if err != nil || !bytes.Equal(leaf.RawTBSCertificate, prior.Leaf.RawTBSCertificate) {
		return Validated{}, ErrCredential
	}
	until, err := validUntil(e.policy, e.trust, leaf)
	if err != nil {
		return Validated{}, err
	}
	prior.Trust = e.trust
	prior.ValidUntil = until
	prior.Water = &e.water
	return prior, nil
}

// Matches reports whether the same authenticated policy and CRL are in use.
func (e Evidence) Matches(w *truststate.CRLHighWater) bool {
	return w != nil && *w == e.water
}
