// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package credential validates an untrusted local installation request against
// the server's own durable public trust state and live CA/mirror distribution.
package credential

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"math/big"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
	mtctls "github.com/BorealCryptosystems/bigfoot-ca/crypto/mtctls"
	"github.com/BorealCryptosystems/mtc-https/internal/identity"
)

var ErrCredential = errors.New("MTC credential not authenticated")

type Assertions struct {
	PolicyDigest string
	Serial       string
	TBSDigest    string
	LandmarkID   string
}

type Validated struct {
	// Water identifies the immutable revocation snapshot used for this selection.
	Water           *truststate.CRLHighWater
	Standalone      mtctls.Certificate
	Relative        *mtctls.Certificate
	Trust           certificate.Trust
	Leaf            *x509.Certificate
	LogNumber       uint16
	Index           uint64
	Serial          string
	TBSDigest       string
	PolicyDigest    string
	LandmarkID      string
	LandmarkNumber  uint64
	ValidUntil      time.Time
	LandmarkExpires time.Time
}

type Verifier struct {
	// OnEvidence runs synchronously before candidate-specific checks can fail.
	OnEvidence   func(Evidence)
	Domain       string
	State        *truststate.Store
	Distribution transport.PublicDistributionClient
	MaxPolicy    int
}

func (v Verifier) Standalone(ctx context.Context, keyPEM,
	standalonePEM []byte, assertion Assertions,
) (Validated, error) {
	policy, trust, digest, err := v.policy()
	if err != nil || assertion.PolicyDigest != digest ||
		assertion.LandmarkID != "" || len(keyPEM) == 0 ||
		len(standalonePEM) == 0 {
		return Validated{}, ErrCredential
	}
	bundle, err := identity.ParseBundle(standalonePEM, trust, trust.CAID)
	if err != nil {
		return Validated{}, ErrCredential
	}
	public, err := v.Distribution.OpenTrust(ctx)
	if err != nil {
		return Validated{}, err
	}
	current, err := public.CurrentTrust()
	if err != nil || !sameTrustIdentity(trust, current) {
		return Validated{}, ErrCredential
	}
	evidence, err := v.observe(policy, digest, current)
	if err != nil {
		return Validated{}, err
	}
	leaf, err := public.VerifyStandalone(bundle.LeafDER)
	if err != nil || identity.VerifyName(leaf, v.Domain) != nil {
		return Validated{}, ErrCredential
	}
	identity, err := identity.KeyPair(bundle, keyPEM)
	if err != nil {
		return Validated{}, ErrCredential
	}
	log, index, serial, tbs, err := emission(leaf)
	if err != nil || log != trust.LogNumber ||
		assertion.Serial != serial || assertion.TBSDigest != tbs {
		return Validated{}, ErrCredential
	}
	until, err := validUntil(policy, current, leaf)
	if err != nil || !v.policyStillCurrent(digest) {
		return Validated{}, ErrCredential
	}
	return Validated{
		Standalone: identity, Trust: current, Leaf: leaf,
		Water:     &evidence.water,
		LogNumber: log, Index: index, Serial: serial,
		TBSDigest: tbs, PolicyDigest: digest, ValidUntil: until,
	}, nil
}

func (v Verifier) Relative(ctx context.Context, prior Validated,
	keyPEM, relativePEM []byte, assertion Assertions,
) (Validated, error) {
	if prior.Leaf == nil || len(prior.Standalone.Certificate) == 0 ||
		len(keyPEM) == 0 || len(relativePEM) == 0 ||
		assertion.PolicyDigest != prior.PolicyDigest ||
		assertion.Serial != prior.Serial ||
		assertion.TBSDigest != prior.TBSDigest {
		return Validated{}, ErrCredential
	}
	policy, trust, digest, err := v.policy()
	if err != nil || digest != prior.PolicyDigest ||
		!sameTrustIdentity(prior.Trust, trust) {
		return Validated{}, ErrCredential
	}
	subtree, err := v.Distribution.FetchTrustedSubtree(ctx, prior.Index)
	if err != nil {
		return Validated{}, err
	}
	current, err := subtree.CurrentTrust()
	if err != nil || !sameTrustIdentity(prior.Trust, current) {
		return Validated{}, ErrCredential
	}
	evidence, err := v.observe(policy, digest, current)
	if err != nil {
		return Validated{}, err
	}
	number, expiresAt, err := subtree.Landmark()
	if err != nil || !expiresAt.After(time.Now()) {
		return Validated{}, ErrCredential
	}
	id, err := certificate.LandmarkTrustAnchorID(trust.CAID,
		trust.LogNumber, number)
	if err != nil || assertion.LandmarkID !=
		base64.RawURLEncoding.EncodeToString(id) {
		return Validated{}, ErrCredential
	}
	bundle, err := identity.ParseBundle(relativePEM, trust, id)
	if err != nil || subtree.VerifyProperties(bundle.AnchorID, bundle.Groups) != nil {
		return Validated{}, ErrCredential
	}
	leaf, err := subtree.Verify(bundle.LeafDER)
	if err != nil || identity.VerifyName(leaf, v.Domain) != nil ||
		!bytes.Equal(leaf.RawTBSCertificate, prior.Leaf.RawTBSCertificate) ||
		leaf.SerialNumber.Cmp(prior.Leaf.SerialNumber) != 0 {
		return Validated{}, ErrCredential
	}
	if _, err := subtree.VerifyStandalone(prior.Standalone.Certificate[0]); err != nil {
		return Validated{}, ErrCredential
	}
	relative, err := identity.KeyPair(bundle, keyPEM)
	if err != nil {
		return Validated{}, ErrCredential
	}
	until, err := validUntil(policy, current, leaf)
	if err != nil {
		return Validated{}, ErrCredential
	}
	credential := prior
	credential.Relative = &relative
	credential.Trust = current
	credential.Water = &evidence.water
	credential.Leaf = leaf
	credential.LandmarkID = assertion.LandmarkID
	credential.LandmarkNumber = number
	credential.ValidUntil = until
	credential.LandmarkExpires = expiresAt
	if !v.policyStillCurrent(digest) {
		return Validated{}, ErrCredential
	}
	return credential, nil
}

func (v Verifier) policyStillCurrent(digest string) bool {
	if v.State == nil {
		return false
	}
	snapshot, err := v.State.Snapshot()
	return err == nil && hex.EncodeToString(snapshot.Digest[:]) == digest
}

func (v Verifier) policy() (transport.PublicTrustPolicyV2,
	certificate.Trust, string, error,
) {
	if v.State == nil || v.Distribution.State != v.State ||
		v.MaxPolicy <= 0 || v.Domain == "" {
		return transport.PublicTrustPolicyV2{}, certificate.Trust{}, "", ErrCredential
	}
	snapshot, err := v.State.Snapshot()
	if err != nil {
		return transport.PublicTrustPolicyV2{}, certificate.Trust{}, "", err
	}
	policy, trust, err := transport.DecodePublicTrustPolicyV2(
		snapshot.Payload, time.Now().UTC(), v.MaxPolicy)
	if err != nil || policy.PolicyVersion != snapshot.Version ||
		policy.Purpose != x509.ExtKeyUsageServerAuth ||
		(policy.DNSName != "" && policy.DNSName != v.Domain) {
		return transport.PublicTrustPolicyV2{}, certificate.Trust{}, "", ErrCredential
	}
	return policy, trust, hex.EncodeToString(snapshot.Digest[:]), nil
}

func sameTrustIdentity(a, b certificate.Trust) bool {
	return a.Mode == b.Mode && a.LogNumber == b.LogNumber &&
		bytes.Equal(a.CAID, b.CAID) && bytes.Equal(a.MirrorID, b.MirrorID)
}

func emission(leaf *x509.Certificate) (uint16, uint64, string, string, error) {
	if leaf == nil || leaf.SerialNumber == nil || leaf.SerialNumber.Sign() <= 0 ||
		leaf.SerialNumber.BitLen() > 64 || len(leaf.RawTBSCertificate) == 0 {
		return 0, 0, "", "", ErrCredential
	}
	serial := leaf.SerialNumber.Uint64()
	log := uint16(serial >> 48)
	index := serial & (1<<48 - 1)
	if log == 0 || new(big.Int).SetUint64(serial).Cmp(leaf.SerialNumber) != 0 {
		return 0, 0, "", "", ErrCredential
	}
	digest := sha256.Sum256(leaf.RawTBSCertificate)
	return log, index, leaf.SerialNumber.String(), hex.EncodeToString(digest[:]), nil
}

func validUntil(policy transport.PublicTrustPolicyV2,
	trust certificate.Trust, leaf *x509.Certificate,
) (time.Time, error) {
	if leaf == nil || policy.ExpiresAt <= time.Now().Unix() ||
		len(trust.CRLDER) == 0 {
		return time.Time{}, ErrCredential
	}
	crl, err := x509.ParseRevocationList(trust.CRLDER)
	if err != nil || !crl.NextUpdate.After(time.Now()) {
		return time.Time{}, ErrCredential
	}
	until := time.Unix(policy.ExpiresAt, 0)
	for _, candidate := range []time.Time{leaf.NotAfter, crl.NextUpdate} {
		if candidate.Before(until) {
			until = candidate
		}
	}
	if !until.After(time.Now()) {
		return time.Time{}, ErrCredential
	}
	return until, nil
}
