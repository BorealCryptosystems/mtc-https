// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package credential

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"math/big"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
)

func TestEmissionIsCanonicalAndBounded(t *testing.T) {
	leaf := &x509.Certificate{
		SerialNumber:      new(big.Int).SetUint64(3<<48 | 17),
		RawTBSCertificate: []byte{1, 2, 3},
	}
	log, index, serial, digest, err := emission(leaf)
	wantDigest := sha256.Sum256(leaf.RawTBSCertificate)
	if err != nil || log != 3 || index != 17 ||
		serial != leaf.SerialNumber.String() ||
		digest != hex.EncodeToString(wantDigest[:]) {
		t.Fatalf("canonical emission rejected: %v", err)
	}
	for _, invalid := range []*x509.Certificate{
		nil,
		{},
		{SerialNumber: big.NewInt(-1), RawTBSCertificate: []byte{1}},
		{SerialNumber: new(big.Int).Lsh(big.NewInt(1), 64), RawTBSCertificate: []byte{1}},
		{SerialNumber: big.NewInt(17), RawTBSCertificate: []byte{1}},
		{SerialNumber: new(big.Int).SetUint64(3<<48 | 17)},
	} {
		if _, _, _, _, err := emission(invalid); !errors.Is(err, ErrCredential) {
			t.Fatalf("invalid emission accepted: %#v", invalid)
		}
	}
}

func TestTrustIdentityRejectsDifferentLogOrMirror(t *testing.T) {
	first := certificate.Trust{
		Mode: certificate.TrustPKIX, CAID: []byte{1},
		MirrorID: []byte{2}, LogNumber: 3,
	}
	second := first
	if !sameTrustIdentity(first, second) {
		t.Fatal("same trust identity rejected")
	}
	second.MirrorID = []byte{3}
	if sameTrustIdentity(first, second) {
		t.Fatal("different mirror accepted")
	}
	second = first
	second.LogNumber++
	if sameTrustIdentity(first, second) {
		t.Fatal("different log accepted")
	}
}

func TestVerifierRefusesMissingIndependentTrust(t *testing.T) {
	verifier := Verifier{Domain: "subscriber.example.test"}
	if _, err := verifier.Standalone(nil, []byte("key"), []byte("cert"),
		Assertions{}); !errors.Is(err, ErrCredential) {
		t.Fatalf("missing trust accepted: %v", err)
	}
	if _, err := verifier.Relative(nil, Validated{}, []byte("key"),
		[]byte("relative"), Assertions{}); !errors.Is(err, ErrCredential) {
		t.Fatalf("incomplete prior issuance accepted: %v", err)
	}
}
