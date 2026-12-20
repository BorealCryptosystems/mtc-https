// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package identity

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
)

func TestBundleStructureAndRefusals(t *testing.T) {
	id := []byte{0x81, 0xfd, 0x59, 0x01}
	properties, err := transport.CertificatePropertiesPEM(id, nil)
	if err != nil {
		t.Fatal(err)
	}
	leaf := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{1, 2, 3}})
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{4, 5, 6}})
	trust := certificate.Trust{
		Mode:             certificate.TrustPKIX,
		CACertificateDER: []byte{4, 5, 6},
		Limits: certificate.Limits{
			MaxCertificateBytes: 16,
		},
	}
	valid := bytes.Join([][]byte{properties, leaf, ca}, nil)
	parsed, err := ParseBundle(valid, trust, id)
	if err != nil || !bytes.Equal(parsed.LeafDER, []byte{1, 2, 3}) {
		t.Fatalf("valid PEM structure rejected: %v", err)
	}
	for _, tc := range []struct {
		name  string
		input []byte
		id    []byte
	}{
		{"missing properties", bytes.Join([][]byte{leaf, ca}, nil), id},
		{"wrong anchor", valid, []byte{0x81, 0xfd, 0x59, 0x02}},
		{"missing chain", bytes.Join([][]byte{properties, leaf}, nil), id},
		{"changed chain", bytes.Join([][]byte{properties, leaf, leaf}, nil), id},
		{"extra certificate", bytes.Join([][]byte{valid, ca}, nil), id},
		{"unexpected data", append(bytes.Clone(valid), []byte("foreign")...), id},
		{"duplicate properties", bytes.Join([][]byte{properties, properties, leaf, ca}, nil), id},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseBundle(tc.input, trust, tc.id); !errors.Is(err, ErrBundle) {
				t.Fatalf("invalid bundle accepted: %v", err)
			}
		})
	}
}

func TestGenericPolicyDoesNotAuthorizeAnyName(t *testing.T) {
	leaf := &x509.Certificate{DNSNames: []string{"subscriber.example.test"}}
	if err := VerifyName(leaf, "subscriber.example.test"); err != nil {
		t.Fatalf("expected name rejected: %v", err)
	}
	if err := VerifyName(leaf, "other.example.test"); !errors.Is(err, ErrBundle) {
		t.Fatalf("unrelated name accepted: %v", err)
	}
}
