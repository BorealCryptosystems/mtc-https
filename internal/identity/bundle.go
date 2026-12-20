// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package identity parses one Bigfoot ACME MTC PEM chain and builds a TLS
// identity only after an independent trust verifier has accepted its proof.
package identity

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	mtctls "github.com/BorealCryptosystems/bigfoot-ca/crypto/mtctls"
)

var ErrBundle = errors.New("invalid MTC certificate bundle")

type Bundle struct {
	CertificatePEM []byte
	LeafDER        []byte
	AnchorID       []byte
	Groups         [][]byte
}

// ParseBundle requires a properties block followed by the leaf and the exact
// CA chain pinned in trust. expectedID is derived from the independently
// configured CA or authenticated landmark, never from the PEM alone.
func ParseBundle(input []byte, trust certificate.Trust,
	expectedID []byte,
) (Bundle, error) {
	if len(input) == 0 || len(input) > 1<<20 ||
		len(expectedID) == 0 || trust.Limits.MaxCertificateBytes <= 0 {
		return Bundle{}, ErrBundle
	}
	var result Bundle
	var chain [][]byte
	for len(bytes.TrimSpace(input)) != 0 {
		input = bytes.TrimSpace(input)
		if !bytes.HasPrefix(input, []byte("-----BEGIN ")) {
			return Bundle{}, ErrBundle
		}
		block, rest := pem.Decode(input)
		if block == nil || len(block.Headers) != 0 {
			return Bundle{}, ErrBundle
		}
		input = rest
		switch block.Type {
		case "CERTIFICATE PROPERTIES":
			if result.AnchorID != nil || len(chain) != 0 {
				return Bundle{}, ErrBundle
			}
			anchorID, groups, err := transport.DecodeCertificateProperties(block.Bytes)
			if err != nil || !bytes.Equal(anchorID, expectedID) {
				return Bundle{}, ErrBundle
			}
			result.AnchorID = bytes.Clone(anchorID)
			result.Groups = groups
		case "CERTIFICATE":
			if result.AnchorID == nil || len(block.Bytes) == 0 {
				return Bundle{}, ErrBundle
			}
			if len(chain) == 0 {
				if len(block.Bytes) > trust.Limits.MaxCertificateBytes {
					return Bundle{}, ErrBundle
				}
				result.LeafDER = bytes.Clone(block.Bytes)
			} else {
				index := len(chain) - 1
				var expected []byte
				if index == 0 {
					expected = trust.CACertificateDER
				} else if index-1 < len(trust.IntermediateDER) {
					expected = trust.IntermediateDER[index-1]
				}
				if len(expected) == 0 || !bytes.Equal(block.Bytes, expected) {
					return Bundle{}, ErrBundle
				}
			}
			chain = append(chain, bytes.Clone(block.Bytes))
		default:
			return Bundle{}, ErrBundle
		}
	}
	if len(chain) == 0 || trust.Mode == certificate.TrustPKIX &&
		len(chain) != 2+len(trust.IntermediateDER) {
		return Bundle{}, ErrBundle
	}
	for _, der := range chain {
		result.CertificatePEM = append(result.CertificatePEM,
			pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	return result, nil
}

// KeyPair checks one unencrypted private key block, then delegates key/leaf
// matching to mtctls. The caller must clear its key byte buffer after use.
func KeyPair(bundle Bundle, privateKeyPEM []byte) (mtctls.Certificate, error) {
	if len(privateKeyPEM) == 0 || len(privateKeyPEM) > 64<<10 ||
		len(bundle.CertificatePEM) == 0 || len(bundle.LeafDER) == 0 {
		return mtctls.Certificate{}, ErrBundle
	}
	block, rest := pem.Decode(bytes.TrimSpace(privateKeyPEM))
	if block == nil || len(block.Headers) != 0 ||
		len(bytes.TrimSpace(rest)) != 0 {
		return mtctls.Certificate{}, ErrBundle
	}
	defer clear(block.Bytes)
	if block.Type != "PRIVATE KEY" && block.Type != "EC PRIVATE KEY" &&
		block.Type != "RSA PRIVATE KEY" {
		return mtctls.Certificate{}, ErrBundle
	}
	cert, err := mtctls.X509KeyPair(bundle.CertificatePEM, privateKeyPEM)
	if err != nil {
		return mtctls.Certificate{}, ErrBundle
	}
	cert.TrustAnchorID = bytes.Clone(bundle.AnchorID)
	cert.TrustAnchorGroupPatterns = bundle.Groups
	return cert, nil
}

// VerifyName is required even when the generic public CA trust policy has an
// empty DNSName. It is deliberately called after MTC proof verification.
func VerifyName(leaf *x509.Certificate, domain string) error {
	if leaf == nil || domain == "" || leaf.VerifyHostname(domain) != nil {
		return ErrBundle
	}
	return nil
}
