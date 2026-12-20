// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package identity

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
)

func FuzzParseBundle(f *testing.F) {
	id := []byte{0x81, 0xfd, 0x59, 1}
	trust := certificate.Trust{
		Mode:             certificate.TrustPKIX,
		CACertificateDER: []byte{4, 5, 6},
		Limits:           certificate.DefaultLimits(),
	}
	properties, err := transport.CertificatePropertiesPEM(id, nil)
	if err != nil {
		f.Fatal(err)
	}
	cert := func(der []byte) []byte {
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	leaf, issuer := cert([]byte{1, 2, 3}), cert(trust.CACertificateDER)
	valid := bytes.Join([][]byte{properties, leaf, issuer}, nil)
	f.Add(valid)
	f.Add(bytes.ReplaceAll(valid, []byte("\n"), []byte("\r\n")))
	f.Add(bytes.Join([][]byte{properties, leaf}, nil))
	f.Add(bytes.Join([][]byte{properties, properties, issuer}, nil))
	f.Add(append(bytes.Clone(valid), leaf...))
	f.Add([]byte("-----BEGIN CERTIFICATE-----\n?"))
	f.Fuzz(func(t *testing.T, data []byte) {
		bundle, err := ParseBundle(data, trust, id)
		if err != nil {
			if !errors.Is(err, ErrBundle) || len(bundle.CertificatePEM) != 0 || len(bundle.LeafDER) != 0 {
				t.Fatal("partial bundle escaped rejection")
			}
			return
		}
		if !bytes.Equal(bundle.AnchorID, id) || len(bundle.LeafDER) == 0 ||
			len(bundle.LeafDER) > trust.Limits.MaxCertificateBytes {
			t.Fatal("unbound certificate or anchor")
		}
		expected := append(cert(bundle.LeafDER), issuer...)
		if !bytes.Equal(bundle.CertificatePEM, expected) {
			t.Fatal("chain differs from pinned issuer")
		}
		other := bytes.Clone(id)
		other[len(other)-1] ^= 1
		if _, err := ParseBundle(data, trust, other); err == nil {
			t.Fatal("accepted a second anchor")
		}
	})
}

// Keep key bytes out of the fuzz corpus and failure artifacts. The corpus
// supplies malformed input or edits around a fresh, matching PKCS#8 block.
func FuzzKeyPair(f *testing.F) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		f.Fatal(err)
	}
	defer clear(private)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Unix(0, 0),
		NotAfter:     time.Unix(86400, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		f.Fatal(err)
	}
	bundle := Bundle{
		LeafDER:        der,
		CertificatePEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		f.Fatal(err)
	}
	defer clear(pkcs8)
	key := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
	defer clear(key)
	f.Add([]byte{}, true)
	f.Add([]byte("\r\n"), true)
	f.Add([]byte("trailing"), true)
	f.Add([]byte("-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----\n"), false)
	f.Add([]byte("-----BEGIN RSA PRIVATE KEY-----\n"), false)
	f.Fuzz(func(t *testing.T, input []byte, includeKey bool) {
		data := input
		if includeKey {
			data = append(bytes.Clone(key), input...)
			defer clear(data)
		}
		pair, err := KeyPair(bundle, data)
		if includeKey && len(data) <= 64<<10 && len(bytes.TrimSpace(input)) == 0 && err != nil {
			t.Fatal("matching key refused")
		}
		if err != nil {
			if !errors.Is(err, ErrBundle) || pair.PrivateKey != nil {
				t.Fatal("partial key escaped rejection")
			}
			return
		}
		if len(data) > 64<<10 || includeKey && len(bytes.TrimSpace(input)) != 0 {
			t.Fatal("unbounded key or trailing content accepted")
		}
		signer, ok := pair.PrivateKey.(crypto.Signer)
		if !ok || !public.Equal(signer.Public()) || len(pair.Certificate) != 1 || !bytes.Equal(pair.Certificate[0], der) {
			t.Fatal("key not bound to the supplied certificate")
		}
	})
}
