// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package activation

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"testing/synctest"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	mtctls "github.com/BorealCryptosystems/bigfoot-ca/crypto/mtctls"
	"github.com/BorealCryptosystems/mtc-https/internal/control"
	"github.com/BorealCryptosystems/mtc-https/internal/credential"
	"github.com/BorealCryptosystems/mtc-https/internal/demohttps"
	"github.com/BorealCryptosystems/mtc-https/internal/generation"
)

func requireSuccess(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

type distribution struct {
	mux        *http.ServeMux
	policy     transport.PublicTrustPolicyV2
	ca, mirror *mldsa.PrivateKey
	issuer     *x509.Certificate
	now        time.Time
	path       string
}

// Serve real signed files over loopback HTTPS. Checkpoints are opt-in so tests can
// interrupt subtree retrieval immediately after CRL authentication.
func newDistribution(t *testing.T) *distribution {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	dir := t.TempDir()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /crl", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/pkix-crl")
		http.ServeFile(w, r, filepath.Join(dir, "crl"))
	})
	origin := httptest.NewTLSServer(mux)
	t.Cleanup(origin.Close)
	ca, err := mldsa.GenerateKey(mldsa.MLDSA44())
	requireSuccess(t, err)
	mirror, err := mldsa.GenerateKey(mldsa.MLDSA44())
	requireSuccess(t, err)
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	requireSuccess(t, err)
	root := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: now.Add(-2 * time.Hour), NotAfter: now.Add(3 * time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, root, root, pub, key)
	requireSuccess(t, err)
	root, err = x509.ParseCertificate(rootDER)
	requireSuccess(t, err)
	id := []byte{0x81, 0xfd, 0x59, 1}
	subject, err := certificate.IssuerName(id)
	requireSuccess(t, err)
	capability, err := asn1.Marshal(struct {
		Algorithm  pkix.AlgorithmIdentifier
		Start, End *big.Int
	}{
		Algorithm: pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}},
		Start:     big.NewInt(1 << 48), End: big.NewInt(1<<48 + 1023),
	})
	requireSuccess(t, err)
	prefix, err := asn1.MarshalWithParams(origin.URL, "ia5")
	requireSuccess(t, err)
	urls, err := asn1.Marshal(asn1.RawValue{Tag: asn1.TagSequence, IsCompound: true, Bytes: prefix})
	requireSuccess(t, err)
	issuerDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(2), RawSubject: subject, SubjectKeyId: id,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(2 * time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		ExtraExtensions: []pkix.Extension{
			{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 38}, Critical: true, Value: capability},
			{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 64829, 2, 2}, Value: urls},
		},
	}, root, ca.Public(), key)
	requireSuccess(t, err)
	issuer, err := x509.ParseCertificate(issuerDER)
	requireSuccess(t, err)
	policy := transport.PublicTrustPolicyV2{
		FormatVersion: 2, PolicyVersion: 1, ExpiresAt: now.Add(time.Hour).Unix(),
		CAPrefixURL: origin.URL, MirrorPrefixURL: origin.URL + "/mirror", CRLURL: origin.URL + "/crl",
		Mode: certificate.TrustPKIX, LogNumber: 1, CAID: id, MirrorID: []byte{0x81, 0xfd, 0x59, 2},
		CAPublic: ca.Public().(*mldsa.PublicKey).Bytes(), MirrorPublic: mirror.Public().(*mldsa.PublicKey).Bytes(),
		Purpose: x509.ExtKeyUsageServerAuth, MaxCRLBytes: 1 << 20, MaxCRLEntries: 128,
		CACertificateDER: issuerDER, RootsDER: [][]byte{rootDER}, TransportRootsDER: [][]byte{origin.Certificate().Raw},
		MaxChainCertificates: 3, MaxChainBytes: 1 << 20, MaxNameWork: 1024, MaxPolicyWork: 1024,
		Limits: certificate.DefaultLimits(),
	}
	return &distribution{
		mux: mux, policy: policy, ca: ca, mirror: mirror, issuer: issuer, now: now, path: filepath.Join(dir, "crl"),
	}
}

func (d *distribution) publish(t *testing.T, number int64, until time.Time, revoked bool) {
	t.Helper()
	crl := &x509.RevocationList{
		Number: big.NewInt(number), ThisUpdate: d.now.Add(-time.Minute), NextUpdate: until,
	}
	if revoked {
		crl.RevokedCertificateEntries = []x509.RevocationListEntry{{
			SerialNumber: big.NewInt(1 << 48), RevocationTime: d.now.Add(-2 * time.Minute),
		}}
	}
	der, err := x509.CreateRevocationList(rand.Reader, crl, d.issuer, d.ca)
	requireSuccess(t, err)
	requireSuccess(t, os.WriteFile(d.path, der, 0600))
}

func (d *distribution) issue(t *testing.T, index uint64) (control.Request, []byte) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	requireSuccess(t, err)
	spki, err := x509.MarshalPKIXPublicKey(pub)
	requireSuccess(t, err)
	limits := d.policy.Limits
	entry, tbs, err := certificate.BuildEntry(&x509.Certificate{
		NotBefore: d.now.Add(-time.Minute), NotAfter: d.now.Add(45 * time.Minute),
		DNSNames: []string{"example.test"}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		KeyUsage: x509.KeyUsageDigitalSignature,
	}, spki, d.policy.CAID, 1, index, limits)
	requireSuccess(t, err)
	origin, err := certificate.LogOrigin(d.policy.CAID, 1)
	requireSuccess(t, err)
	proof := merkle.Proof{Subtree: merkle.Interval{Start: index, End: index + 1}}
	for i, id := range [][]byte{d.policy.CAID, d.policy.MirrorID} {
		name, err := certificate.Name(id)
		requireSuccess(t, err)
		signer, err := cosign.NewSigner(name, []*mldsa.PrivateKey{d.ca, d.mirror}[i])
		requireSuccess(t, err)
		sig, err := signer.Sign(origin, 0, index, index+1, merkle.LeafHash(entry))
		requireSuccess(t, err)
		proof.Signatures = append(proof.Signatures, merkle.Cosignature{ID: id, Signature: sig.Bytes})
	}
	der, err := certificate.Assemble(tbs, proof, limits)
	requireSuccess(t, err)
	bundle, err := transport.CertificatePropertiesPEM(d.policy.CAID, nil)
	requireSuccess(t, err)
	for _, cert := range [][]byte{der, d.issuer.Raw} {
		bundle = append(bundle, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert})...)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	requireSuccess(t, err)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	digest := sha256.Sum256(tbs)
	encode := base64.RawURLEncoding.EncodeToString
	return control.Request{
		Version: control.Version, Operation: "installStandalone", OperationID: encode(bytes.Repeat([]byte{byte(index)}, 16)),
		Standalone: encode(bundle), PrivateKey: encode(keyPEM), ExpectedSerial: strconv.FormatUint(1<<48|index, 10),
		ExpectedTBSDigest: hex.EncodeToString(digest[:]),
	}, der
}

func (d *distribution) manager(t *testing.T) (*Manager, string) {
	t.Helper()
	m, digest := d.openManager(t, newStatePaths(t), true)
	requireSuccess(t, m.Restore(t.Context()))
	return m, digest
}

func (d *distribution) openManager(t *testing.T, paths statePaths, bootstrap bool) (*Manager, string) {
	t.Helper()
	payload, err := transport.EncodePublicTrustPolicyV2(d.policy, d.now, 1<<20)
	requireSuccess(t, err)
	_, trust, err := transport.DecodePublicTrustPolicyV2(payload, d.now, 1<<20)
	requireSuccess(t, err)
	id, err := certificate.TrustStateIdentity(trust)
	requireSuccess(t, err)
	state, err := truststate.Open(paths.config, paths.trustAnchor, id, 1<<20)
	requireSuccess(t, err)
	t.Cleanup(func() { requireSuccess(t, state.Close()) })
	digest := sha256.Sum256(payload)
	if bootstrap {
		requireSuccess(t, state.Bootstrap(1, digest, payload, transport.ValidatePublicTrustPolicyForIdentity(id, 1, 1<<20)))
	}
	store, err := generation.Open(paths.state, paths.credentialAnchor)
	requireSuccess(t, err)
	t.Cleanup(func() { requireSuccess(t, store.Close()) })
	site, err := demohttps.NewPage([]byte("test"))
	requireSuccess(t, err)
	manager, err := New(credential.Verifier{
		State: state, Domain: "example.test", MaxPolicy: 1 << 20,
		Distribution: transport.PublicDistributionClient{
			State: state, Timeout: 5 * time.Second, MaxPolicyBytes: 1 << 20, MaxCheckpointBytes: 1 << 20,
			MaxLandmarkBytes: 1 << 20, MaxActiveLandmarks: 4, MaxTileRequests: 16, MaxEntryBundleBytes: 1 << 20,
			MaxCheckpointAge: time.Hour,
		},
	}, store, "127.0.0.1:0", demohttps.MaxConnections, site, nil)
	requireSuccess(t, err)
	t.Cleanup(func() { requireSuccess(t, manager.Shutdown(context.Background())) })
	return manager, hex.EncodeToString(digest[:])
}

func checkHandshake(t *testing.T, m *Manager, der []byte, want bool) {
	t.Helper()
	raw, err := net.DialTimeout("tcp", m.listener.Addr().String(), 5*time.Second)
	requireSuccess(t, err)
	defer raw.Close()
	handshakeOn(t, m, raw, der, want)
}

func handshakeOn(t *testing.T, m *Manager, raw net.Conn, der []byte, want bool) {
	t.Helper()
	handshakeFor(t, m, raw, der, want, m.validated.Trust.CAID)
}

func handshakeFor(t *testing.T, m *Manager, raw net.Conn, der []byte, want bool, ids ...[]byte) *mtctls.Conn {
	t.Helper()
	requireSuccess(t, raw.SetDeadline(time.Now().Add(5*time.Second)))
	seen := false
	client := mtctls.Client(raw, &mtctls.Config{
		ServerName: m.Verifier.Domain, MinVersion: mtctls.VersionTLS13,
		RequestedTrustAnchorIDs: ids,
		// Pin the exact signed MTC instead of applying conventional PKIX validation.
		InsecureSkipVerify: true,
		VerifyConnection: func(state mtctls.ConnectionState) error {
			chain := state.PeerCertificates
			seen = true
			if len(chain) == 0 || !bytes.Equal(chain[0].Raw, der) {
				return errors.New("unexpected MTC")
			}
			return nil
		},
	})
	err := client.HandshakeContext(t.Context())
	if (err == nil) != want || seen != want {
		t.Fatalf("handshake success wanted %t, peer seen %t, error %v", want, seen, err)
	}
	return client
}

func TestRevocationIndependentOfCandidate(t *testing.T) {
	d := newDistribution(t)
	m, digest := d.manager(t)
	req, der := d.issue(t, 0)
	req.PolicyDigest = digest
	ctx := t.Context()
	d.publish(t, 1, d.now.Add(10*time.Minute), false)
	installed, err := m.InstallStandalone(ctx, req)
	requireSuccess(t, err)
	// Leave one TCP connection without a ClientHello. Complete a later
	// connection through the same accept loop before updating the CRL.
	pending, err := net.DialTimeout("tcp", m.listener.Addr().String(), 5*time.Second)
	requireSuccess(t, err)
	defer pending.Close()
	checkHandshake(t, m, der, true)
	old := m.validated.Water
	bad := req
	bad.OperationID = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{8}, 16))
	bad.ExpectedSerial = "281474976710657"
	until := d.now.Add(20 * time.Minute)
	d.publish(t, 2, until, false)
	if _, err := m.InstallStandalone(ctx, bad); err == nil {
		t.Fatal("wrong serial accepted")
	}
	if m.permits(old) || !m.validated.ValidUntil.Equal(until) || m.digest != installed.Generation {
		t.Fatal("active credential did not adopt new CRL independently")
	}
	checkHandshake(t, m, der, true)
	handshakeOn(t, m, pending, der, false)
	d.publish(t, 3, d.now.Add(30*time.Minute), true)
	if _, err := m.InstallStandalone(ctx, bad); err == nil {
		t.Fatal("revoked candidate accepted")
	}
	status, err := m.Status(ctx)
	requireSuccess(t, err)
	if status.Code != "unavailable" || m.digest != installed.Generation {
		t.Fatal("revoked credential remains active")
	}
	if _, err := m.InstallStandalone(ctx, req); !errors.Is(err, control.ErrUnavailable) {
		t.Fatal("retry acknowledged revoked credential")
	}
	checkHandshake(t, m, der, false)
	next, nextDER := d.issue(t, 1)
	next.PolicyDigest = digest
	retired := m.record.KeyPEM
	_, err = m.InstallStandalone(ctx, next)
	requireSuccess(t, err)
	if !bytes.Equal(retired, make([]byte, len(retired))) {
		t.Fatal("retired PEM buffer still populated")
	}
	checkHandshake(t, m, nextDER, true)
}

func TestRefreshAfterIncompleteSubtree(t *testing.T) {
	d := newDistribution(t)
	m, digest := d.manager(t)
	req, der := d.issue(t, 0)
	req.PolicyDigest = digest
	ctx := t.Context()
	d.publish(t, 1, d.now.Add(5*time.Minute), false)
	installed, err := m.InstallStandalone(ctx, req)
	requireSuccess(t, err)
	previous := m.validated.Water
	d.publish(t, 2, d.now.Add(10*time.Minute), false)
	_, err = m.AttachRelative(ctx, control.Request{
		OperationID:        base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{2}, 16)),
		ExpectedGeneration: installed.Generation, ExpectedSerial: req.ExpectedSerial,
		ExpectedTBSDigest: req.ExpectedTBSDigest, Relative: req.Standalone,
	})
	if err == nil {
		t.Fatal("accepted without checkpoint")
	}
	_, water, err := m.Verifier.State.PublicSnapshot()
	requireSuccess(t, err)
	if water.Number != 2 || m.permits(previous) {
		t.Fatal("old CRL remained usable after incomplete fetch")
	}
	checkHandshake(t, m, der, false)
	requireSuccess(t, m.Refresh(ctx))
	if m.permits(previous) || m.validated.Water.Number != 2 || m.digest != installed.Generation {
		t.Fatal("refresh did not restore the original generation with current evidence")
	}
	checkHandshake(t, m, der, true)
	requireSuccess(t, os.Remove(d.path))
	if m.Refresh(ctx) == nil {
		t.Fatal("missing CRL accepted")
	}
	checkHandshake(t, m, der, true)
	d.publish(t, 3, d.now.Add(40*time.Minute), false)
	corrupt, err := os.ReadFile(d.path)
	requireSuccess(t, err)
	corrupt[len(corrupt)-1] ^= 1
	requireSuccess(t, os.WriteFile(d.path, corrupt, 0600))
	if m.Refresh(ctx) == nil || m.validated.Water.Number != 2 {
		t.Fatal("bad signature changed the active CRL")
	}
	checkHandshake(t, m, der, true)
	d.publish(t, 1, d.now.Add(40*time.Minute), false)
	if m.Refresh(ctx) == nil {
		t.Fatal("CRL rollback accepted")
	}
	if !m.validated.ValidUntil.Equal(d.now.Add(10 * time.Minute)) {
		t.Fatal("outage extended validity")
	}
	d.publish(t, 3, d.now.Add(2*time.Hour), false)
	requireSuccess(t, m.Refresh(ctx))
	if !m.validated.ValidUntil.Equal(m.validated.Leaf.NotAfter) {
		t.Fatal("refresh exceeded leaf validity")
	}
	d.publish(t, 4, d.now.Add(5*time.Minute), true)
	if !errors.Is(m.Refresh(ctx), control.ErrUnavailable) {
		t.Fatal("revocation ignored on refresh")
	}
	checkHandshake(t, m, der, false)
}

func TestHandshakeDuringCRLAdvance(t *testing.T) {
	d := newDistribution(t)
	m, digest := d.manager(t)
	req, der := d.issue(t, 0)
	req.PolicyDigest = digest
	ctx := t.Context()
	d.publish(t, 1, d.now.Add(10*time.Minute), false)
	_, err := m.InstallStandalone(ctx, req)
	requireSuccess(t, err)
	d.publish(t, 2, d.now.Add(20*time.Minute), true)
	// Exercise the interval between the durable advance and delivery of
	// the verified snapshot to the manager.
	if !m.mu.lock(ctx) {
		t.Fatal("manager locked")
	}
	defer m.mu.unlock()
	err = m.withEvidence(func(v credential.Verifier) error {
		checkHandshake(t, m, der, true)
		if _, err := v.Distribution.OpenTrust(ctx); err != nil {
			return err
		}
		checkHandshake(t, m, der, false)
		return nil
	})
	requireSuccess(t, err)
	checkHandshake(t, m, der, false)
}

func TestWaitingOperationsExpire(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		manager := &Manager{Store: &generation.Store{}, state: activationReady}
		if !manager.mu.lock(t.Context()) {
			t.Fatal("cannot acquire lock")
		}
		defer manager.mu.unlock()
		for _, op := range []string{"installStandalone", "attachRelative", "status"} {
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			h := control.Handler{Installer: manager}
			response := h.Handle(ctx, control.Request{Operation: op})
			if response.Code != "unavailable" || !errors.Is(ctx.Err(), context.DeadlineExceeded) {
				t.Fatalf("%s ignored deadline", op)
			}
			cancel()
		}
	})
}

func TestRefreshRespectsPolicyExpiry(t *testing.T) {
	d := newDistribution(t)
	cutoff := d.now.Add(15 * time.Minute)
	d.policy.ExpiresAt = cutoff.Unix()
	m, digest := d.manager(t)
	req, der := d.issue(t, 0)
	req.PolicyDigest = digest
	ctx := t.Context()
	d.publish(t, 1, d.now.Add(5*time.Minute), false)
	_, err := m.InstallStandalone(ctx, req)
	requireSuccess(t, err)
	d.publish(t, 2, d.now.Add(time.Hour), false)
	requireSuccess(t, m.Refresh(ctx))
	if !m.validated.ValidUntil.Equal(cutoff) {
		t.Fatal("refresh exceeded pinned policy lifetime")
	}
	d.publish(t, 3, d.now.Add(2*time.Minute), false)
	requireSuccess(t, m.Refresh(ctx))
	if !m.validated.ValidUntil.Equal(d.now.Add(2 * time.Minute)) {
		t.Fatal("shorter nextUpdate ignored")
	}
	checkHandshake(t, m, der, true)
}
