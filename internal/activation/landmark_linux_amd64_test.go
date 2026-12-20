// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package activation

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/BorealCryptosystems/mtc-https/internal/control"
)

// Publish a one-entry log as static HTTPS resources. Both views carry the
// same checkpoint signed by two independent keys. All parsing, consistency,
// entry and signature checks go through the production distribution reader.
func (d *distribution) publishLandmark(t *testing.T, standalone []byte) ([]byte, []byte, []byte) {
	t.Helper()
	leaf, err := x509.ParseCertificate(standalone)
	requireSuccess(t, err)
	entry, err := certificate.EntryFromTBS(leaf.RawTBSCertificate, nil)
	requireSuccess(t, err)
	hash := merkle.LeafHash(entry)
	origin, err := certificate.LogOrigin(d.policy.CAID, 1)
	requireSuccess(t, err)
	note, err := cosign.NoteText(origin, 1, hash)
	requireSuccess(t, err)
	note = append(note, '\n')
	for i, id := range [][]byte{d.policy.CAID, d.policy.MirrorID} {
		name, err := certificate.Name(id)
		requireSuccess(t, err)
		signer, err := cosign.NewSigner(name, []*mldsa.PrivateKey{d.ca, d.mirror}[i])
		requireSuccess(t, err)
		sig, err := signer.Sign(origin, uint64(d.now.Unix()), 0, 1, hash)
		requireSuccess(t, err)
		line, err := signer.NoteLine(sig)
		requireSuccess(t, err)
		note = append(note, line...)
	}
	landmarks, err := ledger.MarshalActiveLandmarks(1, []ledger.Landmark{
		{Number: 1, Size: 1, Expires: d.now.Add(time.Hour).Unix()},
		{Number: 0, Size: 0},
	}, d.now)
	requireSuccess(t, err)
	serve := func(path, kind string, data []byte) {
		d.mux.HandleFunc("GET "+path, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", kind)
			http.ServeContent(w, r, path, d.now, bytes.NewReader(data))
		})
	}
	const textType = "text/plain; charset=utf-8"
	const binaryType = "application/octet-stream"
	serve("/1/landmarks", textType, landmarks)
	mirrorID := sha256.Sum256([]byte(origin))
	if len(entry) > 65535 {
		t.Fatal("entry exceeds the C2SP length field")
	}
	entries := append(binary.BigEndian.AppendUint16(nil, uint16(len(entry))), entry...)
	for _, path := range []string{"/1", "/mirror/" + hex.EncodeToString(mirrorID[:])} {
		serve(path+"/checkpoint", textType, note)
		serve(path+"/tile/0/000.p/1", binaryType, hash[:])
		serve(path+"/tile/entries/000.p/1", binaryType, entries)
	}
	relative, err := certificate.Assemble(leaf.RawTBSCertificate, merkle.Proof{
		Subtree: merkle.Interval{End: 1},
	}, d.policy.Limits)
	requireSuccess(t, err)
	id, err := certificate.LandmarkTrustAnchorID(d.policy.CAID, 1, 1)
	requireSuccess(t, err)
	bundle, err := transport.LandmarkPropertiesPEM(d.policy.CAID, 1, 1)
	requireSuccess(t, err)
	for _, der := range [][]byte{relative, d.issuer.Raw} {
		bundle = append(bundle, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	return id, relative, bundle
}

func TestAttachLandmarkOverUnixSocket(t *testing.T) {
	d := newDistribution(t)
	paths := newStatePaths(t)
	req, standalone := d.issue(t, 0)
	id, relative, bundle := d.publishLandmark(t, standalone)
	d.publish(t, 1, d.now.Add(10*time.Minute), false)
	encode := base64.RawURLEncoding.EncodeToString
	var attached control.Response
	if !t.Run("attach", func(t *testing.T) {
		m, digest := d.openManager(t, paths, true)
		requireSuccess(t, m.Restore(t.Context()))
		path := serveControl(t, m)
		req.PolicyDigest = digest
		installed := exchange(t, path, req, "ok")
		attach := control.Request{
			Version: control.Version, Operation: "attachRelative",
			OperationID:        encode(bytes.Repeat([]byte{2}, 16)),
			ExpectedGeneration: installed.Generation, ExpectedSerial: req.ExpectedSerial,
			ExpectedTBSDigest: req.ExpectedTBSDigest, ExpectedLandmarkID: encode(id),
			Relative: encode(bundle),
		}
		bad := attach
		bad.ExpectedLandmarkID = encode(d.policy.CAID)
		exchange(t, path, bad, "rejected")
		fetchPage(t, m, standalone)
		attached = exchange(t, path, attach, "ok")
		if attached.Stage != "relative" || attached.Generation == installed.Generation ||
			attached.LandmarkID != encode(id) || attached.TBSDigest != installed.TBSDigest ||
			exchange(t, path, attach, "ok") != attached {
			t.Fatal("wrong relative acknowledgement")
		}
		fetchPage(t, m, relative, id, d.policy.CAID)
		fetchPage(t, m, standalone, d.policy.CAID)
		d.publish(t, 2, d.now.Add(20*time.Minute), false)
		requireSuccess(t, m.Refresh(t.Context()))
		fetchPage(t, m, relative, id)
	}) {
		return
	}
	t.Run("reopen", func(t *testing.T) {
		m, _ := d.openManager(t, paths, false)
		requireSuccess(t, m.Restore(t.Context()))
		if m.digest != attached.Generation {
			t.Fatal("lost relative generation on restart")
		}
		fetchPage(t, m, relative, id)
		fetchPage(t, m, standalone, d.policy.CAID)
		d.publish(t, 3, d.now.Add(25*time.Minute), true)
		if m.Refresh(t.Context()) == nil {
			t.Fatal("revoked issuance still active")
		}
		checkHandshake(t, m, standalone, false)
		raw, err := net.DialTimeout("tcp", m.listener.Addr().String(), 5*time.Second)
		requireSuccess(t, err)
		defer raw.Close()
		handshakeFor(t, m, raw, relative, false, id)
	})
}
