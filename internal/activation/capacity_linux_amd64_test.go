// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package activation

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	mtctls "github.com/BorealCryptosystems/bigfoot-ca/crypto/mtctls"
	"github.com/BorealCryptosystems/mtc-https/internal/control"
	"github.com/BorealCryptosystems/mtc-https/internal/demohttps"
)

// Use the same signed issuance and local distribution as the activation tests.
// Keep every connection open while the next ClientHello waits in the backlog.
func TestHTTPSConcurrentPublication(t *testing.T) {
	t.Run("single", func(t *testing.T) { exerciseHTTPSLimit(t, 1) })
	t.Run("demo", func(t *testing.T) { exerciseHTTPSLimit(t, 256) })
}

func exerciseHTTPSLimit(t *testing.T, limit int) {
	d := newDistribution(t)
	m, digest := d.manager(t)
	req, der := d.issue(t, 0)
	req.PolicyDigest = digest
	d.publish(t, 1, d.now.Add(10*time.Minute), false)
	dir := t.TempDir()
	publish := func(name, body string) {
		t.Helper()
		next := filepath.Join(dir, ".next")
		requireSuccess(t, os.WriteFile(next, []byte(body), 0600))
		requireSuccess(t, os.Rename(next, filepath.Join(dir, name)))
	}
	publish("index.html", "test")
	site, closeSite, err := demohttps.OpenDirectory(dir)
	requireSuccess(t, err)
	t.Cleanup(closeSite)
	m.site = site
	m.maxHTTPSConnections = limit
	installed, err := m.InstallStandalone(t.Context(), req)
	requireSuccess(t, err)
	addr := m.listener.Addr().String()
	dial := func() *mtctls.Conn {
		raw, err := net.DialTimeout("tcp", addr, 5*time.Second)
		requireSuccess(t, err)
		t.Cleanup(func() { raw.Close() })
		requireSuccess(t, raw.SetDeadline(time.Now().Add(5*time.Second)))
		return mtctls.Client(raw, &mtctls.Config{
			ServerName:              m.Verifier.Domain,
			MinVersion:              mtctls.VersionTLS13,
			RequestedTrustAnchorIDs: [][]byte{m.validated.Trust.CAID},
			// The test pins the issued MTC bytes instead of a PKIX chain.
			InsecureSkipVerify: true,
			VerifyConnection: func(state mtctls.ConnectionState) error {
				if len(state.PeerCertificates) == 0 || !bytes.Equal(state.PeerCertificates[0].Raw, der) {
					return errors.New("unexpected MTC")
				}
				return nil
			},
		})
	}
	clients := make([]*mtctls.Conn, limit)
	for i := range clients {
		clients[i] = dial()
		requireSuccess(t, requestContent(clients[i], "/", "test"))
	}
	pending := dial()
	resumed := make(chan error, 1)
	go func() { resumed <- pending.HandshakeContext(t.Context()) }()
	select {
	case err := <-resumed:
		t.Fatalf("extra connection completed at the cap: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	publish("index.html", "new")
	publish("layout.css", "body{}")
	start := make(chan struct{})
	results := make(chan error, limit)
	for _, client := range clients {
		go func() {
			<-start
			results <- requestContent(client, "/layout.css", "body{}")
		}()
	}
	close(start)
	for range clients {
		requireSuccess(t, <-results)
	}
	requireSuccess(t, clients[0].Close())
	requireSuccess(t, <-resumed)
	requireSuccess(t, requestContent(pending, "/", "new"))
	status, err := m.Status(t.Context())
	requireSuccess(t, err)
	if status.Generation != installed.Generation {
		t.Fatal("publication changed the credential")
	}
}

func requestContent(conn net.Conn, path, want string) error {
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodGet, "https://example.test"+path, nil)
	if err != nil {
		return err
	}
	if err := req.Write(conn); err != nil {
		return err
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, int64(len(want)+1)))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK || string(body) != want {
		return fmt.Errorf("unexpected response on %s, status %d", path, resp.StatusCode)
	}
	return nil
}

func TestRetryRefusesExpiredWindow(t *testing.T) {
	d := newDistribution(t)
	m, digest := d.manager(t)
	req, _ := d.issue(t, 0)
	req.PolicyDigest = digest
	d.publish(t, 1, d.now.Add(10*time.Minute), false)
	_, err := m.InstallStandalone(t.Context(), req)
	requireSuccess(t, err)
	m.validated.ValidUntil = time.Now()
	if _, err := m.InstallStandalone(t.Context(), req); !errors.Is(err, control.ErrUnavailable) {
		t.Fatalf("expired retry returned %v", err)
	}
	status, err := m.Status(t.Context())
	requireSuccess(t, err)
	if status.Code != "unavailable" {
		t.Fatal("expired status still active")
	}
}
