// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package activation

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/mtc-https/internal/control"
)

type statePaths struct {
	config, trustAnchor     string
	state, credentialAnchor string
}

func newStatePaths(t *testing.T) statePaths {
	t.Helper()
	privateDir := func() string {
		path := t.TempDir()
		requireSuccess(t, os.Chmod(path, 0700))
		return path
	}
	return statePaths{
		config:           filepath.Join(privateDir(), "config"),
		trustAnchor:      filepath.Join(privateDir(), "anchor"),
		state:            privateDir(),
		credentialAnchor: filepath.Join(privateDir(), "anchor"),
	}
}

func serveControl(t *testing.T, m *Manager) string {
	t.Helper()
	// Use a short pathname even when the test name and TMPDIR are long.
	dir, err := os.MkdirTemp("", "mtc-ipc-")
	requireSuccess(t, err)
	t.Cleanup(func() { requireSuccess(t, os.Remove(dir)) })
	path := filepath.Join(dir, "control.sock")
	listener, err := control.Listen(path)
	requireSuccess(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- control.Serve(ctx, listener, control.Handler{
			Installer: m, OperationTimeout: 10 * time.Second,
		})
	}()
	t.Cleanup(func() {
		cancel()
		requireSuccess(t, <-done)
	})
	return path
}

func exchange(t *testing.T, path string, req control.Request, want string) control.Response {
	t.Helper()
	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	requireSuccess(t, err)
	defer conn.Close()
	requireSuccess(t, conn.SetDeadline(time.Now().Add(10*time.Second)))
	raw, err := json.Marshal(req)
	requireSuccess(t, err)
	defer clear(raw)
	requireSuccess(t, control.WriteFrame(conn, raw))
	requireSuccess(t, conn.CloseWrite())
	reply, err := control.ReadFrame(conn)
	requireSuccess(t, err)
	var response control.Response
	requireSuccess(t, json.Unmarshal(reply, &response))
	if response.Version != control.Version || response.OperationID != req.OperationID || response.Code != want {
		t.Fatalf("%s expected %s, got %q or invalid envelope", req.Operation, want, response.Code)
	}
	return response
}

func fetchPage(t *testing.T, m *Manager, der []byte, ids ...[]byte) {
	t.Helper()
	// The IPC server runs in another goroutine. Observe its published state
	// under the same lock as Status before reading the listener and identity.
	if !m.mu.lock(t.Context()) {
		t.Fatal("manager unavailable")
	}
	defer m.mu.unlock()
	if m.listener == nil {
		t.Fatal("no HTTPS listener after activation")
	}
	raw, err := net.DialTimeout("tcp", m.listener.Addr().String(), 5*time.Second)
	requireSuccess(t, err)
	defer raw.Close()
	if len(ids) == 0 {
		ids = [][]byte{m.validated.Trust.CAID}
	}
	tls := handshakeFor(t, m, raw, der, true, ids...)
	request, err := http.NewRequest(http.MethodGet, "https://example.test/", nil)
	requireSuccess(t, err)
	request.Close = true
	requireSuccess(t, request.Write(tls))
	response, err := http.ReadResponse(bufio.NewReader(tls), request)
	requireSuccess(t, err)
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, int64(len("test")+1)))
	requireSuccess(t, err)
	if response.StatusCode != http.StatusOK || !bytes.Equal(body, []byte("test")) {
		t.Fatal("wrong HTTPS page")
	}
}

func TestInstallOverUnixSocketAndRestart(t *testing.T) {
	d := newDistribution(t)
	paths := newStatePaths(t)
	req, der := d.issue(t, 0)
	other, _ := d.issue(t, 1)
	status := control.Request{
		Version: control.Version, Operation: "status",
		OperationID: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{9}, 16)),
	}
	d.publish(t, 1, d.now.Add(15*time.Minute), false)
	var generation string
	if !t.Run("install", func(t *testing.T) {
		m, digest := d.openManager(t, paths, true)
		req.PolicyDigest = digest
		requireSuccess(t, m.Restore(t.Context()))
		path := serveControl(t, m)
		exchange(t, path, status, "unconfigured")
		bad := req
		bad.PrivateKey = other.PrivateKey
		exchange(t, path, bad, "rejected")
		// Change a cosignature while retaining the original TBS, key and chain.
		bundle, err := base64.RawURLEncoding.DecodeString(req.Standalone)
		requireSuccess(t, err)
		damaged := bytes.Clone(der)
		damaged[len(damaged)-1] ^= 1
		block := func(data []byte) []byte {
			return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: data})
		}
		bad = req
		bad.Standalone = base64.RawURLEncoding.EncodeToString(bytes.Replace(bundle, block(der), block(damaged), 1))
		if bad.Standalone == req.Standalone {
			t.Fatal("test did not change the signature")
		}
		exchange(t, path, bad, "rejected")
		exchange(t, path, status, "unconfigured")
		if _, _, exists, err := m.Store.Recover(); err != nil || exists {
			t.Fatal("refusal persisted a generation")
		}
		installed := exchange(t, path, req, "ok")
		generation = installed.Generation
		if generation == "" || installed.Stage != "standalone" || installed.Serial != req.ExpectedSerial ||
			installed.TBSDigest != req.ExpectedTBSDigest {
			t.Fatal("wrong installation acknowledgement")
		}
		if exchange(t, path, req, "ok") != installed {
			t.Fatal("retry changed the installed generation")
		}
		exchange(t, path, bad, "rejected")
		fetchPage(t, m, der)
	}) {
		return
	}

	// Subtest cleanup closes the listener, both stores and the process lock.
	if !t.Run("reopen", func(t *testing.T) {
		m, _ := d.openManager(t, paths, false)
		requireSuccess(t, m.Restore(t.Context()))
		path := serveControl(t, m)
		if exchange(t, path, status, "ok").Generation != generation ||
			exchange(t, path, req, "ok").Generation != generation {
			t.Fatal("restored a different generation")
		}
		fetchPage(t, m, der)
	}) {
		return
	}

	d.publish(t, 2, d.now.Add(20*time.Minute), true)
	t.Run("revoked on restart", func(t *testing.T) {
		m, _ := d.openManager(t, paths, false)
		if m.Restore(t.Context()) == nil || m.listener != nil {
			t.Fatal("revoked credential restored")
		}
		path := serveControl(t, m)
		exchange(t, path, status, "unavailable")
		exchange(t, path, req, "unavailable")
		record, digest, ok, err := m.Store.Recover()
		defer clear(record.KeyPEM)
		if err != nil || !ok || digest != generation {
			t.Fatal("lost the antirollback floor")
		}
	})
}

func TestIPCRefusesDamagedRetry(t *testing.T) {
	d := newDistribution(t)
	paths := newStatePaths(t)
	req, _ := d.issue(t, 0)
	d.publish(t, 1, d.now.Add(10*time.Minute), false)
	m, digest := d.openManager(t, paths, true)
	req.PolicyDigest = digest
	requireSuccess(t, m.Restore(t.Context()))
	socket := serveControl(t, m)
	installed := exchange(t, socket, req, "ok")
	version := filepath.Join(paths.state, "versions", installed.Generation+".json")
	requireSuccess(t, os.WriteFile(version, []byte("damaged"), 0600))
	exchange(t, socket, req, "unavailable")
}
