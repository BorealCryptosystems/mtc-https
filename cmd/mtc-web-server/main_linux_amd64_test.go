// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/BorealCryptosystems/mtc-https/internal/challenge"
	"github.com/BorealCryptosystems/mtc-https/internal/control"
)

func TestHTTP01ListenerCapsAcceptedConnections(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	limited := http01Listener(listener)
	defer limited.Close()
	accepted := make(chan net.Conn, maxHTTP01Connections+1)
	go func() {
		for {
			conn, acceptErr := limited.Accept()
			if acceptErr != nil {
				return
			}
			accepted <- conn
		}
	}()
	clients := make([]net.Conn, 0, maxHTTP01Connections+1)
	servers := make([]net.Conn, 0, maxHTTP01Connections+1)
	defer func() {
		for _, conn := range clients {
			_ = conn.Close()
		}
		for _, conn := range servers {
			_ = conn.Close()
		}
	}()
	for i := 0; i <= maxHTTP01Connections; i++ {
		conn, dialErr := net.DialTimeout("tcp", listener.Addr().String(), time.Second)
		if dialErr != nil {
			t.Fatal(dialErr)
		}
		clients = append(clients, conn)
	}
	for i := 0; i < maxHTTP01Connections; i++ {
		select {
		case conn := <-accepted:
			servers = append(servers, conn)
		case <-time.After(3 * time.Second):
			t.Fatal("HTTP-01 listener did not accept within the cap")
		}
	}
	select {
	case conn := <-accepted:
		servers = append(servers, conn)
		t.Fatal("HTTP-01 listener accepted beyond its connection cap")
	case <-time.After(100 * time.Millisecond):
	}
	if err := servers[0].Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case conn := <-accepted:
		servers = append(servers, conn)
	case <-time.After(3 * time.Second):
		t.Fatal("HTTP-01 listener did not release a closed connection slot")
	}
}

func TestHTTP01ProcessFlow(t *testing.T) {
	store, err := challenge.New("subscriber.example.test")
	if err != nil {
		t.Fatal(err)
	}
	httpListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	if err := os.Chmod(directory, 0700); err != nil {
		t.Fatal(err)
	}
	socketPath := filepath.Join(directory, "control.sock")
	controlListener, err := control.Listen(socketPath)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() {
		served <- serve(ctx, httpListener, controlListener, store,
			time.Minute, nil, nil)
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-served; err != nil {
			t.Errorf("server shutdown: %v", err)
		}
	})
	token := base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef"))
	thumbprint := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("x", 32)))
	request := control.Request{
		Version:       control.Version,
		OperationID:   base64.RawURLEncoding.EncodeToString([]byte("fedcba9876543210")),
		Operation:     "putChallenge",
		Domain:        "subscriber.example.test",
		Token:         token,
		Thumbprint:    thumbprint,
		Authorization: token + "." + thumbprint,
		Expires:       time.Now().Add(time.Minute).UTC().Format(time.RFC3339),
	}
	if got := localRequest(t, socketPath, request); got.Code != "ok" {
		t.Fatalf("publish challenge: %+v", got)
	}
	address := "http://" + httpListener.Addr().String() +
		"/.well-known/acme-challenge/" + token
	for _, tc := range []struct {
		host, body string
		status     int
	}{
		{"subscriber.example.test", request.Authorization, http.StatusOK},
		{"another.example.test", "", http.StatusMisdirectedRequest},
	} {
		httpRequest, err := http.NewRequest(http.MethodGet, address, nil)
		if err != nil {
			t.Fatal(err)
		}
		httpRequest.Host = tc.host
		response, err := http.DefaultClient.Do(httpRequest)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(response.Body)
		if closeErr := response.Body.Close(); closeErr != nil {
			t.Fatal(closeErr)
		}
		if err != nil || response.StatusCode != tc.status ||
			tc.body != "" && string(body) != tc.body {
			t.Fatalf("HTTP-01 status=%d body=%q read=%v", response.StatusCode, body, err)
		}
	}
	request.Operation = "deleteChallenge"
	request.OperationID = base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef"))
	request.Thumbprint = ""
	request.Authorization = ""
	request.Expires = ""
	if got := localRequest(t, socketPath, request); got.Code != "ok" {
		t.Fatalf("remove challenge: %+v", got)
	}
	httpRequest, err := http.NewRequest(http.MethodGet, address, nil)
	if err != nil {
		t.Fatal(err)
	}
	httpRequest.Host = "subscriber.example.test"
	response, err := http.DefaultClient.Do(httpRequest)
	if err != nil {
		t.Fatal(err)
	}
	if err := response.Body.Close(); err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusNotFound {
		t.Fatalf("removed token returned HTTP %d", response.StatusCode)
	}
}

func TestUnexpectedHTTPSFailureStopsService(t *testing.T) {
	store, err := challenge.New("subscriber.example.test")
	if err != nil {
		t.Fatal(err)
	}
	httpListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	if err := os.Chmod(directory, 0700); err != nil {
		t.Fatal(err)
	}
	// Leave room for the test name in the Unix socket path.
	controlListener, err := control.Listen(filepath.Join(directory, "ctl"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	failures := make(chan error, 1)
	served := make(chan error, 1)
	go func() {
		served <- serve(ctx, httpListener, controlListener, store,
			time.Second, nil, failures)
	}()
	expected := errors.New("unexpected HTTPS listener failure")
	failures <- expected
	select {
	case err := <-served:
		if !errors.Is(err, expected) {
			t.Fatalf("HTTPS failure did not stop service: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("HTTPS failure left HTTP-01 service running")
	}
}

func localRequest(t *testing.T, path string, request control.Request) control.Response {
	t.Helper()
	encoded, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := control.WriteFrame(conn, encoded); err != nil {
		t.Fatal(err)
	}
	if err := conn.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	reply, err := control.ReadFrame(conn)
	if err != nil {
		t.Fatal(err)
	}
	var result control.Response
	if err := json.Unmarshal(reply, &result); err != nil {
		t.Fatal(err)
	}
	return result
}

func TestCommandRequiresExplicitConfig(t *testing.T) {
	for _, args := range [][]string{
		nil,
		{"--domain", "subscriber.example.test", "--http-listen", ":80"},
		{"--domain", "other.example.test", "--http-listen", ":80",
			"--control-socket", "/run/mtc-web-server/control.sock"},
	} {
		if _, err := parseOptions(args); err == nil {
			t.Fatalf("incomplete configuration accepted: %v", args)
		}
	}
}

func TestTrustPathsRefuseSharedOrOpenDirectory(t *testing.T) {
	configDir := t.TempDir()
	anchorDir := t.TempDir()
	for _, directory := range []string{configDir, anchorDir} {
		if err := os.Chmod(directory, 0700); err != nil {
			t.Fatal(err)
		}
	}
	configPath := filepath.Join(configDir, "trust.db")
	anchorPath := filepath.Join(anchorDir, "anchor.db")
	if err := checkTrustPaths(configPath, anchorPath); err != nil {
		t.Fatalf("separate secure domains rejected: %v", err)
	}
	if err := checkTrustPaths(configPath,
		filepath.Join(configDir, "anchor.db")); err == nil {
		t.Fatal("shared restoration directory accepted")
	}
	if err := os.Chmod(anchorDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := checkTrustPaths(configPath, anchorPath); err == nil {
		t.Fatal("open trust anchor directory accepted")
	}
	if err := os.Chmod(anchorDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, []byte("state"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(configPath, anchorPath); err != nil {
		t.Fatal(err)
	}
	if err := checkTrustPaths(configPath, anchorPath); err == nil {
		t.Fatal("symlinked trust anchor accepted")
	}
	if err := os.Remove(anchorPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(configPath, anchorPath); err != nil {
		t.Fatal(err)
	}
	if err := checkTrustPaths(configPath, anchorPath); err == nil {
		t.Fatal("hardlinked trust domains accepted")
	}
}

func subscriberArgs() []string {
	return strings.Fields(`
 --domain example.test --http-listen :80 --https-listen :443 --page-file page
 --control-socket /run/test.sock --control-timeout 1s
 --credential-state /state --credential-anchor /anchor/high
 --trust-config /trust/state --trust-anchor /anchor/trust --trust-identity test
 --max-policy-bytes 1024 --max-checkpoint-bytes 1024 --max-landmark-bytes 1024
 --max-active-landmarks 1 --max-tile-requests 1 --max-entry-bundle-bytes 1024
 --distribution-timeout 1s --max-checkpoint-age 1m --max-future-skew 0s
 --recovery-timeout 1s --recovery-interval 1s`)
}

func TestOptionalCRLRefresh(t *testing.T) {
	args := subscriberArgs()
	config, err := parseOptions(args)
	if err != nil || config.crlRefreshInterval != 0 {
		t.Fatalf("polling default: %v", err)
	}
	refreshCRLs(t.Context(), nil, config.crlRefreshInterval, config.distributionTimeout)
	for _, value := range []string{"-1s", "10ms", "invalid"} {
		if _, err := parseOptions(append(args, "--crl-refresh-interval", value)); err == nil {
			t.Fatalf("accepted %s", value)
		}
	}
	config, err = parseOptions(append(args, "--crl-refresh-interval", "5m"))
	if err != nil || config.crlRefreshInterval != 5*time.Minute {
		t.Fatal("refresh interval ignored")
	}
}

func TestCRLTimerWaitsBetweenAttempts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		start := time.Now()
		var attempts []time.Duration
		refreshCRLs(ctx, func(attempt context.Context) error {
			attempts = append(attempts, time.Since(start))
			deadline, ok := attempt.Deadline()
			if !ok || time.Until(deadline) != 5*time.Second {
				t.Fatal("missing distribution deadline")
			}
			time.Sleep(2 * time.Second)
			if len(attempts) == 2 {
				cancel()
			}
			return nil
		}, time.Second, 5*time.Second)
		if len(attempts) != 2 || attempts[0] != time.Second || attempts[1] != 4*time.Second {
			t.Fatalf("unexpected refresh times %v", attempts)
		}
	})
}
