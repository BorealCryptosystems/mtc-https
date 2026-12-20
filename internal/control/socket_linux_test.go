// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package control

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/mtc-https/internal/challenge"
)

func TestLocalSocketPublishesHTTP01(t *testing.T) {
	store, err := challenge.New("subscriber.example.test")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "control.sock")
	if err := os.Chmod(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	listener, err := Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	served := make(chan error, 1)
	go func() {
		served <- Serve(ctx, listener, Handler{
			Challenges: store, OperationTimeout: time.Minute,
		})
	}()
	token := base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef"))
	thumbprint := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("x", 32)))
	request := Request{
		Version:       Version,
		OperationID:   testOperationID,
		Operation:     "putChallenge",
		Domain:        "subscriber.example.test",
		Token:         token,
		Thumbprint:    thumbprint,
		Authorization: token + "." + thumbprint,
		Expires:       time.Now().Add(time.Minute).UTC().Format(time.RFC3339),
	}
	encoded, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteFrame(conn, encoded); err != nil {
		t.Fatal(err)
	}
	if err := conn.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	reply, err := ReadFrame(conn)
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	var response Response
	if err := json.Unmarshal(reply, &response); err != nil || response.Code != "ok" {
		t.Fatalf("control reply: %s, %v", reply, err)
	}
	web := httptest.NewRecorder()
	store.ServeHTTP(web, httptest.NewRequest(http.MethodGet,
		"http://subscriber.example.test/.well-known/acme-challenge/"+token, nil))
	if web.Code != http.StatusOK || !bytes.Equal(web.Body.Bytes(), []byte(request.Authorization)) {
		t.Fatalf("HTTP-01 status=%d body=%q", web.Code, web.Body.String())
	}
	cancel()
	if err := <-served; err != nil {
		t.Fatal(err)
	}
}

func TestControlSocketRefusesUnprotectedDirectory(t *testing.T) {
	directory := t.TempDir()
	if err := os.Chmod(directory, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := Listen(filepath.Join(directory, "control.sock")); err == nil {
		t.Fatal("unprotected control socket directory accepted")
	}
}
