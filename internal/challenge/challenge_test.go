// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package challenge

import (
	"bufio"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestHTTP01Authorizations(t *testing.T) {
	store, err := New("subscriber.example.test")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	store.now = func() time.Time { return now }
	token := base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef"))
	thumbprint := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("x", 32)))
	authorization := token + "." + thumbprint
	if err := store.Put("subscriber.example.test", token, thumbprint,
		authorization, now.Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		method string
		host   string
		path   string
		status int
		body   string
	}{
		{"get", "GET", "subscriber.example.test", pathPrefix + token, 200, authorization},
		{"ASCII case", "GET", "SUBSCRIBER.EXAMPLE.TEST", pathPrefix + token, 200, authorization},
		{"head", "HEAD", "subscriber.example.test:80", pathPrefix + token, 200, ""},
		{"unicode host", "GET", "ſubscriber.example.test", pathPrefix + token, 421, ""},
		{"unicode host port 80", "GET", "ſubscriber.example.test:80", pathPrefix + token, 421, ""},
		{"wrong host", "GET", "other.example.test", pathPrefix + token, 421, ""},
		{"wrong port", "GET", "subscriber.example.test:81", pathPrefix + token, 421, ""},
		{"wrong token", "GET", "subscriber.example.test", pathPrefix + token + "x", 404, ""},
		{"encoded slash", "GET", "subscriber.example.test", pathPrefix + token + "%2Fbad", 404, ""},
		{"query", "GET", "subscriber.example.test", pathPrefix + token + "?x=1", 404, ""},
		{"write method", "POST", "subscriber.example.test", pathPrefix + token, 405, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := httptest.NewRequest(tc.method, "http://"+tc.host+tc.path, nil)
			response := httptest.NewRecorder()
			store.ServeHTTP(response, request)
			if response.Code != tc.status ||
				tc.body != "" && response.Body.String() != tc.body ||
				tc.method == "HEAD" && response.Body.Len() != 0 ||
				tc.status != http.StatusOK && strings.Contains(response.Body.String(), authorization) {
				t.Fatalf("status=%d body=%q", response.Code, response.Body.String())
			}
		})
	}
	store.now = func() time.Time { return now.Add(6 * time.Minute) }
	response := httptest.NewRecorder()
	store.ServeHTTP(response, httptest.NewRequest("GET",
		"http://subscriber.example.test"+pathPrefix+token, nil))
	if response.Code != http.StatusNotFound {
		t.Fatalf("expired token returned HTTP %d", response.Code)
	}
}

func TestHTTP01AbsoluteUnicodeAuthorityDoesNotExposeAuthorization(t *testing.T) {
	store, err := New("subscriber.example.test")
	if err != nil {
		t.Fatal(err)
	}
	token := base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef"))
	thumbprint := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("x", 32)))
	authorization := token + "." + thumbprint
	if err := store.Put("subscriber.example.test", token, thumbprint,
		authorization, time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(store)
	defer server.Close()
	conn, err := net.DialTimeout("tcp", server.Listener.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	request := "GET http://ſubscriber.example.test" + pathPrefix + token +
		" HTTP/1.1\r\nHost: subscriber.example.test\r\nConnection: close\r\n\r\n"
	if written, err := io.WriteString(conn, request); err != nil || written != len(request) {
		t.Fatalf("write absolute-form request: %d bytes, %v", written, err)
	}
	response, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, maxAuthorization+1))
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusMisdirectedRequest ||
		strings.Contains(string(body), authorization) {
		t.Fatalf("unicode authority returned HTTP %d, body %q", response.StatusCode, body)
	}
}

func TestPublicationRefusals(t *testing.T) {
	for _, domain := range []string{"localhost", "Bad.example.test", "a..test", "-a.test", "a-.test", "a.test/evil"} {
		if _, err := New(domain); err == nil {
			t.Fatalf("invalid DNS name %q accepted", domain)
		}
	}
	store, err := New("subscriber.example.test")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	token := base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef"))
	thumbprint := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("x", 32)))
	for _, tc := range []struct {
		name, domain, token, thumbprint, authorization string
		expires                                        time.Time
	}{
		{"wrong domain", "other.example.test", token, thumbprint, token + "." + thumbprint, now.Add(time.Minute)},
		{"traversal", "subscriber.example.test", "../x", thumbprint, "../x." + thumbprint, now.Add(time.Minute)},
		{"wrong authorization", "subscriber.example.test", token, thumbprint, "unrelated", now.Add(time.Minute)},
		{"too long", "subscriber.example.test", token, thumbprint, token + "." + thumbprint, now.Add(time.Hour)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := store.Put(tc.domain, tc.token, tc.thumbprint,
				tc.authorization, tc.expires); err == nil {
				t.Fatal("invalid authorization accepted")
			}
		})
	}
}

func TestPendingChallengeBound(t *testing.T) {
	store, err := New("subscriber.example.test")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	store.now = func() time.Time { return now }
	thumbprint := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("x", 32)))
	for index := 0; index < maxPending+1; index++ {
		tokenBytes := []byte("0123456789abcdef")
		tokenBytes[0] = byte('a' + index)
		token := base64.RawURLEncoding.EncodeToString(tokenBytes)
		err := store.Put("subscriber.example.test", token, thumbprint,
			token+"."+thumbprint, now.Add(time.Minute))
		if index < maxPending && err != nil || index == maxPending && !errors.Is(err, ErrCapacity) {
			t.Fatalf("challenge %d returned %v", index, err)
		}
	}
}
