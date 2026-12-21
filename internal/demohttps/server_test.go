// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package demohttps

import (
	"bufio"
	"context"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	mtctls "github.com/BorealCryptosystems/bigfoot-ca/crypto/mtctls"
)

func testSite(t *testing.T, html []byte) *Site {
	t.Helper()
	site, err := NewPage(html)
	if err != nil {
		t.Fatal(err)
	}
	return site
}

func TestStaticPageAndRefusals(t *testing.T) {
	handler := testSite(t, []byte("<h1>MTC</h1>")).Handler("demo.example.test")
	cases := []struct {
		name   string
		method string
		path   string
		host   string
		status int
		body   string
	}{
		{name: "get", method: http.MethodGet, path: "/", host: "demo.example.test", status: http.StatusOK, body: "<h1>MTC</h1>"},
		{name: "head", method: http.MethodHead, path: "/", host: "demo.example.test", status: http.StatusOK},
		{name: "wrong host", method: http.MethodGet, path: "/", host: "other.example.test", status: http.StatusMisdirectedRequest},
		{name: "missing path", method: http.MethodGet, path: "/secret", host: "demo.example.test", status: http.StatusNotFound},
		{name: "write method", method: http.MethodPost, path: "/", host: "demo.example.test", status: http.StatusMethodNotAllowed},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(test.method, "https://"+test.host+test.path, nil)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != test.status {
				t.Fatalf("status = %d, want %d", response.Code, test.status)
			}
			if test.body != "" && response.Body.String() != test.body ||
				test.method == http.MethodHead && response.Body.Len() != 0 {
				t.Fatalf("unexpected response body %q", response.Body.String())
			}
		})
	}
}

func TestPageHostRejectsUnicodeAndPreservesASCIIAndIP(t *testing.T) {
	page := []byte("public MTC page")
	for _, test := range []struct {
		name   string
		domain string
		host   string
		status int
	}{
		{"Unicode long s", "sdemo.example.test", "ſdemo.example.test", http.StatusMisdirectedRequest},
		{"Unicode long s with port", "sdemo.example.test", "ſdemo.example.test:443", http.StatusMisdirectedRequest},
		{"Unicode Kelvin sign", "kdemo.example.test", "Kdemo.example.test", http.StatusMisdirectedRequest},
		{"invalid UTF-8", "sdemo.example.test", "\xffdemo.example.test", http.StatusMisdirectedRequest},
		{"control", "sdemo.example.test", "sdemo.example.test\x01", http.StatusMisdirectedRequest},
		{"bracketed DNS", "sdemo.example.test", "[sdemo.example.test]:443", http.StatusMisdirectedRequest},
		{"empty port", "sdemo.example.test", "sdemo.example.test:", http.StatusMisdirectedRequest},
		{"nonnumeric port", "sdemo.example.test", "sdemo.example.test:abc", http.StatusMisdirectedRequest},
		{"oversized port", "sdemo.example.test", "sdemo.example.test:99999", http.StatusMisdirectedRequest},
		{"zero port", "sdemo.example.test", "sdemo.example.test:0", http.StatusMisdirectedRequest},
		{"port above maximum", "sdemo.example.test", "sdemo.example.test:65536", http.StatusMisdirectedRequest},
		{"raw IPv6", "::1", "::1", http.StatusMisdirectedRequest},
		{"unclosed IPv6", "::1", "[::1", http.StatusMisdirectedRequest},
		{"IPv6 empty port", "::1", "[::1]:", http.StatusMisdirectedRequest},
		{"IPv6 zero port", "::1", "[::1]:0", http.StatusMisdirectedRequest},
		{"IPv6 suffix", "::1", "[::1]x", http.StatusMisdirectedRequest},
		{"bracketed IPv4", "127.0.0.1", "[127.0.0.1]", http.StatusMisdirectedRequest},
		{"missing host", "sdemo.example.test", ":443", http.StatusMisdirectedRequest},
		{"different IPv6", "2001:0db8::1", "[2001:db8::2]", http.StatusMisdirectedRequest},
		{"ASCII case", "sdemo.example.test", "SDEMO.EXAMPLE.TEST", http.StatusOK},
		{"ASCII case with port", "sdemo.example.test", "SDEMO.EXAMPLE.TEST:443", http.StatusOK},
		{"maximum port", "sdemo.example.test", "sdemo.example.test:65535", http.StatusOK},
		{"IPv4", "127.0.0.1", "127.0.0.1:443", http.StatusOK},
		{"IPv6 without port", "::1", "[::1]", http.StatusOK},
		{"IPv6", "::1", "[::1]:443", http.StatusOK},
		{"canonical IPv6", "2001:0db8::1", "[2001:db8::1]", http.StatusOK},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "https://demo.example.test/", nil)
			request.Host = test.host
			response := httptest.NewRecorder()
			testSite(t, page).Handler(test.domain).ServeHTTP(response, request)
			if response.Code != test.status {
				t.Fatalf("Host %q returned HTTP %d, want %d", test.host,
					response.Code, test.status)
			}
			if test.status == http.StatusOK && response.Body.String() != string(page) ||
				test.status != http.StatusOK &&
					strings.Contains(response.Body.String(), string(page)) {
				t.Fatalf("Host %q received unexpected page body %q", test.host,
					response.Body.String())
			}
		})
	}
}

func TestPageAbsoluteFormUsesTargetAuthority(t *testing.T) {
	page := []byte("public MTC page")
	server := httptest.NewServer(testSite(t, page).Handler("sdemo.example.test"))
	defer server.Close()
	for _, test := range []struct {
		name   string
		target string
		status int
	}{
		{"ASCII", "http://SDEMO.EXAMPLE.TEST/", http.StatusOK},
		{"Unicode long s", "http://ſdemo.example.test/", http.StatusMisdirectedRequest},
	} {
		t.Run(test.name, func(t *testing.T) {
			connection, err := net.DialTimeout("tcp", server.Listener.Addr().String(),
				5*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer connection.Close()
			if err := connection.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			request := "GET " + test.target +
				" HTTP/1.1\r\nHost: sdemo.example.test\r\nConnection: close\r\n\r\n"
			if written, err := io.WriteString(connection, request); err != nil ||
				written != len(request) {
				t.Fatalf("write absolute-form request: %d bytes, %v", written, err)
			}
			response, err := http.ReadResponse(bufio.NewReader(connection),
				&http.Request{Method: http.MethodGet})
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			body, err := io.ReadAll(io.LimitReader(response.Body, int64(len(page)+128)))
			if err != nil {
				t.Fatal(err)
			}
			if response.StatusCode != test.status ||
				test.status == http.StatusOK && string(body) != string(page) ||
				test.status != http.StatusOK && strings.Contains(string(body), string(page)) {
				t.Fatalf("absolute target %q returned HTTP %d, body %q",
					test.target, response.StatusCode, body)
			}
		})
	}
}

func TestConnectionTraceAtCloseIncludesRequest(t *testing.T) {
	serverSide, clientSide := net.Pipe()
	defer clientSide.Close()
	tracked := &trackingConn{Conn: serverSide}
	var records []HandshakeMetric
	connection := &measuredConn{
		Conn:    mtctls.Server(tracked, &mtctls.Config{}),
		tracked: tracked, id: 7,
		onMetric: func(value HandshakeMetric) {
			records = append(records, value)
		},
		metric: HandshakeMetric{
			Connection: 7, OpenedAt: time.Now().UTC(), Peer: "pipe",
		},
	}
	request := httptest.NewRequest(http.MethodGet,
		"https://demo.example.test/", nil)
	request = request.WithContext(context.WithValue(request.Context(),
		connectionContextKey{}, connection))
	output := httptest.NewRecorder()
	tracedPage(testSite(t, []byte("page")).Handler("demo.example.test")).
		ServeHTTP(output, request)
	if err := connection.Close(); err != nil {
		t.Fatal(err)
	}
	_ = connection.Close()
	if len(records) != 1 || records[0].Connection != 7 ||
		records[0].RequestCount != 1 ||
		records[0].RequestMethod != http.MethodGet ||
		records[0].RequestPath != "/" ||
		records[0].ResponseStatus != http.StatusOK ||
		records[0].Success || records[0].ClosedAt.IsZero() ||
		records[0].CloseClass != "no-handshake" {
		t.Fatalf("incomplete single trace: %+v", records)
	}
}

func TestTraceRedactsForeignHTTPPath(t *testing.T) {
	connection := &measuredConn{}
	connection.recordRequest(http.MethodGet, "/secret/identifier", http.StatusNotFound)
	if connection.metric.RequestPath != "<other>" {
		t.Fatal("logged untrusted URL path")
	}
}

func TestSelectionMeasuresDERSeparatelyFromSocketBytes(t *testing.T) {
	tracked := &trackingConn{}
	tracked.setSNI("demo.example.test", "demo.example.test")
	tracked.setSelection("landmark-relative", [][]byte{{1, 2, 3}, {4, 5}})
	name, leaf, chain, sni := tracked.selected()
	if name != "landmark-relative" || leaf != 3 || chain != 5 ||
		sni != "demo.example.test" {
		t.Fatal("selection DER sizes or SNI are wrong")
	}
}

func TestRejectedSNINeverEntersConnectionTrace(t *testing.T) {
	tracked := &trackingConn{}
	for _, requested := range []string{
		"ſdemo.example.test",
		"kdemo.example.test\x01",
		"\xffdemo.example.test",
		strings.Repeat("x", 65536),
	} {
		tracked.setSNI(requested, "sdemo.example.test")
		_, _, _, got := tracked.selected()
		if got != rejectedSNI {
			t.Fatalf("untrusted SNI was recorded: %q", got)
		}
	}
	tracked.setSNI("SDEMO.EXAMPLE.TEST", "sdemo.example.test")
	_, _, _, got := tracked.selected()
	if got != "sdemo.example.test" {
		t.Fatalf("accepted SNI trace = %q", got)
	}
	tracked.setSNI("", "::1")
	_, _, _, got = tracked.selected()
	if got != "" {
		t.Fatalf("IP without SNI trace = %q", got)
	}
}

func TestSNITraceJSONUsesEscapedMarkerAndOmitsAbsentField(t *testing.T) {
	encoded, err := json.Marshal(HandshakeMetric{SNI: rejectedSNI})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(encoded), `"sni":"\u003crejected\u003e"`) {
		t.Fatalf("unexpected JSON marker %s", encoded)
	}
	encoded, err = json.Marshal(HandshakeMetric{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), `"sni"`) {
		t.Fatalf("absent SNI was serialized: %s", encoded)
	}
}

func TestClientHelloPolicyCopiesClassifiedSNIToMetric(t *testing.T) {
	for _, test := range []struct {
		name      string
		requested string
		accepted  bool
		wantTrace string
	}{
		{"accepted", "SDEMO.EXAMPLE.TEST", true, "sdemo.example.test"},
		{"rejected", "ſdemo.example.test", false, rejectedSNI},
		{"missing", "", false, rejectedSNI},
	} {
		t.Run(test.name, func(t *testing.T) {
			serverSide, clientSide := net.Pipe()
			defer serverSide.Close()
			tracked := &trackingConn{Conn: serverSide}
			policy := helloPolicy{
				domain:     "sdemo.example.test",
				caID:       []byte{0x2a},
				validUntil: time.Now().Add(time.Minute),
			}
			_, err := policy.check(&mtctls.ClientHelloInfo{
				Conn:                    tracked,
				ServerName:              test.requested,
				RequestedTrustAnchorIDs: [][]byte{{0x2a}},
			})
			if (err == nil) != test.accepted {
				t.Fatalf("ClientHello acceptance = %t, want %t", err == nil,
					test.accepted)
			}
			connection := &measuredConn{
				Conn:    mtctls.Server(tracked, &mtctls.Config{}),
				tracked: tracked,
			}
			if err := clientSide.Close(); err != nil {
				t.Fatal(err)
			}
			if err := connection.handshake(); err == nil {
				t.Fatal("closed connection completed a handshake")
			}
			if connection.metric.SNI != test.wantTrace {
				t.Fatalf("metric SNI = %q, want %q", connection.metric.SNI,
					test.wantTrace)
			}
		})
	}
}

func TestExpiredLandmarkFallsBackOnlyToStandalone(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	baseUntil := now.Add(time.Minute)
	landmarkUntil := now.Add(time.Second)
	base, relative := selectionWindow(now, baseUntil, landmarkUntil, true)
	if !base || !relative {
		t.Fatal("fresh credential and landmark rejected")
	}
	base, relative = selectionWindow(landmarkUntil, baseUntil,
		landmarkUntil, true)
	if !base || relative {
		t.Fatal("expired landmark remained eligible or standalone was lost")
	}
	base, relative = selectionWindow(baseUntil, baseUntil,
		landmarkUntil, true)
	if base || relative {
		t.Fatal("expired base credential remained eligible")
	}
}

func TestClientHelloIdentityChecks(t *testing.T) {
	anchor := []byte{0x2a}
	if !hasAnchor([][]byte{{0x2b}, anchor}, anchor) ||
		hasAnchor(nil, anchor) || hasAnchor([][]byte{{0x2b}}, anchor) {
		t.Fatal("requested anchor selection is incorrect")
	}
	if !matchesSNI("DEMO.EXAMPLE.TEST", "demo.example.test") ||
		matchesSNI("other.example.test", "demo.example.test") ||
		matchesSNI("", "demo.example.test") ||
		!matchesSNI("", "127.0.0.1") {
		t.Fatal("SNI policy is incorrect")
	}
}

func TestSNIRejectsUnicodeAndPreservesASCIIAndIP(t *testing.T) {
	for _, test := range []struct {
		name      string
		requested string
		domain    string
		want      bool
	}{
		{"Unicode long s", "ſdemo.example.test", "sdemo.example.test", false},
		{"Unicode Kelvin sign", "K", "k", false},
		{"invalid UTF-8", "\xff", "k", false},
		{"configured Unicode", "k", "K", false},
		{"ASCII case", "SDEMO.EXAMPLE.TEST", "sdemo.example.test", true},
		{"other DNS", "other.example.test", "sdemo.example.test", false},
		{"missing DNS", "", "sdemo.example.test", false},
		{"missing IPv4", "", "127.0.0.1", true},
		{"missing IPv6", "", "::1", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := matchesSNI(test.requested, test.domain); got != test.want {
				t.Fatalf("matchesSNI(%q, %q) = %t, want %t", test.requested,
					test.domain, got, test.want)
			}
		})
	}
}

func TestNewServerRejectsNonASCIIConfiguredDomainBeforeCertificate(t *testing.T) {
	for _, domain := range []string{"Kdemo.example.test", "demo.example.test\x01"} {
		_, err := newServer(domain, mtctls.Certificate{}, nil, 0,
			certificate.Trust{Purpose: x509.ExtKeyUsageServerAuth},
			time.Now().Add(time.Hour), time.Time{}, testSite(t, []byte("page")), nil, func() bool { return true })
		if err == nil || err.Error() != "invalid MTC demo server configuration" {
			t.Fatalf("configured domain %q returned %v", domain, err)
		}
	}
}
