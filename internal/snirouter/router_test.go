// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package snirouter

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	mtctls "github.com/BorealCryptosystems/bigfoot-ca/crypto/mtctls"
)

const testTimeout = 5 * time.Second

func listen(t *testing.T) *net.TCPListener {
	t.Helper()
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln
}

func start(t *testing.T, cfg config) (string, context.CancelFunc) {
	t.Helper()
	ln := listen(t)
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan error, 1)
	go func() { stopped <- cfg.serve(ctx, ln) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-stopped:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(testTimeout):
			t.Error("shutdown blocked")
		}
	})
	return ln.Addr().String(), cancel
}

func connect(t *testing.T, addr string) net.Conn {
	t.Helper()
	c, err := net.DialTimeout("tcp4", addr, testTimeout)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	if err = c.SetDeadline(time.Now().Add(testTimeout)); err != nil {
		t.Fatal(err)
	}
	return c
}

// Split the first real TLS record without touching its handshake payload.
// Capture the entire client stream for comparison with the receiving endpoint.
type fragmented struct {
	net.Conn
	wire bytes.Buffer
}

func (f *fragmented) Write(p []byte) (int, error) {
	if f.wire.Len() != 0 {
		f.wire.Write(p)
		return f.Conn.Write(p)
	}
	if len(p) < 10 || p[0] != 22 {
		return 0, errors.New("expected TLS handshake")
	}
	size := int(binary.BigEndian.Uint16(p[3:5]))
	if size < 5 || size > len(p)-5 {
		return 0, errors.New("invalid initial record")
	}
	var header [5]byte
	copy(header[:], p[:5])
	for _, part := range [][]byte{p[5:9], p[9 : 5+size]} {
		binary.BigEndian.PutUint16(header[3:], uint16(len(part)))
		f.wire.Write(header[:])
		f.wire.Write(part)
	}
	f.wire.Write(p[5+size:])
	if _, err := io.Copy(f.Conn, bytes.NewReader(f.wire.Bytes())); err != nil {
		return 0, err
	}
	return len(p), nil
}

type recorded struct {
	net.Conn
	wire bytes.Buffer
}

func (c *recorded) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.wire.Write(p[:n])
	return n, err
}

func TestFourRoutesPreserveTLSAndTrustAnchorIDs(t *testing.T) {
	cfg, err := parse(arguments())
	if err != nil {
		t.Fatal(err)
	}
	names := []string{"site.example.test", "acme.example.test", "ldp.example.test", "mirror.example.test"}
	endpoints := make([]*net.TCPListener, len(names))
	for i, name := range names {
		endpoints[i] = listen(t)
		cfg.routes[name] = endpoints[i].Addr().(*net.TCPAddr).AddrPort()
	}
	addr, _ := start(t, cfg)
	for i, name := range names {
		t.Run(name, func(t *testing.T) {
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now()
			tmpl := &x509.Certificate{
				SerialNumber: big.NewInt(int64(i + 1)),
				DNSNames:     []string{name},
				NotBefore:    now.Add(-time.Minute),
				NotAfter:     now.Add(time.Hour),
				KeyUsage:     x509.KeyUsageDigitalSignature,
				ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			}
			der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
			if err != nil {
				t.Fatal(err)
			}
			leaf, err := x509.ParseCertificate(der)
			if err != nil {
				t.Fatal(err)
			}
			roots := x509.NewCertPool()
			roots.AddCert(leaf)
			id := []byte{0x2a, byte(i + 1)}
			group := append(bytes.Clone(id), 2, 1, 1)
			credential := mtctls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, TrustAnchorID: id}
			var received recorded
			result := make(chan error, 1)
			server := func() error {
				raw, err := endpoints[i].AcceptTCP()
				if err != nil {
					return err
				}
				defer raw.Close()
				if err = raw.SetDeadline(time.Now().Add(testTimeout)); err != nil {
					return err
				}
				received.Conn = raw
				conn := mtctls.Server(&received, &mtctls.Config{
					Certificates: []mtctls.Certificate{credential},
					MinVersion:   mtctls.VersionTLS13,
					GetConfigForClient: func(hello *mtctls.ClientHelloInfo) (*mtctls.Config, error) {
						requested := hello.RequestedTrustAnchorIDs
						if len(requested) != 2 || !bytes.Equal(requested[0], group) || !bytes.Equal(requested[1], id) {
							return nil, errors.New("changed TAI")
						}
						return nil, nil
					},
				})
				if err = conn.Handshake(); err != nil {
					return err
				}
				data := make([]byte, len(name))
				if _, err = io.ReadFull(conn, data); err != nil {
					return err
				}
				if string(data) != name {
					return errors.New("misrouted application data")
				}
				_, err = conn.Write(data)
				return err
			}
			if err = endpoints[i].SetDeadline(time.Now().Add(testTimeout)); err != nil {
				t.Fatal(err)
			}
			go func() { result <- server() }()
			clientRaw := &fragmented{Conn: connect(t, addr)}
			client := mtctls.Client(clientRaw, &mtctls.Config{
				RootCAs:                 roots,
				ServerName:              strings.ToUpper(name),
				MinVersion:              mtctls.VersionTLS13,
				RequestedTrustAnchorIDs: [][]byte{group, id},
			})
			if err = client.Handshake(); err != nil {
				t.Fatal(err)
			}
			if !client.ConnectionState().PeerTrustAnchorMatched {
				t.Fatal("missing TAI match")
			}
			if _, err = client.Write([]byte(name)); err != nil {
				t.Fatal(err)
			}
			reply := make([]byte, len(name))
			if _, err = io.ReadFull(client, reply); err != nil || string(reply) != name {
				t.Fatalf("response: %v", err)
			}
			if err = <-result; err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(clientRaw.wire.Bytes(), received.wire.Bytes()) {
				t.Fatal("TLS bytes changed in transit")
			}
		})
	}
}

func TestRejectWithoutAlertOrFallback(t *testing.T) {
	cfg, err := parse(arguments())
	if err != nil {
		t.Fatal(err)
	}
	backend := listen(t)
	for host := range cfg.routes {
		cfg.routes[host] = backend.Addr().(*net.TCPAddr).AddrPort()
	}
	addr, _ := start(t, cfg)
	for _, name := range []string{"unknown.example.test", "127.0.0.1", "ſite.example.test"} {
		raw := &recorded{Conn: connect(t, addr)}
		c := tls.Client(raw, &tls.Config{ServerName: name, RootCAs: x509.NewCertPool()})
		if err = c.Handshake(); err == nil || raw.wire.Len() != 0 {
			t.Fatalf("unexpected TLS response for %q", name)
		}
		if errors.Is(err, context.DeadlineExceeded) {
			t.Fatal("unexpected timeout")
		}
	}
	invalid := connect(t, addr)
	if _, err = invalid.Write([]byte("GET / HTTP/1.1\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	expectClosed(t, invalid)
	if err = backend.SetDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if c, err := backend.Accept(); err == nil {
		c.Close()
		t.Fatal("unexpected backend connection")
	}
}

func expectClosed(t *testing.T, c net.Conn) {
	t.Helper()
	var b [1]byte
	n, err := c.Read(b[:])
	var ne net.Error
	if n != 0 || err == nil || errors.As(err, &ne) && ne.Timeout() {
		t.Fatalf("expected prompt close without TLS response: %d, %v", n, err)
	}
}

func TestBoundedInspectionAndShutdown(t *testing.T) {
	cfg, err := parse(arguments())
	if err != nil {
		t.Fatal(err)
	}
	cfg.capacity = 1
	cfg.helloTime = 150 * time.Millisecond
	addr, cancel := start(t, cfg)
	stalled := connect(t, addr)
	next := connect(t, addr)
	if _, err = next.Write([]byte("invalid TLS")); err != nil {
		t.Fatal(err)
	}
	expectClosed(t, stalled)
	expectClosed(t, next)
	active := connect(t, addr)
	cancel()
	expectClosed(t, active)
}

func TestBackendUnavailable(t *testing.T) {
	cfg, err := parse(arguments())
	if err != nil {
		t.Fatal(err)
	}
	ln := listen(t)
	dst := ln.Addr().(*net.TCPAddr).AddrPort()
	if err = ln.Close(); err != nil {
		t.Fatal(err)
	}
	cfg.routes = map[string]netip.AddrPort{"site.example.test": dst}
	addr, _ := start(t, cfg)
	raw := &recorded{Conn: connect(t, addr)}
	if err = tls.Client(raw, &tls.Config{ServerName: "site.example.test", RootCAs: x509.NewCertPool()}).Handshake(); err == nil || raw.wire.Len() != 0 {
		t.Fatal("backend failure produced TLS data")
	}
}

func TestCaptureLimitIncludesRecordHeaders(t *testing.T) {
	cfg, err := parse(arguments())
	if err != nil {
		t.Fatal(err)
	}
	// A syntactically incomplete handshake with one byte per record must
	// exhaust the wire budget without waiting for another byte.
	stream := bytes.NewBuffer(nil)
	for _, v := range []byte{1, 0, 255, 255} {
		stream.Write([]byte{22, 3, 3, 0, 1, v})
	}
	for stream.Len() < maxPrefix {
		stream.Write([]byte{22, 3, 3, 0, 1, 0})
	}
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	if err = left.SetDeadline(time.Now().Add(testTimeout)); err != nil {
		t.Fatal(err)
	}
	if err = right.SetDeadline(time.Now().Add(testTimeout)); err != nil {
		t.Fatal(err)
	}
	wrote := make(chan error, 1)
	go func() {
		_, err := right.Write(stream.Bytes()[:maxPrefix])
		wrote <- err
	}()
	if dst, p := cfg.inspect(left); dst.IsValid() || p != nil {
		t.Fatal("incomplete ClientHello routed")
	}
	if err = <-wrote; err != nil {
		t.Fatal(err)
	}
}

func TestConnectedRelayStops(t *testing.T) {
	for _, cause := range []string{"deadline", "cancel"} {
		t.Run(cause, func(t *testing.T) {
			cfg, err := parse(arguments())
			if err != nil {
				t.Fatal(err)
			}
			target := listen(t)
			cfg.routes["site.example.test"] = target.Addr().(*net.TCPAddr).AddrPort()
			if cause == "deadline" {
				cfg.lifetime = time.Second
			}
			addr, cancel := start(t, cfg)
			raw := connect(t, addr)
			result := make(chan error, 1)
			go func() {
				result <- tls.Client(raw, &tls.Config{ServerName: "site.example.test", RootCAs: x509.NewCertPool()}).Handshake()
			}()
			if err = target.SetDeadline(time.Now().Add(testTimeout)); err != nil {
				t.Fatal(err)
			}
			peer, err := target.AcceptTCP()
			if err != nil {
				t.Fatal(err)
			}
			defer peer.Close()
			if err = peer.SetDeadline(time.Now().Add(testTimeout)); err != nil {
				t.Fatal(err)
			}
			var first [1]byte
			if _, err = io.ReadFull(peer, first[:]); err != nil {
				t.Fatal(err)
			}
			if cause == "cancel" {
				cancel()
			}
			if _, err = io.Copy(io.Discard, peer); err != nil {
				t.Fatal(err)
			}
			var ne net.Error
			if err = <-result; err == nil || errors.As(err, &ne) && ne.Timeout() {
				t.Fatalf("relay did not close promptly: %v", err)
			}
		})
	}
}
