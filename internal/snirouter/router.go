// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package snirouter

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// Include record framing and read-ahead in the budget. Go independently
// rejects handshakes exceeding its ClientHello size limit.
const maxPrefix = 128 << 10

var errInspected = errors.New("ClientHello inspection complete")

// inspector isolates the parser from the wire. Even a malformed TLS record
// must never cause the router to send its own TLS alert.
type inspector struct {
	net.Conn
	reader io.Reader
}

func (c *inspector) Read(p []byte) (int, error) { return c.reader.Read(p) }
func (c *inspector) Write([]byte) (int, error)  { return 0, errInspected }

func (cfg config) inspect(client net.Conn) (netip.AddrPort, []byte) {
	var dst netip.AddrPort
	var prefix bytes.Buffer
	input := &inspector{
		Conn:   client,
		reader: io.TeeReader(io.LimitReader(client, maxPrefix), &prefix),
	}
	parser := tls.Server(input, &tls.Config{
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			// Do not apply Unicode case folding to an ASCII DNS allowlist.
			name := hello.ServerName
			if len(name) <= 253 {
				for i := 0; i < len(name); i++ {
					if name[i] >= 128 {
						return nil, errInspected
					}
				}
				dst = cfg.routes[strings.ToLower(name)]
			}
			return nil, errInspected
		},
	})
	if err := parser.Handshake(); !errors.Is(err, errInspected) || !dst.IsValid() {
		return netip.AddrPort{}, nil
	}
	return dst, prefix.Bytes()
}

// Run starts only the public TCP relay. It opens no key, credential store,
// HTTP listener or control socket.
func Run(ctx context.Context, args []string) error {
	cfg, err := parse(args)
	if err != nil {
		return err
	}
	if ctx == nil || ctx.Err() != nil {
		return errors.New("SNI router context unavailable")
	}
	network := "tcp4"
	if cfg.listen.Addr().Is6() {
		network = "tcp6"
	}
	ln, err := net.ListenTCP(network, net.TCPAddrFromAddrPort(cfg.listen))
	if err != nil {
		return errors.New("cannot bind SNI router listener")
	}
	return cfg.serve(ctx, ln)
}

func (cfg config) serve(parent context.Context, listener *net.TCPListener) (err error) {
	ctx, cancel := context.WithCancel(parent)
	var active sync.WaitGroup
	defer active.Wait()
	closed := make(chan error, 1)
	context.AfterFunc(ctx, func() { closed <- listener.Close() })
	defer func() {
		cancel()
		if closeErr := <-closed; closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
			err = errors.Join(err, errors.New("SNI router listener close failed"))
		}
	}()
	slots := make(chan struct{}, cfg.capacity)
	for {
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			return nil
		}
		client, err := listener.AcceptTCP()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return errors.New("SNI router accept failed")
		}
		active.Add(1)
		go func() {
			defer active.Done()
			defer func() { <-slots }()
			cfg.forward(ctx, client)
		}()
	}
}

func (cfg config) forward(parent context.Context, client *net.TCPConn) {
	start := time.Now()
	ctx, cancel := context.WithDeadline(parent, start.Add(cfg.lifetime))
	defer cancel()
	stopClient := context.AfterFunc(ctx, func() { client.Close() })
	defer stopClient()
	defer client.Close()
	if client.SetReadDeadline(start.Add(cfg.helloTime)) != nil {
		return
	}
	dst, prefix := cfg.inspect(client)
	if !dst.IsValid() || ctx.Err() != nil {
		return
	}
	dialer := net.Dialer{Timeout: cfg.dialTime}
	upstream, err := dialer.DialContext(ctx, "tcp", dst.String())
	if err != nil {
		return
	}
	defer upstream.Close()
	stopUpstream := context.AfterFunc(ctx, func() { upstream.Close() })
	defer stopUpstream()
	if client.SetReadDeadline(time.Time{}) != nil {
		return
	}
	if _, err = io.Copy(upstream, bytes.NewReader(prefix)); err != nil {
		return
	}
	// TCP is the only allowed transport. Preserve a half-close while the peer
	// completes its response, but abort both directions on a copy error.
	backend, ok := upstream.(*net.TCPConn)
	if !ok {
		return
	}
	done := make(chan struct{})
	copyStream := func(dst, src *net.TCPConn) {
		if _, err := io.Copy(dst, src); err != nil || dst.CloseWrite() != nil {
			cancel()
		}
	}
	go func() {
		defer close(done)
		copyStream(backend, client)
	}()
	copyStream(client, backend)
	<-done
}
