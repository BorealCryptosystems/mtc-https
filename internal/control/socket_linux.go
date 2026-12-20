// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/BorealCryptosystems/mtc-https/internal/pathguard"
)

const (
	maxConnections  = 8
	requestDeadline = 5 * time.Second
)

// Listen creates a local-only control socket in a canonical owner-only
// directory. A stale socket owned by this UID is removed only if no process
// accepts connections there.
func Listen(path string) (*net.UnixListener, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path ||
		!pathguard.SafeName(filepath.Base(path)) {
		return nil, ErrFrame
	}
	directory := filepath.Dir(path)
	parent, err := pathguard.OpenPrivateDirectory(directory)
	if err != nil {
		return nil, ErrFrame
	}
	defer parent.Close()
	if existing, err := os.Lstat(path); err == nil {
		if existing.Mode()&os.ModeSocket == 0 || !ownedByService(existing) {
			return nil, ErrFrame
		}
		conn, dialErr := net.DialTimeout("unix", path, time.Second)
		if dialErr == nil {
			_ = conn.Close()
			return nil, errors.New("control socket is already active")
		}
		if !errors.Is(dialErr, syscall.ECONNREFUSED) {
			return nil, dialErr
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	address := &net.UnixAddr{Name: path, Net: "unix"}
	listener, err := net.ListenUnix("unix", address)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0600); err != nil {
		_ = listener.Close()
		return nil, err
	}
	listener.SetUnlinkOnClose(true)
	return listener, nil
}

func ownedByService(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == uint32(os.Getuid())
}

func peerUID(conn *net.UnixConn) (uint32, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, err
	}
	var uid uint32
	var controlErr error
	if err := raw.Control(func(fd uintptr) {
		var credentials *syscall.Ucred
		credentials, controlErr = syscall.GetsockoptUcred(int(fd),
			syscall.SOL_SOCKET, syscall.SO_PEERCRED)
		if controlErr == nil {
			uid = credentials.Uid
		}
	}); err != nil {
		return 0, err
	}
	return uid, controlErr
}

// Serve accepts bounded local requests. Closing the context stops acceptance;
// each request has its own deadline and must half-close its write side.
func Serve(ctx context.Context, listener *net.UnixListener,
	handler Handler,
) error {
	if ctx == nil || listener == nil || handler.OperationTimeout <= 0 {
		return ErrFrame
	}
	defer listener.Close()
	stop := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = listener.Close()
		case <-stop:
		}
	}()
	defer close(stop)
	permits := make(chan struct{}, maxConnections)
	var active sync.WaitGroup
	defer active.Wait()
	for {
		conn, err := listener.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		select {
		case permits <- struct{}{}:
			active.Add(1)
			go func() {
				defer active.Done()
				defer func() { <-permits }()
				serveOne(ctx, conn, handler)
			}()
		default:
			_ = conn.Close()
		}
	}
}

func serveOne(ctx context.Context, conn *net.UnixConn, handler Handler) {
	defer conn.Close()
	uid, err := peerUID(conn)
	if err != nil || uid != uint32(os.Getuid()) {
		return
	}
	if err := conn.SetDeadline(time.Now().Add(requestDeadline)); err != nil {
		return
	}
	data, err := ReadFrame(conn)
	if err != nil {
		return
	}
	defer clear(data)
	var tail [1]byte
	if _, err := conn.Read(tail[:]); err != io.EOF {
		return
	}
	request, err := DecodeRequest(data)
	if err != nil {
		if writeResponse(conn, Response{Version: Version, Code: "invalid"}) != nil {
			return
		}
		return
	}
	if err := conn.SetDeadline(time.Now().Add(handler.OperationTimeout)); err != nil {
		return
	}
	requestCtx, cancel := context.WithTimeout(ctx, handler.OperationTimeout)
	defer cancel()
	if writeResponse(conn, handler.Handle(requestCtx, request)) != nil {
		return
	}
}

func writeResponse(conn *net.UnixConn, response Response) error {
	encoded, err := json.Marshal(response)
	if err != nil {
		return err
	}
	return WriteFrame(conn, encoded)
}
