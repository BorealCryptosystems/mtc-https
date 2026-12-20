// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package pathguard opens private directories without following symlinks in
// any path component. The returned descriptor pins the selected directory.
package pathguard

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

var ErrPath = errors.New("unsafe private directory path")

// OpenPrivateDirectory requires an absolute clean path. Each ancestor must
// belong to root or the service UID and resist replacement by another UID.
// A root-owned sticky directory may be writable by others: its existing
// root/service-owned child cannot be removed by a different UID. The final
// directory must belong to the service UID and exclude group/other access.
// Another process with the same UID remains able to modify its own entries.
func OpenPrivateDirectory(path string) (*os.File, error) {
	return openDirectory(path, true)
}

// OpenProtectedDirectory pins a directory whose ancestors and final component
// cannot be replaced by another UID. It is suitable for read-only input whose
// file itself is checked for service ownership and owner-only permissions.
func OpenProtectedDirectory(path string) (*os.File, error) {
	return openDirectory(path, false)
}

func openDirectory(path string, private bool) (*os.File, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return nil, ErrPath
	}
	fd, err := syscall.Open("/", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	if err := checkDirectory(fd, false); err != nil {
		_ = syscall.Close(fd)
		return nil, err
	}
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	for index, part := range parts {
		if part == "" || part == "." || part == ".." {
			_ = syscall.Close(fd)
			return nil, ErrPath
		}
		next, openErr := syscall.Openat(fd, part,
			syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		_ = syscall.Close(fd)
		if openErr != nil {
			return nil, openErr
		}
		fd = next
		if err := checkDirectory(fd, private && index == len(parts)-1); err != nil {
			_ = syscall.Close(fd)
			return nil, err
		}
	}
	return os.NewFile(uintptr(fd), path), nil
}

// OpenPrivateChild pins an owner-only child of an already pinned directory.
func OpenPrivateChild(parent *os.File, name string) (*os.File, error) {
	if parent == nil || !SafeName(name) {
		return nil, ErrPath
	}
	fd, err := syscall.Openat(int(parent.Fd()), name,
		syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	if err := checkDirectory(fd, true); err != nil {
		_ = syscall.Close(fd)
		return nil, err
	}
	return os.NewFile(uintptr(fd), name), nil
}

func SafeName(name string) bool {
	return name != "" && name != "." && name != ".." &&
		!strings.ContainsRune(name, '/') && !strings.ContainsRune(name, 0)
}

func checkDirectory(fd int, private bool) error {
	var stat syscall.Stat_t
	if err := syscall.Fstat(fd, &stat); err != nil {
		return err
	}
	if stat.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		return ErrPath
	}
	uid := uint32(os.Getuid())
	if private {
		if stat.Uid != uid || stat.Mode&0077 != 0 {
			return ErrPath
		}
		return nil
	}
	if stat.Uid != 0 && stat.Uid != uid {
		return ErrPath
	}
	if stat.Mode&0022 != 0 && !(stat.Uid == 0 && stat.Mode&syscall.S_ISVTX != 0) {
		return ErrPath
	}
	return nil
}
