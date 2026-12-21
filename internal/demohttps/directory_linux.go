// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package demohttps

import (
	"errors"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"os"
	"path"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/BorealCryptosystems/mtc-https/internal/pathguard"
	"golang.org/x/sys/unix"
)

const sitePolicy = pagePolicy + "; style-src 'self'; img-src 'self'; font-src 'self'; media-src 'self'; form-action 'none'; frame-ancestors 'none'"

// OpenDirectory pins one protected public root. Call closeSite after shutdown.
// Each component must remain on the pinned root mount (Linux 5.8+).
func OpenDirectory(root string) (*Site, func(), error) {
	dir, err := pathguard.OpenProtectedDirectory(root)
	if err != nil {
		return nil, nil, errors.New("unsafe or inaccessible document root")
	}
	closeSite := func() { dir.Close() }
	info, err := dir.Stat()
	if err != nil || info.Mode().Perm()&0022 != 0 {
		closeSite()
		return nil, nil, errors.New("document root must not be group or world writable")
	}
	if _, err := checkedMount(dir); err != nil {
		closeSite()
		return nil, nil, errors.New("document root requires statx mount identification")
	}
	site := &Site{serve: func(w http.ResponseWriter, r *http.Request) {
		serveFile(dir, w, r)
	}}
	return site, closeSite, nil
}

// checkedMount examines the open descriptor. Device numbers alone do not
// distinguish bind mounts. Failure to obtain the mount ID denies access.
func checkedMount(file *os.File) (uint64, error) {
	raw, err := file.SyscallConn()
	if err != nil {
		return 0, err
	}
	const required = unix.STATX_MNT_ID | unix.STATX_UID | unix.STATX_MODE
	var stat unix.Statx_t
	var statErr error
	err = raw.Control(func(fd uintptr) {
		statErr = unix.Statx(int(fd), "", unix.AT_EMPTY_PATH, required, &stat)
	})
	if err != nil || statErr != nil || stat.Mask&required != required ||
		stat.Mode&0022 != 0 || (stat.Uid != 0 && stat.Uid != uint32(os.Getuid())) {
		return 0, pathguard.ErrPath
	}
	return stat.Mnt_id, nil
}

// Open one component per call so O_NOFOLLOW covers every path segment.
// Keep the parent pinned through openat, including during shutdown.
func openComponent(parent *os.File, name string, directory bool) (*os.File, error) {
	if !pathguard.SafeName(name) || strings.HasPrefix(name, ".") {
		return nil, pathguard.ErrPath
	}
	flags := unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NONBLOCK | unix.O_NOCTTY
	if directory {
		flags |= unix.O_DIRECTORY
	}
	raw, err := parent.SyscallConn()
	if err != nil {
		return nil, err
	}
	var fd int
	var openErr error
	err = raw.Control(func(root uintptr) {
		fd, openErr = unix.Openat(int(root), name, flags, 0)
	})
	if err != nil {
		return nil, err
	}
	if openErr != nil {
		return nil, openErr
	}
	return os.NewFile(uintptr(fd), name), nil
}

func openBeneath(dir *os.File, name string) (*os.File, error) {
	if len(name) >= unix.PathMax || !fs.ValidPath(name) {
		return nil, pathguard.ErrPath
	}
	mount, err := checkedMount(dir)
	if err != nil {
		return nil, err
	}
	parent := dir
	for {
		component, rest, nested := strings.Cut(name, "/")
		child, err := openComponent(parent, component, nested)
		if parent != dir {
			parent.Close()
		}
		if err != nil {
			return nil, err
		}
		id, err := checkedMount(child)
		if err != nil || id != mount {
			child.Close()
			return nil, pathguard.ErrPath
		}
		if !nested {
			return child, nil
		}
		parent = child
		name = rest
	}
}

// URL.Path is already decoded. Never clean a traversal into a valid path
// or decode a second time. No directory listing or implicit dotfile access.
func documentName(r *http.Request) (string, bool) {
	raw := strings.ToLower(r.URL.EscapedPath())
	name, ok := strings.CutPrefix(r.URL.Path, "/")
	if !ok || strings.Contains(raw, "%2f") || strings.Contains(name, "\\") ||
		strings.IndexFunc(name, unicode.IsControl) >= 0 {
		return "", false
	}
	if name == "" || strings.HasSuffix(name, "/") {
		name += "index.html"
	}
	if !fs.ValidPath(name) || strings.HasPrefix(name, ".") || strings.Contains(name, "/.") {
		return "", false
	}
	return name, true
}

func serveFile(dir *os.File, w http.ResponseWriter, r *http.Request) {
	name, ok := documentName(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	file, err := openBeneath(dir, name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	serveOpened(dir, file, name, w, r)
}

// serveOpened owns file. A publication can unlink the old inode between
// open and stat. Retry that lookup once, under the same confinement, and
// validate the replacement from scratch. Never accept multiple hard links.
func serveOpened(dir, file *os.File, name string, w http.ResponseWriter, r *http.Request) {
	defer file.Close()
	for attempt := 0; ; attempt++ {
		info, err := file.Stat()
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 {
			http.NotFound(w, r)
			return
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || (stat.Uid != 0 && stat.Uid != uint32(os.Getuid())) {
			http.NotFound(w, r)
			return
		}
		if stat.Nlink == 1 {
			sendFile(w, r, file, info.Size())
			return
		}
		if stat.Nlink != 0 || attempt != 0 {
			http.NotFound(w, r)
			return
		}
		file, err = openBeneath(dir, name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		defer file.Close()
	}
}

func sendFile(w http.ResponseWriter, r *http.Request, file *os.File, size int64) {
	name := file.Name()
	kind := mime.TypeByExtension(path.Ext(name))
	if kind == "" {
		kind = "application/octet-stream"
		w.Header().Set("Content-Disposition", "attachment")
	}
	w.Header().Set("Content-Type", kind)
	w.Header().Set("Content-Security-Policy", sitePolicy)
	// Bound the transfer to the opened version even if a writer appends.
	// No timestamp validator: replacements within one second must be visible.
	http.ServeContent(w, r, name, time.Time{}, io.NewSectionReader(file, 0, size))
}
