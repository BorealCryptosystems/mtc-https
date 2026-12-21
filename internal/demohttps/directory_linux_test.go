// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package demohttps

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestDocumentRoot(t *testing.T) {
	root := t.TempDir()
	assetDir := filepath.Join(root, "assets")
	if err := os.Mkdir(assetDir, 0755); err != nil {
		t.Fatal(err)
	}
	write := func(name, value string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(root, name), []byte(value), 0644); err != nil {
			t.Fatal(err)
		}
	}
	write("index.html", "original")
	write("assets/index.html", "nested")
	write("assets/été 1.css", "body{}")
	write("assets/a.svg", "<svg/>")
	write("assets/data.json", "{}")
	write("assets/guide.pdf", "pdf")
	write("assets/a.unknownxyz", "<html>")
	write("assets/.hidden", "hidden")
	write("assets/plain", "opaque")
	write("assets/app.js", "const a=1")
	site, closeSite, err := OpenDirectory(root)
	if err != nil {
		t.Fatal(err)
	}
	defer closeSite()
	handler := site.Handler("example.test")
	request := func(method, url, byteRange string, status int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, "https://"+url, nil)
		if byteRange != "" {
			r.Header.Set("Range", byteRange)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != status || w.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("%s %s returned %d, want %d", method, url, w.Code, status)
		}
		return w
	}
	for _, tc := range []struct{ url, mime, body string }{
		{"/", "text/html", "original"},
		{"/assets/", "text/html", "nested"},
		{"/assets/%C3%A9t%C3%A9%201.css?v=2", "text/css", "body{}"},
		{"/assets/a.svg", "image/svg+xml", "<svg/>"},
		{"/assets/data.json", "application/json", "{}"},
		{"/assets/guide.pdf", "application/pdf", "pdf"},
		{"/assets/a.unknownxyz", "application/octet-stream", "<html>"},
		{"/assets/plain", "application/octet-stream", "opaque"},
	} {
		w := request("GET", "example.test"+tc.url, "", 200)
		if !strings.HasPrefix(w.Header().Get("Content-Type"), tc.mime) || w.Body.String() != tc.body {
			t.Fatal(tc.url, w.Header(), w.Body.String())
		}
		if tc.mime == "application/octet-stream" && w.Header().Get("Content-Disposition") != "attachment" {
			t.Fatal("unknown type served inline")
		}
	}
	if w := request("HEAD", "example.test/assets/app.js", "", 200); w.Body.Len() != 0 ||
		!strings.Contains(w.Header().Get("Content-Type"), "javascript") || w.Header().Get("Content-Length") != "9" {
		t.Fatal("incorrect HEAD reply", w.Header())
	}
	if w := request("GET", "example.test/", "bytes=1-3", 206); w.Body.String() != "rig" {
		t.Fatal("wrong range content")
	}
	request("GET", "example.test/", "bytes=999-", 416)
	request("POST", "example.test/assets/a.svg", "", 405)
	request("GET", "different.test/assets/guide.pdf", "", 421)
	if err := os.Symlink("assets", filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	private := filepath.Join(t.TempDir(), "private")
	if err := os.WriteFile(private, []byte("private"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(private, filepath.Join(root, "hard")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(private, filepath.Join(root, "outside")); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(root, "pipe"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, url := range []string{"/assets", "/assets/.hidden", "/assets/%2ehidden", "/%2e%2e/private", "/%2findex.html",
		"/assets%2findex.html", "//index.html", "/%00", "/a%5cb", "/link/a.svg", "/outside", "/hard", "/pipe"} {
		request("GET", "example.test"+url, "", 404)
	}
	if err := os.Chmod(assetDir, 0777); err != nil {
		t.Fatal(err)
	}
	request("GET", "example.test/assets/a.svg", "", 404)
	write(".next", "updated")
	if err := os.Rename(filepath.Join(root, ".next"), filepath.Join(root, "index.html")); err != nil {
		t.Fatal(err)
	}
	if w := request(http.MethodGet, "example.test/", "", 200); w.Body.String() != "updated" {
		t.Fatal("replacement not visible")
	}
}

func TestReplaceBetweenOpenAndStat(t *testing.T) {
	for _, variant := range []string{"publish", "remove", "symlink", "hardlink"} {
		t.Run(variant, func(t *testing.T) {
			root := t.TempDir()
			dir, err := os.Open(root)
			if err != nil {
				t.Fatal(err)
			}
			defer dir.Close()
			const name = "index.html"
			target := filepath.Join(root, name)
			if err := os.WriteFile(target, []byte("old"), 0600); err != nil {
				t.Fatal(err)
			}
			opened, err := openBeneath(dir, name)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if opened != nil {
					opened.Close()
				}
			}()
			next := filepath.Join(root, ".next")
			outside := filepath.Join(t.TempDir(), "private")
			if err := os.WriteFile(outside, []byte("private"), 0600); err != nil {
				t.Fatal(err)
			}
			switch variant {
			case "publish":
				err = os.WriteFile(next, []byte("updated"), 0600)
			case "remove":
				err = os.Remove(target)
			case "symlink":
				err = os.Symlink(outside, next)
			case "hardlink":
				err = os.Link(outside, next)
			}
			if err != nil {
				t.Fatal(err)
			}
			if variant != "remove" {
				if err := os.Rename(next, target); err != nil {
					t.Fatal(err)
				}
			}
			response := httptest.NewRecorder()
			serveOpened(dir, opened, name, response, httptest.NewRequest("GET", "https://example.test/", nil))
			opened = nil
			if variant == "publish" {
				if response.Code != http.StatusOK || response.Body.String() != "updated" {
					t.Fatal("replacement unavailable")
				}
			} else if response.Code != http.StatusNotFound || strings.Contains(response.Body.String(), "private") {
				t.Fatal("unsafe or missing replacement served")
			}
		})
	}
}

func TestRejectNestedMount(t *testing.T) {
	// /proc is normally a separate existing mount. Do not require mount privileges.
	root, err := os.Open("/")
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	proc, err := os.Open("/proc")
	if err != nil {
		t.Skip("procfs unavailable")
	}
	defer proc.Close()
	rootID, err := checkedMount(root)
	if err != nil {
		t.Fatal(err)
	}
	procID, err := checkedMount(proc)
	if err != nil {
		t.Fatal(err)
	}
	if rootID == procID {
		t.Skip("no separate procfs mount")
	}
	file, err := openBeneath(root, "proc/version")
	if err == nil {
		file.Close()
		t.Fatal("crossed a nested mount")
	}
}
