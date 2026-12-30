// Package webui serves the web interface that is embedded in the ostrog binary.
//
// The interface is a static build (see the web directory). It is served from this
// binary only, loads nothing from another origin, and goes out with a
// Content-Security-Policy that forbids inline scripts and framing. The interface
// holds no secrets and decides nothing: every screen shows what the API answers.
package webui

import (
	"bytes"
	"embed"
	"errors"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strings"
	"time"
)

// Prefix is the path the interface is served under.
const Prefix = "/ui/"

// contentSecurityPolicy allows the page its own scripts, styles, images and fonts and
// requests to its own origin, and nothing else.
const contentSecurityPolicy = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; " +
	"font-src 'self'; connect-src 'self'; frame-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

const notBuilt = "The web interface is not part of this build. Build it with \"make web\" and rebuild ostrog.\n"

//go:embed all:dist
var embedded embed.FS

// Handler serves the embedded interface under Prefix.
func Handler() http.Handler {
	sub, err := fs.Sub(embedded, "dist")
	if err != nil { // cannot happen: the directory is embedded above
		panic(err)
	}
	return New(sub)
}

// New serves an interface build from fsys under Prefix. Files under assets/ carry a
// content hash in their name and may be cached for good; every other path answers with
// the page itself, so that an address inside the interface can be opened directly.
//
// The assets are read once, here. A request can only pick one of them by its exact
// name; no part of a request is ever used as a path into fsys.
func New(fsys fs.FS) http.Handler {
	assets := loadAssets(fsys)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", contentSecurityPolicy)
		h.Set("X-Frame-Options", "DENY")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cache-Control", "no-store")

		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			h.Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !strings.HasPrefix(r.URL.Path, Prefix) {
			http.NotFound(w, r)
			return
		}
		name := path.Clean(strings.TrimPrefix(r.URL.Path, Prefix))
		if name == "assets" || strings.HasPrefix(name, "assets/") {
			content, ok := assets[name]
			if !ok {
				http.NotFound(w, r)
				return
			}
			h.Set("Cache-Control", "public, max-age=31536000, immutable")
			if ct := mime.TypeByExtension(path.Ext(name)); ct != "" {
				h.Set("Content-Type", ct)
			}
			http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(content))
			return
		}

		page, err := fs.ReadFile(fsys, "index.html")
		if errors.Is(err, fs.ErrNotExist) {
			http.Error(w, notBuilt, http.StatusServiceUnavailable)
			return
		}
		if err != nil {
			http.Error(w, "the web interface could not be read", http.StatusInternalServerError)
			return
		}
		h.Set("Content-Type", "text/html; charset=utf-8")
		if r.Method == http.MethodHead {
			return
		}
		_, _ = w.Write(page)
	})
}

// loadAssets reads every file under assets/ into memory, keyed by its path in the build.
// A build without assets, or one that cannot be read, yields none.
func loadAssets(fsys fs.FS) map[string][]byte {
	assets := map[string][]byte{}
	_ = fs.WalkDir(fsys, "assets", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil //nolint:nilerr // an unreadable entry is skipped, the rest still load
		}
		if content, readErr := fs.ReadFile(fsys, name); readErr == nil {
			assets[name] = content
		}
		return nil
	})
	return assets
}
