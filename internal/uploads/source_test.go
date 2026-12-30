// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0

package uploads

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/sanyaden/ostrog/internal/model"
)

func source(t *testing.T, endpoint string, change func(*SourceConfig)) (*Source, error) {
	t.Helper()
	cfg := SourceConfig{Name: "a", Catalog: "files", S3Config: S3Config{Endpoint: endpoint, Bucket: "docs", AccessKey: "k", SecretKey: "s"}}
	if change != nil {
		change(&cfg)
	}
	return NewSource(cfg)
}

func TestWhereAFileIsShown(t *testing.T) {
	s, err := source(t, "http://127.0.0.1:1", func(c *SourceConfig) { c.Folder = "in"; c.Schemas = map[string]string{"HR docs/": "files.hr"} })
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for key, want := range map[string][2]string{
		"in/a.csv": {"files.root.a_", ""}, "in/Звіти/2026/план.pdf": {"files.zvity.plan_", "2026"}, "in/HR docs/x/y/cv.txt": {"files.hr.cv_", "x/y"},
		"in/HR docs/x/z/cv.txt": {"files.hr.cv_", "x/z"}, "in/報告/報.txt": {"files.folder_", ""}, "in/../../x.txt": {"files.folder_", ".."}, "in/a//b.txt": {"files.a.b_", ""}, "in/" + strings.Repeat("w", 300) + ".txt": {"files.root.ww", ""},
	} {
		object, folder := s.place(key)
		if !strings.HasPrefix(object, want[0]) || folder != want[1] || !model.ValidName(object, 3, 3) || seen[object] {
			t.Errorf("%s: %s %q", key, object, folder)
		}
		seen[object] = true
		if again, _ := s.place(key); again != object {
			t.Errorf("%s: another name the second time", key)
		}
	}
}

func TestSourceConfiguration(t *testing.T) {
	for name, change := range map[string]func(*SourceConfig){
		"catalog": func(c *SourceConfig) { c.Catalog = "a.b" }, "endpoint": func(c *SourceConfig) { c.Endpoint = "ftp://x" }, "keys": func(c *SourceConfig) { c.SecretKey = "" },
		"another catalog": func(c *SourceConfig) { c.Schemas = map[string]string{"x": "main.hr"} }, "a deep folder": func(c *SourceConfig) { c.Schemas = map[string]string{"x/y": "files.hr"} },
	} {
		if _, err := source(t, "http://127.0.0.1:1", change); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// A signed request never follows a redirect, and a listing that is not one is an error.
func TestAStoreThatMisbehaves(t *testing.T) {
	hits := 0
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits++ }))
	defer other.Close()
	mode := "redirect"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if mode == "redirect" {
			http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
			return
		}
		_, _ = w.Write([]byte("<html>"))
	}))
	defer srv.Close()
	s, err := source(t, srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode = range []string{"redirect", "not xml"} {
		if _, _, err := s.list(t.Context()); err == nil || hits != 0 || strings.Contains(err.Error(), "Signature") {
			t.Fatalf("%s: %v, %d", mode, err, hits)
		}
	}
}
