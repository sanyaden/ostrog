package webui

import (
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

func build() fstest.MapFS {
	return fstest.MapFS{
		"index.html":         {Data: []byte(`<!doctype html><script type="module" src="/ui/assets/app-1a2b.js"></script>`)},
		"assets/app-1a2b.js": {Data: []byte(`console.log("ostrog")`)},
		"placeholder.txt":    {Data: []byte("kept")},
	}
}

// answer is a response read to the end and closed.
type answer struct {
	StatusCode int
	Header     http.Header
	Body       string
}

func get(t *testing.T, h http.Handler, method, target string) answer {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(method, target, nil))
	res := rec.Result()
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return answer{StatusCode: res.StatusCode, Header: res.Header, Body: string(b)}
}

func body(_ *testing.T, res answer) string { return res.Body }

// Requirement: Self-contained and closed by default.
func TestPageForbidsInlineScriptsAndFraming(t *testing.T) {
	res := get(t, New(build()), http.MethodGet, "/ui/")
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status %d", res.StatusCode)
	}
	csp := res.Header.Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'none'", "script-src 'self'", "style-src 'self'", "connect-src 'self'", "frame-ancestors 'none'"} {
		if !strings.Contains(csp, want) {
			t.Errorf("policy %q lacks %q", csp, want)
		}
	}
	for _, banned := range []string{"unsafe-inline", "unsafe-eval", "http:", "https:", "*"} {
		if strings.Contains(csp, banned) {
			t.Errorf("policy %q allows %q", csp, banned)
		}
	}
	if got := res.Header.Get("X-Frame-Options"); got != "DENY" {
		t.Errorf("X-Frame-Options %q", got)
	}
	if got := res.Header.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("X-Content-Type-Options %q", got)
	}
	if got := res.Header.Get("Cache-Control"); got != "no-store" {
		t.Errorf("the page must not be cached, got %q", got)
	}
	if !strings.Contains(body(t, res), "/ui/assets/app-1a2b.js") {
		t.Error("the page was not served")
	}
}

// Scenario: Offline deployment. The built page refers to nothing outside its own origin.
func TestEmbeddedBuildLoadsNothingFromAnotherOrigin(t *testing.T) {
	sub, err := fs.Sub(embedded, "dist")
	if err != nil {
		t.Fatal(err)
	}
	page, err := fs.ReadFile(sub, "index.html")
	if errors.Is(err, fs.ErrNotExist) {
		t.Skip("the interface is not built into this checkout")
	}
	if err != nil {
		t.Fatal(err)
	}
	for _, banned := range []string{"http://", "https://", "//cdn", "<style", "onload="} {
		if strings.Contains(string(page), banned) {
			t.Errorf("the built page contains %q", banned)
		}
	}
	if strings.Contains(string(page), "<script>") {
		t.Error("the built page has an inline script")
	}
}

func TestAddressInsideTheInterfaceOpensThePage(t *testing.T) {
	for _, path := range []string{"/ui/audit", "/ui/catalog/tpch.tiny.orders"} {
		res := get(t, New(build()), http.MethodGet, path)
		if res.StatusCode != http.StatusOK || !strings.HasPrefix(res.Header.Get("Content-Type"), "text/html") {
			t.Fatalf("%s: status %d, type %q", path, res.StatusCode, res.Header.Get("Content-Type"))
		}
	}
}

func TestAssetsAreCachedAndMissingOnesAreNotThePage(t *testing.T) {
	h := New(build())
	res := get(t, h, http.MethodGet, "/ui/assets/app-1a2b.js")
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status %d", res.StatusCode)
	}
	if got := res.Header.Get("Cache-Control"); !strings.Contains(got, "immutable") {
		t.Errorf("Cache-Control %q", got)
	}
	if got := body(t, res); got != `console.log("ostrog")` {
		t.Errorf("body %q", got)
	}
	for _, target := range []string{"/ui/assets/missing.js", "/ui/assets/", "/ui/assets/../assets"} {
		if res := get(t, h, http.MethodGet, target); res.StatusCode != http.StatusNotFound {
			t.Errorf("%s: status %d", target, res.StatusCode)
		}
	}
}

func TestPathCannotLeaveTheBuild(t *testing.T) {
	h := New(build())
	for _, target := range []string{"/ui/assets/../../etc/passwd", "/ui/assets/..%2f..%2fplaceholder.txt", "/ui/assets/../placeholder.txt"} {
		res := get(t, h, http.MethodGet, target)
		if strings.Contains(res.Body, "root:") || strings.Contains(res.Body, "kept") {
			t.Fatalf("%s: a file outside assets was served", target)
		}
	}
}

func TestOnlyReadsAreAccepted(t *testing.T) {
	h := New(build())
	for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch} {
		res := get(t, h, m, "/ui/")
		if res.StatusCode != http.StatusMethodNotAllowed || res.Header.Get("Allow") != "GET, HEAD" {
			t.Errorf("%s: status %d, Allow %q", m, res.StatusCode, res.Header.Get("Allow"))
		}
	}
	res := get(t, h, http.MethodHead, "/ui/")
	if res.StatusCode != http.StatusOK || body(t, res) != "" {
		t.Errorf("HEAD: status %d", res.StatusCode)
	}
}

func TestOutsideThePrefixIsNotFound(t *testing.T) {
	if res := get(t, New(build()), http.MethodGet, "/v1/audit"); res.StatusCode != http.StatusNotFound {
		t.Fatalf("status %d", res.StatusCode)
	}
}

func TestBinaryWithoutTheInterfaceSaysSo(t *testing.T) {
	res := get(t, New(fstest.MapFS{"placeholder.txt": {Data: []byte("kept")}}), http.MethodGet, "/ui/")
	if res.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status %d", res.StatusCode)
	}
	if got := body(t, res); !strings.Contains(got, "make web") {
		t.Errorf("body %q", got)
	}
}

type brokenFS struct{}

func (brokenFS) Open(string) (fs.File, error) { return nil, errors.New("disk error") }

func TestUnreadableBuildIsAnErrorNotAnEmptyPage(t *testing.T) {
	res := get(t, New(brokenFS{}), http.MethodGet, "/ui/")
	if res.StatusCode != http.StatusInternalServerError {
		t.Fatalf("status %d", res.StatusCode)
	}
}

func TestHandlerServesTheEmbeddedBuild(t *testing.T) {
	res := get(t, Handler(), http.MethodGet, "/ui/")
	if res.StatusCode != http.StatusOK && res.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status %d", res.StatusCode)
	}
	if res.Header.Get("Content-Security-Policy") == "" {
		t.Error("no Content-Security-Policy")
	}
}
