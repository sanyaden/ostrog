package metrics

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHTTPCountsByListenerAndStatusClass(t *testing.T) {
	r := New()
	mux := http.NewServeMux()
	mux.HandleFunc("/ok", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("hi")) })
	mux.HandleFunc("/silent", func(http.ResponseWriter, *http.Request) {})
	mux.HandleFunc("/denied", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		w.WriteHeader(http.StatusOK) // a second call does not change what was sent
	})
	mux.HandleFunc("/stream", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("part"))
		w.(http.Flusher).Flush()
		if err := http.NewResponseController(w).Flush(); err != nil {
			t.Errorf("the response controller must reach the original writer: %v", err)
		}
	})
	srv := httptest.NewServer(HTTP(r, "api", mux))
	for _, p := range []string{"/ok", "/ok", "/silent", "/denied", "/missing", "/stream"} {
		resp, err := http.Get(srv.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
	}
	// A request is counted when its handler returns, which can be after the client has
	// the whole answer (the streamed one is flushed early). Closing the server waits for
	// every handler, so the counts below are final.
	srv.Close()
	got := render(t, r)
	for _, line := range []string{
		`ostrog_http_requests_total{listener="api",code="2xx"} 4`,
		`ostrog_http_requests_total{listener="api",code="4xx"} 2`,
		`ostrog_http_request_duration_seconds_count{listener="api"} 6`,
	} {
		if !strings.Contains(got, line+"\n") {
			t.Errorf("missing %q in:\n%s", line, got)
		}
	}
	if strings.Contains(got, "/ok") || strings.Contains(got, "/denied") {
		t.Fatal("paths must not become labels")
	}
}

type plainWriter struct{ h http.Header }

func (p plainWriter) Header() http.Header       { return p.h }
func (plainWriter) Write(b []byte) (int, error) { return len(b), nil }
func (plainWriter) WriteHeader(int)             {}

func TestFlushOnAWriterThatCannotFlushIsHarmless(t *testing.T) {
	(&statusWriter{ResponseWriter: plainWriter{http.Header{}}}).Flush()
}
