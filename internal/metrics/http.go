package metrics

import (
	"net/http"
	"strconv"
	"time"
)

// statusWriter remembers the status code of a response.
type statusWriter struct {
	http.ResponseWriter
	code int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.code == 0 {
		w.code = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.code == 0 {
		w.code = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

// Flush keeps streaming responses working behind the wrapper.
func (w *statusWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Unwrap lets http.ResponseController reach the original writer.
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// HTTP counts the requests of one listener by status class and measures how long they take:
// ostrog_http_requests_total{listener,code} and ostrog_http_request_duration_seconds{listener}.
// Paths are not a label: they carry object names and would grow without bound.
func HTTP(r *Registry, listener string, next http.Handler) http.Handler {
	requests := r.Counter("ostrog_http_requests_total", "HTTP requests served, by listener and status class.", "listener", "code")
	duration := r.Histogram("ostrog_http_request_duration_seconds", "Time to serve an HTTP request, by listener.", nil, "listener")
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w}
		next.ServeHTTP(sw, req)
		code := sw.code
		if code == 0 {
			code = http.StatusOK
		}
		requests.Inc(listener, strconv.Itoa(code/100)+"xx")
		duration.Observe(time.Since(start).Seconds(), listener)
	})
}
