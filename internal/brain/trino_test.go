package brain

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestTrinoQuerierFollowsPagesAndNamesAgent(t *testing.T) {
	var deleted atomic.Bool
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Trino-User") != "bob" || r.Header.Get("X-Trino-Extra-Credential") != "ostrog_agent=agent-1" || r.Header.Get("X-Trino-Source") != "ostrog-mcp" {
			t.Errorf("headers: %v", r.Header)
		}
		if u, p, ok := r.BasicAuth(); !ok || u != "ostrog-mcp" || p != "pw" {
			t.Errorf("the service identity must authenticate, got %q %q %v", u, p, ok)
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/v1/statement":
			b, _ := io.ReadAll(r.Body)
			if string(b) != "select 1" {
				t.Errorf("sql %q", b)
			}
			_, _ = io.WriteString(w, `{"nextUri":"`+srv.URL+`/page2","columns":[{"name":"x"}],"data":[[1]]}`)
		case r.URL.Path == "/page2":
			_, _ = io.WriteString(w, `{"nextUri":"`+srv.URL+`/page3","data":[[2],[3]]}`)
		case r.URL.Path == "/page3" && r.Method == http.MethodDelete:
			deleted.Store(true)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
	}))
	defer srv.Close()
	q := TrinoQuerier{URL: srv.URL + "/", ServiceUser: "ostrog-mcp", Password: "pw"}
	res, err := q.Query(context.Background(), "bob", "agent-1", "select 1", 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Columns) != 1 || len(res.Rows) != 2 || !res.Truncated {
		t.Fatalf("unexpected %+v", res)
	}
	if !deleted.Load() {
		t.Fatal("the rest of a truncated query must be cancelled")
	}
}

func TestTrinoQuerierCompleteResultIsNotTruncated(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, _, ok := r.BasicAuth(); ok {
			t.Error("no credentials are sent when no service identity is configured")
		}
		if r.Header.Get("X-Trino-Extra-Credential") != "" {
			t.Error("no agent, no extra credential")
		}
		_, _ = io.WriteString(w, `{"columns":[{"name":"x"}],"data":[[1],[2]]}`)
	}))
	defer srv.Close()
	res, err := TrinoQuerier{URL: srv.URL, Source: "test"}.Query(context.Background(), "bob", "", "select 1", 2)
	if err != nil || len(res.Rows) != 2 || res.Truncated {
		t.Fatalf("got %+v %v", res, err)
	}
}

func TestTrinoQuerierReportsErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("mode") {
		case "http":
			http.Error(w, "boom", http.StatusInternalServerError)
		case "garbage":
			_, _ = io.WriteString(w, "not json")
		case "slow":
			time.Sleep(300 * time.Millisecond)
		default:
			_, _ = io.WriteString(w, `{"data":[["leak"]],"error":{"message":"Access Denied: Cannot select from columns"}}`)
		}
	}))
	defer srv.Close()
	res, err := TrinoQuerier{URL: srv.URL}.Query(context.Background(), "bob", "", "select 1", 10)
	if err == nil || !strings.Contains(err.Error(), "Access Denied") || len(res.Rows) != 0 {
		t.Fatalf("want access denied and no rows, got %+v %v", res, err)
	}
	for _, mode := range []string{"http", "garbage"} {
		if _, err := (TrinoQuerier{URL: srv.URL + "/?mode=" + mode}).Query(context.Background(), "bob", "", "select 1", 10); err == nil {
			t.Errorf("%s: error expected", mode)
		}
	}
	if _, err := (TrinoQuerier{URL: srv.URL + "/?mode=slow", Timeout: 50 * time.Millisecond}).Query(context.Background(), "bob", "", "select 1", 10); err == nil {
		t.Error("a query that runs past its deadline must fail")
	}
	for _, bad := range []string{"", "ftp://trino", "://", "trino:8080"} {
		if _, err := (TrinoQuerier{URL: bad}).Query(context.Background(), "bob", "", "select 1", 10); err == nil {
			t.Errorf("URL %q accepted", bad)
		}
	}
	srv.Close()
	if _, err := (TrinoQuerier{URL: srv.URL}).Query(context.Background(), "bob", "", "select 1", 10); err == nil {
		t.Error("an unreachable gateway must fail")
	}
}

// The gateway must not be able to send the client, and the user's identity, elsewhere.
func TestTrinoQuerierRefusesForeignNextPage(t *testing.T) {
	var foreignHit atomic.Bool
	foreign := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { foreignHit.Store(true) }))
	defer foreign.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"nextUri":"`+foreign.URL+`/steal","data":[[1]]}`)
	}))
	defer srv.Close()
	if _, err := (TrinoQuerier{URL: srv.URL, ServiceUser: "svc", Password: "pw"}).Query(context.Background(), "bob", "", "select 1", 10); err == nil {
		t.Fatal("a next page on another host must be refused")
	}
	if foreignHit.Load() {
		t.Fatal("the client followed a link to another host")
	}
}
