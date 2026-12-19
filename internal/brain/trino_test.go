package brain

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestTrinoQuerierFollowsPagesAndNamesAgent(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Trino-User") != "bob" || r.Header.Get("X-Trino-Extra-Credential") != "ostrog_agent=agent-1" {
			t.Errorf("headers: %v", r.Header)
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/statement":
			b, _ := io.ReadAll(r.Body)
			if string(b) != "select 1" {
				t.Errorf("sql %q", b)
			}
			io.WriteString(w, `{"nextUri":"`+srv.URL+`/page2","columns":[{"name":"x"}],"data":[[1]]}`)
		case "/page2":
			io.WriteString(w, `{"data":[[2],[3]]}`)
		}
	}))
	defer srv.Close()
	res, err := TrinoQuerier{URL: srv.URL}.Query(context.Background(), "bob", "agent-1", "select 1", 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Columns) != 1 || len(res.Rows) != 2 || !res.Truncated {
		t.Fatalf("unexpected %+v", res)
	}
}

func TestTrinoQuerierReportsErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"error":{"message":"Access Denied: Cannot select from columns"}}`)
	}))
	defer srv.Close()
	_, err := TrinoQuerier{URL: srv.URL}.Query(context.Background(), "bob", "", "select 1", 10)
	if err == nil || !strings.Contains(err.Error(), "Access Denied") {
		t.Fatalf("want access denied, got %v", err)
	}
}
