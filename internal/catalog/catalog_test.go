package catalog

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestListTablesPaginatesAndGetTable(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			t.Errorf("missing token")
		}
		switch {
		case r.URL.Path == APIPrefix+"/tables" && r.URL.Query().Get("page_token") == "":
			io.WriteString(w, `{"tables":[{"name":"a","catalog_name":"main","schema_name":"s","table_id":"1"}],"next_page_token":"p2"}`)
		case r.URL.Path == APIPrefix+"/tables":
			io.WriteString(w, `{"tables":[{"name":"b","catalog_name":"main","schema_name":"s","table_id":"2"}]}`)
		case r.URL.Path == APIPrefix+"/tables/main.s.a":
			io.WriteString(w, `{"name":"a","catalog_name":"main","schema_name":"s","table_id":"1","columns":[{"name":"x","type_name":"INT"}]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	c := New(srv.URL, "tok")
	tables, err := c.ListTables(context.Background(), "main", "s")
	if err != nil || len(tables) != 2 || tables[1].FullName() != "main.s.b" {
		t.Fatalf("got %+v %v", tables, err)
	}
	tb, err := c.GetTable(context.Background(), "main.s.a")
	if err != nil || len(tb.Columns) != 1 {
		t.Fatalf("got %+v %v", tb, err)
	}
	if _, err := c.GetTable(context.Background(), "main.s.zzz"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
}
