package catalog

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestListTablesPaginatesAndGetTable(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			t.Errorf("missing token")
		}
		switch {
		case r.URL.Path == APIPrefix+"/catalogs":
			_, _ = io.WriteString(w, `{"catalogs":[{"name":"main"},{"name":"other"}]}`)
		case r.URL.Path == APIPrefix+"/schemas" && r.URL.Query().Get("catalog_name") == "main":
			_, _ = io.WriteString(w, `{"schemas":[{"name":"s"}]}`)
		case r.URL.Path == APIPrefix+"/tables" && r.URL.Query().Get("page_token") == "":
			_, _ = io.WriteString(w, `{"tables":[{"name":"a","catalog_name":"main","schema_name":"s","table_id":"1"}],"next_page_token":"p2"}`)
		case r.URL.Path == APIPrefix+"/tables":
			_, _ = io.WriteString(w, `{"tables":[{"name":"b","catalog_name":"main","schema_name":"s","table_id":"2"}]}`)
		case r.URL.Path == APIPrefix+"/tables/main.s.a":
			_, _ = io.WriteString(w, `{"name":"a","catalog_name":"main","schema_name":"s","table_id":"1","columns":[{"name":"x","type_name":"INT"},{"name":"y","type_name":"DECIMAL","type_text":"decimal(10,2)"}]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	ctx := context.Background()
	c := New(srv.URL+"/", "tok")
	cats, err := c.ListCatalogs(ctx)
	if err != nil || strings.Join(cats, ",") != "main,other" {
		t.Fatalf("catalogs: %v %v", cats, err)
	}
	schemas, err := c.ListSchemas(ctx, "main")
	if err != nil || len(schemas) != 1 || schemas[0] != "s" {
		t.Fatalf("schemas: %v %v", schemas, err)
	}
	tables, err := c.ListTables(ctx, "main", "s")
	if err != nil || len(tables) != 2 || tables[1].FullName() != "main.s.b" {
		t.Fatalf("got %+v %v", tables, err)
	}
	tb, err := c.GetTable(ctx, "main.s.a")
	if err != nil || len(tb.Columns) != 2 || tb.Columns[0].Type() != "int" || tb.Columns[1].Type() != "decimal(10,2)" {
		t.Fatalf("got %+v %v", tb, err)
	}
	if _, err := c.GetTable(ctx, "main.s.zzz"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
}

func TestClientErrors(t *testing.T) {
	var hits int
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++ }))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Error("no token configured, none must be sent")
		}
		switch r.URL.Path {
		case APIPrefix + "/catalogs":
			http.Error(w, "boom", http.StatusInternalServerError)
		case APIPrefix + "/schemas":
			_, _ = io.WriteString(w, `not json`)
		case APIPrefix + "/tables":
			_, _ = io.WriteString(w, `{"tables":"wrong shape"}`)
		case APIPrefix + "/tables/redirect":
			http.Redirect(w, r, other.URL+"/steal", http.StatusFound)
		case APIPrefix + "/tables/loop":
			_, _ = io.WriteString(w, `{}`)
		}
	}))
	defer srv.Close()
	ctx := context.Background()
	c := New(srv.URL, "")
	if _, err := c.ListCatalogs(ctx); err == nil || !strings.Contains(err.Error(), "500") {
		t.Fatalf("a server error must be reported, got %v", err)
	}
	if _, err := c.ListSchemas(ctx, "main"); err == nil {
		t.Fatal("a malformed answer must be reported")
	}
	if _, err := c.ListTables(ctx, "main", "s"); err == nil {
		t.Fatal("an answer of the wrong shape must be reported")
	}
	if _, err := c.GetTable(ctx, "redirect"); err == nil || hits != 0 {
		t.Fatalf("a redirect must not be followed (hits=%d, err=%v)", hits, err)
	}
	srv.Close()
	if _, err := c.ListCatalogs(ctx); err == nil {
		t.Fatal("an unreachable catalog must be reported")
	}
}

func TestPaginationIsBounded(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"catalogs":[],"next_page_token":"again"}`)
	}))
	defer srv.Close()
	if _, err := New(srv.URL, "").ListCatalogs(context.Background()); err == nil || !strings.Contains(err.Error(), "too many pages") {
		t.Fatalf("an endless listing must stop, got %v", err)
	}
}
