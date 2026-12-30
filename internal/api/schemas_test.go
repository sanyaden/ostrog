// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/sanyaden/ostrog/internal/audit"
)

// fakeCatalog is a Unity Catalog with the schema "crm", which nobody gave a class.
func fakeCatalog(t *testing.T) (*httptest.Server, *[]string) {
	t.Helper()
	var mu sync.Mutex
	made := &[]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		const api = "/api/2.1/unity-catalog"
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == "POST" && r.URL.Path == api+"/schemas":
			b, _ := io.ReadAll(r.Body)
			switch {
			case strings.Contains(string(b), `"crm"`):
				w.WriteHeader(http.StatusBadRequest)
				_, _ = io.WriteString(w, `{"error_code":"ALREADY_EXISTS"}`)
			case strings.Contains(string(b), `"broken"`):
				w.WriteHeader(http.StatusInternalServerError)
			default:
				*made = append(*made, string(b))
				_, _ = io.WriteString(w, `{}`)
			}
		case r.URL.Path == api+"/schemas":
			_, _ = io.WriteString(w, `{"schemas":[{"name":"crm"}]}`)
		case r.URL.Path == api+"/tables" && r.URL.Query().Get("schema_name") == "crm":
			_, _ = io.WriteString(w, `{"tables":[{"name":"leads"},{"name":"deals"}]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, made
}

func TestSchemasAreMadeAndSorted(t *testing.T) {
	uc, made := fakeCatalog(t)
	e := newEnv(t, "url: http://unitycatalog:8080", "url: "+uc.URL)
	alice, dave := e.token("user:alice"), e.token("user:dave")
	if _, err := e.rt.Discover(t.Context()); err != nil {
		t.Fatal(err)
	}
	code, out := e.do("GET", "/v1/schemas", alice, "")
	if code != 200 || names(out["create_in"], "") != "main" || !strings.Contains(names(out["schemas"], "name"), "main.crm") {
		t.Fatalf("%d %v", code, out)
	}
	if _, out := e.do("GET", "/v1/schemas", dave, ""); len(out["create_in"].([]any)) != 0 || strings.Contains(names(out["schemas"], "name"), "main.crm") || out["sees_unsorted"] != false {
		t.Fatalf("%v", out)
	}
	// What the discovery left closed is listed for security, and opens with a class.
	code, out = e.do("GET", "/v1/unsorted", alice, "")
	if code != 200 || names(out["groups"], "schema") != "main.crm" || out["may_classify"] != true {
		t.Fatalf("%d %v", code, out)
	}
	if code, _ := e.do("GET", "/v1/unsorted", dave, ""); code != http.StatusForbidden {
		t.Fatal(code)
	}
	if code, _ := e.do("PATCH", "/v1/schemas/main.crm", dave, `{"data_class":"public"}`); code != http.StatusNotFound {
		t.Fatalf("a schema dave may not see: %d", code)
	}
	if code, _ := e.do("PATCH", "/v1/schemas/tpch.tiny", dave, `{"data_class":"public"}`); code != http.StatusForbidden {
		t.Fatal(code)
	}
	code, out = e.do("PATCH", "/v1/schemas/main.crm", alice, `{"data_class":"confidential","description":"Клієнти"}`)
	if code != 200 || out["data_class"] != "confidential" || out["total"] != float64(2) || out["description"] != "Клієнти" || out["unsorted"] != nil {
		t.Fatalf("%d %v", code, out)
	}
	if o, ok := e.rt.Objects.Get("main.crm.leads"); !ok || o.DataClass != "confidential" {
		t.Fatalf("%+v", o)
	}
	if code, _ := e.do("PATCH", "/v1/schemas/main.web", alice, `{"data_class":"restricted"}`); code != http.StatusBadRequest {
		t.Fatalf("above the schema's limit: %d", code)
	}

	code, out = e.do("POST", "/v1/schemas", alice, `{"catalog":"main","name":"marketing","description":"Кампанії","data_class":"internal"}`)
	if code != http.StatusCreated || out["owner"] != "user:alice" || out["data_class"] != "internal" || out["total"] != float64(0) || len(*made) != 1 {
		t.Fatalf("%d %v %v", code, out, *made)
	}
	if recs := e.audit(audit.Filter{Action: "schema.create"}); len(recs) != 1 || recs[0].Object != "main.marketing" {
		t.Fatalf("%+v", recs)
	}
	for body, want := range map[string]int{
		`{"catalog":"main","name":"crm","data_class":"internal"}`: 409, `{"catalog":"main","name":"broken","data_class":"internal"}`: 502, `{"catalog":"main","name":"a b","data_class":"internal"}`: 400,
		`{"catalog":"main","name":"x"}`: 400, `{"catalog":"tpch","name":"x","data_class":"internal"}`: 403,
	} {
		if code, out := e.do("POST", "/v1/schemas", alice, body); code != want {
			t.Errorf("%s: %d %v", body, code, out)
		}
	}
	if code, _ := e.do("POST", "/v1/schemas", dave, `{"catalog":"main","name":"x","data_class":"public"}`); code != 403 {
		t.Fatal(code)
	}
	if recs := e.audit(audit.Filter{Action: "schema.not_created"}); len(recs) != 2 {
		t.Fatalf("%+v", recs)
	}
	// Stored settings outlive this process: a file of the class of the schema.
	if err := e.rt.RefreshStored(t.Context()); err != nil || e.rt.Objects.SchemaDefault("main.marketing") != "internal" {
		t.Fatal(err)
	}
	_ = e.rt.Audit.Close()
	if code, _ := e.do("PATCH", "/v1/schemas/main.crm", alice, `{"description":"x"}`); code != http.StatusServiceUnavailable {
		t.Fatalf("no record, no change: %d", code)
	}
}

func TestFilesHaveFoldersAndVersions(t *testing.T) {
	e := newEnv(t, "admin_token_env: OSTROG_ADMIN_TOKEN", uploadsOn)
	alice, dave := e.token("user:alice"), e.token("user:dave")
	if code, out := e.do("POST", "/v1/uploads?schema=main.web&file=prices.csv&folder=reports/2026", alice, "city,sum\nКиїв,10\n"); code != 201 || out["folder"] != "reports/2026" {
		t.Fatalf("%d %v", code, out)
	}
	// The file's columns are in the catalog, so it is found by them.
	if _, out := e.do("GET", "/v1/catalog/search?q=city&format=data", dave, ""); out["total"] != float64(1) || names(out["formats"], "value") != "data" {
		t.Fatalf("%v", out)
	}
	const file = "/v1/files/main.web.prices"
	for body, want := range map[string]int{`{"folder":"a/b/c/d/e/f"}`: 400, `{"folder":"../etc"}`: 400, `{"folder":"a//b"}`: 400, `{}`: 400, `{"folder":"Звіти 2027"}`: 200} {
		if code, out := e.do("PATCH", file, alice, body); code != want {
			t.Errorf("%s: %d %v", body, code, out)
		}
	}
	if code, _ := e.do("PATCH", file, dave, `{"folder":""}`); code != 403 {
		t.Fatal(code)
	}
	if code, _ := e.do("PUT", file+"/contents?file=p.csv", dave, "x"); code != 403 {
		t.Fatal(code)
	}
	if code, _ := e.do("PUT", file+"/contents?file=p.pdf", alice, "x"); code != 400 {
		t.Fatal(code)
	}
	if code, out := e.do("PUT", file+"/contents?file=prices.csv", alice, "city,sum\nКиїв,10\n"); code != 200 || out["version"] != float64(1) {
		t.Fatalf("the same bytes are not a new version: %d %v", code, out)
	}
	for i, body := range []string{"city,total,year\nЛьвів,7,2026\n", "town\nx\n"} {
		if code, out := e.do("PUT", file+"/contents?file=new.csv", alice, body); code != 200 || out["version"] != float64(i+2) || out["folder"] != "Звіти 2027" {
			t.Fatalf("%d %v", code, out)
		}
	}
	if o, _ := e.rt.Objects.Get("main.web.prices"); len(o.Columns) != 1 || o.Columns[0].Name != "town" {
		t.Fatalf("%+v", o.Columns)
	}
	code, out := e.do("GET", file+"/contents", dave, "")
	if code != 200 || names(out["contents"], "version") != "3,2,1" || names(out["contents"], "by") != "user:alice,user:alice,user:alice" {
		t.Fatalf("%d %v", code, out)
	}
	if code, text := getText(t, e.srv.URL+file+"?version=2", dave); code != 200 || !strings.Contains(text, "Львів") {
		t.Fatalf("%d %s", code, text)
	}
	if code, text := getText(t, e.srv.URL+file, dave); code != 200 || text != "town\nx\n" {
		t.Fatalf("%d %s", code, text)
	}
	for v, want := range map[string]int{"9": 404, "x": 400} {
		if code, _ := e.do("GET", file+"?version="+v, dave, ""); code != want {
			t.Errorf("%s: %d", v, code)
		}
	}
	if code, _ := e.do("DELETE", file, alice, ""); code != 200 {
		t.Fatal(code)
	}
	if code, _ := e.do("POST", file+"/restore", alice, ""); code != 200 {
		t.Fatal(code)
	}
	if _, out := e.do("GET", file+"/contents", alice, ""); names(out["contents"], "version") != "3,2,1" {
		t.Fatalf("a restored file keeps its history: %v", out)
	}
	png := "\x89PNG\r\n\x1a\n" + strings.Repeat("\x00", 20)
	if code, _ := e.do("POST", "/v1/uploads?schema=main.web&file=logo.png", alice, png); code != 201 {
		t.Fatal(code)
	}
	req, _ := http.NewRequest("GET", e.srv.URL+"/v1/files/main.web.logo/view", nil)
	req.Header.Set("Authorization", "Bearer "+dave)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || string(b) != png || resp.Header.Get("Content-Type") != "image/png" || !strings.Contains(resp.Header.Get("Content-Security-Policy"), "default-src 'none'") {
		t.Fatalf("%d %v", resp.StatusCode, resp.Header)
	}
	if recs := e.audit(audit.Filter{Action: "upload.view"}); len(recs) != 1 || recs[0].Actor != "user:dave" {
		t.Fatalf("%+v", recs)
	}

}
