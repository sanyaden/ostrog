// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/sanyaden/ostrog/internal/audit"
	"github.com/sanyaden/ostrog/internal/config"
)

const uploadsOn = "admin_token_env: OSTROG_ADMIN_TOKEN\nuploads: {dir: uploaded}"

func names(v any, key string) string {
	var out []string
	list, _ := v.([]any)
	for _, x := range list {
		if m, ok := x.(map[string]any); ok {
			out = append(out, fmt.Sprint(m[key]))
		} else {
			out = append(out, fmt.Sprint(x))
		}
	}
	return strings.Join(out, ",")
}

func TestAccessIsGivenTakenAndKept(t *testing.T) {
	e := newEnv(t)
	alice, bob, dave := e.token("user:alice"), e.token("user:bob"), e.token("user:dave")
	const orders = "/v1/access/tpch.tiny.orders"

	// The owner sees who holds what and where it comes from.
	code, page := e.do("GET", orders, alice, "")
	if code != 200 || page["may_manage"] != true || page["listed"] != true || page["owner"] != "user:alice" || page["owner_from"] != "tpch" {
		t.Fatalf("%d %v", code, page)
	}
	if got := names(page["grants"], "from"); !strings.Contains(got, "tpch.tiny.orders") || !strings.Contains(got, "tpch,") && !strings.HasSuffix(got, "tpch") {
		t.Fatalf("direct and inherited grants: %s", got)
	}
	// Somebody who may only see the object learns about themselves, not about others.
	code, page = e.do("GET", orders, dave, "")
	if code != 200 || page["may_manage"] != false || page["listed"] != false || len(page["grants"].([]any)) != 0 || names(page["mine"], "") != "BROWSE" {
		t.Fatalf("%d %v", code, page)
	}
	if code, _ := e.do("GET", "/v1/access/main.hr", dave, ""); code != http.StatusNotFound {
		t.Fatalf("a schema dave may not see: %d", code)
	}
	if code, _ := e.do("GET", "/v1/access/no.such.thing", alice, ""); code != http.StatusNotFound {
		t.Fatal(code)
	}

	if code, _ := e.do("GET", "/v1/catalog/objects/tpch.tiny.orders", dave, ""); code != 200 {
		t.Fatal(code)
	}
	code, page = e.do("POST", orders+"/grant", alice, `{"grantee":"user:dave","privileges":["SELECT","MODIFY"]}`)
	if code != 200 || !strings.Contains(names(page["grants"], "grantee"), "user:dave") {
		t.Fatalf("%d %v", code, page)
	}
	if recs := e.audit(audit.Filter{Action: "grant.create"}); len(recs) != 2 || recs[0].Actor != "user:alice" || recs[0].Object != "tpch.tiny.orders" || recs[0].Decision != "allow" {
		t.Fatalf("each privilege is on record: %+v", recs)
	}
	// Giving what is held already is not a change.
	if code, _ := e.do("POST", orders+"/grant", alice, `{"grantee":"user:dave","privileges":["SELECT"]}`); code != 200 || len(e.audit(audit.Filter{Action: "grant.create"})) != 2 {
		t.Fatal("a repeated grant must change nothing")
	}
	// A grant of the file is taken away.
	if code, _ := e.do("POST", orders+"/revoke", alice, `{"grantee":"group:sales","privileges":["SELECT"]}`); code != 200 {
		t.Fatal(code)
	}
	if e.rt.Grants.CanRead(mustUser(t, e, "bob"), "tpch.tiny.orders") {
		t.Fatal("the revoke must apply at once")
	}
	if code, _ := e.do("POST", "/v1/access/tpch.tiny.nation/owner", alice, `{"grantee":"group:sales"}`); code != 200 {
		t.Fatal(code)
	}

	for name, c := range map[string]struct {
		tok, path, body string
		want            int
	}{
		"not a manager":       {bob, orders + "/grant", `{"grantee":"user:bob","privileges":["SELECT"]}`, 403},
		"not the owner":       {bob, orders + "/owner", `{"grantee":"user:bob"}`, 403},
		"unknown person":      {alice, orders + "/grant", `{"grantee":"user:nobody","privileges":["SELECT"]}`, 400},
		"unknown privilege":   {alice, orders + "/grant", `{"grantee":"user:bob","privileges":["DROP"]}`, 400},
		"means nothing here":  {alice, orders + "/grant", `{"grantee":"user:bob","privileges":["CREATE_TABLE"]}`, 400},
		"no privilege":        {alice, orders + "/grant", `{"grantee":"user:bob"}`, 400},
		"no such action":      {alice, orders + "/drop", `{"grantee":"user:bob"}`, 404},
		"hidden from the one": {dave, "/v1/access/main.hr/grant", `{"grantee":"user:dave","privileges":["SELECT"]}`, 404},
		"no sign-in":          {"", orders + "/grant", `{}`, 401},
	} {
		if code, out := e.do("POST", c.path, c.tok, c.body); code != c.want {
			t.Errorf("%s: %d %v", name, code, out)
		}
	}
	if recs := e.audit(audit.Filter{Action: "grant.refused"}); len(recs) != 2 || recs[0].Actor != "user:bob" || recs[0].Decision != "deny" {
		t.Fatalf("refusals are on record: %+v", recs)
	}

	// An agent does not manage access, even one acting for the owner.
	agent, err := e.rt.Directory.Agent("research-agent")
	if err != nil || aPerson(agent) {
		t.Fatalf("%+v %v", agent, err)
	}

	// Without an audit log nothing is changed.
	cfg, err := config.Load(e.rt.Config.Path("ostrog.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	al := mustUser(t, e, "alice")
	_ = e.rt.Close()
	if err := e.rt.Grants.Grant(al, "tpch.tiny.orders", "user:rita", "SELECT"); err == nil || e.rt.Grants.CanRead(mustUser(t, e, "rita"), "tpch.tiny.orders") {
		t.Fatalf("closed log: %v", err)
	}
	// After a restart the changes are still there, on top of the file.
	rt, err := cfg.Build(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	bobP, _ := rt.Directory.User("bob")
	daveP, _ := rt.Directory.User("dave")
	if rt.Grants.CanRead(bobP, "tpch.tiny.orders") || !rt.Grants.CanRead(daveP, "tpch.tiny.orders") || rt.Grants.Owner("tpch.tiny.nation") != "group:sales" {
		t.Fatal("stored changes must win over the file after a restart")
	}
}

func TestWhoCanSeePeopleAndTheirAccess(t *testing.T) {
	e := newEnv(t)
	alice, dave := e.token("user:alice"), e.token("user:dave")
	code, out := e.do("GET", "/v1/principals", alice, "")
	if got := names(out["principals"], "ref"); code != 200 || !strings.Contains(got, "group:hr") || !strings.Contains(got, "user:bob") || !strings.Contains(got, "sp:research-agent") {
		t.Fatalf("%d %s", code, got)
	}
	if code, _ := e.do("GET", "/v1/principals", dave, ""); code != http.StatusForbidden {
		t.Fatal(code)
	}
	code, out = e.do("GET", "/v1/principals/user:bob/access", alice, "")
	if got := names(out["access"], "via"); code != 200 || !strings.Contains(got, "group:sales") || !strings.Contains(got, "group:staff") {
		t.Fatalf("%d %v", code, out)
	}
	if code, _ := e.do("GET", "/v1/principals/user:bob/access", dave, ""); code != http.StatusForbidden {
		t.Fatal(code)
	}
	if code, out := e.do("GET", "/v1/principals/user:dave/access", dave, ""); code != 200 || len(out["access"].([]any)) == 0 {
		t.Fatalf("a person sees their own: %d %v", code, out)
	}
	if code, _ := e.do("GET", "/v1/principals/user:ghost/access", alice, ""); code != http.StatusNotFound {
		t.Fatal(code)
	}
	code, out = e.do("GET", "/v1/access", dave, "")
	if got := names(out["securables"], "name"); code != 200 || !strings.Contains(got, "tpch.tiny.orders") || strings.Contains(got, "main.hr") {
		t.Fatalf("%d %s", code, got)
	}
}

func TestFilesAreListedAndPreviewed(t *testing.T) {
	e := newEnv(t, "admin_token_env: OSTROG_ADMIN_TOKEN", uploadsOn)
	alice, bob, dave := e.token("user:alice"), e.token("user:bob"), e.token("user:dave")
	_, cfg := e.do("GET", "/v1/uploads/config", alice, "")
	if names(cfg["schemas"], "") != "main.finance,main.hr,main.web,tpch.tiny" {
		t.Fatalf("%v", cfg["schemas"])
	}
	if _, cfg := e.do("GET", "/v1/uploads/config", bob, ""); len(cfg["schemas"].([]any)) != 0 {
		t.Fatalf("%v", cfg["schemas"])
	}
	long := "a;b\n" + strings.Repeat("1,5;Привіт\n", 60)
	for q, body := range map[string]string{
		"schema=main.web&file=pages.csv": long, "schema=main.web&file=note.md": "# Hi\n" + strings.Repeat("я", PreviewOver), "schema=main.web&file=pic.png": "\x89PNG\x00",
		"schema=main.web&file=fake.txt": "a\x00b", "schema=main.hr&file=cv.txt": "secret",
	} {
		if code, out := e.do("POST", "/v1/uploads?"+q, alice, body); code != http.StatusCreated {
			t.Fatalf("%s: %d %v", q, code, out)
		}
	}
	code, out := e.do("GET", "/v1/files", dave, "")
	if code != 200 || names(out["files"], "object") == "" || strings.Contains(names(out["files"], "object"), "main.hr") || strings.Contains(names(out["files"], "may_delete"), "true") {
		t.Fatalf("only what dave may see: %d %v", code, out)
	}
	if _, out := e.do("GET", "/v1/files", alice, ""); len(out["files"].([]any)) != 5 {
		t.Fatalf("%v", out)
	}
	code, v := e.do("GET", "/v1/files/main.web.pages/preview", dave, "")
	rows, _ := v["rows"].([]any)
	if code != 200 || v["kind"] != "table" || names(v["columns"], "") != "a,b" || len(rows) != 50 || v["truncated"] != true || names(rows[0], "") != "1,5,Привіт" {
		t.Fatalf("%d %v", code, v)
	}
	if _, v := e.do("GET", "/v1/files/main.web.note/preview", dave, ""); v["kind"] != "text" || v["truncated"] != true || strings.Contains(v["text"].(string), "\ufffd") {
		t.Fatalf("a long text is cut between characters: %v", v["kind"])
	}
	for name, kind := range map[string]string{"pic": "image", "fake": "none"} {
		if code, v := e.do("GET", "/v1/files/main.web."+name+"/preview", dave, ""); code != 200 || v["kind"] != kind {
			t.Fatalf("%s: %d %v", name, code, v)
		}
	}
	// What is shown is decided by the bytes: this one only calls itself an image.
	if code, _ := e.do("GET", "/v1/files/main.web.pic/view", dave, ""); code != http.StatusUnsupportedMediaType {
		t.Fatal(code)
	}
	if code, _ := e.do("GET", "/v1/files/main.hr.cv/preview", dave, ""); code != http.StatusNotFound {
		t.Fatal(code)
	}
	if recs := e.audit(audit.Filter{Action: "upload.preview"}); len(recs) != 4 || recs[0].Actor != "user:dave" || recs[0].Decision != "allow" {
		t.Fatalf("a preview is a read, on record: %+v", recs)
	}
	// BROWSE alone shows the file, not what is in it.
	if code, _ := e.do("POST", "/v1/access/main.hr.cv/grant", alice, `{"grantee":"user:dave","privileges":["BROWSE"]}`); code != 200 {
		t.Fatal(code)
	}
	if code, _ := e.do("GET", "/v1/files/main.hr.cv/preview", dave, ""); code != http.StatusForbidden {
		t.Fatal(code)
	}
	// The new owner of a file deletes it; the uploader no longer does.
	if code, _ := e.do("POST", "/v1/access/main.web.pages/owner", alice, `{"grantee":"user:dave"}`); code != 200 {
		t.Fatal(code)
	}
	if code, _ := e.do("DELETE", "/v1/files/main.web.pages", dave, ""); code != 200 {
		t.Fatal(code)
	}
}

// PreviewOver is more two-byte characters than a preview holds.
const PreviewOver = 40000

func TestTheAuditLogIsSearchedFromTheNewest(t *testing.T) {
	e := newEnv(t)
	alice := e.token("user:alice")
	for i := 0; i < 3; i++ {
		e.do("GET", "/v1/catalog/search?q=x", alice, "")
	}
	e.do("GET", "/v1/catalog/objects/tpch.tiny.absent_one", alice, "")
	code, out := e.do("GET", "/v1/audit?order=newest&limit=2&summary=true&action=catalog.*", alice, "")
	recs := out["records"].([]any)
	sum := out["summary"].(map[string]any)
	if code != 200 || names(recs, "action") != "catalog.object,catalog.search" || sum["total"] != float64(4) || names(sum["actions"], "value") != "catalog.search,catalog.object" || len(sum["denied"].([]any)) != 1 {
		t.Fatalf("%d %v", code, out)
	}
	last := recs[1].(map[string]any)["seq"].(float64)
	if _, out := e.do("GET", fmt.Sprintf("/v1/audit?order=newest&action=catalog.*&before=%d", int(last)), alice, ""); len(out["records"].([]any)) != 2 {
		t.Fatalf("older ones follow: %v", out)
	}
	// "_" and "%" are ordinary characters.
	for q, want := range map[string]int{"absent_one": 1, "absent%25one": 0, "ABSENT": 1, "absentXone": 0} {
		if _, out := e.do("GET", "/v1/audit?q="+q, alice, ""); len(out["records"].([]any)) != want {
			t.Errorf("%s: %v", q, out)
		}
	}
	for _, q := range []string{"before=x", "before=0", "order=random", "q=" + strings.Repeat("a", 201)} {
		if code, _ := e.do("GET", "/v1/audit?"+q, alice, ""); code != http.StatusBadRequest {
			t.Errorf("%s: %d", q, code)
		}
	}
}

func TestTheCatalogIsFilteredBySchema(t *testing.T) {
	e := newEnv(t)
	alice := e.token("user:alice")
	code, out := e.do("GET", "/v1/catalog/search?schema=main.web", alice, "")
	if code != 200 || out["total"] != float64(0) || names(out["schemas"], "value") != "tpch.tiny" || len(out["types"].([]any)) != 0 {
		t.Fatalf("%d %v", code, out)
	}
	if _, out := e.do("GET", "/v1/catalog/search?schema=tpch.tiny&class=public", alice, ""); out["total"] != float64(2) {
		t.Fatalf("%v", out)
	}
}

func TestTheFirstPage(t *testing.T) {
	e := newEnv(t)
	alice, dave := e.token("user:alice"), e.token("user:dave")
	for _, o := range []string{"tpch.tiny.nation", "tpch.tiny.region"} {
		if code, out := e.do("POST", "/v1/objects/edit", alice, `{"object":"`+o+`","description":"New"}`); code != 200 {
			t.Fatalf("%d %v", code, out)
		}
	}
	if code, out := e.do("POST", "/v1/requests", dave, `{"object":"tpch.tiny.orders","field":"description","value":"Better","reason":"clearer"}`); code != http.StatusCreated {
		t.Fatalf("%d %v", code, out)
	}
	code, out := e.do("GET", "/v1/home", alice, "")
	if code != 200 || names(out["changes"], "object") != "tpch.tiny.region,tpch.tiny.nation" || names(out["waiting"], "may_decide") != "true" {
		t.Fatalf("%d %v", code, out)
	}
	// The one who asked sees the request too, but does not decide it.
	if _, out := e.do("GET", "/v1/home", dave, ""); names(out["waiting"], "may_withdraw") != "true" || names(out["waiting"], "may_decide") != "<nil>" {
		t.Fatalf("%v", out)
	}
	if err := e.rt.Grants.Revoke(mustUser(t, e, "alice"), "tpch", "group:staff", "BROWSE"); err != nil {
		t.Fatal(err)
	}
	if _, out := e.do("GET", "/v1/home", e.token("user:rita"), ""); len(out["waiting"].([]any)) != 0 || strings.Contains(names(out["changes"], "object"), "orders") {
		t.Fatalf("%v", out)
	}
	if code, _ := e.do("GET", "/v1/home", "", ""); code != http.StatusUnauthorized {
		t.Fatal(code)
	}
}
