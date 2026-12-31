package config

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sanyaden/ostrog/internal/audit"
	"github.com/sanyaden/ostrog/internal/metrics"
	"github.com/sanyaden/ostrog/internal/model"
	"github.com/sanyaden/ostrog/internal/testenv"
)

var ctx = context.Background()

func build(t *testing.T, edits ...string) *Runtime {
	t.Helper()
	cfg, err := Load(testenv.Examples(t, "../..", edits...))
	if err != nil {
		t.Fatal(err)
	}
	rt, err := cfg.Build(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rt.Close() })
	return rt
}

func TestExampleConfigurationBuilds(t *testing.T) {
	rt := build(t)
	if rt.Objects.Len() != 5 || len(rt.Policies.Current().Policies()) != 5 || len(rt.Connectors.Specs()) != 1 {
		t.Fatalf("objects=%d policies=%d connectors=%d", rt.Objects.Len(), len(rt.Policies.Current().Policies()), len(rt.Connectors.Specs()))
	}
	bob, err := rt.Directory.User("bob")
	if err != nil || bob.Attributes["segment"] != "BUILDING" {
		t.Fatalf("bob: %+v %v", bob, err)
	}
	// The example behaves as its README says.
	_, d := rt.Authz.Read(bob, "tpch.tiny.customer", nil)
	if !d.Allow || len(d.RowFilters) != 1 || d.RowFilters[0] != "mktsegment = 'BUILDING'" || d.Masks["phone"] == "" || d.Masks["address"] != "" {
		t.Fatalf("bob on customers: %+v", d)
	}
	carol, _ := rt.Directory.User("carol")
	if _, d := rt.Authz.Read(carol, "tpch.tiny.customer", nil); !d.Allow || len(d.RowFilters) != 0 || len(d.Masks) != 0 {
		t.Fatalf("a sales lead sees everything: %+v", d)
	}
	dave, _ := rt.Directory.User("dave")
	if _, d := rt.Authz.Read(dave, "tpch.tiny.customer", nil); d.Allow {
		t.Fatal("staff outside sales must not read customers")
	}
	if _, d := rt.Authz.Read(dave, "tpch.tiny.nation", nil); !d.Allow {
		t.Fatalf("staff reads reference data: %+v", d)
	}
	agent, err := rt.Directory.Agent("research-agent")
	if err != nil {
		t.Fatal(err)
	}
	agent.OnBehalfOf = &bob
	if _, d := rt.Authz.Read(agent, "tpch.tiny.customer", nil); !d.Allow || d.Masks["address"] != "'(hidden)'" || d.RowFilters[0] != "mktsegment = 'BUILDING'" {
		t.Fatalf("the agent sees bob's rows with addresses hidden: %+v", d)
	}
	if _, d := rt.Authz.Read(agent, "tpch.tiny.orders", nil); d.Allow {
		t.Fatal("the agent holds no grant on orders")
	}
	for name, want := range map[string]bool{"tpch.tiny.nation": true, "tpch.tiny.customer": false, "tpch.tiny.supplier": false, "tpch.tiny.orders": true} {
		if ok, why := rt.Authz.MayVendCredentials(name); ok != want {
			t.Errorf("MayVendCredentials(%s) = %v (%s), want %v", name, ok, why, want)
		}
	}
	if got := rt.Config.ToolsFor("research-agent"); strings.Join(got, ",") != "search_assets,get_asset,query,read_file" {
		t.Fatalf("tools = %v", got)
	}
	if got := rt.Config.ToolsFor("unknown-agent"); len(got) != 0 {
		t.Fatalf("an unlisted agent gets no tools, got %v", got)
	}
	recs, _ := rt.Audit.Query(ctx, audit.Filter{Action: "policy.apply"})
	if len(recs) != 1 || recs[0].Object != rt.Policies.Current().Version() || recs[0].Decision != "allow" {
		t.Fatalf("the applied policy version must be audited: %+v", recs)
	}
	if rt.Catalog == nil {
		t.Fatal("a catalog client is configured")
	}
}

// Scenario: Policy change fails its tests (through the runtime).
func TestInvalidPolicyReloadKeepsActiveSet(t *testing.T) {
	rt := build(t)
	good := rt.Policies.Current().Version()
	path := rt.Config.Path(rt.Config.Files.Policies)
	if err := os.WriteFile(path, []byte("version: 1\npolicies: [{id: x, effect: deny}]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := rt.ReloadPolicies(); err == nil {
		t.Fatal("a policy file without tests must be rejected")
	}
	if rt.Policies.Current().Version() != good {
		t.Fatal("the previous policy set must stay in force")
	}
	recs, _ := rt.Audit.Query(ctx, audit.Filter{Action: "policy.apply", Decision: "deny"})
	if len(recs) != 1 || !strings.Contains(string(recs[0].Details), good) {
		t.Fatalf("the rejected change must be audited: %+v", recs)
	}
	_ = os.Remove(path)
	if _, err := rt.ReloadPolicies(); err == nil {
		t.Fatal("a missing policy file must be an error")
	}
}

func TestBuildRejectsBrokenFiles(t *testing.T) {
	breaks := map[string][3]string{
		"unknown tag value":      {"objects.yaml", "tags: {domain: sales}", "tags: {domain: marketing}"},
		"untyped grantee":        {"grants.yaml", `grantee: "group:sales"`, "grantee: sales"},
		"unknown group":          {"grants.yaml", `grantee: "group:sales"`, `grantee: "group:slaes"`},
		"unknown privilege":      {"grants.yaml", "privileges: [USE_CATALOG, BROWSE]", "privileges: [EVERYTHING]"},
		"unknown field":          {"tags.yaml", "security_group: security", "security_grp: security"},
		"bad class ladder":       {"tags.yaml", "classes: [public, internal,", "classes: [public, public,"},
		"failing policy test":    {"policies.yaml", "groups_any: [recruiting, hr]", "groups_any: [hr]"},
		"connector class":        {"connectors.yaml", "data_class: internal", "data_class: galactic"},
		"connector without spec": {"connectors.yaml", "legal_basis: legitimate interest", "legal_basis: ''"},
		"sp without owner":       {"directory.yaml", "{id: conn-files, owner: alice}", "{id: conn-files}"},
		"object without class":   {"objects.yaml", "    data_class: confidential\n", ""},
		"malformed yaml":         {"objects.yaml", "objects:", "objects: ["},
	}
	for name, b := range breaks {
		path := testenv.Examples(t, "../..")
		testenv.Edit(t, path, b[0], b[1], b[2])
		cfg, err := Load(path)
		if err != nil {
			t.Fatalf("%s: load: %v", name, err)
		}
		if rt, err := cfg.Build(ctx); err == nil {
			_ = rt.Close()
			t.Errorf("%s: build succeeded", name)
		}
	}
	for name, edit := range map[string][2]string{
		"gateway class":  {"gateway_only_class: confidential", "gateway_only_class: ultra"},
		"missing file":   {"tags: tags.yaml", "tags: nope.yaml"},
		"audit db":       {"audit_db: ostrog-audit.db", "audit_db: missing-dir/x/audit.db"},
		"missing grants": {"grants: grants.yaml", "grants: nope.yaml"},
	} {
		cfg, err := Load(testenv.Examples(t, "../..", edit[0], edit[1]))
		if err != nil {
			t.Fatalf("%s: load: %v", name, err)
		}
		if rt, err := cfg.Build(ctx); err == nil {
			_ = rt.Close()
			t.Errorf("%s: build succeeded", name)
		}
	}
}

// A departed owner suspends the service principal; it must not stop the service from starting.
func TestDepartedOwnerDoesNotStopStartup(t *testing.T) {
	path := testenv.Examples(t, "../..")
	testenv.Edit(t, path, "directory.yaml", "{id: research-agent, owner: alice, groups: [agents]}", "{id: research-agent, owner: dave, groups: [agents]}")
	testenv.Edit(t, path, "directory.yaml", "{id: dave, active: true, groups: [staff]}", "{id: dave, active: false, groups: [staff]}")
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	rt, err := cfg.Build(ctx)
	if err != nil {
		t.Fatalf("startup must survive a departed owner: %v", err)
	}
	defer rt.Close()
	if _, err := rt.Directory.Agent("research-agent"); err == nil {
		t.Fatal("the agent of a departed owner must be suspended")
	}
	recs, _ := rt.Audit.Query(ctx, audit.Filter{Action: "identity.service_principal_suspended"})
	if len(recs) != 1 || recs[0].Object != "sp:research-agent" {
		t.Fatalf("the suspension must be audited: %+v", recs)
	}
}

func TestLoadValidation(t *testing.T) {
	bad := map[string][2]string{
		"tls half set":              {"# tls:", "tls: {cert_file: a.crt}\n# tls:"},
		"bad uc url":                {"url: http://unitycatalog:8080", "url: unitycatalog:8080"},
		"bad trino url":             {"url: http://trino:8080", "url: ftp://trino"},
		"bad catalog map":           {"lake: main", "lake: 'ma in'"},
		"source without uploads":    {"admin_token_env: OSTROG_ADMIN_TOKEN", "admin_token_env: OSTROG_ADMIN_TOKEN\nfile_sources: [{name: a, catalog: files, owner: 'user:alice', access_key_env: A, secret_key_env: B}]"},
		"source in a taken catalog": {"admin_token_env: OSTROG_ADMIN_TOKEN", "admin_token_env: OSTROG_ADMIN_TOKEN\nuploads: {dir: u}\nfile_sources: [{name: a, catalog: main, owner: 'user:alice', access_key_env: A, secret_key_env: B}]"},
		"bad discover type":         {"discover_types: [volume, function, model]", "discover_types: [dashboard]"},
		"bad discover":              {"discover_catalogs: [main]", "discover_catalogs: ['a.b']"},
		"unknown provider":          {"provider: file", "provider: ldap"},
		"scim without url":          {"provider: file", "provider: scim"},
		"scim url with file":        {"provider: file", "provider: file\n  scim: {url: 'https://idp.example.com/scim/v2'}"},
		"bad scim attribute":        {"provider: file", "provider: scim\n  scim: {url: 'https://idp.example.com/scim/v2', user_id_attribute: email}"},
		"token ttl too long":        {"token_ttl: 1h", "token_ttl: 48h"},
		"bad duration":              {"token_ttl: 1h", "token_ttl: soon"},
		"negative duration":         {"token_ttl: 1h", "token_ttl: -1h"},
		"unknown tool":              {"tools: [search_assets, get_asset, query, read_file]", "tools: [search_assets, drop_table]"},
		"bad agent id":              {"research-agent:\n", "'research agent':\n"},
		"service user alone":        {"# service_user: ostrog-mcp", "service_user: ostrog-mcp"},
		"bad service user":          {"# service_user: ostrog-mcp", "service_user: 'bad id'\n  password_env: X"},
		"operators group":           {"# operators_group: ostrog-operators", "operators_group: 'not a group'"},
		"unknown key":               {"allow_path_credentials: false", "allow_everything: true"},
		"guard without uc":          {"  url: http://unitycatalog:8080\n", ""},
	}
	for name, edit := range bad {
		if _, err := Load(testenv.Examples(t, "../..", edit[0], edit[1])); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := Load(filepath.Join(t.TempDir(), "missing.yaml")); err == nil {
		t.Error("a missing file must be an error")
	}
	// Defaults.
	p := filepath.Join(t.TempDir(), "min.yaml")
	_ = os.WriteFile(p, []byte("{}\n"), 0o600)
	cfg, err := Load(p)
	if err != nil || cfg.Listen != ":8181" || cfg.AuditDB != "ostrog-audit.db" {
		t.Fatalf("defaults: %+v %v", cfg, err)
	}
	if cfg.Path("/abs/x") != "/abs/x" || cfg.Path("") != "" || cfg.Path(":memory:") != ":memory:" || cfg.Path("rel") != filepath.Join(filepath.Dir(p), "rel") {
		t.Fatal("Path")
	}
	rt, err := cfg.Build(ctx)
	if err != nil {
		t.Fatalf("an empty configuration builds an empty service: %v", err)
	}
	defer rt.Close()
	if _, err := rt.Discover(ctx); err == nil {
		t.Fatal("discovery without a catalog must be an error")
	}
}

func TestSecret(t *testing.T) {
	t.Setenv("OSTROG_TEST_SECRET", "0123456789abcdef0123456789")
	t.Setenv("OSTROG_TEST_SHORT", "short")
	t.Setenv("OSTROG_TEST_EMPTY", "")
	if v, err := Secret("f", "", 10); v != "" || err != nil {
		t.Fatal("no variable named means no secret and no error")
	}
	if v, err := Secret("f", "OSTROG_TEST_SECRET", MinSecretLength); err != nil || len(v) != 26 {
		t.Fatalf("got %q %v", v, err)
	}
	if _, err := Secret("f", "OSTROG_TEST_SHORT", MinSecretLength); err == nil {
		t.Fatal("a short secret must be refused")
	}
	if _, err := Secret("f", "OSTROG_TEST_EMPTY", 1); err == nil {
		t.Fatal("an empty secret must be refused, not treated as protection switched off")
	}
	// A named but unset secret stops the build.
	cfg, err := Load(testenv.Examples(t, "../..", "# token_env: OSTROG_UC_TOKEN ", "token_env: OSTROG_TEST_EMPTY #"))
	if err != nil {
		t.Fatal(err)
	}
	if rt, err := cfg.Build(ctx); err == nil {
		_ = rt.Close()
		t.Fatal("a missing catalog token must stop startup")
	}
}

func fakeUC(t *testing.T, tables map[string][]map[string]any) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer uc-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		const api = "/api/2.1/unity-catalog"
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == api+"/schemas":
			var out []map[string]any
			for s := range tables {
				out = append(out, map[string]any{"name": s})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"schemas": out})
		case r.URL.Path == api+"/tables":
			var out []map[string]any
			for _, tb := range tables[r.URL.Query().Get("schema_name")] {
				out = append(out, map[string]any{"name": tb["name"], "catalog_name": "main", "schema_name": r.URL.Query().Get("schema_name")})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"tables": out})
		case strings.HasPrefix(r.URL.Path, api+"/tables/"):
			parts := strings.Split(strings.TrimPrefix(r.URL.Path, api+"/tables/"), ".")
			for _, tb := range tables[parts[1]] {
				if tb["name"] == parts[2] {
					_ = json.NewEncoder(w).Encode(tb)
					return
				}
			}
			http.NotFound(w, r)
		case r.URL.Path == api+"/volumes" && r.URL.Query().Get("schema_name") == "web":
			_, _ = w.Write([]byte(`{"volumes":[{"name":"raw","comment":"Raw files"},{"name":"pages"}],"next_page_token":null}`))
		case r.URL.Path == api+"/functions" && r.URL.Query().Get("schema_name") == "web":
			_, _ = w.Write([]byte(`{"functions":[{"name":"slug","input_params":{"parameters":[{"name":"title","type_text":"string"}]}}]}`))
		case r.URL.Path == api+"/models" && r.URL.Query().Get("schema_name") == "web":
			_, _ = w.Write([]byte(`{"registered_models":[{"name":"ranker"}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestDiscoverRegistersOtherTypes(t *testing.T) {
	uc := fakeUC(t, map[string][]map[string]any{"web": {{"name": "pages"}, {"name": "top", "table_type": "METRIC_VIEW"}}})
	t.Setenv("OSTROG_UC_TOKEN", "uc-token")
	edits := []string{"url: http://unitycatalog:8080", "url: " + uc.URL, "# token_env: OSTROG_UC_TOKEN ", "token_env: OSTROG_UC_TOKEN #"}
	rt := build(t, edits...)
	res, err := rt.Discover(ctx)
	// The volume "pages" has the name of a table: the table stays, and the clash is told.
	if err != nil || res.Registered != 5 || len(res.Conflicts) != 1 || res.Conflicts[0] != "main.web.pages (volume)" {
		t.Fatalf("%+v %v", res, err)
	}
	for name, kind := range map[string]string{"pages": "table", "top": "view", "raw": "volume", "slug": "function", "ranker": "model"} {
		if o, ok := rt.Objects.Get("main.web." + name); !ok || o.Type != kind || o.DataClass != "public" {
			t.Errorf("%s: %+v", name, o)
		}
	}
	if o, _ := rt.Objects.Get("main.web.slug"); len(o.Columns) != 1 || o.Columns[0].Type != "string" {
		t.Fatalf("a function's parameters: %+v", o)
	}
	if res, err := rt.Discover(ctx); err != nil || res.Registered+res.Updated != 0 {
		t.Fatalf("a second run: %+v %v", res, err)
	}
	// Without the setting only tables and views are registered, and the rest stays closed.
	rt = build(t, append(edits, "discover_types: [volume, function, model]", "discover_types: []")...)
	if res, err := rt.Discover(ctx); err != nil || res.Registered != 2 {
		t.Fatalf("%+v %v", res, err)
	}
	if ok, _ := rt.Authz.MayVendCredentials("main.web.raw"); ok {
		t.Fatal("an unregistered volume must stay closed")
	}
}

func TestDiscoverRegistersCatalogTables(t *testing.T) {
	cols := func(names ...string) []map[string]any {
		var out []map[string]any
		for _, n := range names {
			out = append(out, map[string]any{"name": n, "type_name": "STRING"})
		}
		return out
	}
	uc := fakeUC(t, map[string][]map[string]any{
		"hr":      {{"name": "candidates", "comment": "Job candidates", "columns": cols("name", "email")}},
		"web":     {{"name": "pages", "columns": cols("title")}, {"name": "bad name", "columns": cols("x")}},
		"scratch": {{"name": "tmp", "columns": cols("x")}},
		"tiny":    {},
	})
	t.Setenv("OSTROG_UC_TOKEN", "uc-token")
	rt := build(t, "url: http://unitycatalog:8080", "url: "+uc.URL, "# token_env: OSTROG_UC_TOKEN ", "token_env: OSTROG_UC_TOKEN #")
	// An object registered by hand keeps its tags; discovery only adds what it did not know.
	if _, err := rt.Objects.Register(model.Resource{Name: "main.hr.candidates", DataClass: "restricted", Comment: "by hand",
		Columns: []model.Column{{Name: "Email", Tags: map[string]string{"pii": "email"}}}}); err != nil {
		t.Fatal(err)
	}
	res, err := rt.Discover(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if res.Registered != 4 || res.Updated != 1 || res.Invalid != 1 || len(res.Unclassified) != 1 || res.Unclassified[0] != "main.scratch.tmp" {
		t.Fatalf("result %+v", res)
	}
	pages, ok := rt.Objects.Get("main.web.pages")
	if !ok || pages.DataClass != "public" || len(pages.Columns) != 1 || pages.Columns[0].Type != "string" {
		t.Fatalf("a discovered table takes its schema's default class: %+v", pages)
	}
	cand, _ := rt.Objects.Get("main.hr.candidates")
	if cand.DataClass != "restricted" || cand.Comment != "by hand" || len(cand.Columns) != 2 || cand.Columns[0].Tags["pii"] != "email" || cand.Columns[0].Type != "string" {
		t.Fatalf("discovery must not change classes or tags: %+v", cand)
	}
	if _, ok := rt.Objects.Get("main.scratch.tmp"); ok {
		t.Fatal("a table without a class must stay unregistered")
	}
	if ok, _ := rt.Authz.MayVendCredentials("main.scratch.tmp"); ok {
		t.Fatal("an unclassified table must stay gateway-only")
	}
	// A second run finds nothing new.
	res, err = rt.Discover(ctx)
	if err != nil || res.Registered != 0 || res.Updated != 0 {
		t.Fatalf("second run: %+v %v", res, err)
	}
	recs, _ := rt.Audit.Query(ctx, audit.Filter{Action: "catalog.discover"})
	if len(recs) != 2 {
		t.Fatalf("discovery runs are audited: %+v", recs)
	}
	uc.Close()
	if _, err := rt.Discover(ctx); err == nil {
		t.Fatal("an unreachable catalog must be an error")
	}
}

func TestSyncDirectoryFromSCIM(t *testing.T) {
	scim := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer scim-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/scim+json")
		switch r.URL.Path {
		case "/scim/v2/Users":
			_ = json.NewEncoder(w).Encode(map[string]any{"totalResults": 2, "Resources": []map[string]any{
				{"id": "1", "userName": "alice", "active": true}, {"id": "2", "userName": "bob", "active": true}}})
		case "/scim/v2/Groups":
			_ = json.NewEncoder(w).Encode(map[string]any{"totalResults": 6, "Resources": []map[string]any{
				{"displayName": "staff", "members": []map[string]any{{"value": "1"}, {"value": "2"}}},
				{"displayName": "security", "members": []map[string]any{{"value": "1"}}},
				{"displayName": "sales"}, {"displayName": "recruiting"}, {"displayName": "agents"}, {"displayName": "sales-leads"}}})
		}
	}))
	defer scim.Close()
	t.Setenv("OSTROG_SCIM_TOKEN", "scim-token")
	path := testenv.Examples(t, "../..", "provider: file", "provider: scim\n  scim: {url: '"+scim.URL+"/scim/v2', token_env: OSTROG_SCIM_TOKEN}")
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if rt, err := cfg.Build(ctx); err == nil {
		_ = rt.Close()
		t.Fatal("users in the directory file must be refused when users come from SCIM")
	}
	// Keep only groups and service principals in the file.
	dir := filepath.Join(filepath.Dir(path), "directory.yaml")
	if err := os.WriteFile(dir, []byte("service_principals:\n  - {id: research-agent, owner: alice, groups: [agents]}\n  - {id: conn-files, owner: alice}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rt, err := cfg.Build(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	alice, err := rt.Directory.User("alice")
	if err != nil || !alice.InGroup("security") {
		t.Fatalf("alice from SCIM: %+v %v", alice, err)
	}
	if _, err := rt.Directory.Agent("research-agent"); err != nil {
		t.Fatal(err)
	}
	// The provider goes away: nobody is removed and the failure is reported.
	scim.Close()
	if _, err := rt.SyncDirectory(ctx, false); err == nil {
		t.Fatal("a failed sync must be an error")
	}
	if !rt.Directory.IsActiveUser("alice") {
		t.Fatal("a failed sync must remove nobody")
	}
	if recs, _ := rt.Audit.Query(ctx, audit.Filter{Action: "identity.sync_failed"}); len(recs) != 1 {
		t.Fatalf("the failed sync must be audited: %+v", recs)
	}
}

func TestForcedSyncAndTokenTTL(t *testing.T) {
	path := testenv.Examples(t, "../..", "token_ttl: 1h", "token_ttl: 5m")
	cfg, _ := Load(path)
	rt, err := cfg.Build(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	_, exp, err := rt.Directory.IssueToken("user:alice")
	if err != nil || time.Until(exp) > 6*time.Minute {
		t.Fatalf("token ttl from configuration: %v %v", exp, err)
	}
	// The file loses most of its users: refused unless forced.
	if err := os.WriteFile(filepath.Join(filepath.Dir(path), "directory.yaml"), []byte("users:\n  - {id: alice, active: true, groups: [staff, security]}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := rt.SyncDirectory(ctx, false); err == nil || !rt.Directory.IsActiveUser("bob") {
		t.Fatalf("a mass removal must be refused: %v", err)
	}
	if res, err := rt.SyncDirectory(ctx, true); err != nil || res.Removed != 4 || rt.Directory.IsActiveUser("bob") {
		t.Fatalf("a forced sync must apply: %+v %v", res, err)
	}
}

// Governance events are written to the audit log; when it is gone they are still logged.
func TestSystemEventsAfterAuditLoss(t *testing.T) {
	rt := build(t)
	_ = rt.Audit.Close()
	rt.sys("test.event", "", strings.Repeat("o", 2000), "detail") // must not panic
	before := rt.Policies.Current()
	testenv.Edit(t, filepath.Join(rt.Config.Path("x"), "..", "ostrog.yaml"), "policies.yaml", "Personal data is readable", "Personal data stays readable")
	if _, err := rt.ReloadPolicies(); err == nil || rt.Policies.Current() != before {
		t.Fatalf("a policy change that cannot be recorded must not be applied: %v", err)
	}
}

func metricsText(t *testing.T, rt *Runtime) string {
	t.Helper()
	var b strings.Builder
	if err := rt.Metrics.Write(&b); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestComponentOfAnAction(t *testing.T) {
	for action, want := range map[string]string{
		"gateway.SelectFromColumns":    "gateway",
		"mcp.query":                    "mcp",
		"guard.refuse":                 "guard",
		"object.class_change":          "object",
		"policy":                       "policy",
		"":                             "other",
		".x":                           "other",
		"Bad-Name.x":                   "other",
		"user:bob.x":                   "other",
		strings.Repeat("a", 30) + ".x": "other",
	} {
		if got := component(action); got != want {
			t.Errorf("component(%q) = %q, want %q", action, got, want)
		}
	}
}

func TestMetricsFollowTheAuditLogAndOperations(t *testing.T) {
	rt := build(t)
	for _, r := range []audit.Record{
		{Actor: "user:bob", Action: "gateway.SelectFromColumns", Object: "tpch.tiny.customer", Decision: "allow"},
		{Actor: "user:bob", Action: "gateway.SelectFromColumns", Object: "tpch.tiny.customer", Decision: "allow"},
		{Actor: "user:dave", Action: "gateway.SelectFromColumns", Object: "tpch.tiny.customer", Decision: "deny"},
		{Actor: "sp:research-agent", OnBehalfOf: "user:bob", Action: "mcp.query", Decision: "error"},
		{Actor: "ostrog", Action: "test.note"},
		{Actor: "ostrog", Action: "test.odd", Decision: "maybe"},
	} {
		if err := rt.Audit.Write(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := rt.ReloadPolicies(); err != nil {
		t.Fatal(err)
	}
	got := metricsText(t, rt)
	for _, line := range []string{
		`ostrog_audit_records_total{component="gateway",decision="allow"} 2`,
		`ostrog_audit_records_total{component="gateway",decision="deny"} 1`,
		`ostrog_audit_records_total{component="mcp",decision="error"} 1`,
		`ostrog_audit_records_total{component="test",decision="none"} 2`,
		`ostrog_audit_append_errors_total{reason="failed"} 0`,
		`ostrog_audit_append_errors_total{reason="canceled"} 0`,
		`ostrog_operations_total{operation="identity_sync",result="ok"} 1`,
		`ostrog_operations_total{operation="policy_reload",result="ok"} 2`, // once at startup, once here
		`ostrog_registered_objects 5`,
		`ostrog_policies 5`,
	} {
		if !strings.Contains(got, line+"\n") {
			t.Errorf("missing %q", line)
		}
	}
	if !strings.Contains(got, `ostrog_operation_last_success_timestamp_seconds{operation="policy_reload"} 1`) {
		t.Errorf("the time of the last successful reload must be exported:\n%s", got)
	}
	// Who did what belongs in the audit log, never in a metric.
	for _, secret := range []string{"bob", "dave", "research-agent", "tpch.tiny.customer"} {
		if strings.Contains(got, secret) {
			t.Fatalf("metrics must not name %q:\n%s", secret, got)
		}
	}

	// When the audit log is gone, every refused write is counted, and so is the failed reload.
	gone, cancel := context.WithCancel(ctx)
	cancel()
	_ = rt.Audit.Write(gone, audit.Record{Actor: "user:bob", Action: "gateway.SelectFromColumns", Decision: "allow"}) // the caller hung up
	_ = rt.Audit.Close()
	_ = rt.Audit.Write(ctx, audit.Record{Actor: "user:bob", Action: "gateway.SelectFromColumns", Decision: "allow"})
	if _, err := rt.ReloadPolicies(); err == nil {
		t.Fatal("a reload without an audit log must fail")
	}
	got = metricsText(t, rt)
	if !strings.Contains(got, `ostrog_operations_total{operation="policy_reload",result="error"} 1`) ||
		!strings.Contains(got, `ostrog_audit_append_errors_total{reason="failed"} 2`) || // the write and the reload's record
		!strings.Contains(got, `ostrog_audit_append_errors_total{reason="canceled"} 1`) ||
		!strings.Contains(got, `ostrog_audit_records_total{component="gateway",decision="allow"} 2`) {
		t.Fatalf("failures must be counted, and a failed write is not a record:\n%s", got)
	}
}

func TestGaugesBeforeTheRuntimeIsComplete(t *testing.T) {
	log, err := audit.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	rt := &Runtime{Audit: log, Metrics: metrics.New()}
	rt.instrument()
	if got := metricsText(t, rt); !strings.Contains(got, "ostrog_registered_objects 0\n") || !strings.Contains(got, "ostrog_policies 0\n") {
		t.Fatalf("gauges must read zero before objects and policies are loaded:\n%s", got)
	}
}

func TestAuditLogInPostgres(t *testing.T) {
	t.Setenv("OSTROG_TEST_AUDIT_DSN", "")
	path := testenv.Examples(t, "../..", "audit_db: ostrog-audit.db", "audit_postgres_dsn_env: OSTROG_TEST_AUDIT_DSN")
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cfg.Build(ctx); err == nil || !strings.Contains(err.Error(), "OSTROG_TEST_AUDIT_DSN is empty") {
		t.Fatalf("a named but empty connection string must stop startup: %v", err)
	}
	t.Setenv("OSTROG_TEST_AUDIT_DSN", "postgres://ostrog:s3cr3t-pass@127.0.0.1:1/audit?sslmode=disable&connect_timeout=2")
	if _, err := cfg.Build(ctx); err == nil || strings.Contains(err.Error(), "s3cr3t-pass") {
		t.Fatalf("an unreachable database must stop startup without leaking the password: %v", err)
	}

	t.Setenv("OSTROG_TEST_AUDIT_DSN", testenv.PostgresSchema(t)) // skips without a database
	one, err := cfg.Build(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer one.Close()
	two, err := cfg.Build(ctx) // a second process on the same log
	if err != nil {
		t.Fatal(err)
	}
	defer two.Close()
	for i := 0; i < 5; i++ {
		for _, rt := range []*Runtime{one, two} {
			if err := rt.Audit.Write(ctx, audit.Record{Actor: "user:bob", Action: "gateway.read", Decision: "allow"}); err != nil {
				t.Fatal(err)
			}
		}
	}
	res, err := one.Audit.Verify(ctx)
	if err != nil || res.FirstBroken != 0 || res.Head.Count != res.Head.Seq || res.Head.Count < 10 {
		t.Fatalf("both processes must write one intact chain: %+v %v", res, err)
	}
	seen, _ := two.Audit.Query(ctx, audit.Filter{Action: "gateway.read"})
	if len(seen) != 10 {
		t.Fatalf("each process must see the other's records, got %d", len(seen))
	}
}

// Scenario: Failing test (through the runtime). An invalid rule file also stops startup.
func TestChangeRulesAreLoadedAndAnInvalidSetIsRefused(t *testing.T) {
	rt := build(t)
	good := rt.ChangeRules.Current().Version()
	if good == "built-in" || len(rt.ChangeRules.Current().Rules()) != 3 || rt.Requests.Rules != rt.ChangeRules {
		t.Fatalf("the example rules are in force: %s", good)
	}
	path := rt.Config.Path(rt.Config.Files.ChangeRules)
	if err := os.WriteFile(path, []byte("version: 1\nrules: [{name: all, outcome: apply}]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := rt.ReloadChangeRules(); err == nil || rt.ChangeRules.Current().Version() != good {
		t.Fatalf("a rule without a test is refused and the previous set stays: %v", err)
	}
	recs, _ := rt.Audit.Query(ctx, audit.Filter{Action: "change_rules.apply", Decision: "deny"})
	if len(recs) != 1 || !strings.Contains(string(recs[0].Details), good) {
		t.Fatalf("the refused set is audited: %+v", recs)
	}
	cfg, err := Load(filepath.Dir(path) + "/ostrog.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cfg.Build(ctx); err == nil || !strings.Contains(err.Error(), "change rules") {
		t.Fatalf("an invalid rule file stops startup: %v", err)
	}
	_ = os.Remove(path)
	if _, err := rt.ReloadChangeRules(); err == nil {
		t.Fatal("a missing rule file is an error")
	}
	// When the audit log cannot take the record, the new set is not put in force.
	src, _ := os.ReadFile("../../examples/change-rules.yaml")
	_ = os.WriteFile(path, src, 0o600)
	_ = rt.Audit.Close()
	if _, err := rt.ReloadChangeRules(); err == nil || !strings.Contains(err.Error(), "audit log is unavailable") {
		t.Fatalf("%v", err)
	}
}

// Pluggable storage for uploaded files: the store is chosen in configuration.
func TestUploadStoreIsChosenInConfiguration(t *testing.T) {
	const anchor = "admin_token_env: OSTROG_ADMIN_TOKEN"
	t.Setenv("TEST_S3_ACCESS", "tester")
	t.Setenv("TEST_S3_SECRET", "s3cr3t")
	s3 := "\nuploads:\n  s3: {endpoint: 'http://127.0.0.1:9', bucket: ostrog-files, prefix: up/, access_key_env: TEST_S3_ACCESS, secret_key_env: TEST_S3_SECRET}"
	for name, c := range map[string]struct{ yaml, kind string }{
		"nothing":                        {"", ""},
		"a directory":                    {"\nuploads: {dir: files}", "*uploads.Dir"},
		"disk by name":                   {"\nuploads: {store: disk, dir: files}", "*uploads.Dir"},
		"an s3 store":                    {s3, "*uploads.S3"},
		"both, s3 named":                 {strings.Replace(s3, "uploads:", "uploads:\n  store: s3\n  dir: files", 1), "*uploads.S3"},
		"both, disk wins without a name": {strings.Replace(s3, "uploads:", "uploads:\n  dir: files", 1), "*uploads.Dir"},
	} {
		rt := build(t, anchor, anchor+c.yaml)
		got := ""
		if rt.Uploads != nil {
			got = fmt.Sprintf("%T", rt.Uploads.Store)
		}
		if got != c.kind {
			t.Errorf("%s: %q", name, got)
		}
	}
	for name, c := range map[string]struct{ yaml, want string }{
		"unknown store":  {"\nuploads: {store: tape, dir: files}", "must be disk or s3"},
		"disk, no dir":   {"\nuploads: {store: disk}", "uploads.dir"},
		"no key names":   {"\nuploads: {s3: {endpoint: 'http://x', bucket: ostrog-files}}", "access_key_env"},
		"empty variable": {strings.Replace(s3, "TEST_S3_SECRET", "TEST_S3_MISSING", 1), "TEST_S3_MISSING is empty"},
		"empty access":   {strings.Replace(s3, "TEST_S3_ACCESS", "TEST_S3_MISSING", 1), "TEST_S3_MISSING is empty"},
		"bad bucket":     {strings.Replace(s3, "ostrog-files", "Bad_Bucket", 1), "not a bucket name"},
		// Scenario: Secret in configuration - a key written into the file is refused.
		"a secret in the file": {strings.Replace(s3, "secret_key_env: TEST_S3_SECRET", "secret_key: s3cr3t", 1), "secret_key"},
	} {
		cfg, err := Load(testenv.Examples(t, "../..", anchor, anchor+c.yaml))
		if err == nil {
			_, err = cfg.Build(ctx)
		}
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
