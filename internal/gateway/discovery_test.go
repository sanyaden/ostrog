// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

// The discovery sees names in the served catalogs, and never a row of a table.
func TestDiscoverySeesNamesOnly(t *testing.T) {
	const key = "path-key-0123456789abcdef"
	g := &Trino{PathKey: key, Catalogs: map[string]string{"crm": "crm"}}
	ask := func(credential, op, resource string) bool {
		body := `{"input":{"context":{"identity":{"user":"ostrog-discovery","extraCredentials":{"ostrog_agent":"` + credential + `"}}},"action":{"operation":"` + op + `","resource":` + resource + `}}}`
		w := httptest.NewRecorder()
		if in, ok := decode(w, httptest.NewRequest("POST", "/", strings.NewReader(body))); !ok || !g.discovery(in) {
			return false
		}
		g.Allow(w, httptest.NewRequest("POST", "/", strings.NewReader(body)))
		var out struct{ Result bool }
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out.Result
	}
	good := DiscoveryCredential(key)
	table := func(catalog, schema string) string {
		return `{"table":{"catalogName":"` + catalog + `","schemaName":"` + schema + `","tableName":"t","columns":["a"]}}`
	}
	for _, c := range []struct {
		op, resource string
		want         bool
	}{
		{"ExecuteQuery", `{}`, true}, {"AccessCatalog", `{"catalog":{"name":"crm"}}`, true}, {"AccessCatalog", `{"catalog":{"name":"other"}}`, false},
		{"FilterSchemas", `{"schema":{"catalogName":"crm","schemaName":"public"}}`, true}, {"FilterTables", table("crm", "public"), true}, {"FilterColumns", table("other", "public"), false},
		{"SelectFromColumns", table("crm", "information_schema"), true}, {"SelectFromColumns", table("crm", "public"), false},
		{"InsertIntoTable", table("crm", "public"), false}, {"ImpersonateUser", `{"user":{"user":"alice"}}`, false}, {"FilterTables", `{}`, false},
	} {
		if got := ask(good, c.op, c.resource); got != c.want {
			t.Errorf("%s %s: %v", c.op, c.resource, got)
		}
	}
	for _, bad := range []string{"", DiscoveryUser, good + "x", DiscoveryCredential("another-key-0123456789abc")} {
		if ask(bad, "FilterTables", table("crm", "public")) {
			t.Errorf("%q must not be taken for the discovery", bad)
		}
	}
	if DiscoveryCredential("") != "" || (&Trino{}).discovery(&opaInput{}) {
		t.Fatal("without a path key there is no discovery")
	}
}
