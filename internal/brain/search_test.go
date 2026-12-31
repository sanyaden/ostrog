// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0

package brain

import (
	"strings"
	"testing"

	"github.com/sanyaden/ostrog/internal/audit"
	"github.com/sanyaden/ostrog/internal/model"
)

func searchable(t *testing.T) (*Service, *audit.Log) {
	t.Helper()
	svc, log := service(t)
	for _, r := range []model.Resource{
		{Name: "main.sales.order_items", Type: "table", DataClass: "public", Comment: "Lines of customer orders", Columns: []model.Column{{Name: "sku", Type: "string", Comment: "зашифрований артикул"}}},
		{Name: "main.sales.stock", Type: "view", DataClass: "public", Comment: "Залишки після закупівель", Tags: map[string]string{"domain": "sales"}},
		{Name: "main.web.Zvit_pro_dohovory", Type: "file", Format: "document", DataClass: "public"},
		{Name: "main.hr.orders_secret", Type: "table", DataClass: "public", Comment: "customer orders"},
	} {
		if _, err := svc.Authz.Objects.Register(r); err != nil {
			t.Fatal(err)
		}
	}
	return svc, log
}

func TestSearchBySeveralWords(t *testing.T) {
	svc, _ := searchable(t)
	for q, want := range map[string]string{
		"sales orders":           "main.sales.orders main.sales.order_items",
		"Orders, sales!":         "main.sales.orders main.sales.order_items",
		"customer orders":        "main.sales.order_items",
		"закупівля":              "main.sales.stock",           // another ending
		"звіт про договори":      "main.web.Zvit_pro_dohovory", // the name is written in Latin letters
		"договір":                "main.web.Zvit_pro_dohovory", // another ending and another vowel
		"region":                 "main.sales.orders",          // a column
		"nothing like that here": "",
		"артикул":                "", // the description of a column finds nothing: some may not see it
		"...":                    "",
	} {
		r, err := svc.Search(ctx, callerFor(webUser), SearchQuery{Text: q})
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, a := range r.Assets {
			names = append(names, a.Name)
		}
		if got := strings.Join(names, " "); got != want || r.Partial || r.Total != len(names) {
			t.Errorf("%q: %q, partial %v, want %q", q, got, r.Partial, want)
		}
	}
}

func TestSearchFallsBackToSomeOfTheWords(t *testing.T) {
	svc, _ := searchable(t)
	r, err := svc.Search(ctx, callerFor(webUser), SearchQuery{Text: "all the orders of last quarter", Limit: 1})
	if err != nil {
		t.Fatal(err)
	}
	if !r.Partial || r.Total != 2 || len(r.Assets) != 1 || !strings.HasPrefix(r.Assets[0].Name, "main.sales.order") {
		t.Fatalf("%+v", r)
	}
	// Neither the total nor the fallback tells of an object the pair may not see.
	if r, _ := svc.Search(ctx, callerFor(webUser), SearchQuery{Text: "secret"}); r.Total != 0 || len(r.Assets) != 0 {
		t.Fatalf("%+v", r)
	}
}

func TestSearchFilters(t *testing.T) {
	svc, log := searchable(t)
	r, _ := svc.Search(ctx, callerFor(webUser), SearchQuery{Type: "FILE"})
	if r.Total != 1 || r.Assets[0].Format != "document" || r.Assets[0].Owner != "user:root" {
		t.Fatalf("%+v", r)
	}
	if r, _ := svc.Search(ctx, callerFor(webUser), SearchQuery{Schema: "main.sales"}); r.Total != 3 {
		t.Fatalf("%+v", r)
	}
	recs := records(t, log, audit.Filter{Action: "mcp.search_assets"})
	if len(recs) != 2 || !strings.Contains(string(recs[1].Details), `"schema":"main.sales"`) {
		t.Fatalf("%+v", recs)
	}
}

// What a hidden column holds stays unsaid; the rest is described in full.
func TestGetDescribesColumns(t *testing.T) {
	svc, _ := searchable(t)
	a, err := svc.Get(ctx, callerFor(webUser), "main.sales.order_items")
	if err != nil || a.Columns[0].Comment == "" || a.Owner != "user:root" {
		t.Fatalf("%+v %v", a, err)
	}
	if a, err = svc.Get(ctx, callerFor(webUser), "main.sales.stock"); err != nil || a.Tags["domain"] != "sales" {
		t.Fatalf("%+v %v", a, err)
	}
	hidden, err := svc.Get(ctx, callerFor(hrUser), "main.hr.candidates")
	if err != nil || hidden.Readable || hidden.Columns[1].Tags != nil || hidden.Columns[1].Type != "" {
		t.Fatalf("%+v %v", hidden, err)
	}
}
