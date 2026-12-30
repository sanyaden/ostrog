// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/sanyaden/ostrog/internal/gateway"
)

func TestDiscoverReadsTheCatalogsOfTrino(t *testing.T) {
	down := false
	trino := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if down {
			http.Error(w, "starting", http.StatusServiceUnavailable)
			return
		}
		if !strings.Contains(r.Header.Get("X-Trino-Extra-Credential"), gateway.DiscoveryUser+".") || r.Header.Get("X-Trino-User") != gateway.DiscoveryUser {
			t.Errorf("%v", r.Header)
		}
		b, _ := io.ReadAll(r.Body)
		var data [][]any
		switch q := string(b); {
		case strings.Contains(q, ".schemata"):
			data = [][]any{{"tiny"}, {"sf1"}, {"empty"}, {"information_schema"}}
		case strings.Contains(q, ".tables"):
			data = [][]any{{"tiny", "part", "BASE TABLE"}, {"sf1", "part", "BASE TABLE"}, {"sf1", "top", "VIEW"}, {"information_schema", "tables", "BASE TABLE"}}
		case strings.Contains(q, ".columns"):
			data = [][]any{{"tiny", "part", "partkey", "bigint"}, {"sf1", "part", "partkey", "bigint"}}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": data})
	}))
	defer trino.Close()
	rt := build(t, "url: http://trino:8080", "url: "+trino.URL, "discover_catalogs: [main]", "discover_catalogs: []", "opa_path_key_env: OSTROG_OPA_PATH_KEY", "opa_path_key_env: OSTROG_OPA_PATH_KEY\n  discover_catalogs: [tpch]")
	t.Setenv("OSTROG_OPA_PATH_KEY", "path-key-0123456789abcdef")
	if res, err := rt.Discover(ctx); err != nil || res.Schemas != 0 {
		t.Fatalf("before the gateway answers Trino is left alone: %+v %v", res, err)
	}
	rt.ReadTrino.Store(true)
	res, err := rt.Discover(ctx)
	if err != nil || len(res.Unclassified) != 3 || res.Schemas != 3 || rt.SeenSchemas()["tpch.empty"] != SourceTrino {
		t.Fatalf("%+v %v", res, err)
	}
	un := rt.Unsorted()
	if len(un) != 3 || un[1].Name != "tpch.sf1.top" || un[1].Type != "view" || un[0].Columns != 1 {
		t.Fatalf("%+v", un)
	}
	// A database that is down keeps what was known about it.
	down = true
	res, err = rt.Discover(ctx)
	if err != nil || len(res.Failed) != 1 || len(rt.Unsorted()) != 3 || len(rt.SeenSchemas()) != 3 {
		t.Fatalf("%+v %v", res, err)
	}
}
