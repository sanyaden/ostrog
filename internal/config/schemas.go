// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/sanyaden/ostrog/internal/brain"
	"github.com/sanyaden/ostrog/internal/catalog"
	"github.com/sanyaden/ostrog/internal/gateway"
	"github.com/sanyaden/ostrog/internal/model"
	"github.com/sanyaden/ostrog/internal/schemas"
)

// Where a schema was seen.
const (
	SourceUnity = "unity_catalog"
	SourceTrino = "trino"
	SourceFiles = "s3"
)

// Found is an object the discovery saw and left closed, because its schema has no data class.
type Found struct {
	Name    string `json:"name"`
	Type    string `json:"type"`
	Title   string `json:"title,omitempty"`  // what people know it by, when that is not the name
	Format  string `json:"format,omitempty"` // the kind of a file
	Comment string `json:"comment,omitempty"`
	Columns int    `json:"columns"`
}

// seen is what the last discovery saw: every schema with its source, and the objects
// that wait for a class.
type seen struct {
	mu      sync.RWMutex
	schemas map[string]string
	found   map[string]Found
	stored  map[string]schemas.Schema
}

func (s *seen) set(names map[string]string, found map[string]Found) {
	s.mu.Lock()
	s.schemas, s.found = names, found
	s.mu.Unlock()
}

// SeenSchemas returns the schemas the last discovery saw, with where each was.
func (rt *Runtime) SeenSchemas() map[string]string {
	rt.seen.mu.RLock()
	defer rt.seen.mu.RUnlock()
	out := make(map[string]string, len(rt.seen.schemas))
	for k, v := range rt.seen.schemas {
		out[k] = v
	}
	return out
}

// Unsorted returns the objects that wait for a data class, sorted by name.
func (rt *Runtime) Unsorted() []Found {
	rt.seen.mu.RLock()
	defer rt.seen.mu.RUnlock()
	out := make([]Found, 0, len(rt.seen.found))
	for _, f := range rt.seen.found {
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// StoredSchema returns what people set about a schema.
func (rt *Runtime) StoredSchema(name string) schemas.Schema {
	rt.seen.mu.RLock()
	defer rt.seen.mu.RUnlock()
	x := rt.seen.stored[name]
	x.Name = name
	return x
}

// refreshSchemas puts what is stored about schemas in force, in this process.
func (rt *Runtime) refreshSchemas(ctx context.Context) error {
	if rt.Schemas == nil {
		return nil
	}
	list, err := rt.Schemas.List(ctx)
	if err != nil {
		return err
	}
	stored, classes := map[string]schemas.Schema{}, map[string]string{}
	for _, x := range list {
		stored[x.Name] = x
		if x.DataClass != "" {
			classes[x.Name] = x.DataClass
		}
	}
	rt.seen.mu.Lock()
	rt.seen.stored = stored
	rt.seen.mu.Unlock()
	rt.Objects.SetSchemaDefaults(classes)
	return nil
}

// SetSchema stores x and puts it in force here at once; other processes follow with
// their next refresh.
func (rt *Runtime) SetSchema(ctx context.Context, x schemas.Schema) error {
	x.Changed = time.Now()
	if err := rt.Schemas.Put(ctx, x); err != nil {
		return err
	}
	return rt.refreshSchemas(ctx)
}

// keepSeen carries over what the last run saw in a catalog that could not be read now.
func (rt *Runtime) keepSeen(cat string, res *DiscoveryResult) {
	rt.seen.mu.RLock()
	defer rt.seen.mu.RUnlock()
	for name, src := range rt.seen.schemas {
		if strings.HasPrefix(name, cat+".") && res.schemas[name] == "" {
			res.schemas[name] = src
		}
	}
	for name, f := range rt.seen.found {
		if _, had := res.found[name]; strings.HasPrefix(name, cat+".") && !had {
			res.found[name] = f
			res.Unclassified = append(res.Unclassified, name)
		}
	}
}

// Limits of reading one catalog of Trino.
const (
	trinoRows    = 200000
	trinoTimeout = time.Minute
)

// discoverTrino registers the tables and views of one Trino catalog. It reads names and
// types from the catalog's metadata views as ostrog's own discovery, which the gateway
// lets see names and nothing else.
func (rt *Runtime) discoverTrino(ctx context.Context, tc string, res *DiscoveryResult) error {
	key, err := Secret("trino.opa_path_key_env", rt.Config.Trino.OPAPathKeyEnv, 24)
	if err != nil {
		return err
	}
	q := brain.TrinoQuerier{URL: rt.Config.Trino.URL, Source: "ostrog-discovery", ServiceUser: rt.Config.Trino.ServiceUser, Timeout: trinoTimeout}
	user := gateway.DiscoveryUser
	if q.ServiceUser != "" {
		user = q.ServiceUser // it authenticates itself; nobody is impersonated
		if q.Password, err = Secret("trino.password_env", rt.Config.Trino.PasswordEnv, 1); err != nil {
			return err
		}
	}
	cat := rt.Config.Trino.Catalogs[tc]
	names, err := rt.trinoRead(ctx, q, user, key, `SELECT schema_name FROM "`+tc+`".information_schema.schemata`, 1)
	if err != nil {
		return err
	}
	tables, err := rt.trinoRead(ctx, q, user, key, `SELECT table_schema, table_name, table_type FROM "`+tc+`".information_schema.tables`, 3)
	if err != nil {
		return err
	}
	cols, err := rt.trinoRead(ctx, q, user, key, `SELECT table_schema, table_name, column_name, data_type FROM "`+tc+`".information_schema.columns ORDER BY table_schema, table_name, ordinal_position`, 4)
	if err != nil {
		return err
	}
	for _, n := range names {
		if full := cat + "." + n[0]; n[0] != "information_schema" && model.ValidName(full, 2, 2) && res.schemas[full] == "" {
			res.schemas[full] = SourceTrino
		}
	}
	byTable := map[string][]catalog.Column{}
	for _, c := range cols {
		k := c[0] + "." + c[1]
		byTable[k] = append(byTable[k], catalog.Column{Name: c[2], TypeText: c[3]})
	}
	for _, t := range tables {
		if t[0] == "information_schema" {
			continue
		}
		k := t[0] + "." + t[1]
		rt.found(model.Resource{Name: cat + "." + k, Type: catalog.Table{TableType: t[2]}.Type()}, "", byTable[k], res)
	}
	return nil
}

func (rt *Runtime) trinoRead(ctx context.Context, q brain.TrinoQuerier, user, key, sql string, columns int) ([][]string, error) {
	r, err := q.Query(ctx, user, gateway.DiscoveryCredential(key), sql, trinoRows)
	if err != nil {
		return nil, err
	}
	if r.Truncated {
		return nil, errors.New("the catalog has too many tables to read at once")
	}
	out := make([][]string, 0, len(r.Rows))
	for _, row := range r.Rows {
		if len(row) != columns {
			return nil, errors.New("an unexpected answer")
		}
		line := make([]string, columns)
		for i, v := range row {
			if v != nil {
				line[i] = fmt.Sprint(v)
			}
		}
		out = append(out, line)
	}
	return out, nil
}
