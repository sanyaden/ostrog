// Package gateway enforces policies at the read path: it answers Trino's OPA
// access-control plugin and guards Unity Catalog credential vending
// (spec: row-column-enforcement).
package gateway

import (
	"context"
	"encoding/json"
	"net/http"
	"sort"
	"strings"

	"github.com/sanyaden/ostrog/internal/audit"
	"github.com/sanyaden/ostrog/internal/authz"
	"github.com/sanyaden/ostrog/internal/model"
	"github.com/sanyaden/ostrog/internal/policy"
)

// PrincipalResolver turns an id into a principal (see identity.Directory.Principal).
type PrincipalResolver func(id string) (model.Principal, error)

// AgentCredentialKey is the Trino extra credential that names the agent acting for the user.
// Configure Trino with opa.identity.extra-credentials-keys including this key.
const AgentCredentialKey = "ostrog_agent"

// Trino serves the endpoints of Trino's OPA access-control plugin:
// opa.policy.uri, opa.policy.row-filters-uri and opa.policy.batch-column-masking-uri.
// Responses use OPA's data API envelope: {"result": ...}.
type Trino struct {
	Authz    *authz.Authorizer
	Resolve  PrincipalResolver
	Audit    *audit.Log
	Catalogs map[string]string // Trino catalog -> Unity Catalog catalog; missing entries map to themselves
}

type tableRef struct {
	CatalogName string   `json:"catalogName"`
	SchemaName  string   `json:"schemaName"`
	TableName   string   `json:"tableName"`
	Columns     []string `json:"columns"`
}

type columnRef struct {
	CatalogName string `json:"catalogName"`
	SchemaName  string `json:"schemaName"`
	TableName   string `json:"tableName"`
	ColumnName  string `json:"columnName"`
}

type opaInput struct {
	Input struct {
		Context struct {
			Identity struct {
				User             string            `json:"user"`
				Groups           []string          `json:"groups"`
				ExtraCredentials map[string]string `json:"extraCredentials"`
			} `json:"identity"`
			QueryID string `json:"queryId"`
		} `json:"context"`
		Action struct {
			Operation string `json:"operation"`
			Resource  struct {
				Table   *tableRef `json:"table"`
				Catalog *struct {
					Name string `json:"name"`
				} `json:"catalog"`
			} `json:"resource"`
			FilterResources []struct {
				Column *columnRef `json:"column"`
			} `json:"filterResources"`
		} `json:"action"`
	} `json:"input"`
}

func (t *Trino) ucName(catalog, schema, table string) string {
	if m, ok := t.Catalogs[catalog]; ok {
		catalog = m
	}
	return catalog + "." + schema + "." + table
}

func (t *Trino) principal(in *opaInput) (model.Principal, error) {
	id := in.Input.Context.Identity
	user, err := t.Resolve(id.User)
	if err != nil {
		return model.Principal{}, err
	}
	if agentID := id.ExtraCredentials[AgentCredentialKey]; agentID != "" {
		agent, err := t.Resolve(agentID)
		if err != nil {
			return model.Principal{}, err
		}
		agent.OnBehalfOf = &user
		return agent, nil
	}
	return user, nil
}

func decode(r *http.Request) (*opaInput, error) {
	var in opaInput
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20))
	if err := dec.Decode(&in); err != nil {
		return nil, err
	}
	return &in, nil
}

func reply(w http.ResponseWriter, result any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"result": result})
}

func (t *Trino) record(ctx context.Context, p model.Principal, action, object, queryID string, d policy.Decision) {
	if t.Audit == nil {
		return
	}
	rec := audit.Record{Actor: p.ID, Action: action, Object: object, RequestID: queryID, Policies: d.Policies}
	if p.OnBehalfOf != nil {
		rec.OnBehalfOf = p.OnBehalfOf.ID
	}
	rec.Decision = "deny"
	if d.Allow {
		rec.Decision = "allow"
	}
	if d.Reason != "" {
		b, _ := json.Marshal(map[string]string{"reason": d.Reason})
		rec.Details = b
	}
	_, _ = t.Audit.Append(ctx, rec)
}

// metadataOps may be allowed without reading data.
var metadataOps = map[string]bool{
	"ExecuteQuery": true, "AccessCatalog": true, "FilterCatalogs": true,
	"ShowSchemas": true, "FilterSchemas": true, "ShowTables": true,
}

// browseOps need BROWSE on the table.
var browseOps = map[string]bool{
	"FilterTables": true, "ShowColumns": true, "FilterColumns": true, "ShowCreateTable": true,
}

// Allow serves opa.policy.uri. Write operations are denied: the gateway is a read path.
func (t *Trino) Allow(w http.ResponseWriter, r *http.Request) {
	in, err := decode(r)
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	op := in.Input.Action.Operation
	p, err := t.principal(in)
	if err != nil {
		reply(w, false)
		return
	}
	tbl := in.Input.Action.Resource.Table
	switch {
	case metadataOps[op]:
		reply(w, true)
	case browseOps[op] && tbl != nil:
		_, ok := t.Authz.Browse(p, t.ucName(tbl.CatalogName, tbl.SchemaName, tbl.TableName))
		reply(w, ok)
	case op == "SelectFromColumns" && tbl != nil:
		name := t.ucName(tbl.CatalogName, tbl.SchemaName, tbl.TableName)
		_, d := t.Authz.Read(p, name, tbl.Columns)
		t.record(r.Context(), p, "gateway.select", name, in.Input.Context.QueryID, d)
		reply(w, d.Allow)
	default:
		t.record(r.Context(), p, "gateway."+op, "", in.Input.Context.QueryID, policy.Decision{Reason: "operation not allowed through the gateway"})
		reply(w, false)
	}
}

// RowFilters serves opa.policy.row-filters-uri. A denied read gets a filter that matches nothing.
func (t *Trino) RowFilters(w http.ResponseWriter, r *http.Request) {
	in, err := decode(r)
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	tbl := in.Input.Action.Resource.Table
	if tbl == nil {
		reply(w, []any{})
		return
	}
	nothing := []map[string]string{{"expression": "false"}}
	p, err := t.principal(in)
	if err != nil {
		reply(w, nothing)
		return
	}
	name := t.ucName(tbl.CatalogName, tbl.SchemaName, tbl.TableName)
	_, d := t.Authz.Read(p, name, nil)
	t.record(r.Context(), p, "gateway.row_filters", name, in.Input.Context.QueryID, d)
	if !d.Allow {
		reply(w, nothing)
		return
	}
	out := make([]map[string]string, 0, len(d.RowFilters))
	for _, f := range d.RowFilters {
		out = append(out, map[string]string{"expression": f})
	}
	reply(w, out)
}

// ColumnMasks serves opa.policy.batch-column-masking-uri. When the read is denied,
// every requested column is masked to NULL.
func (t *Trino) ColumnMasks(w http.ResponseWriter, r *http.Request) {
	in, err := decode(r)
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	type mask struct {
		Index          int               `json:"index"`
		ViewExpression map[string]string `json:"viewExpression"`
	}
	out := []mask{}
	p, perr := t.principal(in)
	byTable := map[string][]int{}
	for i, fr := range in.Input.Action.FilterResources {
		if fr.Column == nil {
			continue
		}
		c := fr.Column
		name := t.ucName(c.CatalogName, c.SchemaName, c.TableName)
		byTable[name] = append(byTable[name], i)
	}
	names := make([]string, 0, len(byTable))
	for n := range byTable {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		idx := byTable[name]
		var cols []string
		for _, i := range idx {
			cols = append(cols, in.Input.Action.FilterResources[i].Column.ColumnName)
		}
		var d policy.Decision
		if perr == nil {
			_, d = t.Authz.Read(p, name, cols)
			t.record(r.Context(), p, "gateway.column_masks", name, in.Input.Context.QueryID, d)
		}
		for _, i := range idx {
			col := in.Input.Action.FilterResources[i].Column.ColumnName
			switch {
			case !d.Allow:
				out = append(out, mask{Index: i, ViewExpression: map[string]string{"expression": "NULL"}})
			default:
				for k, v := range d.Masks {
					if strings.EqualFold(k, col) {
						out = append(out, mask{Index: i, ViewExpression: map[string]string{"expression": v}})
						break
					}
				}
			}
		}
	}
	reply(w, out)
}

// Register mounts the endpoints on mux under /v1/data/trino/.
func (t *Trino) Register(mux *http.ServeMux) {
	mux.HandleFunc("POST /v1/data/trino/allow", t.Allow)
	mux.HandleFunc("POST /v1/data/trino/rowFilters", t.RowFilters)
	mux.HandleFunc("POST /v1/data/trino/columnMask", t.ColumnMasks)
}
