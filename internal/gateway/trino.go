// Package gateway enforces policies at the read path: it answers Trino's OPA
// access-control plugin and guards Unity Catalog credential vending.
package gateway

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"
	"regexp"
	"sort"
	"strings"

	"github.com/sanyaden/ostrog/internal/audit"
	"github.com/sanyaden/ostrog/internal/authz"
	"github.com/sanyaden/ostrog/internal/model"
	"github.com/sanyaden/ostrog/internal/policy"
)

// Resolver turns an id into a usable principal (see identity.Directory.User and Agent).
type Resolver func(id string) (model.Principal, error)

// AgentCredentialKey is the Trino extra credential that names the agent acting for the user.
// Configure Trino with opa.identity.extra-credentials-keys including this key.
const AgentCredentialKey = "ostrog_agent" // #nosec G101 -- the name of a credential key, not a credential

// DiscoveryUser is the Trino user ostrog reads table and column names as.
const DiscoveryUser = "ostrog-discovery"

// DiscoveryCredential is the value of the extra credential that proves a query is
// ostrog's own discovery. It is made from the path key, which every process of a
// deployment and Trino's configuration hold and nobody else does. "" without a key.
func DiscoveryCredential(pathKey string) string {
	if pathKey == "" {
		return ""
	}
	m := hmac.New(sha256.New, []byte(pathKey))
	m.Write([]byte("ostrog catalog discovery"))
	return DiscoveryUser + "." + hex.EncodeToString(m.Sum(nil))
}

// discovery reports whether a call comes from ostrog's own discovery.
func (t *Trino) discovery(in *opaInput) bool {
	want := DiscoveryCredential(t.PathKey)
	got := in.Input.Context.Identity.ExtraCredentials[AgentCredentialKey]
	return want != "" && subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

// discover answers for ostrog's own discovery: the names of schemas, tables and columns
// of the served catalogs, and the metadata views. It never opens a table.
func (t *Trino) discover(in *opaInput) bool {
	act := in.Input.Action
	res := act.Resource
	served := func(catalog string) bool { _, ok := t.ucCatalog(catalog); return ok }
	switch act.Operation {
	case "ExecuteQuery":
		return true
	case "AccessCatalog", "FilterCatalogs", "ShowSchemas":
		return res.Catalog != nil && served(res.Catalog.Name)
	case "FilterSchemas", "ShowTables":
		return res.Schema != nil && served(res.Schema.CatalogName)
	case "FilterTables", "FilterColumns", "ShowColumns":
		return res.Table != nil && served(res.Table.CatalogName)
	case "SelectFromColumns":
		return res.Table != nil && served(res.Table.CatalogName) && res.Table.SchemaName == informationSchema
	}
	return false
}

// Trino serves the endpoints of Trino's OPA access-control plugin:
// opa.policy.uri, opa.policy.row-filters-uri and opa.policy.batch-column-masking-uri.
// Responses use OPA's data API envelope: {"result": ...}.
//
// Every call is written to the audit log before it is answered. If the record cannot be
// written, the answer is a denial: no audit, no access.
type Trino struct {
	Authz  *authz.Authorizer
	Users  Resolver
	Agents Resolver
	Audit  *audit.Log
	// Catalogs maps a Trino catalog to the Unity Catalog catalog it serves. When the map
	// is empty every Trino catalog maps to the catalog of the same name; otherwise
	// catalogs outside the map are hidden and denied.
	Catalogs map[string]string
	// ServiceUsers are the Trino identities (for example the MCP server's) that may run
	// queries as another user. Trino must authenticate them.
	ServiceUsers []string
	// PathKey, when set, must be part of the endpoint path (/v1/data/KEY/trino/...).
	// Trino's OPA client cannot send credentials, so this is the only way to keep
	// other hosts on the same network from asking for decisions.
	PathKey string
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
	ColumnType  string `json:"columnType"`
}

type opaInput struct {
	Input struct {
		Context struct {
			Identity struct {
				User             string            `json:"user"`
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
				Schema *struct {
					CatalogName string `json:"catalogName"`
					SchemaName  string `json:"schemaName"`
				} `json:"schema"`
				User *struct {
					User string `json:"user"`
				} `json:"user"`
			} `json:"resource"`
			FilterResources []struct {
				Column *columnRef `json:"column"`
			} `json:"filterResources"`
		} `json:"action"`
	} `json:"input"`
}

const informationSchema = "information_schema"

// ucCatalog maps a Trino catalog name. ok is false for a catalog outside the configured map.
func (t *Trino) ucCatalog(catalog string) (string, bool) {
	if len(t.Catalogs) == 0 {
		return catalog, catalog != ""
	}
	m, ok := t.Catalogs[catalog]
	return m, ok
}

// ucName returns the Unity Catalog name of a Trino table, or "" if the catalog is not mapped
// or the name is not a plain three-part name.
func (t *Trino) ucName(catalog, schema, table string) string {
	c, ok := t.ucCatalog(catalog)
	if !ok {
		return ""
	}
	name := c + "." + schema + "." + table
	if !model.ValidName(name, 3, 3) {
		return ""
	}
	return name
}

// principal resolves the Trino identity. Groups sent by Trino are ignored: group
// membership comes from the directory only.
func (t *Trino) principal(in *opaInput) (model.Principal, error) {
	id := in.Input.Context.Identity
	user, err := t.Users(id.User)
	if err != nil {
		return model.Principal{}, err
	}
	if agentID := id.ExtraCredentials[AgentCredentialKey]; agentID != "" {
		agent, err := t.Agents(agentID)
		if err != nil {
			return model.Principal{}, err
		}
		agent.OnBehalfOf = &user
		return agent, nil
	}
	return user, nil
}

func decode(w http.ResponseWriter, r *http.Request) (*opaInput, bool) {
	var in opaInput
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&in); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return nil, false
	}
	return &in, true
}

func reply(w http.ResponseWriter, result any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"result": result})
}

// safeActor makes a caller-supplied identity fit for an audit record.
func safeActor(id string) string {
	if model.ValidID(id) {
		return "unknown:" + id
	}
	return "unknown:(invalid id)"
}

// record writes the audit record for one decision. It reports false if the record
// could not be written, in which case the caller must deny.
func (t *Trino) record(ctx context.Context, in *opaInput, p model.Principal, perr error, action, object string, d policy.Decision) bool {
	if t.Audit == nil {
		return true
	}
	rec := audit.Record{Action: action, Object: object, RequestID: in.Input.Context.QueryID, Policies: d.Policies, Decision: "deny"}
	if len(rec.RequestID) > 256 {
		rec.RequestID = rec.RequestID[:256]
	}
	details := map[string]any{}
	if perr != nil {
		rec.Actor = safeActor(in.Input.Context.Identity.User)
		details["reason"] = perr.Error()
	} else {
		rec.Actor = p.Ref()
		if p.OnBehalfOf != nil {
			rec.OnBehalfOf = p.OnBehalfOf.Ref()
		}
		if d.Allow {
			rec.Decision = "allow"
		}
		if d.Reason != "" {
			details["reason"] = d.Reason
		}
		if len(d.Matched) > 0 {
			details["matched"] = d.Matched
		}
	}
	if len(details) > 0 {
		rec.Details, _ = json.Marshal(details)
	}
	if err := t.Audit.Write(ctx, rec); err != nil {
		slog.Error("audit write failed; denying", "action", action, "err", err)
		return false
	}
	return true
}

func allowed(reason string) policy.Decision { return policy.Decision{Allow: true, Reason: reason} }
func denied(reason string) policy.Decision  { return policy.Decision{Reason: reason} }

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}

// decide answers one access-control question. It returns the audit object and the decision.
func (t *Trino) decide(in *opaInput, p model.Principal) (string, policy.Decision) {
	act := in.Input.Action
	res := act.Resource
	switch act.Operation {
	case "ExecuteQuery":
		return "", allowed("")
	case "AccessCatalog", "FilterCatalogs":
		if res.Catalog == nil {
			return "", denied("no catalog in request")
		}
		if _, ok := t.ucCatalog(res.Catalog.Name); !ok {
			return res.Catalog.Name, denied("catalog is not served by the gateway")
		}
		return res.Catalog.Name, allowed("")
	case "ShowSchemas":
		if res.Catalog == nil {
			return "", denied("no catalog in request")
		}
		if _, ok := t.ucCatalog(res.Catalog.Name); !ok {
			return res.Catalog.Name, denied("catalog is not served by the gateway")
		}
		return res.Catalog.Name, allowed("")
	case "FilterSchemas", "ShowTables":
		if res.Schema == nil {
			return "", denied("no schema in request")
		}
		c, ok := t.ucCatalog(res.Schema.CatalogName)
		if !ok {
			return res.Schema.CatalogName, denied("catalog is not served by the gateway")
		}
		schema := c + "." + res.Schema.SchemaName
		if res.Schema.SchemaName == informationSchema || t.Authz.BrowseSchema(p, schema) {
			return schema, allowed("")
		}
		return schema, denied("nothing in this schema is visible to the caller")
	case "FilterTables", "ShowColumns", "FilterColumns", "ShowCreateTable":
		if res.Table == nil {
			return "", denied("no table in request")
		}
		if _, ok := t.ucCatalog(res.Table.CatalogName); ok && res.Table.SchemaName == informationSchema {
			return res.Table.CatalogName + "." + informationSchema + "." + res.Table.TableName, allowed("metadata view; its rows are filtered")
		}
		name := t.ucName(res.Table.CatalogName, res.Table.SchemaName, res.Table.TableName)
		if name == "" {
			return "", denied("table is not served by the gateway")
		}
		if _, ok := t.Authz.Browse(p, name); ok {
			return name, allowed("")
		}
		return name, denied("not visible to the caller")
	case "SelectFromColumns":
		if res.Table == nil {
			return "", denied("no table in request")
		}
		if _, ok := t.ucCatalog(res.Table.CatalogName); ok && res.Table.SchemaName == informationSchema {
			return res.Table.CatalogName + "." + informationSchema + "." + res.Table.TableName, allowed("metadata view; its rows are filtered")
		}
		name := t.ucName(res.Table.CatalogName, res.Table.SchemaName, res.Table.TableName)
		if name == "" {
			return "", denied("table is not served by the gateway")
		}
		_, d := t.Authz.Read(p, name, res.Table.Columns)
		return name, d
	}
	// Everything else, every write included, is refused: the gateway is a read path.
	return "", denied("operation is not allowed through the gateway")
}

func clipID(id string) string {
	if len(id) > 256 {
		return id[:256]
	}
	return id
}

// Allow serves opa.policy.uri.
func (t *Trino) Allow(w http.ResponseWriter, r *http.Request) {
	in, ok := decode(w, r)
	if !ok {
		return
	}
	op := in.Input.Action.Operation
	if len(op) > 64 || !model.ValidID(op) {
		op = "invalid"
	}
	action := "gateway." + op

	// The discovery is on record as one run, before it starts; a record for each name it
	// sees would bury everything else. What it is refused is recorded.
	if t.discovery(in) {
		ok := t.discover(in)
		if !ok && t.Audit != nil {
			_ = t.Audit.Write(r.Context(), audit.Record{Actor: "ostrog", Action: action, RequestID: clipID(in.Input.Context.QueryID), Decision: "deny"})
		}
		reply(w, ok)
		return
	}

	// A service identity may run queries as a user. Trino asks once, before the query.
	if op == "ImpersonateUser" {
		caller := in.Input.Context.Identity.User
		target := ""
		if in.Input.Action.Resource.User != nil {
			target = in.Input.Action.Resource.User.User
		}
		d := denied("only a configured service identity may run queries as a user")
		if contains(t.ServiceUsers, caller) {
			if _, err := t.Users(target); err != nil {
				d = denied(err.Error())
			} else {
				d = allowed("")
			}
		}
		rec := audit.Record{Actor: safeActor(caller), Action: action, Object: target, RequestID: in.Input.Context.QueryID, Decision: "deny"}
		if contains(t.ServiceUsers, caller) {
			rec.Actor = "service:" + caller
		}
		if !model.ValidID(target) {
			rec.Object = "(invalid id)"
		}
		if d.Allow {
			rec.Decision = "allow"
		} else {
			rec.Details, _ = json.Marshal(map[string]string{"reason": d.Reason})
		}
		if t.Audit != nil {
			if err := t.Audit.Write(r.Context(), rec); err != nil {
				slog.Error("audit write failed; denying", "action", action, "err", err)
				d.Allow = false
			}
		}
		reply(w, d.Allow)
		return
	}

	p, err := t.principal(in)
	if err != nil {
		t.record(r.Context(), in, p, err, action, "", policy.Decision{})
		reply(w, false)
		return
	}
	object, d := t.decide(in, p)
	if !t.record(r.Context(), in, p, nil, action, object, d) {
		d.Allow = false
	}
	reply(w, d.Allow)
}

// RowFilters serves opa.policy.row-filters-uri. A denied read gets a filter that matches nothing.
func (t *Trino) RowFilters(w http.ResponseWriter, r *http.Request) {
	in, ok := decode(w, r)
	if !ok {
		return
	}
	nothing := []map[string]string{{"expression": "false"}}
	tbl := in.Input.Action.Resource.Table
	if tbl == nil {
		reply(w, nothing)
		return
	}
	if _, ok := t.ucCatalog(tbl.CatalogName); ok && tbl.SchemaName == informationSchema {
		reply(w, []any{})
		return
	}
	name := t.ucName(tbl.CatalogName, tbl.SchemaName, tbl.TableName)
	p, err := t.principal(in)
	if err != nil || name == "" {
		t.record(r.Context(), in, p, err, "gateway.row_filters", name, denied("table is not served by the gateway"))
		reply(w, nothing)
		return
	}
	_, d := t.Authz.Read(p, name, nil)
	if !t.record(r.Context(), in, p, nil, "gateway.row_filters", name, d) || !d.Allow {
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
	in, ok := decode(w, r)
	if !ok {
		return
	}
	type mask struct {
		Index          int               `json:"index"`
		ViewExpression map[string]string `json:"viewExpression"`
	}
	null := map[string]string{"expression": "NULL"}
	out := []mask{}
	p, perr := t.principal(in)
	byTable := map[string][]int{}
	for i, fr := range in.Input.Action.FilterResources {
		if fr.Column == nil {
			continue
		}
		c := fr.Column
		if _, ok := t.ucCatalog(c.CatalogName); ok && c.SchemaName == informationSchema {
			continue
		}
		name := t.ucName(c.CatalogName, c.SchemaName, c.TableName)
		if name == "" {
			out = append(out, mask{Index: i, ViewExpression: null})
			continue
		}
		byTable[name] = append(byTable[name], i)
	}
	names := make([]string, 0, len(byTable))
	for n := range byTable {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		idx := byTable[name]
		cols := make([]string, 0, len(idx))
		for _, i := range idx {
			cols = append(cols, in.Input.Action.FilterResources[i].Column.ColumnName)
		}
		var d policy.Decision
		if perr == nil {
			_, d = t.Authz.Read(p, name, cols)
		}
		if !t.record(r.Context(), in, p, perr, "gateway.column_masks", name, d) {
			d = policy.Decision{}
		}
		for _, i := range idx {
			col := in.Input.Action.FilterResources[i].Column.ColumnName
			if !d.Allow {
				out = append(out, mask{Index: i, ViewExpression: null})
				continue
			}
			for k, v := range d.Masks {
				if strings.EqualFold(k, col) {
					out = append(out, mask{Index: i, ViewExpression: map[string]string{
						"expression": castTo(v, in.Input.Action.FilterResources[i].Column.ColumnType),
					}})
					break
				}
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Index < out[j].Index })
	reply(w, out)
}

// trinoType accepts the type names Trino sends, such as varchar(15), decimal(12,2),
// timestamp(3) with time zone or row(a varchar, b array(bigint)).
var trinoType = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_ ,()"]{0,255}$`)

// castTo makes a mask keep its column's type. Trino rejects a mask whose type is wider
// than the column, for example varchar for a varchar(15) column.
func castTo(expr, columnType string) string {
	if !trinoType.MatchString(columnType) {
		return expr
	}
	return "CAST(" + expr + " AS " + columnType + ")"
}

func (t *Trino) keyed(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if subtle.ConstantTimeCompare([]byte(r.PathValue("key")), []byte(t.PathKey)) != 1 {
			http.NotFound(w, r)
			return
		}
		h(w, r)
	}
}

// Register mounts the endpoints on mux: under /v1/data/trino/, or under
// /v1/data/{key}/trino/ when a path key is configured.
func (t *Trino) Register(mux *http.ServeMux) {
	if t.PathKey != "" {
		mux.HandleFunc("POST /v1/data/{key}/trino/allow", t.keyed(t.Allow))
		mux.HandleFunc("POST /v1/data/{key}/trino/rowFilters", t.keyed(t.RowFilters))
		mux.HandleFunc("POST /v1/data/{key}/trino/columnMask", t.keyed(t.ColumnMasks))
		return
	}
	mux.HandleFunc("POST /v1/data/trino/allow", t.Allow)
	mux.HandleFunc("POST /v1/data/trino/rowFilters", t.RowFilters)
	mux.HandleFunc("POST /v1/data/trino/columnMask", t.ColumnMasks)
}
