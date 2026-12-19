// Package brain is what agents can do with the catalog: search, read metadata,
// query through the gateway. Every call is authorized and audited (spec: mcp-server).
package brain

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"regexp"
	"strings"
	"time"

	"github.com/sanyaden/ostrog/internal/audit"
	"github.com/sanyaden/ostrog/internal/authz"
	"github.com/sanyaden/ostrog/internal/model"
)

// AssetColumn is a column as an agent may see it.
type AssetColumn struct {
	Name   string `json:"name"`
	Type   string `json:"type,omitempty"`
	Masked bool   `json:"masked,omitempty"`
}

// Asset is an object as an agent may see it.
type Asset struct {
	Name      string        `json:"name"`
	Type      string        `json:"type,omitempty"`
	DataClass string        `json:"data_class"`
	Comment   string        `json:"comment,omitempty"`
	Readable  bool          `json:"readable"`
	Filtered  bool          `json:"row_filtered,omitempty"`
	Columns   []AssetColumn `json:"columns,omitempty"`
}

// Result is a query result.
type Result struct {
	Columns   []string `json:"columns"`
	Rows      [][]any  `json:"rows"`
	Truncated bool     `json:"truncated,omitempty"`
}

// Querier runs SQL through the governed gateway as the user, naming the agent.
type Querier interface {
	Query(ctx context.Context, user, agent, sql string, maxRows int) (Result, error)
}

// Caller is who makes a call: the principal (an agent acting for a user) and the
// session the call belongs to, which ties the audit records of one session together.
type Caller struct {
	Principal model.Principal
	Session   string
}

// Service implements the agent-facing operations.
type Service struct {
	Authz   *authz.Authorizer
	Audit   *audit.Log
	Querier Querier // nil when no gateway is configured
}

// ErrNotFound hides objects the caller may not browse.
var ErrNotFound = errors.New("not found or not visible to you")

// ErrAudit is returned when a call could not be recorded. Its result is withheld.
var ErrAudit = errors.New("the audit log is unavailable; the call was refused")

// Limits on what one call may ask for or record.
const (
	MaxSearchResults = 100
	MaxRows          = 1000
	MaxSQLBytes      = 64 << 10
	maxLoggedText    = 4000
)

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

// Record writes the audit record of one tool call. A nil error means it was written.
func (s *Service) Record(ctx context.Context, c Caller, tool, object, decision string, start time.Time, details map[string]any) error {
	if s.Audit == nil {
		return nil
	}
	if details == nil {
		details = map[string]any{}
	}
	details["duration_ms"] = time.Since(start).Milliseconds()
	b, err := json.Marshal(details)
	if err != nil {
		return ErrAudit
	}
	rec := audit.Record{Actor: c.Principal.Ref(), Action: "mcp." + tool, Object: clip(object, 512), Decision: decision, RequestID: c.Session, Details: b}
	if c.Principal.OnBehalfOf != nil {
		rec.OnBehalfOf = c.Principal.OnBehalfOf.Ref()
	}
	if err := s.Audit.Write(ctx, rec); err != nil {
		slog.Error("audit write failed; refusing the call", "tool", tool, "err", err)
		return ErrAudit
	}
	return nil
}

func (s *Service) view(p model.Principal, res model.Resource) Asset {
	a := Asset{Name: res.Name, Type: res.Type, DataClass: res.DataClass, Comment: res.Comment}
	_, d := s.Authz.Read(p, res.Name, nil)
	a.Readable = d.Allow
	a.Filtered = len(d.RowFilters) > 0
	for _, c := range res.Columns {
		ac := AssetColumn{Name: c.Name, Type: c.Type}
		// A masked column, or any column of an object the caller cannot read,
		// is not described beyond its name.
		if _, masked := d.Masks[c.Name]; masked || !d.Allow {
			ac.Type, ac.Masked = "", masked
		}
		a.Columns = append(a.Columns, ac)
	}
	return a
}

// Search returns objects the caller may browse whose name, comment or columns match q.
func (s *Service) Search(ctx context.Context, c Caller, q string, limit int) ([]Asset, error) {
	start := time.Now()
	if limit <= 0 || limit > MaxSearchResults {
		limit = 20
	}
	q = strings.ToLower(strings.TrimSpace(q))
	out := []Asset{}
	for _, res := range s.Authz.Objects.List() { // sorted by name
		if _, ok := s.Authz.Browse(c.Principal, res.Name); !ok {
			continue
		}
		if q != "" && !matches(res, q) {
			continue
		}
		out = append(out, s.view(c.Principal, res))
		if len(out) >= limit {
			break
		}
	}
	if err := s.Record(ctx, c, "search_assets", "", "allow", start, map[string]any{"query": clip(q, 200), "results": len(out)}); err != nil {
		return nil, err
	}
	return out, nil
}

func matches(r model.Resource, q string) bool {
	if strings.Contains(strings.ToLower(r.Name), q) || strings.Contains(strings.ToLower(r.Comment), q) {
		return true
	}
	for _, c := range r.Columns {
		if strings.Contains(strings.ToLower(c.Name), q) {
			return true
		}
	}
	return false
}

// Get returns one object if the caller may browse it.
func (s *Service) Get(ctx context.Context, c Caller, name string) (Asset, error) {
	start := time.Now()
	res, ok := s.Authz.Browse(c.Principal, name)
	if !ok {
		object := name
		if !model.ValidName(name, 3, 3) {
			object = "(invalid name)"
		}
		if err := s.Record(ctx, c, "get_asset", object, "deny", start, nil); err != nil {
			return Asset{}, err
		}
		return Asset{}, ErrNotFound
	}
	a := s.view(c.Principal, res)
	if err := s.Record(ctx, c, "get_asset", name, "allow", start, nil); err != nil {
		return Asset{}, err
	}
	return a, nil
}

var sqlLiteral = regexp.MustCompile(`'(?:[^']|'')*'`)

// RedactSQL replaces every string literal with '?', so that values typed into a
// query (names, identifiers, secrets) do not end up in the audit log, and clips
// the text. The shape of the query stays readable.
func RedactSQL(sql string) string {
	return clip(sqlLiteral.ReplaceAllString(sql, "'?'"), maxLoggedText)
}

// Query runs read-only SQL through the gateway. The gateway applies grants,
// row filters and masks for the user and the agent together.
func (s *Service) Query(ctx context.Context, c Caller, sql string, maxRows int) (Result, error) {
	start := time.Now()
	deny := func(reason string) (Result, error) {
		if err := s.Record(ctx, c, "query", "", "deny", start, map[string]any{"reason": reason, "sql": RedactSQL(sql)}); err != nil {
			return Result{}, err
		}
		return Result{}, errors.New(reason)
	}
	if s.Querier == nil {
		return deny("query gateway is not configured")
	}
	if strings.TrimSpace(sql) == "" {
		return deny("sql is required")
	}
	if len(sql) > MaxSQLBytes {
		return deny("sql is too long")
	}
	if c.Principal.OnBehalfOf == nil || c.Principal.Kind != model.KindServicePrincipal {
		return deny("queries run only for an agent acting on behalf of a user")
	}
	if maxRows <= 0 || maxRows > MaxRows {
		maxRows = 100
	}
	res, err := s.Querier.Query(ctx, c.Principal.OnBehalfOf.ID, c.Principal.ID, sql, maxRows)
	decision := "allow"
	details := map[string]any{"sql": RedactSQL(sql), "rows": len(res.Rows), "truncated": res.Truncated}
	if err != nil {
		decision, details["error"] = "error", clip(err.Error(), 500)
	}
	// The result leaves only if the call is on record.
	if aerr := s.Record(ctx, c, "query", "", decision, start, details); aerr != nil {
		return Result{}, aerr
	}
	if err != nil {
		return Result{}, err
	}
	if res.Columns == nil {
		res.Columns = []string{}
	}
	if res.Rows == nil {
		res.Rows = [][]any{}
	}
	return res, nil
}

// ErrNoLineage is returned until the lineage service exists.
var ErrNoLineage = errors.New("lineage is not available yet")

// Lineage is not implemented until the lineage service lands (phase 2). The call is
// still authorized and recorded, so its behaviour does not change when it does.
func (s *Service) Lineage(ctx context.Context, c Caller, name string) (map[string]any, error) {
	start := time.Now()
	if _, ok := s.Authz.Browse(c.Principal, name); !ok {
		object := name
		if !model.ValidName(name, 3, 3) {
			object = "(invalid name)"
		}
		if err := s.Record(ctx, c, "get_lineage", object, "deny", start, nil); err != nil {
			return nil, err
		}
		return nil, ErrNotFound
	}
	if err := s.Record(ctx, c, "get_lineage", name, "error", start, map[string]any{"reason": ErrNoLineage.Error()}); err != nil {
		return nil, err
	}
	return nil, ErrNoLineage
}

// RecordRefusedTool records a call to a tool that the caller is not allowed to use.
func (s *Service) RecordRefusedTool(ctx context.Context, c Caller, tool string) error {
	name := tool
	if !model.ValidID(tool) || len(tool) > 64 {
		name = "(invalid name)"
	}
	return s.Record(ctx, c, "refused_tool", name, "deny", time.Now(), map[string]any{"reason": "tool is not enabled for this agent"})
}
