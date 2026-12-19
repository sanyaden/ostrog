// Package brain is what agents can do with the catalog: search, read metadata,
// query through the gateway. Every call is authorized and audited (spec: mcp-server).
package brain

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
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

// Service implements the agent-facing operations.
type Service struct {
	Authz   *authz.Authorizer
	Audit   *audit.Log
	Querier Querier // nil when no gateway is configured
}

// ErrNotFound hides objects the caller may not browse.
var ErrNotFound = errors.New("not found or not visible to you")

func (s *Service) record(ctx context.Context, p model.Principal, tool, object, decision string, start time.Time, details map[string]any) {
	if s.Audit == nil {
		return
	}
	if details == nil {
		details = map[string]any{}
	}
	details["duration_ms"] = time.Since(start).Milliseconds()
	b, _ := json.Marshal(details)
	rec := audit.Record{Actor: p.ID, Action: "mcp." + tool, Object: object, Decision: decision, Details: b}
	if p.OnBehalfOf != nil {
		rec.OnBehalfOf = p.OnBehalfOf.ID
	}
	_, _ = s.Audit.Append(ctx, rec)
}

func (s *Service) view(p model.Principal, res model.Resource) Asset {
	a := Asset{Name: res.Name, Type: res.Type, DataClass: res.DataClass, Comment: res.Comment}
	_, d := s.Authz.Read(p, res.Name, nil)
	a.Readable = d.Allow
	a.Filtered = len(d.RowFilters) > 0
	for _, c := range res.Columns {
		ac := AssetColumn{Name: c.Name, Type: c.Type}
		if _, masked := d.Masks[c.Name]; masked || !d.Allow {
			ac.Type, ac.Masked = "", masked
		}
		a.Columns = append(a.Columns, ac)
	}
	return a
}

// Search returns objects the caller may browse whose name, comment or columns match q.
func (s *Service) Search(ctx context.Context, p model.Principal, q string, limit int) ([]Asset, error) {
	start := time.Now()
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	q = strings.ToLower(strings.TrimSpace(q))
	var out []Asset
	for _, res := range s.Authz.Objects.List() {
		if _, ok := s.Authz.Browse(p, res.Name); !ok {
			continue
		}
		if q != "" && !matches(res, q) {
			continue
		}
		out = append(out, s.view(p, res))
		if len(out) >= limit {
			break
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	s.record(ctx, p, "search_assets", "", "allow", start, map[string]any{"query": q, "results": len(out)})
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
func (s *Service) Get(ctx context.Context, p model.Principal, name string) (Asset, error) {
	start := time.Now()
	res, ok := s.Authz.Browse(p, name)
	if !ok {
		s.record(ctx, p, "get_asset", name, "deny", start, nil)
		return Asset{}, ErrNotFound
	}
	s.record(ctx, p, "get_asset", name, "allow", start, nil)
	return s.view(p, res), nil
}

// Query runs read-only SQL through the gateway. The gateway applies grants,
// row filters and masks for the user and the agent together.
func (s *Service) Query(ctx context.Context, p model.Principal, sql string, maxRows int) (Result, error) {
	start := time.Now()
	if s.Querier == nil {
		s.record(ctx, p, "query", "", "deny", start, map[string]any{"reason": "no gateway configured"})
		return Result{}, errors.New("query gateway is not configured")
	}
	if maxRows <= 0 || maxRows > 1000 {
		maxRows = 100
	}
	user, agent := p.ID, ""
	if p.OnBehalfOf != nil {
		user, agent = p.OnBehalfOf.ID, p.ID
	}
	res, err := s.Querier.Query(ctx, user, agent, sql, maxRows)
	decision := "allow"
	details := map[string]any{"sql": sql, "rows": len(res.Rows)}
	if err != nil {
		decision, details["error"] = "error", err.Error()
	}
	s.record(ctx, p, "query", "", decision, start, details)
	return res, err
}

// Lineage is not implemented until the lineage service lands (phase 2).
func (s *Service) Lineage(ctx context.Context, p model.Principal, name string) (any, error) {
	s.record(ctx, p, "get_lineage", name, "deny", time.Now(), map[string]any{"reason": "lineage service not available"})
	return nil, errors.New("lineage is not available yet")
}
