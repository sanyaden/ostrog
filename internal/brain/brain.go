// Package brain is what agents can do with the catalog: search, read metadata,
// query through the gateway. Every call is authorized and audited.
package brain

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"regexp"
	"strings"
	"time"

	"github.com/sanyaden/ostrog/internal/audit"
	"github.com/sanyaden/ostrog/internal/authz"
	"github.com/sanyaden/ostrog/internal/changerules"
	"github.com/sanyaden/ostrog/internal/model"
	"github.com/sanyaden/ostrog/internal/uploads"
)

// AssetColumn is a column as an agent may see it.
type AssetColumn struct {
	Name    string            `json:"name"`
	Type    string            `json:"type,omitempty"`
	Masked  bool              `json:"masked,omitempty"`
	Comment string            `json:"comment,omitempty"`
	Tags    map[string]string `json:"tags,omitempty"`
}

// Asset is an object as an agent may see it.
type Asset struct {
	Name      string            `json:"name"`
	Type      string            `json:"type,omitempty"`
	Format    string            `json:"format,omitempty"` // of a file: "document", "data" and so on
	DataClass string            `json:"data_class"`
	Owner     string            `json:"owner,omitempty"`
	Comment   string            `json:"comment,omitempty"`
	Tags      map[string]string `json:"tags,omitempty"`
	Readable  bool              `json:"readable"`
	Filtered  bool              `json:"row_filtered,omitempty"`
	Columns   []AssetColumn     `json:"columns,omitempty"`
	File      *AssetFile        `json:"file,omitempty"`
}

// AssetFile says more about an object that is a file.
type AssetFile struct {
	FileName string `json:"file_name"`
	Folder   string `json:"folder,omitempty"`
	Size     int64  `json:"size"`
	Created  string `json:"created,omitempty"`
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
	// Run is the caller's run or correlation id (for example the run of an agent bus
	// that made the call), recorded with every audit record of the call. Empty when
	// the caller named none.
	Run string
}

// Service implements the agent-facing operations.
type Service struct {
	Authz   *authz.Authorizer
	Audit   *audit.Log
	Querier Querier          // nil when no gateway is configured
	Files   *uploads.Service // nil when no files are configured
	// Rules, when set, tells the object page what the change rules do with each action.
	Rules *changerules.Store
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
	if c.Run != "" {
		details["run_id"] = c.Run
	}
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

// view describes an object to p. What a masked column holds, or any column of an object
// that p cannot read, is not described beyond its name. Descriptions and tags of columns
// are left out unless full.
func (s *Service) view(p model.Principal, res model.Resource, full bool) Asset {
	a := Asset{Name: res.Name, Type: res.Type, Format: res.Format, DataClass: res.DataClass, Owner: s.OwnerOf(res.Name), Comment: res.Comment, Tags: maps.Clone(res.Tags)}
	_, d := s.Authz.Read(p, res.Name, nil)
	a.Readable = d.Allow
	a.Filtered = len(d.RowFilters) > 0
	if res.Type == uploads.TypeFile {
		// A file cannot be filtered or masked: a policy that would do either refuses it whole.
		a.Readable, a.Filtered = d.Allow && len(d.RowFilters) == 0 && len(d.Masks) == 0, false
	}
	for _, c := range res.Columns {
		ac := AssetColumn{Name: c.Name}
		if _, masked := d.Masks[c.Name]; masked || !d.Allow {
			ac.Masked = masked
		} else {
			ac.Type = c.Type
			if full {
				ac.Comment, ac.Tags = c.Comment, maps.Clone(c.Tags)
			}
		}
		a.Columns = append(a.Columns, ac)
	}
	return a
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
	a := s.view(c.Principal, res, true)
	if s.Files != nil && res.Type == uploads.TypeFile {
		f, err := s.Files.Get(ctx, c.Principal, name)
		switch {
		case err == nil:
			a.File = &AssetFile{FileName: f.FileName, Folder: f.Folder, Size: f.Size}
			if !f.Created.IsZero() {
				a.File.Created = f.Created.UTC().Format(time.RFC3339)
			}
		case !errors.Is(err, uploads.ErrNotFound):
			slog.Warn("the facts of a file could not be read", "object", name, "err", err)
		}
	}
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

// RecordRefusedTool records a call to a tool that the caller is not allowed to use.
func (s *Service) RecordRefusedTool(ctx context.Context, c Caller, tool string) error {
	name := tool
	if !model.ValidID(tool) || len(tool) > 64 {
		name = "(invalid name)"
	}
	return s.Record(ctx, c, "refused_tool", name, "deny", time.Now(), map[string]any{"reason": "tool is not enabled for this agent"})
}
