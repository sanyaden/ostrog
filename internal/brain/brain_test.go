package brain

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/sanyaden/ostrog/internal/audit"
)

var ctx = context.Background()

type fakeQuerier struct {
	user, agent, sql string
	maxRows          int
	res              Result
	err              error
}

func (f *fakeQuerier) Query(_ context.Context, user, agent, sql string, maxRows int) (Result, error) {
	f.user, f.agent, f.sql, f.maxRows = user, agent, sql, maxRows
	return f.res, f.err
}

// Scenario: Search.
func TestSearchReturnsOnlyWhatBothMaySee(t *testing.T) {
	svc, log := service(t)
	got, err := svc.Search(ctx, callerFor(webUser), "", 0)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, a := range got {
		names = append(names, a.Name)
	}
	if strings.Join(names, ",") != "main.sales.orders,main.web.pages" {
		t.Fatalf("a staff user through the agent sees sales and web only, got %v", names)
	}
	if !got[0].Filtered || !got[0].Readable {
		t.Fatalf("orders are readable with a row filter: %+v", got[0])
	}
	got, _ = svc.Search(ctx, callerFor(hrUser), "CANDIDATES", 5)
	if len(got) != 1 || got[0].Name != "main.hr.candidates" {
		t.Fatalf("hr user finds candidates: %+v", got)
	}
	c := got[0]
	// The agent only holds BROWSE on hr, so the pair cannot read: columns are named, not described.
	if c.Readable || c.Columns[0].Type != "" || c.Columns[1].Type != "" {
		t.Fatalf("columns of an unreadable object are not described beyond their names: %+v", c)
	}
	if got, _ := svc.Search(ctx, callerFor(webUser), "email", 10); len(got) != 0 {
		t.Fatal("a column of an invisible object must not be findable")
	}
	if got, _ := svc.Search(ctx, callerFor(webUser), "", 1); len(got) != 1 {
		t.Fatal("limit")
	}
	recs := records(t, log, audit.Filter{Action: "mcp.search_assets"})
	if len(recs) != 4 || recs[0].Actor != "sp:agent-1" || recs[0].OnBehalfOf != "user:w1" || recs[0].RequestID != "sess-1" ||
		!strings.Contains(string(recs[1].Details), `"query":"candidates"`) || !strings.Contains(string(recs[0].Details), "duration_ms") {
		t.Fatalf("search must be traced: %+v", recs)
	}
}

func TestMaskedColumnsAreNamedOnly(t *testing.T) {
	svc, _ := service(t)
	// Give the agent SELECT on hr so the read is allowed and the mask shows.
	root := callerFor(hrUser).Principal
	root.OnBehalfOf = nil
	owner := hrUser
	owner.ID = "root"
	if err := svc.Authz.Grants.Grant(owner, "main.hr", "group:agents", "SELECT"); err != nil {
		t.Fatal(err)
	}
	c := callerFor(hrUser)
	c.Principal.Groups = []string{"agents", "hr"}
	a, err := svc.Get(ctx, c, "main.hr.candidates")
	if err != nil {
		t.Fatal(err)
	}
	if !a.Readable || a.Columns[0].Type != "string" || a.Columns[0].Masked {
		t.Fatalf("unmasked column is described: %+v", a)
	}
	if !a.Columns[1].Masked || a.Columns[1].Type != "" || a.Columns[1].Name != "email" {
		t.Fatalf("a masked column is not described beyond its name: %+v", a.Columns[1])
	}
}

func TestGetHidesInvisibleObjectsAndAudits(t *testing.T) {
	svc, log := service(t)
	for _, name := range []string{"main.finance.ledger", "main.nope.missing", "not a name"} {
		if _, err := svc.Get(ctx, callerFor(webUser), name); !errors.Is(err, ErrNotFound) {
			t.Fatalf("%s: an invisible object and a missing one look the same, got %v", name, err)
		}
	}
	a, err := svc.Get(ctx, callerFor(webUser), "main.web.pages")
	if err != nil || !a.Readable || a.Comment != "Public pages" {
		t.Fatalf("get: %+v %v", a, err)
	}
	recs := records(t, log, audit.Filter{Action: "mcp.get_asset"})
	if len(recs) != 4 || recs[0].Decision != "deny" || recs[0].Object != "main.finance.ledger" || recs[2].Object != "(invalid name)" || recs[3].Decision != "allow" {
		t.Fatalf("get must be traced: %+v", recs)
	}
}

func TestQueryRunsAsUserNamingAgentAndIsTraced(t *testing.T) {
	svc, log := service(t)
	q := &fakeQuerier{res: Result{Columns: []string{"n"}, Rows: [][]any{{1}, {2}}}}
	svc.Querier = q
	res, err := svc.Query(ctx, callerFor(webUser), "SELECT n FROM t WHERE token = 'hunter2' AND name = 'O''Brien'", 0)
	if err != nil || len(res.Rows) != 2 {
		t.Fatalf("query: %+v %v", res, err)
	}
	if q.user != "w1" || q.agent != "agent-1" || q.maxRows != 100 {
		t.Fatalf("the query must run as the user and name the agent: %+v", q)
	}
	if _, err := svc.Query(ctx, callerFor(webUser), "select 1", 5000); err != nil || q.maxRows != 100 {
		t.Fatal("an oversized row limit falls back to the default")
	}
	recs := records(t, log, audit.Filter{Action: "mcp.query"})
	d := string(recs[0].Details)
	if recs[0].Decision != "allow" || strings.Contains(d, "hunter2") || strings.Contains(d, "Brien") ||
		!strings.Contains(d, "token = '?' AND name = '?'") || !strings.Contains(d, `"rows":2`) {
		t.Fatalf("arguments are traced with literals removed: %s", d)
	}
	q.err, q.res = errors.New("trino: Access Denied"), Result{}
	if _, err := svc.Query(ctx, callerFor(webUser), "select * from secret", 10); err == nil {
		t.Fatal("gateway error must be returned")
	}
	recs = records(t, log, audit.Filter{Action: "mcp.query", Decision: "error"})
	if len(recs) != 1 || !strings.Contains(string(recs[0].Details), "Access Denied") {
		t.Fatalf("failed queries are traced: %+v", recs)
	}
}

func TestQueryRefusals(t *testing.T) {
	svc, log := service(t)
	if _, err := svc.Query(ctx, callerFor(webUser), "select 1", 10); err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Fatalf("without a gateway: %v", err)
	}
	svc.Querier = &fakeQuerier{}
	if _, err := svc.Query(ctx, callerFor(webUser), "   ", 10); err == nil {
		t.Fatal("empty sql accepted")
	}
	if _, err := svc.Query(ctx, callerFor(webUser), strings.Repeat("x", MaxSQLBytes+1), 10); err == nil {
		t.Fatal("oversized sql accepted")
	}
	if _, err := svc.Query(ctx, Caller{Principal: webUser}, "select 1", 10); err == nil {
		t.Fatal("a query without an agent acting for a user must be refused")
	}
	res, err := svc.Query(ctx, callerFor(webUser), "select 1", 10)
	if err != nil || res.Columns == nil || res.Rows == nil {
		t.Fatalf("an empty result is an empty list, not null: %+v %v", res, err)
	}
	recs := records(t, log, audit.Filter{Action: "mcp.query", Decision: "deny"})
	if len(recs) != 4 || len(recs[2].Details) > 6000 {
		t.Fatalf("refusals are traced and long sql is clipped: %d records", len(recs))
	}
}

func TestLineageIsAuthorizedAndTraced(t *testing.T) {
	svc, log := service(t)
	if _, err := svc.Lineage(ctx, callerFor(webUser), "main.web.pages"); !errors.Is(err, ErrNoLineage) {
		t.Fatalf("got %v", err)
	}
	if _, err := svc.Lineage(ctx, callerFor(webUser), "main.finance.ledger"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("lineage of an invisible object must not confirm it exists, got %v", err)
	}
	if _, err := svc.Lineage(ctx, callerFor(webUser), "x"); !errors.Is(err, ErrNotFound) {
		t.Fatal("invalid name")
	}
	if recs := records(t, log, audit.Filter{Action: "mcp.get_lineage"}); len(recs) != 3 {
		t.Fatalf("lineage calls are traced: %+v", recs)
	}
}

// Scenario: Write not allowed (the recording side).
func TestRefusedToolIsRecorded(t *testing.T) {
	svc, log := service(t)
	if err := svc.RecordRefusedTool(ctx, callerFor(webUser), "delete_table"); err != nil {
		t.Fatal(err)
	}
	_ = svc.RecordRefusedTool(ctx, callerFor(webUser), "bad name\n")
	recs := records(t, log, audit.Filter{Action: "mcp.refused_tool"})
	if len(recs) != 2 || recs[0].Object != "delete_table" || recs[0].Decision != "deny" || recs[1].Object != "(invalid name)" {
		t.Fatalf("got %+v", recs)
	}
}

// Scenario: Trace an agent session.
func TestSessionCallsAreListedInOrder(t *testing.T) {
	svc, log := service(t)
	c := callerFor(webUser)
	c.Session = "session-42"
	_, _ = svc.Search(ctx, c, "pages", 0)
	_, _ = svc.Get(ctx, c, "main.web.pages")
	_, _ = svc.Query(ctx, c, "select 1", 0)
	other := callerFor(webUser)
	other.Session = "session-43"
	_, _ = svc.Get(ctx, other, "main.web.pages")
	recs := records(t, log, audit.Filter{RequestID: "session-42"})
	var tools []string
	for _, r := range recs {
		tools = append(tools, r.Action)
	}
	if strings.Join(tools, ",") != "mcp.search_assets,mcp.get_asset,mcp.query" {
		t.Fatalf("calls of one session in order: %v", tools)
	}
}

// No audit, no answer.
func TestAuditFailureWithholdsResults(t *testing.T) {
	svc, log := service(t)
	svc.Querier = &fakeQuerier{res: Result{Rows: [][]any{{"secret"}}}}
	_ = log.Close()
	if got, err := svc.Search(ctx, callerFor(webUser), "", 0); !errors.Is(err, ErrAudit) || got != nil {
		t.Fatalf("search: %v %v", got, err)
	}
	if got, err := svc.Get(ctx, callerFor(webUser), "main.web.pages"); !errors.Is(err, ErrAudit) || got.Name != "" {
		t.Fatalf("get: %v %v", got, err)
	}
	if _, err := svc.Get(ctx, callerFor(webUser), "main.finance.ledger"); !errors.Is(err, ErrAudit) {
		t.Fatalf("denied get: %v", err)
	}
	if got, err := svc.Query(ctx, callerFor(webUser), "select 1", 0); !errors.Is(err, ErrAudit) || len(got.Rows) != 0 {
		t.Fatalf("query: %v %v", got, err)
	}
	if _, err := svc.Query(ctx, callerFor(webUser), "", 0); !errors.Is(err, ErrAudit) {
		t.Fatalf("refused query: %v", err)
	}
	if _, err := svc.Lineage(ctx, callerFor(webUser), "main.web.pages"); !errors.Is(err, ErrAudit) {
		t.Fatalf("lineage: %v", err)
	}
	if _, err := svc.Lineage(ctx, callerFor(webUser), "main.finance.ledger"); !errors.Is(err, ErrAudit) {
		t.Fatalf("denied lineage: %v", err)
	}
	if err := svc.RecordRefusedTool(ctx, callerFor(webUser), "x"); !errors.Is(err, ErrAudit) {
		t.Fatalf("refused tool: %v", err)
	}
	svc.Audit = nil
	if _, err := svc.Search(ctx, callerFor(webUser), "", 0); err != nil {
		t.Fatal("without an audit log configured the service still answers")
	}
}

func TestRedactSQL(t *testing.T) {
	for in, want := range map[string]string{
		"select 1":                           "select 1",
		"select * from t where a = 'x'":      "select * from t where a = '?'",
		"where a = 'it''s' and b = ''":       "where a = '?' and b = '?'",
		`select "col'name" from t`:           `select "col'name" from t`,
		"where a = 'x' or b = 'y' -- 'z'":    "where a = '?' or b = '?' -- '?'",
		"select '" + strings.Repeat("s", 50): "select '" + strings.Repeat("s", 50),
	} {
		if got := RedactSQL(in); got != want {
			t.Errorf("RedactSQL(%q) = %q, want %q", in, got, want)
		}
	}
	if got := RedactSQL(strings.Repeat("x", 10000)); len(got) > maxLoggedText+4 {
		t.Fatalf("long sql must be clipped, got %d bytes", len(got))
	}
}
