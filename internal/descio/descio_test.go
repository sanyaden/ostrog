package descio

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/sanyaden/ostrog/internal/audit"
	"github.com/sanyaden/ostrog/internal/authz"
	"github.com/sanyaden/ostrog/internal/changereq"
	"github.com/sanyaden/ostrog/internal/changerules"
	"github.com/sanyaden/ostrog/internal/grants"
	"github.com/sanyaden/ostrog/internal/model"
	"github.com/sanyaden/ostrog/internal/policy"
	"github.com/sanyaden/ostrog/internal/tags"
)

var ctx = context.Background()

var (
	owner    = model.Principal{ID: "olga", Kind: model.KindUser}
	reader   = model.Principal{ID: "rob", Kind: model.KindUser, Groups: []string{"staff"}}
	stranger = model.Principal{ID: "sam", Kind: model.KindUser}
)

const policies = `version: 1
policies:
  - id: mask-email
    match: {column_tags: {pii: email}}
    effect: mask
    mask: "NULL"
    unless: {principals: ["user:olga"]}
tests:
  - name: masked
    principal: {id: x, kind: user}
    resource: {name: shop.web.users, data_class: public, columns: [{name: email, tags: {pii: email}}]}
    expect: {allow: true, masks: {email: "NULL"}}
`

const rules = `version: 1
rules:
  - {name: personal-waits, actions: [description], classes: [personal], outcome: wait, approver: security}
  - {name: frozen, actions: [description], tags: {domain: frozen}, outcome: refuse}
  - {name: direct, actions: [description, tag], outcome: apply}
tests:
  - change: {action: description, class: personal, actor: {kind: person}}
    expect: {outcome: wait, approver: security}
  - change: {action: description, class: public, tags: {domain: frozen}, actor: {kind: person}}
    expect: {outcome: refuse}
  - change: {action: description, class: public, actor: {kind: person}}
    expect: {outcome: apply}
`

type env struct {
	*Service
	reg      *tags.Registry
	versions int
	records  []string
}

func setup(t *testing.T) *env {
	t.Helper()
	reg, err := tags.NewRegistry(tags.Config{Tags: []tags.TagDef{{Key: "pii", Values: []string{"email"}}, {Key: "domain", Values: []string{"frozen"}}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []model.Resource{
		{Name: "shop.web.pages", Type: "table", DataClass: "public", Comment: "Pages", Columns: []model.Column{{Name: "title", Comment: "Title"}, {Name: "body"}}},
		{Name: "shop.web.users", Type: "table", DataClass: "public", Comment: "=Users", Columns: []model.Column{{Name: "email", Comment: "Address", Tags: map[string]string{"pii": "email"}}}},
		{Name: "shop.web.people", Type: "table", DataClass: "personal", Comment: "People"},
		{Name: "shop.web.rules", Type: "table", DataClass: "public", Tags: map[string]string{"domain": "frozen"}},
		{Name: "shop.web.secret", Type: "table", DataClass: "public", Comment: "Hidden"},
		{Name: "shop.other.thing", Type: "table", DataClass: "public", Comment: "Elsewhere"},
	} {
		if _, err := reg.Register(r); err != nil {
			t.Fatal(err)
		}
	}
	g := grants.NewStore(nil, nil)
	var seed []grants.SeedGrant
	for _, n := range []string{"pages", "users", "people", "rules"} {
		seed = append(seed, grants.SeedGrant{Securable: "shop.web." + n, Grantee: "group:staff", Privileges: []grants.Privilege{grants.Select}})
	}
	if err := g.Load(grants.Seed{Owners: map[string]string{"shop": "user:olga"}, Grants: seed}); err != nil {
		t.Fatal(err)
	}
	ps := policy.NewStore(reg.Classes())
	if _, err := ps.Apply([]byte(policies)); err != nil {
		t.Fatal(err)
	}
	e := &env{reg: reg}
	reg.PersistWith(func(tags.Event) error { e.versions++; return nil })
	log, err := audit.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	a := &authz.Authorizer{Grants: g, Objects: reg, Policies: ps}
	record := func(action, actor, object, decision, detail string) {
		e.records = append(e.records, action+"|"+actor+"|"+decision+"|"+detail)
	}
	reqs, err := changereq.New(ctx, log.DB(), false, a, record)
	if err != nil {
		t.Fatal(err)
	}
	reqs.Rules = changerules.NewStore(reg.Classes())
	if _, err := reqs.Rules.ApplyIf([]byte(rules), nil); err != nil {
		t.Fatal(err)
	}
	e.Service = &Service{Authz: a, Requests: reqs, Record: record}
	return e
}

func TestExportListsWhatThePersonMaySee(t *testing.T) {
	e := setup(t)
	var buf bytes.Buffer
	if err := e.Export(owner, "shop.web", &buf); err != nil {
		t.Fatal(err)
	}
	want := `object,column,description
shop.web.pages,,Pages
shop.web.pages,title,Title
shop.web.pages,body,
shop.web.people,,People
shop.web.rules,,
shop.web.secret,,Hidden
shop.web.users,,'=Users
shop.web.users,email,Address
`
	if buf.String() != want {
		t.Fatalf("%s", buf.String())
	}
	// A reader gets only what they hold BROWSE on, and no description of a masked column.
	buf.Reset()
	if err := e.Export(reader, "shop.web", &buf); err != nil {
		t.Fatal(err)
	}
	got := buf.String()
	if strings.Contains(got, "secret") || !strings.Contains(got, "shop.web.users,email,\n") || !strings.Contains(got, "shop.web.pages,title,Title\n") {
		t.Fatalf("%s", got)
	}
	for _, schema := range []string{"shop.other", "shop.nope", "shop", "shop.web.pages", "sh op.web"} {
		if err := e.Export(reader, schema, &buf); !errors.Is(err, ErrNotFound) {
			t.Fatalf("%s: %v", schema, err)
		}
	}
	if len(e.records) != 2 || !strings.HasPrefix(e.records[0], "descriptions.export|user:olga|allow|5 objects") {
		t.Fatalf("%v", e.records)
	}
}

var file = "\xef\xbb\xbfObject, column ,Description,data_class,Tags,,owner\r\n" +
	"shop.web.pages,,Public pages,restricted,x=y,,user:rob\n" + // would change
	"shop.web.pages,title,Title,,,,\n" + // same
	"shop.web.pages,body,\"The text,\nin full\",,,,\n" + // would change, two lines
	"shop.web.pages,nope,x,,,,\n" + // no such column
	"shop.web.people,,Staff,,,,\n" + // waits for security
	"shop.web.rules,,Rules,,,,\n" + // refused by a rule
	"shop.web.secret,,x,,,,\n" + // hidden from a reader
	"shop.web.absent,,x,,,,\n" + // does not exist
	"shop.web.pages,,Again,,,,\n" + // repeated
	",,x,,,,\n" + // no object
	"shop.web.users,,'=SUM(1),,,,\n" + // the export's apostrophe comes off
	"shop.web.users,email," + strings.Repeat("x", tags.MaxDescription+1) + "\n" // short row, too long

func outcomes(res Result) string {
	var b strings.Builder
	for _, r := range res.Rows {
		fmt.Fprintf(&b, "%d:%s", r.Line, r.Outcome)
		if r.Reason != "" || r.Approver != "" {
			b.WriteString("(" + r.Reason + r.Approver + ")")
		}
		b.WriteString(" ")
	}
	return strings.TrimSpace(b.String())
}

func TestTrialRunWritesNothing(t *testing.T) {
	e := setup(t)
	res, err := e.Import(ctx, owner, []byte(file), true)
	if err != nil {
		t.Fatal(err)
	}
	// Scenario: Trial run - nothing is written, no version is created, and the answer lists the outcome of each row.
	want := "2:would_change 3:same 4:would_change 6:refused(no_column) 7:would_wait(security) 8:refused(rule) 9:would_change 10:refused(not_found) 11:refused(repeated) 12:refused(no_object) 13:would_change 14:refused(too_long)"
	if got := outcomes(res); got != want || !res.Trial {
		t.Fatalf("\n%s\n%s", got, want)
	}
	// Scenario: Class column in the file - the answer says the column was ignored.
	if strings.Join(res.Ignored, ",") != "data_class,owner,tags" {
		t.Fatalf("%v", res.Ignored)
	}
	if res.Counts[WouldChange] != 4 || res.Counts[Refused] != 6 || res.Counts[Same] != 1 || res.Counts[WouldWait] != 1 {
		t.Fatalf("%v", res.Counts)
	}
	if got, _ := e.reg.Get("shop.web.pages"); got.Comment != "Pages" || e.versions != 0 {
		t.Fatalf("%+v %d", got, e.versions)
	}
	if list, _ := e.Requests.List(ctx, owner, "shop.web.people"); len(list) != 0 {
		t.Fatalf("%+v", list)
	}
	// Scenario: Unknown or hidden object - both are reported with the same refusal.
	res, _ = e.Import(ctx, reader, []byte(file), true)
	if got := outcomes(res); !strings.Contains(got, "9:refused(not_found) 10:refused(not_found)") || !strings.HasPrefix(got, "2:refused(needs_modify) 3:refused(needs_modify)") {
		t.Fatal(got)
	}
	if res, _ := e.Import(ctx, stranger, []byte(file), true); res.Counts[Refused] != len(res.Rows) {
		t.Fatalf("%v", res.Counts)
	}
}

func TestRealImportAppliesWhatThePersonMayChange(t *testing.T) {
	e := setup(t)
	res, err := e.Import(ctx, owner, []byte(file), false)
	if err != nil {
		t.Fatal(err)
	}
	want := "2:changed 3:same 4:changed 6:refused(no_column) 7:waiting(security) 8:refused(rule) 9:changed 10:refused(not_found) 11:refused(repeated) 12:refused(no_object) 13:changed 14:refused(too_long)"
	if got := outcomes(res); got != want || res.Trial {
		t.Fatalf("\n%s\n%s", got, want)
	}
	pages, _ := e.reg.Get("shop.web.pages")
	users, _ := e.reg.Get("shop.web.users")
	people, _ := e.reg.Get("shop.web.people")
	if pages.Comment != "Public pages" || pages.Columns[1].Comment != "The text,\nin full" || users.Comment != "=SUM(1)" || people.Comment != "People" {
		t.Fatalf("%+v %+v %+v", pages, users, people)
	}
	// Each applied row is its own change with its own version; nothing but descriptions changed.
	if e.versions != 4 || pages.DataClass != "public" || len(pages.Tags) != 0 {
		t.Fatalf("%d %+v", e.versions, pages)
	}
	if list, _ := e.Requests.List(ctx, owner, "shop.web.people"); len(list) != 1 || list[0].Approver != "security" || *list[0].Value != "Staff" {
		t.Fatalf("%+v", list)
	}
	last := e.records[len(e.records)-1]
	if last != "descriptions.import|user:olga|allow|import of 12 rows: 4 changed, 1 waiting, 6 refused" {
		t.Fatal(last)
	}
	// The same file again changes nothing.
	res, _ = e.Import(ctx, owner, []byte(file), false)
	if res.Counts[Changed] != 0 || res.Counts[Same] != 5 || e.versions != 4 {
		t.Fatalf("%v", res.Counts)
	}
	// Scenario: Mixed rights - a reader's rows are refused and the import completes.
	res, err = e.Import(ctx, reader, []byte("object,description\nshop.web.pages,Mine\n"), false)
	if err != nil || outcomes(res) != "2:refused(needs_modify)" {
		t.Fatalf("%v %v", res, err)
	}
	// A column of the file can be removed again with an empty cell.
	if res, _ := e.Import(ctx, owner, []byte("object,column,description\nshop.web.pages,title,\n"), false); outcomes(res) != "2:changed" {
		t.Fatal(outcomes(res))
	}
}

func TestAStoreThatIsDownStopsTheImport(t *testing.T) {
	e := setup(t)
	// Scenario: Audit storage is down - no row is applied.
	e.reg.PersistWith(func(tags.Event) error { return errors.New("down") })
	res, err := e.Import(ctx, owner, []byte(file), false)
	if !errors.Is(err, tags.ErrNotStored) || len(res.Rows) != 0 {
		t.Fatalf("%v %v", res, err)
	}
	if got, _ := e.reg.Get("shop.web.pages"); got.Comment != "Pages" {
		t.Fatalf("%+v", got)
	}
}

func TestFilesThatAreRefusedWhole(t *testing.T) {
	e := setup(t)
	e.MaxBytes, e.MaxRows = 200, 2
	for name, c := range map[string]struct {
		src  string
		want error
	}{
		// Scenario: File over the limit - refused before any row is applied.
		"too many bytes": {"object,description\n" + strings.Repeat("x", 200), ErrTooLarge},
		"too many rows":  {"object,description\nshop.web.pages,A\nshop.web.pages,B\nshop.web.pages,C\n", ErrTooLarge},
		"empty":          {"", ErrFormat},
		"not utf-8":      {"object,description\n\xff\xfe", ErrFormat},
		"broken quotes":  {"object,description\n\"a,b\n", ErrFormat},
		"no object":      {"name,description\n", ErrFormat},
		"no description": {"object,column\n", ErrFormat},
		"twice":          {"object,description,Description\n", ErrFormat},
	} {
		if _, err := e.Import(ctx, owner, []byte(c.src), false); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if got, _ := e.reg.Get("shop.web.pages"); got.Comment != "Pages" || e.versions != 0 {
		t.Fatalf("%+v", got)
	}
	if b, r := (&Service{}).Limits(); b != DefaultMaxBytes || r != DefaultMaxRows {
		t.Fatal(b, r)
	}
	(&Service{}).record("x", owner, "", "allow", "") // no recorder, no panic
	if guard("'x") != "''x" || unguard("''x") != "'x" || unguard("'x") != "'x" || guard("-1") != "'-1" || unguard("'-1") != "-1" || guard("ok") != "ok" {
		t.Fatal("a spreadsheet formula is disarmed on export and restored on import")
	}
}
