package uploads

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sanyaden/ostrog/internal/audit"
	"github.com/sanyaden/ostrog/internal/authz"
	"github.com/sanyaden/ostrog/internal/grants"
	"github.com/sanyaden/ostrog/internal/model"
	"github.com/sanyaden/ostrog/internal/policy"
	"github.com/sanyaden/ostrog/internal/tags"
	"github.com/sanyaden/ostrog/internal/testenv"
)

var ctx = context.Background()

var (
	ann      = model.Principal{ID: "ann", Kind: model.KindUser, Groups: []string{"makers", "staff"}}
	rob      = model.Principal{ID: "rob", Kind: model.KindUser, Groups: []string{"staff"}}
	stranger = model.Principal{ID: "sam", Kind: model.KindUser}
)

const policies = `version: 1
policies:
  - id: no-personal
    match: {min_data_class: personal}
    effect: deny
    unless: {groups_any: [makers]}
  - id: internal-rows
    match: {data_classes: [internal]}
    effect: row_filter
    row_filter: "owner = ${principal.id}"
    unless: {groups_any: [makers]}
tests:
  - name: denied
    principal: {id: x, kind: user}
    resource: {name: lake.docs.a, data_class: personal}
    expect: {allow: false}
  - name: filtered
    principal: {id: x, kind: user}
    resource: {name: lake.docs.a, data_class: internal}
    expect: {allow: true, row_filters: ["owner = 'x'"]}
`

type env struct {
	*Service
	reg     *tags.Registry
	grants  *grants.Store
	log     *audit.Log
	dir     string
	records []string
	down    bool
}

func setup(t *testing.T, log *audit.Log, postgres bool) *env {
	t.Helper()
	reg, err := tags.NewRegistry(tags.Config{SchemaDefaults: map[string]string{"lake.docs": "internal"}, SchemaMax: map[string]string{"lake.docs": "personal"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	g := grants.NewStore(nil, nil)
	if err := g.Load(grants.Seed{Owners: map[string]string{"lake": "user:root"}, Grants: []grants.SeedGrant{
		{Securable: "lake.docs", Grantee: "group:makers", Privileges: []grants.Privilege{grants.CreateVolume}},
		{Securable: "lake.bare", Grantee: "group:makers", Privileges: []grants.Privilege{grants.CreateVolume}},
		{Securable: "lake.docs", Grantee: "group:staff", Privileges: []grants.Privilege{grants.Select}},
	}}); err != nil {
		t.Fatal(err)
	}
	ps := policy.NewStore(reg.Classes())
	if _, err := ps.Apply([]byte(policies)); err != nil {
		t.Fatal(err)
	}
	e := &env{reg: reg, grants: g, log: log, dir: t.TempDir()}
	store, err := NewDir(filepath.Join(e.dir, "files"))
	if err != nil {
		t.Fatal(err)
	}
	e.Service, err = New(ctx, log.DB(), postgres, &authz.Authorizer{Grants: g, Objects: reg, Policies: ps}, store,
		func(_ context.Context, action, actor, object, decision, detail string) error {
			if e.down {
				return errors.New("down")
			}
			e.records = append(e.records, action+"|"+actor+"|"+object+"|"+decision+"|"+detail)
			return nil
		})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func sqlite(t *testing.T) *env {
	t.Helper()
	log, err := audit.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	return setup(t, log, false)
}

func (e *env) files(t *testing.T) int {
	t.Helper()
	list, err := os.ReadDir(filepath.Join(e.dir, "files"))
	if err != nil {
		t.Fatal(err)
	}
	return len(list)
}

func exercise(t *testing.T, e *env) {
	t.Helper()
	// Scenario: Upload into an allowed space - registered with the class and the user as owner, audited.
	f, err := e.Upload(ctx, ann, Request{Schema: "lake.docs", FileName: `C:\data\Price list (2026).CSV`, Description: "Prices"}, strings.NewReader("a,b\n1,2\n"))
	if err != nil {
		t.Fatal(err)
	}
	if f.Object != "lake.docs.Price_list_2026" || f.FileName != "Price list (2026).CSV" || f.Size != 8 || len(f.SHA256) != 64 || f.Owner != "user:ann" {
		t.Fatalf("%+v", f)
	}
	res, ok := e.reg.Get(f.Object)
	if !ok || res.Type != TypeFile || res.DataClass != "internal" || res.Comment != "Prices" || e.grants.Owner(f.Object) != "user:ann" {
		t.Fatalf("%+v", res)
	}
	if len(e.records) != 1 || !strings.HasPrefix(e.records[0], "upload.create|user:ann|lake.docs.Price_list_2026|allow|web-upload: Price list (2026).CSV, 8 bytes, sha256 ") {
		t.Fatalf("%v", e.records)
	}
	// The owner reads it back; the read is on record.
	got, body, err := e.Open(ctx, ann, f.Object)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(body)
	_ = body.Close()
	if string(b) != "a,b\n1,2\n" || got.SHA256 != f.SHA256 || !got.Created.Equal(f.Created) {
		t.Fatalf("%q %+v", b, got)
	}
	// A reader whose rows a policy would filter cannot have the file: it cannot be filtered.
	if _, _, err := e.Open(ctx, rob, f.Object); !errors.Is(err, ErrDenied) {
		t.Fatalf("%v", err)
	}
	if _, _, err := e.Open(ctx, stranger, f.Object); !errors.Is(err, ErrNotFound) {
		t.Fatalf("%v", err)
	}
	if _, err := e.Get(ctx, rob, "lake.docs.absent"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("%v", err)
	}
	if n := len(e.records); n != 3 || !strings.HasPrefix(e.records[2], "upload.read|user:rob|"+f.Object+"|deny") {
		t.Fatalf("%v", e.records)
	}
	// A chosen name and class.
	p, err := e.Upload(ctx, ann, Request{Schema: "lake.docs", Name: "people", Class: "personal", FileName: "people.json"}, strings.NewReader("{}"))
	if err != nil || p.Object != "lake.docs.people" {
		t.Fatalf("%+v %v", p, err)
	}
	if res, _ := e.reg.Get(p.Object); res.DataClass != "personal" {
		t.Fatalf("%+v", res)
	}
	if e.MayRead(rob, p.Object) || !e.MayRead(ann, p.Object) {
		t.Fatal("a policy decides who reads the file")
	}
	// The same name again.
	if _, err := e.Upload(ctx, ann, Request{Schema: "lake.docs", Name: "people", FileName: "other.json"}, strings.NewReader("{}")); !errors.Is(err, ErrExists) {
		t.Fatalf("%v", err)
	}
	if e.files(t) != 2 {
		t.Fatalf("%d files", e.files(t))
	}
}

func TestUploadsInSQLite(t *testing.T) {
	e := sqlite(t)
	exercise(t, e)

	// Scenario: Class above the schema's limit - refused.
	// Scenario: No privilege in the space - refused and audited.
	for name, c := range map[string]struct {
		p    model.Principal
		req  Request
		want error
	}{
		"class above the limit": {ann, Request{Schema: "lake.docs", FileName: "a.csv", Class: "restricted"}, ErrInvalid},
		"unknown class":         {ann, Request{Schema: "lake.docs", FileName: "a.csv", Class: "secret"}, ErrInvalid},
		"no default class":      {ann, Request{Schema: "lake.bare", FileName: "a.csv"}, ErrInvalid},
		"type":                  {ann, Request{Schema: "lake.docs", FileName: "a.exe"}, ErrInvalid},
		"no type":               {ann, Request{Schema: "lake.docs", FileName: "README"}, ErrInvalid},
		"no file name":          {ann, Request{Schema: "lake.docs"}, ErrInvalid},
		"name":                  {ann, Request{Schema: "lake.docs", Name: "a b", FileName: "a.csv"}, ErrInvalid},
		"nothing left of name":  {ann, Request{Schema: "lake.docs", FileName: "….csv"}, ErrInvalid},
		"description":           {ann, Request{Schema: "lake.docs", FileName: "a.csv", Description: strings.Repeat("x", MaxDescription+1)}, ErrInvalid},
		"no privilege":          {rob, Request{Schema: "lake.docs", FileName: "a.csv"}, ErrForbidden},
		"unknown schema":        {ann, Request{Schema: "lake.nope", FileName: "a.csv"}, ErrForbidden},
		"not a schema":          {ann, Request{Schema: "lake", FileName: "a.csv"}, ErrForbidden},
		"an agent":              {model.Principal{ID: "bot", Kind: model.KindServicePrincipal, Groups: []string{"makers"}, OnBehalfOf: &ann}, Request{Schema: "lake.docs", FileName: "a.csv"}, ErrForbidden},
	} {
		if _, err := e.Upload(ctx, c.p, c.req, strings.NewReader("x")); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	refused := 0
	for _, r := range e.records {
		if strings.HasPrefix(r, "upload.refused|") {
			refused++
		}
	}
	if refused != 4 || e.files(t) != 2 {
		t.Fatalf("%d refusals on record, %d files", refused, e.files(t))
	}
	// A file over the limit leaves nothing behind.
	e.MaxBytes = 4
	if _, err := e.Upload(ctx, ann, Request{Schema: "lake.docs", FileName: "big.csv"}, strings.NewReader("12345")); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("%v", err)
	}
	if _, err := e.Upload(ctx, ann, Request{Schema: "lake.docs", FileName: "fits.csv"}, strings.NewReader("1234")); err != nil {
		t.Fatal(err)
	}
	e.Extensions = []string{"bin"}
	if _, err := e.Upload(ctx, ann, Request{Schema: "lake.docs", FileName: "a.csv"}, strings.NewReader("1")); !errors.Is(err, ErrInvalid) {
		t.Fatalf("%v", err)
	}
	if n, ext := (&Service{}).Limits(); n != DefaultMaxBytes || len(ext) != len(DefaultExtensions) {
		t.Fatal(n, ext)
	}
	// Audit storage is down: nothing is kept, and a refusal is not answered either.
	e.Extensions = nil
	e.down = true
	if _, err := e.Upload(ctx, ann, Request{Schema: "lake.docs", FileName: "late.csv"}, strings.NewReader("1")); !errors.Is(err, ErrAudit) {
		t.Fatalf("%v", err)
	}
	if _, ok := e.reg.Get("lake.docs.late"); ok || e.files(t) != 3 || e.taken(ctx, "lake.docs.late") {
		t.Fatal("an upload that could not be recorded left something behind")
	}
	if _, err := e.Upload(ctx, rob, Request{Schema: "lake.docs", FileName: "a.csv"}, strings.NewReader("1")); !errors.Is(err, ErrAudit) {
		t.Fatalf("%v", err)
	}
	for _, who := range []model.Principal{ann, rob} {
		if _, _, err := e.Open(ctx, who, "lake.docs.Price_list_2026"); !errors.Is(err, ErrAudit) {
			t.Fatalf("%v", err)
		}
	}
	e.down = false

	// A restart, or another process: the stored uploads are objects again, with their owners.
	again := setup(t, e.log, false)
	again.Store = e.Store
	if _, ok := again.reg.Get("lake.docs.people"); ok {
		t.Fatal("not loaded yet")
	}
	if err := again.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if err := again.Load(ctx); err != nil {
		t.Fatalf("loading twice: %v", err)
	}
	res, ok := again.reg.Get("lake.docs.people")
	if !ok || res.DataClass != "personal" || again.grants.Owner("lake.docs.people") != "user:ann" || again.reg.Len() != 3 {
		t.Fatalf("%+v", res)
	}
	if _, body, err := again.Open(ctx, ann, "lake.docs.people"); err != nil {
		t.Fatal(err)
	} else {
		_ = body.Close()
	}
	// A stored upload that can no longer be registered is reported, and the others load.
	strict := setup(t, e.log, false)
	strict.reg, _ = tags.NewRegistry(tags.Config{SchemaMax: map[string]string{"lake.docs": "internal"}}, nil)
	strict.Authz.Objects = strict.reg
	if err := strict.Load(ctx); err == nil || !strings.Contains(err.Error(), "lake.docs.people") || strict.reg.Len() != 2 {
		t.Fatalf("%v", err)
	}
	// The bytes are gone though the row is there: an error, not an empty file.
	_ = e.Store.Delete(ctx, mustKey(t, e, "lake.docs.people"))
	if _, _, err := e.Open(ctx, ann, "lake.docs.people"); err == nil {
		t.Fatal("missing bytes")
	}
	if _, err := e.log.DB().ExecContext(ctx, `UPDATE uploads SET created = 'junk'`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Get(ctx, ann, "lake.docs.people"); err == nil {
		t.Fatal("unreadable time")
	}
	if err := e.Load(ctx); err == nil {
		t.Fatal("unreadable time")
	}
	e.SetClock(nil)
	(&Service{}).record(ctx, "x", ann, "", "allow", "") //nolint:errcheck // no recorder, no panic
	if got := (&Service{postgres: true}).q("a = ? AND b = ?"); got != "a = $1 AND b = $2" {
		t.Fatal(got)
	}
}

func mustKey(t *testing.T, e *env, object string) string {
	t.Helper()
	var key string
	if err := e.log.DB().QueryRowContext(ctx, `SELECT store_key FROM uploads WHERE object = '`+object+`'`).Scan(&key); err != nil {
		t.Fatal(err)
	}
	return key
}

func TestUploadsInPostgres(t *testing.T) {
	log, err := audit.OpenPostgres(ctx, testenv.PostgresSchema(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	e := setup(t, log, true)
	exercise(t, e)
	again := setup(t, log, true) // a second process finds the table
	if err := again.Load(ctx); err != nil || again.reg.Len() != 2 {
		t.Fatalf("%v", err)
	} // Scenario: another replica - the stored restore period is read by every process.
	if g, err := e.SetGrace(ctx, "user:op", 3); err != nil || *g.SettingDays != 3 {
		t.Fatalf("%+v %v", g, err)
	}
	if g, err := e.SetGrace(ctx, "user:op", 4); err != nil || *g.SettingDays != 4 {
		t.Fatalf("%+v %v", g, err)
	}
	if g, err := again.GraceSetting(ctx); err != nil || g.Source != SourceSetting || g.Seconds != 4*86400 {
		t.Fatalf("%+v %v", g, err)
	}
	if g, err := again.ResetGrace(ctx, "user:op"); err != nil || g.Source != SourceDefault {
		t.Fatalf("%+v %v", g, err)
	}
	if g, err := e.GraceSetting(ctx); err != nil || g.Source != SourceDefault {
		t.Fatalf("%+v %v", g, err)
	}
}

func TestTheDirectoryStore(t *testing.T) {
	if _, err := NewDir(""); err == nil {
		t.Fatal("no directory")
	}
	blocked := filepath.Join(t.TempDir(), "file")
	_ = os.WriteFile(blocked, nil, 0o600)
	if _, err := NewDir(filepath.Join(blocked, "under")); err == nil {
		t.Fatal("a directory that cannot be made")
	}
	root := t.TempDir()
	d, err := NewDir(root)
	if err != nil {
		t.Fatal(err)
	}
	const key = "0123456789abcdef0123456789abcdef"
	// A key is never a path.
	for _, bad := range []string{"", "../x", "a/b", strings.Repeat("g", 32), key + "0"} {
		if _, _, err := d.Put(ctx, bad, strings.NewReader("x"), 10); err == nil {
			t.Errorf("Put %q", bad)
		}
		if _, err := d.Open(ctx, bad); err == nil {
			t.Errorf("Open %q", bad)
		}
		if err := d.Delete(ctx, bad); err == nil {
			t.Errorf("Delete %q", bad)
		}
	}
	n, sum, err := d.Put(ctx, key, strings.NewReader("hello"), 5)
	if err != nil || n != 5 || sum != "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824" {
		t.Fatalf("%d %s %v", n, sum, err)
	}
	info, _ := os.Stat(filepath.Join(root, key))
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("%v", info.Mode())
	}
	if _, _, err := d.Put(ctx, "ffffffffffffffffffffffffffffffff", strings.NewReader("hello!"), 5); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("%v", err)
	}
	if _, _, err := d.Put(ctx, "ffffffffffffffffffffffffffffffff", failing{}, 5); err == nil {
		t.Fatal("a reader that fails")
	}
	if list, _ := os.ReadDir(root); len(list) != 1 {
		t.Fatalf("nothing is left of a refused file: %v", list)
	}
	if err := d.Delete(ctx, key); err != nil {
		t.Fatal(err)
	}
	if err := d.Delete(ctx, key); err != nil {
		t.Fatalf("deleting what is gone: %v", err)
	}
	if _, err := d.Open(ctx, key); err == nil {
		t.Fatal("gone")
	}
	_ = os.RemoveAll(root)
	if _, _, err := d.Put(ctx, key, strings.NewReader("x"), 5); err == nil {
		t.Fatal("a directory that is gone")
	}
}

type failing struct{}

func (failing) Read([]byte) (int, error) { return 0, errors.New("broken") }

func TestNewOnAClosedDatabase(t *testing.T) {
	log, _ := audit.Open(":memory:")
	_ = log.Close()
	if _, err := New(ctx, log.DB(), false, nil, nil, nil); err == nil {
		t.Fatal("closed database")
	}
}

func TestObjectNamesFromFileNames(t *testing.T) {
	for in, want := range map[string]string{
		"Top pages.csv": "Top_pages", "нові ціни.csv": "novi_tsiny", "Звіт за грудень (2026).pdf": "zvit_za_hruden_2026", "Об'єкти й ґанок.txt": "obiekty_i_ganok",
		"и\u0306од.csv": "iod", "Ії\u0308.csv": "ii",
	} {
		if got := nameFrom(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	if got := nameFrom("価格.csv"); !strings.HasPrefix(got, "file_") || len(got) != 13 {
		t.Errorf("a name in another script: %q", got)
	}
}

// Folders and new contents, on whichever database the service has.
func exerciseContents(t *testing.T, e *env) {
	ctx := context.Background()
	ann := model.Principal{ID: "ann", Kind: model.KindUser, Groups: []string{"makers"}}
	if _, err := e.Upload(ctx, ann, Request{Schema: "lake.docs", FileName: "v.csv", Folder: "a"}, strings.NewReader("x,y\n1,2\n")); err != nil {
		t.Fatal(err)
	}
	if f, err := e.Move(ctx, ann, "lake.docs.v", "a/b"); err != nil || f.Folder != "a/b" {
		t.Fatalf("%+v %v", f, err)
	}
	if f, err := e.Replace(ctx, ann, "lake.docs.v", "v2.csv", strings.NewReader("z\n1\n")); err != nil || f.Version != 2 || f.ChangedBy != "user:ann" {
		t.Fatalf("%+v %v", f, err)
	}
	before := e.files(t)
	e.Record = func(context.Context, string, string, string, string, string) error { return errors.New("down") }
	if _, err := e.Replace(ctx, ann, "lake.docs.v", "v3.csv", strings.NewReader("q\n")); !errors.Is(err, ErrAudit) || e.files(t) != before {
		t.Fatalf("no record, nothing kept: %v", err)
	}
	e.Record = nil
	list, err := e.Contents(ctx, ann, "lake.docs.v")
	if err != nil || len(list) != 2 || list[1].FileName != "v.csv" || list[1].By != "user:ann" {
		t.Fatalf("%+v %v", list, err)
	}
	e.SetClock(func() time.Time { return time.Now().Add(-90 * 24 * time.Hour) })
	if _, err := e.Delete(ctx, ann, "lake.docs.v"); err != nil {
		t.Fatal(err)
	}
	e.SetClock(time.Now)
	if _, err := e.Purge(ctx); err != nil || e.files(t) != before-2 {
		t.Fatalf("both contents are removed for good: %v, %d files", err, e.files(t))
	}
}

func TestContentsInSQLite(t *testing.T) { exerciseContents(t, sqlite(t)) }

func TestContentsInPostgres(t *testing.T) {
	log, err := audit.OpenPostgres(context.Background(), testenv.PostgresSchema(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	exerciseContents(t, setup(t, log, true))
}
