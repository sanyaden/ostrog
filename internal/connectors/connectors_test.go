package connectors

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sanyaden/ostrog/internal/identity"
	"github.com/sanyaden/ostrog/internal/model"
	"github.com/sanyaden/ostrog/internal/tags"
)

func setup(t *testing.T) (*Registry, *[]Event, *identity.Directory) {
	t.Helper()
	ctx := context.Background()
	dir := identity.NewDirectory(nil)
	dir.Sync(ctx, identity.StaticProvider{Snap: identity.Snapshot{Users: []identity.SnapshotUser{{ID: "owner", Active: true}, {ID: "other", Active: true}, {ID: "third", Active: true}}}})
	if err := dir.RegisterServicePrincipal(identity.ServicePrincipal{ID: "conn-drive", Owner: "owner"}); err != nil {
		t.Fatal(err)
	}
	objs, err := tags.NewRegistry(tags.Config{SchemaMax: map[string]string{"main.public_web": "public"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var events []Event
	return NewRegistry(dir, objs, func(e Event) { events = append(events, e) }), &events, dir
}

func spec() Spec {
	return Spec{ID: "drive", Owner: "owner", ServicePrincipal: "conn-drive", Source: "file storage",
		TargetCatalog: "main", TargetSchema: "docs", DataClass: "internal", RetentionDays: 30, LegalBasis: "legitimate interest"}
}

var connPrincipal = model.Principal{ID: "conn-drive", Kind: model.KindServicePrincipal}

// Scenario: Write without a spec.
func TestWriteWithoutSpecRejected(t *testing.T) {
	r, events, _ := setup(t)
	if _, err := r.AuthorizeWrite(connPrincipal, "drive"); !errors.Is(err, ErrUnregistered) {
		t.Fatalf("want ErrUnregistered, got %v", err)
	}
	if _, err := r.RegisterObject(connPrincipal, "drive", "main.docs.files", nil); !errors.Is(err, ErrUnregistered) {
		t.Fatalf("an object from an unregistered connector must be rejected, got %v", err)
	}
	_, _ = r.AuthorizeWrite(connPrincipal, "bad id\n")
	ev := *events
	if len(ev) != 3 || ev[0].Action != "connector.write_rejected" || ev[0].Actor != "sp:conn-drive" || ev[2].Object != "(invalid id)" {
		t.Fatalf("rejections must be recorded: %+v", ev)
	}
}

func TestSpecFieldsRequired(t *testing.T) {
	r, _, _ := setup(t)
	mutations := map[string]func(*Spec){
		"legal basis":       func(s *Spec) { s.LegalBasis = " " },
		"owner":             func(s *Spec) { s.Owner = "" },
		"service principal": func(s *Spec) { s.ServicePrincipal = "" },
		"source":            func(s *Spec) { s.Source = "" },
		"catalog":           func(s *Spec) { s.TargetCatalog = "" },
		"schema":            func(s *Spec) { s.TargetSchema = "" },
		"class":             func(s *Spec) { s.DataClass = "" },
		"id":                func(s *Spec) { s.ID = "" },
		"retention":         func(s *Spec) { s.RetentionDays = 0 },
		"negative":          func(s *Spec) { s.RetentionDays = -5 },
		"bad id":            func(s *Spec) { s.ID = "has space" },
		"bad target":        func(s *Spec) { s.TargetSchema = "a.b" },
		"unknown class":     func(s *Spec) { s.DataClass = "secret-ish" },
		"unknown owner":     func(s *Spec) { s.Owner = "nobody" },
		"unknown principal": func(s *Spec) { s.ServicePrincipal = "ghost" },
		"user as principal": func(s *Spec) { s.ServicePrincipal = "owner" },
	}
	for name, mutate := range mutations {
		s := spec()
		mutate(&s)
		if err := r.Register(s); err == nil {
			t.Errorf("%s: spec accepted", name)
		}
	}
	if len(r.Specs()) != 0 {
		t.Fatal("a rejected spec must not be stored")
	}
	if err := r.Register(spec()); err != nil {
		t.Fatal(err)
	}
	if got, ok := r.Spec("drive"); !ok || got.Target() != "main.docs" || len(r.Specs()) != 1 {
		t.Fatal("a valid spec must be stored")
	}
}

// Scenario: Class above the target's limit.
func TestClassAboveTargetLimitRejected(t *testing.T) {
	r, _, _ := setup(t)
	s := spec()
	s.TargetSchema = "public_web"
	if err := r.Register(s); err == nil {
		t.Fatal("internal data must not go into a public-only schema")
	}
	s.DataClass = "public"
	if err := r.Register(s); err != nil {
		t.Fatalf("public data fits: %v", err)
	}
}

// Scenario: New table from a connector.
func TestNewTableCarriesConnectorClassAndOwner(t *testing.T) {
	r, _, _ := setup(t)
	if err := r.Register(spec()); err != nil {
		t.Fatal(err)
	}
	res, err := r.RegisterObject(connPrincipal, "drive", "main.docs.files", []model.Column{{Name: "path"}})
	if err != nil {
		t.Fatal(err)
	}
	if res.DataClass != "internal" || res.Owner != "user:owner" || len(res.Columns) != 1 {
		t.Fatalf("unexpected metadata %+v", res)
	}
	_, _ = r.RegisterObject(connPrincipal, "drive", "main.docs.files", nil)
	if got := r.Objects("drive"); len(got) != 1 || got[0] != "main.docs.files" {
		t.Fatalf("objects = %v", got)
	}
	for _, name := range []string{"main.hr.files", "main.docs", "main.docs.a.b", "main.docs.bad name"} {
		if _, err := r.RegisterObject(connPrincipal, "drive", name, nil); err == nil {
			t.Errorf("%s: an object outside the target schema must be rejected", name)
		}
	}
	impostors := []model.Principal{
		{ID: "someone", Kind: model.KindServicePrincipal},
		{ID: "conn-drive", Kind: model.KindUser},
		{ID: "conn-drive", Kind: model.KindServicePrincipal, OnBehalfOf: &model.Principal{ID: "owner", Kind: model.KindUser}},
	}
	for i, p := range impostors {
		if _, err := r.RegisterObject(p, "drive", "main.docs.x", nil); err == nil {
			t.Errorf("impostor %d: only the connector's own principal may write", i)
		}
	}
}

func TestSuspendedConnectorCannotRegister(t *testing.T) {
	r, _, dir := setup(t)
	dir.Sync(context.Background(), identity.StaticProvider{Snap: identity.Snapshot{Users: []identity.SnapshotUser{{ID: "owner", Active: false}, {ID: "other", Active: true}, {ID: "third", Active: true}}}})
	if err := r.Register(spec()); err == nil {
		t.Fatal("a connector whose owner left must not be registered")
	}
}

type memStore struct {
	items   []Item
	listErr error
	delErr  map[string]error
}

func (m *memStore) List(_ context.Context, obj string) ([]Item, error) {
	if m.listErr != nil {
		return nil, m.listErr
	}
	var out []Item
	for _, it := range m.items {
		if it.Object == obj {
			out = append(out, it)
		}
	}
	return out, nil
}

func (m *memStore) Delete(_ context.Context, it Item) error {
	if err := m.delErr[it.Key]; err != nil {
		return err
	}
	for i, x := range m.items {
		if x.Key == it.Key {
			m.items = append(m.items[:i], m.items[i+1:]...)
			return nil
		}
	}
	return errors.New("not found")
}

// Scenario: Retention expires.
func TestRetentionDeletesOldDataAndAudits(t *testing.T) {
	r, events, _ := setup(t)
	if err := r.Register(spec()); err != nil {
		t.Fatal(err)
	}
	if _, err := r.RegisterObject(connPrincipal, "drive", "main.docs.files", nil); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)
	st := &memStore{items: []Item{
		{Object: "main.docs.files", Key: "old", CreatedAt: now.AddDate(0, 0, -31)},
		{Object: "main.docs.files", Key: "edge", CreatedAt: now.AddDate(0, 0, -30)},
		{Object: "main.docs.files", Key: "new", CreatedAt: now.AddDate(0, 0, -1)},
		{Object: "main.other.files", Key: "foreign-old", CreatedAt: now.AddDate(-5, 0, 0)},
	}}
	res := r.Sweep(context.Background(), st, now)
	if res.Deleted != 1 || len(res.Errors) != 0 || len(st.items) != 3 {
		t.Fatalf("only data past retention of the connector's own objects is deleted: %+v %+v", res, st.items)
	}
	last := (*events)[len(*events)-1]
	if last.Action != "connector.retention_delete" || last.Object != "main.docs.files" || last.Actor != "ostrog-retention" {
		t.Fatalf("deletion must be audited, got %+v", last)
	}
	n := len(*events)
	// Failures are collected, nothing is reported as deleted, and the sweep goes on.
	st.items = append(st.items, Item{Object: "main.docs.files", Key: "stuck", CreatedAt: now.AddDate(-1, 0, 0)},
		Item{Object: "main.docs.files", Key: "old2", CreatedAt: now.AddDate(-1, 0, 0)})
	st.delErr = map[string]error{"stuck": errors.New("storage refused")}
	res = r.Sweep(context.Background(), st, now)
	if res.Deleted != 1 || len(res.Errors) != 1 || len(*events) != n+1 {
		t.Fatalf("a failed deletion is an error, not an audit record: %+v", res)
	}
	st.listErr = errors.New("storage down")
	if res = r.Sweep(context.Background(), st, now); res.Deleted != 0 || len(res.Errors) != 1 {
		t.Fatalf("a failed listing is an error: %+v", res)
	}
}

func TestNilEventHook(t *testing.T) {
	_, _, dir := setup(t)
	objs, _ := tags.NewRegistry(tags.Config{}, nil)
	r := NewRegistry(dir, objs, nil)
	if err := r.Register(spec()); err != nil {
		t.Fatal(err)
	}
}
