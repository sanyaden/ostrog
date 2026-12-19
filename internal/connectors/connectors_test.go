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

func setup(t *testing.T) (*Registry, *[]Event) {
	t.Helper()
	ctx := context.Background()
	dir := identity.NewDirectory(nil)
	dir.Sync(ctx, identity.StaticProvider{Snap: identity.Snapshot{Users: []identity.SnapshotUser{{ID: "owner", Active: true}}}})
	if err := dir.RegisterServicePrincipal(identity.ServicePrincipal{ID: "conn-drive", Owner: "owner"}); err != nil {
		t.Fatal(err)
	}
	objs, _ := tags.NewRegistry(tags.Config{SchemaMax: map[string]string{"main.public_web": "public"}}, nil)
	var events []Event
	return NewRegistry(dir, objs, func(e Event) { events = append(events, e) }), &events
}

func spec() Spec {
	return Spec{ID: "drive", Owner: "owner", ServicePrincipal: "conn-drive", Source: "file storage",
		TargetCatalog: "main", TargetSchema: "docs", DataClass: "internal", RetentionDays: 30, LegalBasis: "legitimate interest"}
}

var connPrincipal = model.Principal{ID: "conn-drive", Kind: model.KindServicePrincipal}

func TestWriteWithoutSpecRejected(t *testing.T) {
	r, events := setup(t)
	if _, err := r.AuthorizeWrite(connPrincipal, "drive"); !errors.Is(err, ErrUnregistered) {
		t.Fatalf("want ErrUnregistered, got %v", err)
	}
	if len(*events) == 0 || (*events)[0].Action != "connector.write_rejected" {
		t.Fatal("rejection must be recorded")
	}
}

func TestSpecFieldsRequired(t *testing.T) {
	r, _ := setup(t)
	s := spec()
	s.LegalBasis = ""
	if err := r.Register(s); err == nil {
		t.Fatal("missing legal basis must be rejected")
	}
	s = spec()
	s.RetentionDays = 0
	if err := r.Register(s); err == nil {
		t.Fatal("missing retention must be rejected")
	}
}

func TestClassAboveTargetLimitRejected(t *testing.T) {
	r, _ := setup(t)
	s := spec()
	s.TargetSchema = "public_web"
	if err := r.Register(s); err == nil {
		t.Fatal("internal data must not go into a public-only schema")
	}
}

func TestNewTableCarriesConnectorClassAndOwner(t *testing.T) {
	r, _ := setup(t)
	if err := r.Register(spec()); err != nil {
		t.Fatal(err)
	}
	res, err := r.RegisterObject(connPrincipal, "drive", "main.docs.files", nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.DataClass != "internal" || res.Owner != "owner" {
		t.Fatalf("unexpected metadata %+v", res)
	}
	if _, err := r.RegisterObject(connPrincipal, "drive", "main.hr.files", nil); err == nil {
		t.Fatal("object outside the target schema must be rejected")
	}
	if _, err := r.RegisterObject(model.Principal{ID: "someone"}, "drive", "main.docs.x", nil); err == nil {
		t.Fatal("only the connector's principal may write")
	}
}

type memStore struct{ items []Item }

func (m *memStore) List(_ context.Context, obj string) ([]Item, error) {
	var out []Item
	for _, it := range m.items {
		if it.Object == obj {
			out = append(out, it)
		}
	}
	return out, nil
}

func (m *memStore) Delete(_ context.Context, it Item) error {
	for i, x := range m.items {
		if x.Key == it.Key {
			m.items = append(m.items[:i], m.items[i+1:]...)
			return nil
		}
	}
	return errors.New("not found")
}

func TestRetentionDeletesOldDataAndAudits(t *testing.T) {
	r, events := setup(t)
	r.Register(spec())
	r.RegisterObject(connPrincipal, "drive", "main.docs.files", nil)
	now := time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)
	st := &memStore{items: []Item{
		{Object: "main.docs.files", Key: "old", CreatedAt: now.AddDate(0, 0, -31)},
		{Object: "main.docs.files", Key: "new", CreatedAt: now.AddDate(0, 0, -1)},
	}}
	res := r.Sweep(context.Background(), st, now)
	if res.Deleted != 1 || len(st.items) != 1 || st.items[0].Key != "new" {
		t.Fatalf("only old data must be deleted: %+v %+v", res, st.items)
	}
	last := (*events)[len(*events)-1]
	if last.Action != "connector.retention_delete" {
		t.Fatalf("deletion must be audited, got %+v", last)
	}
}
