package tags

import (
	"errors"
	"testing"

	"github.com/sanyaden/ostrog/internal/model"
)

func newRegistry(t *testing.T) *Registry {
	t.Helper()
	r, err := NewRegistry(Config{
		SecurityGroup:  "security",
		Tags:           []TagDef{{Key: "pii", Values: []string{"email", "phone"}}, {Key: "domain", Values: []string{"hr", "sales"}}},
		SchemaDefaults: map[string]string{"main.finance": "confidential"},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestUnknownTagValueRejected(t *testing.T) {
	r := newRegistry(t)
	_, err := r.Register(model.Resource{Name: "main.hr.people", DataClass: "personal", Tags: map[string]string{"domain": "marketing"}})
	if err == nil {
		t.Fatal("value outside the allowed list must be rejected")
	}
	_, err = r.Register(model.Resource{Name: "main.hr.people", DataClass: "personal", Columns: []model.Column{{Name: "x", Tags: map[string]string{"colour": "red"}}}})
	if err == nil {
		t.Fatal("unknown column tag must be rejected")
	}
}

func TestObjectWithoutDataClassRejected(t *testing.T) {
	r := newRegistry(t)
	if _, err := r.Register(model.Resource{Name: "main.hr.people"}); !errors.Is(err, ErrNoClass) {
		t.Fatalf("want ErrNoClass, got %v", err)
	}
}

func TestClassInheritedFromSchemaDefault(t *testing.T) {
	r := newRegistry(t)
	got, err := r.Register(model.Resource{Name: "main.finance.ledger"})
	if err != nil {
		t.Fatal(err)
	}
	if got.DataClass != "confidential" {
		t.Fatalf("want confidential, got %s", got.DataClass)
	}
}

func TestLoweringClassNeedsSecurityApproval(t *testing.T) {
	r := newRegistry(t)
	if _, err := r.Register(model.Resource{Name: "main.hr.people", DataClass: "personal"}); err != nil {
		t.Fatal(err)
	}
	owner := model.Principal{ID: "owner"}
	rv, err := r.SetClass(owner, "main.hr.people", "internal")
	if err != nil || rv == nil {
		t.Fatalf("expected a review, got %v %v", rv, err)
	}
	if o, _ := r.Get("main.hr.people"); o.DataClass != "personal" {
		t.Fatal("old class must stay in force until approved")
	}
	if err := r.Approve(owner, rv.ID); err == nil {
		t.Fatal("non-security approver must be refused")
	}
	if err := r.Approve(model.Principal{ID: "sec", Groups: []string{"security"}}, rv.ID); err != nil {
		t.Fatal(err)
	}
	if o, _ := r.Get("main.hr.people"); o.DataClass != "internal" {
		t.Fatal("approved change not applied")
	}
}

func TestRaisingClassAppliesImmediately(t *testing.T) {
	var events []Event
	r, _ := NewRegistry(Config{}, func(e Event) { events = append(events, e) })
	if _, err := r.Register(model.Resource{Name: "main.sales.orders", DataClass: "internal"}); err != nil {
		t.Fatal(err)
	}
	rv, err := r.SetClass(model.Principal{ID: "ann"}, "main.sales.orders", "personal")
	if err != nil || rv != nil {
		t.Fatalf("raise should apply at once: %v %v", rv, err)
	}
	if o, _ := r.Get("main.sales.orders"); o.DataClass != "personal" {
		t.Fatal("class not raised")
	}
	if events[len(events)-1].Action != "object.class_change" {
		t.Fatal("raise not audited")
	}
}
