package tags

import (
	"errors"
	"testing"

	"github.com/sanyaden/ostrog/internal/model"
)

func registry(t *testing.T, onEvent func(Event)) *Registry {
	t.Helper()
	r, err := NewRegistry(Config{
		Tags:           []TagDef{{Key: "pii", Values: []string{"email", "phone"}}, {Key: "domain", Values: []string{"sales", "hr"}}},
		SchemaDefaults: map[string]string{"main.finance": "confidential"},
		SchemaMax:      map[string]string{"main.web": "public"},
	}, onEvent)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func user(id string, groups ...string) model.Principal {
	return model.Principal{ID: id, Kind: model.KindUser, Groups: groups}
}

// Scenario: Unknown tag value.
func TestUnknownTagValueRejected(t *testing.T) {
	r := registry(t, nil)
	if _, err := r.Register(model.Resource{Name: "main.sales.orders", DataClass: "internal", Tags: map[string]string{"domain": "marketing"}}); err == nil {
		t.Fatal("a value outside the allowed list must be rejected")
	}
	if _, err := r.Register(model.Resource{Name: "main.sales.orders", DataClass: "internal", Tags: map[string]string{"colour": "red"}}); err == nil {
		t.Fatal("a key outside the dictionary must be rejected")
	}
	if _, err := r.Register(model.Resource{Name: "main.sales.orders", DataClass: "internal", Columns: []model.Column{{Name: "email", Tags: map[string]string{"pii": "passport"}}}}); err == nil {
		t.Fatal("a bad column tag must be rejected")
	}
	if _, err := r.Register(model.Resource{Name: "main.sales.orders", DataClass: "internal", Tags: map[string]string{"domain": "sales"},
		Columns: []model.Column{{Name: "email", Tags: map[string]string{"pii": "email"}}}}); err != nil {
		t.Fatalf("valid tags rejected: %v", err)
	}
}

// Scenario: Object without data class.
func TestObjectWithoutDataClassRejected(t *testing.T) {
	r := registry(t, nil)
	if _, err := r.Register(model.Resource{Name: "main.sales.orders"}); !errors.Is(err, ErrNoClass) {
		t.Fatalf("want ErrNoClass, got %v", err)
	}
	if _, err := r.Register(model.Resource{Name: "main.sales.orders", DataClass: "secret-ish"}); err == nil {
		t.Fatal("unknown class accepted")
	}
	if r.Len() != 0 {
		t.Fatal("a rejected object must not be stored")
	}
}

// Scenario: Class inherited by default.
func TestClassInheritedFromSchemaDefault(t *testing.T) {
	r := registry(t, nil)
	res, err := r.Register(model.Resource{Name: "main.finance.ledger"})
	if err != nil || res.DataClass != "confidential" {
		t.Fatalf("want confidential, got %q, %v", res.DataClass, err)
	}
	if r.SchemaDefault("main.finance") != "confidential" || r.SchemaDefault("main.x") != "" {
		t.Fatal("SchemaDefault")
	}
}

// Scenario: Class lowered without approval.
func TestLoweringClassNeedsSecurityApproval(t *testing.T) {
	var events []Event
	r := registry(t, func(e Event) { events = append(events, e) })
	if _, err := r.Register(model.Resource{Name: "main.hr.people", DataClass: "personal"}); err != nil {
		t.Fatal(err)
	}
	owner := user("dana", "hr")
	rv, err := r.SetClass(owner, "main.hr.people", "internal")
	if err != nil || rv == nil {
		t.Fatalf("lowering must open a review: %v %v", rv, err)
	}
	if got, _ := r.Get("main.hr.people"); got.DataClass != "personal" {
		t.Fatal("the old class must stay in force until approved")
	}
	if len(r.Reviews()) != 1 || r.Reviews()[0].Requester != "user:dana" {
		t.Fatalf("reviews = %+v", r.Reviews())
	}
	if err := r.Approve(owner, rv.ID); err == nil {
		t.Fatal("only security may approve")
	}
	sec := user("sam", "security")
	if err := r.Approve(sec, rv.ID); err != nil {
		t.Fatal(err)
	}
	if got, _ := r.Get("main.hr.people"); got.DataClass != "internal" {
		t.Fatal("approved review must apply")
	}
	if len(r.Reviews()) != 0 {
		t.Fatal("review must be closed")
	}
	if err := r.Approve(sec, rv.ID); err == nil {
		t.Fatal("a review cannot be approved twice")
	}
	last := events[len(events)-1]
	if last.Action != "object.class_change" || last.Actor != "user:sam" {
		t.Fatalf("approval must be audited, got %+v", last)
	}
	// A member of the security group lowers at once.
	if rv, err := r.SetClass(sec, "main.hr.people", "public"); err != nil || rv != nil {
		t.Fatalf("security lowers directly: %v %v", rv, err)
	}
}

// Scenario: Class raised.
func TestRaisingClassAppliesImmediately(t *testing.T) {
	var events []Event
	r := registry(t, func(e Event) { events = append(events, e) })
	_, _ = r.Register(model.Resource{Name: "main.sales.orders", DataClass: "internal"})
	rv, err := r.SetClass(user("bob"), "main.sales.orders", "confidential")
	if err != nil || rv != nil {
		t.Fatalf("raising must apply at once: %v %v", rv, err)
	}
	if got, _ := r.Get("main.sales.orders"); got.DataClass != "confidential" {
		t.Fatal("class not raised")
	}
	last := events[len(events)-1]
	if last.Action != "object.class_change" || last.Actor != "user:bob" || last.Detail != "internal -> confidential" {
		t.Fatalf("raise must be audited, got %+v", last)
	}
	n := len(events)
	if rv, err := r.SetClass(user("bob"), "main.sales.orders", "confidential"); err != nil || rv != nil || len(events) != n {
		t.Fatal("setting the same class is a no-op")
	}
	if _, err := r.SetClass(user("bob"), "main.sales.orders", "nope"); err == nil {
		t.Fatal("unknown class accepted")
	}
	if _, err := r.SetClass(user("bob"), "main.sales.missing", "internal"); err == nil {
		t.Fatal("unknown object accepted")
	}
}

// Registering an object again must not be a way around the review.
func TestReRegistrationCannotLowerClass(t *testing.T) {
	var events []Event
	r := registry(t, func(e Event) { events = append(events, e) })
	_, _ = r.Register(model.Resource{Name: "main.hr.people", DataClass: "personal"})
	res, err := r.Register(model.Resource{Name: "main.hr.people", DataClass: "public", Comment: "updated"})
	if err != nil {
		t.Fatal(err)
	}
	if res.DataClass != "personal" || res.Comment != "updated" {
		t.Fatalf("class must be kept and other metadata replaced, got %+v", res)
	}
	if got, _ := r.Get("main.hr.people"); got.DataClass != "personal" {
		t.Fatal("stored class lowered")
	}
	if d := events[len(events)-1].Detail; d == "class personal" {
		t.Fatal("the kept class must be visible in the audit detail")
	}
	// Raising through registration is fine.
	res, _ = r.Register(model.Resource{Name: "main.hr.people", DataClass: "restricted"})
	if res.DataClass != "restricted" {
		t.Fatal("raising through registration must apply")
	}
}

func TestSchemaLimit(t *testing.T) {
	r := registry(t, nil)
	if _, err := r.Register(model.Resource{Name: "main.web.pages", DataClass: "internal"}); !errors.Is(err, ErrAboveSchemaLimit) {
		t.Fatalf("class above the schema limit must be rejected, got %v", err)
	}
	if _, err := r.Register(model.Resource{Name: "main.web.pages", DataClass: "public"}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.SetClass(user("bob"), "main.web.pages", "personal"); !errors.Is(err, ErrAboveSchemaLimit) {
		t.Fatalf("raising above the schema limit must be rejected, got %v", err)
	}
	if r.SchemaMax("main.web") != "public" {
		t.Fatal("SchemaMax")
	}
}

func TestStaleReviewIsNotApplied(t *testing.T) {
	r := registry(t, nil)
	_, _ = r.Register(model.Resource{Name: "main.hr.people", DataClass: "personal"})
	rv, _ := r.SetClass(user("dana"), "main.hr.people", "internal")
	if _, err := r.SetClass(user("dana"), "main.hr.people", "restricted"); err != nil {
		t.Fatal(err)
	}
	if err := r.Approve(user("sam", "security"), rv.ID); err == nil {
		t.Fatal("a review opened against an older class must not apply")
	}
	if got, _ := r.Get("main.hr.people"); got.DataClass != "restricted" {
		t.Fatal("class changed by a stale review")
	}
}

func TestStoredMetadataCannotBeChangedThroughCopies(t *testing.T) {
	r := registry(t, nil)
	in := model.Resource{Name: "main.sales.orders", DataClass: "internal", Tags: map[string]string{"domain": "sales"},
		Columns: []model.Column{{Name: "email", Tags: map[string]string{"pii": "email"}}}}
	out, _ := r.Register(in)
	in.Tags["domain"] = "hr"
	out.Columns[0].Tags["pii"] = "phone"
	got, _ := r.Get("main.sales.orders")
	got.Tags["domain"] = "hr"
	for _, o := range r.List() {
		o.Columns[0].Tags["pii"] = "phone"
	}
	final, _ := r.Get("main.sales.orders")
	if final.Tags["domain"] != "sales" || final.Columns[0].Tags["pii"] != "email" {
		t.Fatalf("stored metadata was changed through a copy: %+v", final)
	}
}

func TestInvalidObjects(t *testing.T) {
	r := registry(t, nil)
	bad := []model.Resource{
		{Name: "", DataClass: "internal"},
		{Name: "main.sales", DataClass: "internal"},
		{Name: "main.sales.a b", DataClass: "internal"},
		{Name: "main.sales.t", DataClass: "internal", Owner: "alice"},
		{Name: "main.sales.t", DataClass: "internal", Columns: []model.Column{{Name: ""}}},
		{Name: "main.sales.t", DataClass: "internal", Columns: []model.Column{{Name: "a"}, {Name: "a"}}},
		{Name: "main.sales.t", DataClass: "internal", Columns: []model.Column{{Name: "Email"}, {Name: "email"}}},
	}
	for i, res := range bad {
		if _, err := r.Register(res); err == nil {
			t.Errorf("bad object %d accepted", i)
		}
	}
	if _, err := r.Register(model.Resource{Name: "main.sales.t", DataClass: "internal", Owner: "user:alice"}); err != nil {
		t.Fatal(err)
	}
	if _, ok := r.Get("main.sales.nope"); ok {
		t.Fatal("missing object found")
	}
}

func TestInvalidConfig(t *testing.T) {
	bad := []Config{
		{Tags: []TagDef{{Key: "", Values: []string{"x"}}}},
		{Tags: []TagDef{{Key: "k"}}},
		{Tags: []TagDef{{Key: "k", Values: []string{"a"}}, {Key: "k", Values: []string{"b"}}}},
		{SchemaDefaults: map[string]string{"main.s": "nope"}},
		{SchemaMax: map[string]string{"main.s": "nope"}},
		{SchemaMax: map[string]string{"main": "public"}},
		{SchemaDefaults: map[string]string{"main.s": "personal"}, SchemaMax: map[string]string{"main.s": "public"}},
		{Classes: model.Ladder{"a", "a"}},
		{SecurityGroup: "bad group"},
	}
	for i, cfg := range bad {
		if _, err := NewRegistry(cfg, nil); err == nil {
			t.Errorf("bad config %d accepted", i)
		}
	}
	r, err := NewRegistry(Config{Classes: model.Ladder{"low", "high"}, SecurityGroup: "secops"}, nil)
	if err != nil || r.SecurityGroup() != "secops" || len(r.Classes()) != 2 {
		t.Fatalf("custom config: %v", err)
	}
}
