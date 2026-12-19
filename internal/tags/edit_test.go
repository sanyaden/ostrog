package tags

import (
	"errors"
	"strings"
	"testing"

	"github.com/sanyaden/ostrog/internal/model"
)

func fieldsOf(e Event) string {
	var out []string
	for _, c := range e.Changes {
		s := c.Field + ":"
		if c.Old != nil {
			s += *c.Old
		}
		s += ">"
		if c.New != nil {
			s += *c.New
		}
		out = append(out, s)
	}
	return strings.Join(out, " ")
}

// Requirement: Editing a description and tags.
func TestEditRecordsWhatChanged(t *testing.T) {
	var events, stored []Event
	r := registry(t, func(e Event) { events = append(events, e) })
	r.PersistWith(func(e Event) error { stored = append(stored, e); return nil })
	if _, err := r.Register(model.Resource{Name: "main.sales.orders", DataClass: "internal", Comment: "Orders", Tags: map[string]string{"domain": "sales"}}); err != nil {
		t.Fatal(err)
	}
	ann := user("ann")
	text := "Customer orders"
	changed, err := r.Edit(ann, "main.sales.orders", &text, map[string]string{"domain": "hr", "pii": "email"})
	if err != nil || !changed {
		t.Fatal(changed, err)
	}
	got, _ := r.Get("main.sales.orders")
	if got.Comment != text || got.Tags["domain"] != "hr" || got.Tags["pii"] != "email" {
		t.Fatalf("%+v", got)
	}
	last := events[len(events)-1]
	if last.Action != "object.edit" || last.Actor != "user:ann" || last.RequestID == "" || len(stored) != 1 || stored[0].RequestID != last.RequestID ||
		fieldsOf(last) != "description:Orders>Customer orders tag:domain:sales>hr tag:pii:>email" {
		t.Fatalf("%+v / %s", last, fieldsOf(last))
	}
	// Scenario: Nothing changed - no version, no record.
	n := len(events)
	if changed, err := r.Edit(ann, "main.sales.orders", &text, map[string]string{"domain": "hr", "pii": "email"}); err != nil || changed || len(events) != n || len(stored) != 1 {
		t.Fatal("a save that changes nothing must not be a change")
	}
	if changed, _ := r.Edit(ann, "main.sales.orders", nil, nil); changed {
		t.Fatal("nothing given, nothing changed")
	}
	// Removing a tag and clearing the description.
	empty := ""
	if _, err := r.Edit(ann, "main.sales.orders", &empty, map[string]string{"domain": "hr"}); err != nil {
		t.Fatal(err)
	}
	if got, _ := r.Get("main.sales.orders"); got.Comment != "" || len(got.Tags) != 1 || fieldsOf(events[len(events)-1]) != "description:Customer orders> tag:pii:email>" {
		t.Fatalf("%+v / %s", got, fieldsOf(events[len(events)-1]))
	}
	// Scenario: Tag outside the dictionary.
	for _, bad := range []map[string]string{{"colour": "red"}, {"domain": "marketing"}} {
		if _, err := r.Edit(ann, "main.sales.orders", nil, bad); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
	long := strings.Repeat("x", MaxDescription+1)
	if _, err := r.Edit(ann, "main.sales.orders", &long, nil); err == nil {
		t.Fatal("a description without bound")
	}
	if _, err := r.Edit(ann, "main.sales.missing", &text, nil); err == nil {
		t.Fatal("unknown object")
	}
	if got, _ := r.Get("main.sales.orders"); got.Comment != "" || len(got.Tags) != 1 {
		t.Fatalf("a refused edit changes nothing: %+v", got)
	}
	if d := r.TagDictionary(); strings.Join(d["pii"], ",") != "email,phone" || len(d) != 2 {
		t.Fatalf("%v", d)
	}
}

// Scenario: The store cannot be written.
func TestChangeThatCannotBeStoredChangesNothing(t *testing.T) {
	var events []Event
	r := registry(t, func(e Event) { events = append(events, e) })
	if _, err := r.Register(model.Resource{Name: "main.sales.orders", DataClass: "internal", Comment: "Orders"}); err != nil {
		t.Fatal(err)
	}
	fail := true
	r.PersistWith(func(Event) error {
		if fail {
			return errors.New("disk full")
		}
		return nil
	})
	n := len(events)
	text := "New"
	if _, err := r.Edit(user("ann"), "main.sales.orders", &text, nil); !errors.Is(err, ErrNotStored) {
		t.Fatal(err)
	}
	if _, err := r.SetClass(user("ann"), "main.sales.orders", "confidential"); !errors.Is(err, ErrNotStored) {
		t.Fatal(err)
	}
	if got, _ := r.Get("main.sales.orders"); got.Comment != "Orders" || got.DataClass != "internal" || len(events) != n {
		t.Fatalf("nothing may change and nothing is recorded as changed: %+v", got)
	}
	// A review whose approval cannot be stored stays open.
	fail = false
	if _, err := r.SetClass(user("ann"), "main.sales.orders", "confidential"); err != nil {
		t.Fatal(err)
	}
	rv, err := r.SetClass(user("ann"), "main.sales.orders", "internal")
	if err != nil || rv == nil {
		t.Fatal(rv, err)
	}
	fail = true
	if err := r.Approve(user("sec", "security"), rv.ID); !errors.Is(err, ErrNotStored) {
		t.Fatal(err)
	}
	if got, _ := r.Get("main.sales.orders"); got.DataClass != "confidential" || len(r.Reviews()) != 1 {
		t.Fatalf("%+v %v", got, r.Reviews())
	}
	fail = false
	if err := r.Approve(user("sec", "security"), rv.ID); err != nil {
		t.Fatal(err)
	}
	if last := events[len(events)-1]; fieldsOf(last) != "data_class:confidential>internal" || last.RequestID == "" {
		t.Fatalf("%s", fieldsOf(last))
	}
}

// Scenarios: Restart; A stored change and the files.
func TestStoredChangesWinOverRegistration(t *testing.T) {
	var events []Event
	r := registry(t, func(e Event) { events = append(events, e) })
	s := func(v string) *string { return &v }
	// Changes read from the store before the object is registered...
	r.ApplyStored("main.sales.orders", []FieldChange{{Field: FieldDescription, New: s("Stored")}, {Field: FieldClass, New: s("personal")},
		{Field: FieldTagPrefix + "domain", New: s("hr")}, {Field: FieldTagPrefix + "pii", Old: s("email")}})
	if len(events) != 0 {
		t.Fatal("restoring records nothing: these changes were recorded when they were accepted")
	}
	// ...apply when the files register it.
	if _, err := r.Register(model.Resource{Name: "main.sales.orders", DataClass: "internal", Comment: "From the file", Tags: map[string]string{"domain": "sales", "pii": "email"}}); err != nil {
		t.Fatal(err)
	}
	got, _ := r.Get("main.sales.orders")
	if got.Comment != "Stored" || got.DataClass != "personal" || got.Tags["domain"] != "hr" || len(got.Tags) != 1 {
		t.Fatalf("%+v", got)
	}
	// A later stored change reaches an object that is already registered, and a
	// re-registration (discovery) does not undo it.
	r.ApplyStored("main.sales.orders", []FieldChange{{Field: FieldDescription, Old: s("Stored")}, {Field: FieldClass, New: s("no-such-class")}, {Field: "unknown-field", New: s("x")}})
	if _, err := r.Register(model.Resource{Name: "main.sales.orders", DataClass: "internal", Comment: "From the file"}); err != nil {
		t.Fatal(err)
	}
	if got, _ := r.Get("main.sales.orders"); got.Comment != "" || got.DataClass != "personal" || got.Tags["domain"] != "hr" {
		t.Fatalf("%+v", got)
	}
}
