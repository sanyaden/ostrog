package grants

import (
	"errors"
	"testing"

	"github.com/sanyaden/ostrog/internal/model"
)

var (
	root  = model.Principal{ID: "root"}
	ann   = model.Principal{ID: "ann", Groups: []string{"analysts"}}
	bob   = model.Principal{ID: "bob"}
	carol = model.Principal{ID: "carol"}
)

func newStore(events *[]Event) *Store {
	s := NewStore(nil, func(e Event) {
		if events != nil {
			*events = append(*events, e)
		}
	})
	s.SetOwner("main", "root")
	return s
}

func TestBrowseWithoutSelect(t *testing.T) {
	s := newStore(nil)
	if err := s.Grant(root, "main.hr.people", "ann", Browse); err != nil {
		t.Fatal(err)
	}
	if !s.CanBrowse(ann, "main.hr.people") {
		t.Fatal("ann should see metadata")
	}
	if s.CanRead(ann, "main.hr.people") {
		t.Fatal("ann must not read data")
	}
}

func TestInheritedPrivilege(t *testing.T) {
	s := newStore(nil)
	if err := s.Grant(root, "main.sales", "analysts", Select); err != nil {
		t.Fatal(err)
	}
	if !s.CanRead(ann, "main.sales.orders") || !s.CanRead(ann, "main.sales.refunds") {
		t.Fatal("schema grant should cover every table in it")
	}
	if s.CanRead(ann, "main.hr.people") {
		t.Fatal("grant must not leak to other schemas")
	}
}

func TestManageAllowsGrantingWithoutOwning(t *testing.T) {
	s := newStore(nil)
	if err := s.Grant(root, "main.sales", "bob", Manage); err != nil {
		t.Fatal(err)
	}
	if err := s.Grant(bob, "main.sales.orders", "carol", Select); err != nil {
		t.Fatalf("bob holds MANAGE and should grant: %v", err)
	}
	if !s.CanRead(carol, "main.sales.orders") {
		t.Fatal("carol should read")
	}
	if s.CanRead(bob, "main.sales.orders") {
		t.Fatal("MANAGE alone must not give data access")
	}
	if err := s.Grant(carol, "main.sales.orders", "ann", Select); !errors.Is(err, ErrForbidden) {
		t.Fatalf("carol has no MANAGE, want ErrForbidden, got %v", err)
	}
}

func TestOwnershipTransferIsAudited(t *testing.T) {
	var events []Event
	s := newStore(&events)
	s.SetOwner("main.sales.orders", "bob")
	if err := s.TransferOwnership(bob, "main.sales.orders", "carol"); err != nil {
		t.Fatal(err)
	}
	if s.Owner("main.sales.orders") != "carol" {
		t.Fatal("owner not changed")
	}
	last := events[len(events)-1]
	if last.Action != "ownership.transfer" || last.Detail != "bob -> carol" {
		t.Fatalf("unexpected event %+v", last)
	}
	if err := s.TransferOwnership(ann, "main.sales.orders", "ann"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("ann may not transfer, got %v", err)
	}
}

func TestUnknownPrivilegeRejected(t *testing.T) {
	s := newStore(nil)
	if err := s.Grant(root, "main", "ann", Privilege("ALL")); err == nil {
		t.Fatal("unknown privilege must be rejected")
	}
}
