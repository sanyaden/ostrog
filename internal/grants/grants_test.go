package grants

import (
	"errors"
	"reflect"
	"testing"

	"github.com/sanyaden/ostrog/internal/model"
)

func user(id string, groups ...string) model.Principal {
	return model.Principal{ID: id, Kind: model.KindUser, Groups: groups}
}

func seeded(t *testing.T, onEvent func(Event)) *Store {
	t.Helper()
	s := NewStore(nil, onEvent)
	err := s.Load(Seed{
		Owners: map[string]string{"main": "user:root"},
		Grants: []SeedGrant{
			{Securable: "main.sales.orders", Grantee: "user:bob", Privileges: []Privilege{Browse}},
			{Securable: "main.sales", Grantee: "group:analysts", Privileges: []Privilege{Select}},
			{Securable: "main.hr", Grantee: "user:hrlead", Privileges: []Privilege{Manage}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// Scenario: Browse without select.
func TestBrowseWithoutSelect(t *testing.T) {
	s := seeded(t, nil)
	bob := user("bob")
	if !s.CanBrowse(bob, "main.sales.orders") {
		t.Fatal("bob holds BROWSE and must see metadata")
	}
	if s.CanRead(bob, "main.sales.orders") {
		t.Fatal("BROWSE must not allow reading data")
	}
	if s.CanBrowse(bob, "main.sales.customers") {
		t.Fatal("BROWSE on one table must not leak to its siblings")
	}
}

// Scenario: Inherited privilege.
func TestInheritedPrivilege(t *testing.T) {
	s := seeded(t, nil)
	ann := user("ann", "analysts")
	for _, tbl := range []string{"main.sales.orders", "main.sales.customers"} {
		if !s.CanRead(ann, tbl) || !s.CanBrowse(ann, tbl) {
			t.Fatalf("group SELECT on the schema must cover %s", tbl)
		}
	}
	if s.CanRead(ann, "main.hr.candidates") {
		t.Fatal("SELECT on one schema must not cover another")
	}
	if s.CanRead(user("eve"), "main.sales.orders") {
		t.Fatal("a user outside the group must not read")
	}
}

// Scenario: Manage.
func TestManageAllowsGrantingWithoutOwning(t *testing.T) {
	s := seeded(t, nil)
	lead := user("hrlead")
	if s.IsOwner(lead, "main.hr.candidates") {
		t.Fatal("hrlead is not an owner")
	}
	if err := s.Grant(lead, "main.hr.candidates", "user:rita", Select); err != nil {
		t.Fatalf("MANAGE holder must be able to grant: %v", err)
	}
	if !s.CanRead(user("rita"), "main.hr.candidates") {
		t.Fatal("grant did not apply")
	}
	if got := s.Grants("main.hr.candidates"); !reflect.DeepEqual(got, map[string][]Privilege{"user:rita": {Select}}) {
		t.Fatalf("Grants = %v", got)
	}
	if err := s.Revoke(lead, "main.hr.candidates", "user:rita", Select); err != nil {
		t.Fatal(err)
	}
	if s.CanRead(user("rita"), "main.hr.candidates") {
		t.Fatal("revoke did not apply")
	}
	if len(s.Grants("main.hr.candidates")) != 0 {
		t.Fatal("an empty grantee entry must be removed")
	}
	if err := s.Grant(user("rita"), "main.hr.candidates", "user:eve", Select); !errors.Is(err, ErrForbidden) {
		t.Fatalf("a user without MANAGE must not grant, got %v", err)
	}
	if err := s.Revoke(user("rita"), "main.hr.candidates", "user:eve", Select); !errors.Is(err, ErrForbidden) {
		t.Fatalf("a user without MANAGE must not revoke, got %v", err)
	}
	if err := s.Grant(lead, "main.sales.orders", "user:rita", Select); !errors.Is(err, ErrForbidden) {
		t.Fatal("MANAGE on one schema must not reach another")
	}
}

// Scenario: Ownership transferred.
func TestOwnershipTransferIsAudited(t *testing.T) {
	var events []Event
	s := seeded(t, func(e Event) { events = append(events, e) })
	root := user("root")
	if err := s.TransferOwnership(root, "main.sales.orders", "group:sales-leads"); err != nil {
		t.Fatalf("owner of the catalog must be able to transfer: %v", err)
	}
	if s.Owner("main.sales.orders") != "group:sales-leads" {
		t.Fatal("new owner not recorded")
	}
	last := events[len(events)-1]
	if last.Action != "ownership.transfer" || last.Actor != "user:root" || last.Object != "main.sales.orders" {
		t.Fatalf("transfer must be audited, got %+v", last)
	}
	lead := user("lena", "sales-leads")
	if !s.IsOwner(lead, "main.sales.orders") || !s.CanRead(lead, "main.sales.orders") {
		t.Fatal("members of the owning group must own the object")
	}
	if err := s.TransferOwnership(lead, "main.sales.orders", "user:lena"); err != nil {
		t.Fatalf("the owner must be able to transfer: %v", err)
	}
	if err := s.TransferOwnership(user("eve"), "main.sales.orders", "user:eve"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("a stranger must not take ownership, got %v", err)
	}
	// MANAGE on the parent is enough; MANAGE on the object itself is not.
	if err := s.TransferOwnership(user("hrlead"), "main.hr.candidates", "user:hrlead"); err != nil {
		t.Fatalf("MANAGE on the parent must allow transfer: %v", err)
	}
	if err := s.Grant(root, "main.sales.orders", "user:mallory", Manage); err != nil {
		t.Fatal(err)
	}
	if err := s.TransferOwnership(user("mallory"), "main.sales.orders", "user:mallory"); !errors.Is(err, ErrForbidden) {
		t.Fatal("MANAGE on the object alone must not allow taking ownership")
	}
}

func TestUnknownPrivilegeRejected(t *testing.T) {
	s := seeded(t, nil)
	if err := s.Grant(user("root"), "main", "user:bob", "DROP_EVERYTHING"); err == nil {
		t.Fatal("unknown privilege accepted")
	}
	if err := s.Revoke(user("root"), "main", "user:bob", "DROP_EVERYTHING"); err == nil {
		t.Fatal("unknown privilege accepted on revoke")
	}
	if err := s.Load(Seed{Grants: []SeedGrant{{Securable: "main", Grantee: "user:bob", Privileges: []Privilege{"NOPE"}}}}); err == nil {
		t.Fatal("unknown privilege accepted in a seed")
	}
	for _, p := range All {
		if !Valid(p) {
			t.Fatalf("%s must be valid", p)
		}
	}
}

// A group named like a user, or a user named like a group, must gain nothing.
func TestNameCollisionsGiveNoAccess(t *testing.T) {
	s := NewStore(nil, nil)
	if err := s.Load(Seed{
		Owners: map[string]string{"main.private": "user:alice"},
		Grants: []SeedGrant{{Securable: "main.staff", Grantee: "group:staff", Privileges: []Privilege{Select}}},
	}); err != nil {
		t.Fatal(err)
	}
	inGroupAlice := user("mallory", "alice")
	if s.IsOwner(inGroupAlice, "main.private.notes") || s.CanRead(inGroupAlice, "main.private.notes") {
		t.Fatal("membership of a group named alice must not give alice's ownership")
	}
	userNamedStaff := user("staff")
	if s.CanRead(userNamedStaff, "main.staff.handbook") {
		t.Fatal("a user named staff must not receive the group's grant")
	}
	sp := model.Principal{ID: "alice", Kind: model.KindServicePrincipal}
	if s.IsOwner(sp, "main.private.notes") {
		t.Fatal("a service principal named alice must not own alice's objects")
	}
}

func TestInvalidInputRejected(t *testing.T) {
	s := seeded(t, nil)
	root := user("root")
	if err := s.Grant(root, "main", "bob", Select); err == nil {
		t.Fatal("untyped grantee accepted")
	}
	if err := s.Grant(root, "main.a.b.c", "user:bob", Select); err == nil {
		t.Fatal("four-part name accepted")
	}
	if err := s.Grant(root, "main.sales.or ders", "user:bob", Select); err == nil {
		t.Fatal("name with a space accepted")
	}
	if err := s.TransferOwnership(root, "main.sales.orders", "nobody"); err == nil {
		t.Fatal("untyped owner accepted")
	}
	if err := s.TransferOwnership(root, "", "user:bob"); err == nil {
		t.Fatal("empty securable accepted")
	}
	bad := []Seed{
		{Owners: map[string]string{"main": "root"}},
		{Owners: map[string]string{"ma in": "user:root"}},
		{Grants: []SeedGrant{{Securable: "main", Grantee: "staff", Privileges: []Privilege{Select}}}},
		{Grants: []SeedGrant{{Securable: "", Grantee: "user:bob", Privileges: []Privilege{Select}}}},
		{Grants: []SeedGrant{{Securable: "main", Grantee: "user:bob"}}},
	}
	for i, seed := range bad {
		if err := s.Load(seed); err == nil {
			t.Errorf("bad seed %d accepted", i)
		}
	}
}

// A seed that fails validation must leave the store untouched.
func TestSeedIsAllOrNothing(t *testing.T) {
	s := NewStore(nil, nil)
	err := s.Load(Seed{
		Owners: map[string]string{"main": "user:root"},
		Grants: []SeedGrant{
			{Securable: "main", Grantee: "user:bob", Privileges: []Privilege{Select}},
			{Securable: "main", Grantee: "broken", Privileges: []Privilege{Select}},
		},
	})
	if err == nil {
		t.Fatal("seed accepted")
	}
	if s.Owner("main") != "" || s.CanRead(user("bob"), "main.x.y") {
		t.Fatal("a rejected seed must not be applied in part")
	}
}

func TestGranteeCheckIsUsed(t *testing.T) {
	s := NewStore(func(ref string) error {
		if ref == "sp:orphan" {
			return errors.New("service principal has no active owner")
		}
		return nil
	}, nil)
	_ = s.Load(Seed{Owners: map[string]string{"main": "user:root"}})
	if err := s.Grant(user("root"), "main", "sp:orphan", Select); err == nil {
		t.Fatal("a grantee the directory refuses must be rejected")
	}
	if !s.MayManage(user("root"), "main.any.thing") {
		t.Fatal("the owner may manage")
	}
}
