package identity

import (
	"context"
	"errors"
	"testing"

	"github.com/sanyaden/ostrog/internal/grants"
	"github.com/sanyaden/ostrog/internal/model"
)

func snap(users ...SnapshotUser) StaticProvider { return StaticProvider{Snap: Snapshot{Users: users}} }

func TestUserAddedToGroupGetsGroupPrivileges(t *testing.T) {
	ctx := context.Background()
	d := NewDirectory(nil)
	d.Sync(ctx, snap(SnapshotUser{ID: "ann", Active: true}, SnapshotUser{ID: "admin", Active: true}))
	g := grants.NewStore(d.CanReceiveGrant, nil)
	g.SetOwner("main", "admin")
	admin, _ := d.Principal("admin")
	if err := g.Grant(admin, "main.sales", "analysts", grants.Select); err != nil {
		t.Fatal(err)
	}
	ann, _ := d.Principal("ann")
	if g.CanRead(ann, "main.sales.orders") {
		t.Fatal("ann should not read before joining the group")
	}
	d.Sync(ctx, snap(SnapshotUser{ID: "ann", Active: true, Groups: []string{"analysts"}}, SnapshotUser{ID: "admin", Active: true}))
	ann, _ = d.Principal("ann")
	if !g.CanRead(ann, "main.sales.orders") {
		t.Fatal("ann should read after joining the group")
	}
}

func TestUserRemovedFromGroupLosesGroupPrivileges(t *testing.T) {
	ctx := context.Background()
	d := NewDirectory(nil)
	d.Sync(ctx, snap(SnapshotUser{ID: "ann", Active: true, Groups: []string{"analysts"}}))
	g := grants.NewStore(nil, nil)
	g.SetOwner("main", "analysts")
	d.Sync(ctx, snap(SnapshotUser{ID: "ann", Active: true}))
	ann, _ := d.Principal("ann")
	if g.CanRead(ann, "main.sales.orders") {
		t.Fatal("ann should lose access after leaving the group")
	}
}

func TestUserDisabledRevokesTokens(t *testing.T) {
	ctx := context.Background()
	var events []Event
	d := NewDirectory(func(e Event) { events = append(events, e) })
	d.Sync(ctx, snap(SnapshotUser{ID: "ann", Active: true}))
	tok, err := d.IssueToken("ann")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Authenticate(tok); err != nil {
		t.Fatal(err)
	}
	d.Sync(ctx, snap(SnapshotUser{ID: "ann", Active: false}))
	if _, err := d.Authenticate(tok); err == nil {
		t.Fatal("token should be revoked")
	}
	if _, err := d.IssueToken("ann"); err == nil {
		t.Fatal("no new token for a disabled user")
	}
	if len(events) == 0 || events[0].Action != "identity.user_disabled" {
		t.Fatalf("expected user_disabled event, got %v", events)
	}
}

func TestUserMissingFromSnapshotIsRemoved(t *testing.T) {
	ctx := context.Background()
	d := NewDirectory(nil)
	d.Sync(ctx, snap(SnapshotUser{ID: "ann", Active: true}))
	res := d.Sync(ctx, snap())
	if res.Removed != 1 || d.IsActiveUser("ann") {
		t.Fatalf("ann should be removed: %+v", res)
	}
}

func TestServicePrincipalWithoutOwnerCannotBeGranted(t *testing.T) {
	d := NewDirectory(nil)
	if err := d.RegisterServicePrincipal(ServicePrincipal{ID: "agent-1"}); err != nil {
		t.Fatal(err)
	}
	g := grants.NewStore(d.CanReceiveGrant, nil)
	g.SetOwner("main", "root")
	err := g.Grant(model.Principal{ID: "root"}, "main", "agent-1", grants.Browse)
	if !errors.Is(err, ErrNoOwner) {
		t.Fatalf("want ErrNoOwner, got %v", err)
	}
}

func TestOwnerLeavesSuspendsServicePrincipal(t *testing.T) {
	ctx := context.Background()
	var events []Event
	d := NewDirectory(func(e Event) { events = append(events, e) })
	d.Sync(ctx, snap(SnapshotUser{ID: "bob", Active: true}))
	if err := d.RegisterServicePrincipal(ServicePrincipal{ID: "agent-1", Owner: "bob"}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Principal("agent-1"); err != nil {
		t.Fatal(err)
	}
	d.Sync(ctx, snap(SnapshotUser{ID: "bob", Active: false}))
	if _, err := d.Principal("agent-1"); err == nil {
		t.Fatal("agent should be suspended")
	}
	found := false
	for _, e := range events {
		if e.Action == "identity.service_principal_suspended" && e.Object == "agent-1" {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing suspension event: %v", events)
	}
}

func TestSyncFailureRemovesNobody(t *testing.T) {
	ctx := context.Background()
	d := NewDirectory(nil)
	d.Sync(ctx, snap(SnapshotUser{ID: "ann", Active: true}))
	res := d.Sync(ctx, StaticProvider{Err: errors.New("provider down")})
	if !res.Failed || !d.IsActiveUser("ann") {
		t.Fatalf("failed sync must change nothing: %+v", res)
	}
	if runs := d.Runs(); len(runs) != 2 || !runs[1].Failed {
		t.Fatalf("runs not recorded: %+v", runs)
	}
}
