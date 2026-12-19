package identity

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/sanyaden/ostrog/internal/model"
)

func snap(users ...SnapshotUser) StaticProvider {
	return StaticProvider{Snap: Snapshot{Users: users}}
}

func u(id string, active bool, groups ...string) SnapshotUser {
	return SnapshotUser{ID: id, Active: active, Groups: groups}
}

func newDir(t *testing.T) (*Directory, *[]Event) {
	t.Helper()
	var events []Event
	d := NewDirectory(func(e Event) { events = append(events, e) })
	return d, &events
}

// Scenario: User added to a group.
func TestUserAddedToGroupGetsGroupPrivileges(t *testing.T) {
	d, _ := newDir(t)
	ctx := context.Background()
	d.Sync(ctx, snap(u("alice", true), u("bob", true)))
	p, err := d.User("alice")
	if err != nil || p.InGroup("analysts") {
		t.Fatalf("before: %v %v", p, err)
	}
	res := d.Sync(ctx, snap(u("alice", true, "analysts"), u("bob", true)))
	if res.Failed || res.Updated != 2 {
		t.Fatalf("sync result %+v", res)
	}
	p, _ = d.User("alice")
	if !p.InGroup("analysts") || !p.Matches("group:analysts") {
		t.Fatal("alice should be in analysts after sync")
	}
	if err := d.CanReceiveGrant("group:analysts"); err != nil {
		t.Fatalf("group should be grantable: %v", err)
	}
}

// Scenario: User removed from a group.
func TestUserRemovedFromGroupLosesGroupPrivileges(t *testing.T) {
	d, _ := newDir(t)
	ctx := context.Background()
	d.Sync(ctx, snap(u("alice", true, "analysts")))
	d.Sync(ctx, snap(u("alice", true)))
	p, _ := d.User("alice")
	if p.InGroup("analysts") {
		t.Fatal("alice should have left analysts")
	}
}

// Scenario: User disabled.
func TestUserDisabledRevokesTokens(t *testing.T) {
	d, events := newDir(t)
	ctx := context.Background()
	d.Sync(ctx, snap(u("alice", true), u("bob", true), u("carol", true)))
	tok, _, err := d.IssueToken("user:alice")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Authenticate(tok); err != nil {
		t.Fatal(err)
	}
	d.Sync(ctx, snap(u("alice", false), u("bob", true), u("carol", true)))
	if _, err := d.Authenticate(tok); err == nil {
		t.Fatal("token of a disabled user must be revoked")
	}
	if _, _, err := d.IssueToken("user:alice"); err == nil {
		t.Fatal("no new token for a disabled user")
	}
	found := false
	for _, e := range *events {
		if e.Action == "identity.user_disabled" && e.Object == "user:alice" {
			found = true
		}
	}
	if !found {
		t.Fatal("disabling must be reported for audit")
	}
}

func TestUserMissingFromSnapshotIsRemoved(t *testing.T) {
	d, _ := newDir(t)
	ctx := context.Background()
	d.Sync(ctx, snap(u("alice", true), u("bob", true), u("carol", true)))
	res := d.Sync(ctx, snap(u("alice", true), u("carol", true)))
	if res.Removed != 1 || d.IsActiveUser("bob") {
		t.Fatalf("bob should be removed: %+v", res)
	}
	if _, err := d.User("bob"); err == nil {
		t.Fatal("removed user must not resolve")
	}
}

// Scenario: Service principal without owner.
func TestServicePrincipalWithoutOwnerCannotBeGranted(t *testing.T) {
	d, _ := newDir(t)
	d.Sync(context.Background(), snap(u("alice", true)))
	if err := d.RegisterServicePrincipal(ServicePrincipal{ID: "orphan"}); !errors.Is(err, ErrNoOwner) {
		t.Fatalf("a service principal without an owner must be rejected, got %v", err)
	}
	if err := d.CanReceiveGrant("sp:orphan"); err == nil {
		t.Fatal("grant to an unregistered service principal must be rejected")
	}
	if err := d.RegisterServicePrincipal(ServicePrincipal{ID: "ghost-owned", Owner: "nobody"}); err != nil {
		t.Fatal(err)
	}
	if err := d.CanReceiveGrant("sp:ghost-owned"); !errors.Is(err, ErrNoOwner) {
		t.Fatalf("grant to a service principal whose owner is not active must be rejected, got %v", err)
	}
	if _, err := d.Agent("ghost-owned"); err == nil {
		t.Fatal("a service principal whose owner is not active must not resolve")
	}
}

// Scenario: Owner leaves.
func TestOwnerLeavesSuspendsServicePrincipal(t *testing.T) {
	d, events := newDir(t)
	ctx := context.Background()
	d.Sync(ctx, snap(u("alice", true), u("bob", true), u("carol", true)))
	if err := d.RegisterServicePrincipal(ServicePrincipal{ID: "agent", Owner: "alice", Groups: []string{"agents"}}); err != nil {
		t.Fatal(err)
	}
	tok, _, err := d.IssueToken("sp:agent")
	if err != nil {
		t.Fatal(err)
	}
	if err := d.CanReceiveGrant("sp:agent"); err != nil {
		t.Fatal(err)
	}
	if err := d.CanReceiveGrant("group:agents"); err != nil {
		t.Fatalf("a group that only a service principal carries must be grantable: %v", err)
	}
	d.Sync(ctx, snap(u("alice", false), u("bob", true), u("carol", true)))
	sp, _ := d.ServicePrincipal("agent")
	if !sp.Suspended {
		t.Fatal("service principal must be suspended when its owner is disabled")
	}
	if _, err := d.Authenticate(tok); err == nil {
		t.Fatal("tokens of a suspended service principal must be revoked")
	}
	if err := d.CanReceiveGrant("sp:agent"); err == nil {
		t.Fatal("a suspended service principal must not receive grants")
	}
	found := false
	for _, e := range *events {
		if e.Action == "identity.service_principal_suspended" && e.Object == "sp:agent" {
			found = true
		}
	}
	if !found {
		t.Fatal("suspension must be reported for audit")
	}
}

// Scenario: Sync fails.
func TestSyncFailureRemovesNobody(t *testing.T) {
	d, events := newDir(t)
	ctx := context.Background()
	d.Sync(ctx, snap(u("alice", true)))
	res := d.Sync(ctx, StaticProvider{Err: errors.New("idp unreachable")})
	if !res.Failed || res.Removed != 0 || !d.IsActiveUser("alice") {
		t.Fatalf("failed sync must change nothing: %+v", res)
	}
	runs := d.Runs()
	if len(runs) != 2 || !runs[1].Failed || runs[1].Error == "" || runs[1].Finished.Before(runs[1].Started) {
		t.Fatalf("run must be recorded as failed: %+v", runs)
	}
	last := (*events)[len(*events)-1]
	if last.Action != "identity.sync_failed" {
		t.Fatalf("an alert event must be raised, got %+v", last)
	}
}

// An identity provider that suddenly returns an almost empty list must not lock everybody out.
func TestMassRemovalNeedsForce(t *testing.T) {
	d, _ := newDir(t)
	ctx := context.Background()
	d.Sync(ctx, snap(u("a", true), u("b", true), u("c", true), u("d", true)))
	res := d.Sync(ctx, snap(u("a", true)))
	if !res.Failed || !strings.Contains(res.Error, "refusing") {
		t.Fatalf("mass removal must be refused: %+v", res)
	}
	for _, id := range []string{"a", "b", "c", "d"} {
		if !d.IsActiveUser(id) {
			t.Fatalf("%s must still be active", id)
		}
	}
	res = d.ForceSync(ctx, snap(u("a", true)))
	if res.Failed || res.Removed != 3 || d.IsActiveUser("b") {
		t.Fatalf("forced sync must apply: %+v", res)
	}
}

func TestInvalidAndDuplicateSnapshotEntriesAreSkipped(t *testing.T) {
	d, _ := newDir(t)
	res := d.Sync(context.Background(), snap(u("ok", true), u("bad id", true), u("", true), u("ok", true, "x"), u("g", true, "bad group")))
	if res.Created != 1 || res.Skipped != 4 {
		t.Fatalf("result %+v", res)
	}
}

func TestUserAndServicePrincipalCannotShareAnID(t *testing.T) {
	d, events := newDir(t)
	ctx := context.Background()
	d.Sync(ctx, snap(u("alice", true)))
	if err := d.RegisterServicePrincipal(ServicePrincipal{ID: "alice", Owner: "alice"}); err == nil {
		t.Fatal("a service principal must not take a user's id")
	}
	if err := d.RegisterServicePrincipal(ServicePrincipal{ID: "bot", Owner: "alice"}); err != nil {
		t.Fatal(err)
	}
	res := d.Sync(ctx, snap(u("alice", true), u("bot", true, "admins")))
	if res.Skipped != 1 {
		t.Fatalf("clashing user must be skipped: %+v", res)
	}
	if _, err := d.User("bot"); err == nil {
		t.Fatal("clashing user must not exist")
	}
	if (*events)[len(*events)-1].Action != "identity.id_clash" {
		t.Fatal("clash must be reported")
	}
}

func TestTokensExpireAndAreNotStoredInClear(t *testing.T) {
	d, _ := newDir(t)
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	d.SetClock(func() time.Time { return now })
	d.TokenTTL = 10 * time.Minute
	d.Sync(context.Background(), snap(u("alice", true)))
	tok, exp, err := d.IssueToken("user:alice")
	if err != nil || !exp.Equal(now.Add(10*time.Minute)) {
		t.Fatalf("issue: %v %v", exp, err)
	}
	for k := range d.tokens {
		if k == tok {
			t.Fatal("the raw token must not be stored")
		}
	}
	if _, err := d.Authenticate(tok); err != nil {
		t.Fatal(err)
	}
	now = now.Add(10 * time.Minute)
	if _, err := d.Authenticate(tok); !errors.Is(err, ErrBadToken) {
		t.Fatalf("expired token must be rejected, got %v", err)
	}
	if _, err := d.Authenticate(""); !errors.Is(err, ErrBadToken) {
		t.Fatal("empty token must be rejected")
	}
	if _, err := d.Authenticate("not-a-token"); !errors.Is(err, ErrBadToken) {
		t.Fatal("unknown token must be rejected")
	}
	// Issuing again purges the expired entry.
	if _, _, err := d.IssueToken("user:alice"); err != nil {
		t.Fatal(err)
	}
	if len(d.tokens) != 1 {
		t.Fatalf("expired tokens must be purged, have %d", len(d.tokens))
	}
	d.TokenTTL = 1000 * time.Hour
	_, exp, _ = d.IssueToken("user:alice")
	if exp.Sub(now) != MaxTokenTTL {
		t.Fatalf("token lifetime must be capped, got %v", exp.Sub(now))
	}
}

func TestIssueTokenRejectsGroupsAndUnknowns(t *testing.T) {
	d, _ := newDir(t)
	d.Sync(context.Background(), snap(u("alice", true, "staff")))
	for _, ref := range []string{"group:staff", "user:nobody", "sp:nobody", "alice", ""} {
		if _, _, err := d.IssueToken(ref); err == nil {
			t.Errorf("IssueToken(%q) succeeded", ref)
		}
	}
}

// Group membership is read at every authentication, not frozen into the token.
func TestAuthenticateSeesGroupChanges(t *testing.T) {
	d, _ := newDir(t)
	ctx := context.Background()
	d.Sync(ctx, snap(u("alice", true, "security")))
	tok, _, _ := d.IssueToken("user:alice")
	d.Sync(ctx, snap(u("alice", true)))
	p, err := d.Authenticate(tok)
	if err != nil || p.InGroup("security") {
		t.Fatalf("group removal must be visible at once: %v %v", p, err)
	}
}

func TestCanReceiveGrant(t *testing.T) {
	d, _ := newDir(t)
	d.Sync(context.Background(), StaticProvider{Snap: Snapshot{Users: []SnapshotUser{u("alice", true, "staff"), u("old", false)}, Groups: []string{"empty-group"}}})
	for ref, ok := range map[string]bool{
		"user:alice": true, "group:staff": true, "group:empty-group": true,
		"user:old": false, "user:nobody": false, "group:typo": false, "alice": false, "sp:nobody": false,
	} {
		if err := d.CanReceiveGrant(ref); (err == nil) != ok {
			t.Errorf("CanReceiveGrant(%q) = %v, want ok=%v", ref, err, ok)
		}
	}
}

func TestResolve(t *testing.T) {
	d, _ := newDir(t)
	d.Sync(context.Background(), snap(SnapshotUser{ID: "alice", Active: true, Groups: []string{"b", "a"}, Attributes: map[string]string{"region": "EU"}}))
	_ = d.RegisterServicePrincipal(ServicePrincipal{ID: "agent", Owner: "alice", Groups: []string{"z", "y"}})
	p, err := d.Resolve("user:alice")
	if err != nil || p.Kind != model.KindUser || p.Groups[0] != "a" || p.Attributes["region"] != "EU" {
		t.Fatalf("user: %+v %v", p, err)
	}
	p.Attributes["region"] = "changed"
	p2, _ := d.Resolve("user:alice")
	if p2.Attributes["region"] != "EU" {
		t.Fatal("resolved principals must not share state with the directory")
	}
	a, err := d.Resolve("sp:agent")
	if err != nil || a.Kind != model.KindServicePrincipal || a.Groups[0] != "y" {
		t.Fatalf("agent: %+v %v", a, err)
	}
	for _, bad := range []string{"group:a", "user:nobody", "sp:nobody", "garbage"} {
		if _, err := d.Resolve(bad); err == nil {
			t.Errorf("Resolve(%q) succeeded", bad)
		}
	}
	if _, ok := d.ServicePrincipal("nobody"); ok {
		t.Fatal("unknown service principal found")
	}
	if err := d.RegisterServicePrincipal(ServicePrincipal{ID: "bad id", Owner: "alice"}); err == nil {
		t.Fatal("invalid id accepted")
	}
	if err := d.RegisterServicePrincipal(ServicePrincipal{ID: "x", Owner: "alice", Groups: []string{"bad group"}}); err == nil {
		t.Fatal("invalid group accepted")
	}
}

func TestRunHistoryIsBounded(t *testing.T) {
	d, _ := newDir(t)
	for i := 0; i < maxRuns+20; i++ {
		d.Sync(context.Background(), snap(u("alice", true)))
	}
	if len(d.Runs()) != maxRuns {
		t.Fatalf("history has %d runs", len(d.Runs()))
	}
}
