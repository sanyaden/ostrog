package identity

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sanyaden/ostrog/internal/audit"
	"github.com/sanyaden/ostrog/internal/model"
	"github.com/sanyaden/ostrog/internal/shared"
)

// pair returns two directories, as two processes hold them, over one shared store.
func pair(t *testing.T) (*Directory, *Directory, *[]Event, func(time.Duration), *audit.Log) {
	t.Helper()
	log, err := audit.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	now := time.Unix(1_800_000_000, 0)
	clock := func() time.Time { return now }
	var events []Event
	snap := Snapshot{Users: []SnapshotUser{{ID: "alice", Active: true, Groups: []string{"staff"}}}}
	open := func() *Directory {
		st, err := shared.Open(context.Background(), log.DB(), false)
		if err != nil {
			t.Fatal(err)
		}
		st.SetClock(clock)
		d := NewDirectory(func(e Event) { events = append(events, e) })
		d.SetClock(clock)
		d.Shared = st
		if res := d.Sync(context.Background(), StaticProvider{Snap: snap}); res.Failed {
			t.Fatal(res.Error)
		}
		if err := d.RegisterServicePrincipal(ServicePrincipal{ID: "bot", Owner: "alice"}); err != nil {
			t.Fatal(err)
		}
		return d
	}
	return open(), open(), &events, func(d time.Duration) { now = now.Add(d) }, log
}

func TestTokensWorkOnEveryProcess(t *testing.T) {
	one, two, _, advance, log := pair(t)
	tok, exp, err := one.IssueToken("user:alice")
	if err != nil {
		t.Fatal(err)
	}
	// A token issued by one process is good on the other, and only a real one is.
	if p, err := two.Authenticate(tok); err != nil || p.ID != "alice" {
		t.Fatalf("%+v %v", p, err)
	}
	if _, err := two.Authenticate(tok + "0"); !errors.Is(err, ErrBadToken) {
		t.Fatalf("%v", err)
	}
	// It ends at its expiry on both, though one of them only has a copy.
	advance(exp.Sub(one.now()) - time.Second)
	if _, err := two.Authenticate(tok); err != nil {
		t.Fatalf("a second before expiry: %v", err)
	}
	advance(time.Second)
	for name, d := range map[string]*Directory{"issuer": one, "other": two} {
		if _, err := d.Authenticate(tok); !errors.Is(err, ErrBadToken) {
			t.Errorf("%s after expiry: %v", name, err)
		}
	}

	// A revocation on one process reaches the other within the recheck time.
	bot, _, err := one.IssueToken("sp:bot")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := two.Authenticate(bot); err != nil {
		t.Fatal(err)
	}
	two.mu.Lock()
	two.revokeLocked(model.Ref{Kind: model.KindServicePrincipal, ID: "bot"})
	two.mu.Unlock()
	if _, err := two.Authenticate(bot); !errors.Is(err, ErrBadToken) {
		t.Fatalf("revoked here: %v", err)
	}
	if _, err := one.Authenticate(bot); err != nil {
		t.Fatalf("the issuer has not looked again yet: %v", err)
	}
	advance(recheck)
	if _, err := one.Authenticate(bot); !errors.Is(err, ErrBadToken) {
		t.Fatalf("revoked on the other process: %v", err)
	}
	// A token issued after the revocation counts.
	advance(time.Second)
	later, _, _ := two.IssueToken("sp:bot")
	advance(recheck)
	for name, d := range map[string]*Directory{"issuer": two, "other": one} {
		if _, err := d.Authenticate(later); err != nil {
			t.Errorf("%s, a token issued after the revocation: %v", name, err)
		}
	}
	// Entries that cannot be read are no token.
	for _, bad := range []string{"junk", "user:alice|x|1", "user:alice|1|x", "nobody|1|2"} {
		if err := one.Shared.Put(context.Background(), kindToken, hashToken("forged"), bad, one.now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		if _, err := two.Authenticate("forged"); !errors.Is(err, ErrBadToken) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	// Without the store no token is issued, and none is taken on trust.
	_ = log.Close()
	if _, _, err := one.IssueToken("user:alice"); err == nil {
		t.Fatal("a token that the others cannot know")
	}
	advance(recheck)
	if _, err := two.Authenticate(later); !errors.Is(err, ErrBadToken) {
		t.Fatalf("a token that cannot be checked: %v", err)
	}
}

// A person created at first sign-in on one process is known to the others, and is
// created, and recorded as created, once.
func TestPeopleCreatedAtSignInAreKnownEverywhere(t *testing.T) {
	one, two, events, _, log := pair(t)
	created := func() int {
		n := 0
		for _, e := range *events {
			if e.Action == "identity.user_created_at_sign_in" {
				n++
			}
		}
		return n
	}
	if made, err := one.AdmitUser("newcomer"); err != nil || !made {
		t.Fatalf("%v %v", made, err)
	}
	// The other process resolves them by every way a caller arrives.
	if p, err := two.User("newcomer"); err != nil || len(p.Groups) != 0 {
		t.Fatalf("%+v %v", p, err)
	}
	one, two = two, one // and the same from a process that has not seen them yet
	fresh, _, _, _, _ := pair(t)
	fresh.Shared = one.Shared
	if p, err := fresh.UserWithGroups("newcomer", []string{"staff"}); err != nil || len(p.Groups) != 1 {
		t.Fatalf("%+v %v", p, err)
	}
	fresh2, _, _, _, _ := pair(t)
	fresh2.Shared = one.Shared
	if _, err := fresh2.Resolve("user:newcomer"); err != nil {
		t.Fatal(err)
	}
	fresh3, _, _, _, _ := pair(t)
	fresh3.Shared = one.Shared
	if made, err := fresh3.AdmitUser("newcomer"); err != nil || made {
		t.Fatalf("a second sign-in on another process creates nobody: %v %v", made, err)
	}
	tok, _, err := fresh3.IssueToken("user:newcomer")
	if err != nil {
		t.Fatal(err)
	}
	fresh4, _, _, _, _ := pair(t)
	fresh4.Shared = one.Shared
	if p, err := fresh4.Authenticate(tok); err != nil || p.ID != "newcomer" {
		t.Fatalf("%+v %v", p, err)
	}
	if created() != 1 {
		t.Fatalf("created %d times", created())
	}
	// Nobody is adopted on a mere say-so: an unknown person stays unknown, an invalid id
	// is not looked up, and a service principal's id is never taken over.
	if _, err := two.User("stranger"); err == nil {
		t.Fatal("a stranger")
	}
	if two.adopt("not a valid id") {
		t.Fatal()
	}
	_ = one.Shared.Put(context.Background(), kindAdmitted, "bot", "1", one.now().Add(time.Hour))
	if two.adopt("bot") {
		t.Fatal("a service principal's id adopted as a user")
	}
	// Without the store a person is still created where they sign in.
	_ = log.Close()
	if made, err := two.AdmitUser("offline"); err != nil || !made {
		t.Fatalf("%v %v", made, err)
	}
	if _, err := one.User("offline"); err == nil {
		t.Fatal("known without the store")
	}
}
