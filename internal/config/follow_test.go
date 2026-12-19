package config

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/sanyaden/ostrog/internal/audit"
)

// Two processes, each with its own copy of the files and one shared store: what is
// reloaded on one is followed by the other.
func TestReloadsReachTheOtherProcess(t *testing.T) {
	retry, giveUp := followRetry, followGiveUp
	followRetry, followGiveUp = 0, time.Hour
	t.Cleanup(func() { followRetry, followGiveUp = retry, giveUp })

	one, two := build(t), build(t)
	two.Shared = one.Shared // the same table, as with one PostgreSQL
	if err := two.startFollowing(ctx); err != nil {
		t.Fatal(err)
	}
	edit := func(rt *Runtime, file, add string) {
		t.Helper()
		path := rt.Config.Path(file)
		src, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, append(src, []byte(add)...), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	old := two.Policies.Current().Version()
	if err := two.FollowReloads(ctx); err != nil || two.Policies.Current().Version() != old {
		t.Fatalf("nothing was announced: %v", err)
	}

	// The same change reaches both copies of the file; one process is asked to reload.
	edit(one, one.Config.Files.Policies, "\n# reviewed\n")
	edit(two, two.Config.Files.Policies, "\n# reviewed\n")
	set, err := one.ReloadPolicies()
	if err != nil || set.Version() == old {
		t.Fatalf("%v", err)
	}
	if err := two.FollowReloads(ctx); err != nil {
		t.Fatal(err)
	}
	if got := two.Policies.Current().Version(); got != set.Version() {
		t.Fatalf("the other process has %s, not %s", got, set.Version())
	}
	recs, _ := two.Audit.Query(ctx, audit.Filter{Action: "policy.apply", Decision: "allow", Object: set.Version()})
	if len(recs) != 1 {
		t.Fatalf("the follower records what it applied: %+v", recs)
	}
	// The process that announced does not reload again, and a followed reload is followed once.
	for _, rt := range []*Runtime{one, two} {
		before, _ := rt.Audit.Query(ctx, audit.Filter{Action: "policy.apply"})
		if err := rt.FollowReloads(ctx); err != nil {
			t.Fatal(err)
		}
		if after, _ := rt.Audit.Query(ctx, audit.Filter{Action: "policy.apply"}); len(after) != len(before) {
			t.Fatal("a reload was run twice")
		}
	}

	// A copy that lags behind: the follower keeps what it has and tries again, until its
	// copy has caught up.
	edit(one, one.Config.Files.ChangeRules, "\n# second review\n")
	rules, err := one.ReloadChangeRules()
	if err != nil {
		t.Fatal(err)
	}
	stale := two.ChangeRules.Current().Version()
	if err := two.FollowReloads(ctx); err != nil || two.ChangeRules.Current().Version() != stale {
		t.Fatalf("a lagging copy: %v", err)
	}
	edit(two, two.Config.Files.ChangeRules, "\n# second review\n")
	if err := two.FollowReloads(ctx); err != nil || two.ChangeRules.Current().Version() != rules.Version() {
		t.Fatalf("the copy caught up: %v, %s", err, two.ChangeRules.Current().Version())
	}

	// A copy that never catches up: the follower says so once and stops trying.
	edit(one, one.Config.Files.Policies, "\n# third\n")
	if _, err := one.ReloadPolicies(); err != nil {
		t.Fatal(err)
	}
	kept := two.Policies.Current().Version()
	if err := two.FollowReloads(ctx); err != nil {
		t.Fatalf("the first try is not yet a failure: %v", err)
	}
	followGiveUp = 0
	if err := two.FollowReloads(ctx); err == nil || !strings.Contains(err.Error(), "gave up") {
		t.Fatalf("%v", err)
	}
	if err := two.FollowReloads(ctx); err != nil || two.Policies.Current().Version() != kept {
		t.Fatalf("after giving up: %v", err)
	}
	followGiveUp = time.Hour

	// An identity sync asked of one process runs on the other too.
	runs := len(two.Directory.Runs())
	if _, err := one.SyncDirectoryEverywhere(ctx, false); err != nil {
		t.Fatal(err)
	}
	if err := two.FollowReloads(ctx); err != nil || len(two.Directory.Runs()) != runs+1 {
		t.Fatalf("%v: %d runs, had %d", err, len(two.Directory.Runs()), runs)
	}
	// A process that starts later takes what was announced before as done.
	three := build(t)
	three.Shared = one.Shared
	if err := three.startFollowing(ctx); err != nil {
		t.Fatal(err)
	}
	fresh := three.Policies.Current().Version()
	if err := three.FollowReloads(ctx); err != nil || three.Policies.Current().Version() != fresh {
		t.Fatalf("%v", err)
	}
	// Without the store nothing is followed, and the failure is reported.
	_ = one.Audit.Close()
	if err := two.FollowReloads(ctx); err == nil {
		t.Fatal("following without the store")
	}
	if err := two.startFollowing(ctx); err == nil {
		t.Fatal()
	}
	if _, err := one.DiscoverEverywhere(ctx); err == nil {
		t.Fatal("discovery without a catalog to reach")
	}
}
