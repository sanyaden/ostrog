// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"context"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"
)

// Several processes read the same governance files, each its own copy. A reload asked
// of one of them is announced in the shared store, and the others follow: each reloads
// its own copy and checks that it arrived at the announced version.

const kindReload = "reload"

// The things a process announces and follows.
const (
	followPolicies    = "policies"
	followChangeRules = "change_rules"
	followSync        = "identity_sync"
	followDiscovery   = "catalog_discovery"
)

// Limits of following. A copy of a file can lag behind the one that was reloaded (a
// mounted configuration takes a while to reach every machine), so a follower that
// arrives at another version tries again, and gives up after followGiveUp.
var (
	followRetry  = 15 * time.Second
	followGiveUp = 10 * time.Minute
)

const followKeep = 24 * time.Hour

type following struct {
	seen  string    // the announcement this process has dealt with
	since time.Time // when it first saw the one it is still working on
	tried time.Time // its last attempt at that one
}

// announce tells the other processes that this one reloaded what, and arrived at version.
func (rt *Runtime) announce(what, version string) {
	if rt.Shared == nil {
		return
	}
	value := version + "|" + strconv.FormatInt(time.Now().UnixNano(), 10)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := rt.Shared.Put(ctx, kindReload, what, value, time.Now().Add(followKeep)); err != nil {
		slog.Error("the reload could not be announced; other processes keep what they have until they are reloaded themselves", "what", what, "err", err)
		return
	}
	rt.followMu.Lock()
	rt.follows[what] = &following{seen: value}
	rt.followMu.Unlock()
}

// startFollowing takes the announcements that exist at start as dealt with: this
// process has just read its files.
func (rt *Runtime) startFollowing(ctx context.Context) error {
	rt.followMu.Lock()
	defer rt.followMu.Unlock()
	rt.follows = map[string]*following{}
	for _, what := range []string{followPolicies, followChangeRules, followSync, followDiscovery} {
		raw, _, err := rt.Shared.Get(ctx, kindReload, what)
		if err != nil {
			return err
		}
		rt.follows[what] = &following{seen: raw}
	}
	return nil
}

// FollowReloads does on this process what other processes announced: a reload of the
// policies or of the change rules, an identity sync, a catalog discovery.
func (rt *Runtime) FollowReloads(ctx context.Context) error {
	type step struct {
		what    string
		current func() string // the version in force here; nil when there is none to compare
		run     func() error
	}
	steps := []step{
		{followPolicies, func() string { return rt.Policies.Current().Version() }, func() error { _, err := rt.reloadPolicies(); rt.ran("policy_reload", err); return err }},
		{followSync, nil, func() error { _, err := rt.SyncDirectory(ctx, false); return err }},
	}
	if rt.Config.Files.ChangeRules != "" {
		steps = append(steps, step{followChangeRules, func() string { return rt.ChangeRules.Current().Version() }, func() error {
			_, err := rt.reloadChangeRules()
			rt.ran("change_rules_reload", err)
			return err
		}})
	}
	if rt.Catalog != nil {
		steps = append(steps, step{followDiscovery, nil, func() error { _, err := rt.Discover(ctx); return err }})
	}
	var failed []string
	for _, s := range steps {
		raw, ok, err := rt.Shared.Get(ctx, kindReload, s.what)
		if err != nil {
			return err
		}
		rt.followMu.Lock()
		f := rt.follows[s.what]
		if f == nil {
			f = &following{}
			rt.follows[s.what] = f
		}
		now := time.Now()
		due := ok && raw != f.seen && now.Sub(f.tried) >= followRetry
		if due && f.since.IsZero() {
			f.since = now
		}
		since := f.since
		rt.followMu.Unlock()
		if !due {
			continue
		}
		want, _, _ := strings.Cut(raw, "|")
		done := s.current != nil && s.current() == want
		var runErr error
		if !done {
			runErr = s.run()
			done = runErr == nil && (s.current == nil || s.current() == want)
		}
		rt.followMu.Lock()
		switch {
		case done:
			*f = following{seen: raw}
		case now.Sub(since) >= followGiveUp:
			*f = following{seen: raw}
			failed = append(failed, fmt.Sprintf("%s: gave up following a reload to version %q; this process has %q", s.what, want, versionOf(s.current)))
		default:
			f.tried = now
			slog.Warn("a reload announced by another process is not followed yet", "what", s.what, "want", want, "have", versionOf(s.current), "err", runErr)
		}
		rt.followMu.Unlock()
	}
	if len(failed) > 0 {
		return fmt.Errorf("%s", strings.Join(failed, "; "))
	}
	return nil
}

func versionOf(current func() string) string {
	if current == nil {
		return ""
	}
	return current()
}
