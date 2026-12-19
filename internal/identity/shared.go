// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0

package identity

import (
	"context"
	"strconv"
	"strings"
	"time"

	"github.com/sanyaden/ostrog/internal/model"
)

// The kinds of entries a directory keeps in the shared store.
const (
	kindToken    = "own_token"     // hash of a token -> its principal and time of issue
	kindRevoked  = "token_revoked" // a principal -> the time before which its tokens no longer count
	kindAdmitted = "admitted_user" // a user created at first sign-in
)

// recheck is how long a process trusts what it last read from the shared store about a
// token before it reads again. A token revoked on another process stops working here
// within this time; the principal itself is resolved on every call either way.
const recheck = 30 * time.Second

// admittedFor is how long the shared store remembers a person created at first sign-in.
// Long before that the identity source lists them, or they sign in again on a process
// that has forgotten them and are created there anew.
const admittedFor = 10 * 365 * 24 * time.Hour

func sharedCtx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), 3*time.Second)
}

// shareToken makes a freshly issued token known to the other processes.
func (d *Directory) shareToken(hash string, t token, issued time.Time) error {
	if d.Shared == nil {
		return nil
	}
	ctx, cancel := sharedCtx()
	defer cancel()
	value := t.principal.String() + "|" + strconv.FormatInt(issued.Unix(), 10) + "|" + strconv.FormatInt(t.expires.Unix(), 10)
	return d.Shared.Put(ctx, kindToken, hash, value, t.expires)
}

// sharedToken looks a token up in the shared store: one issued by another process, or
// one of this process whose state is due for another look. ok is false for a token that
// is unknown, expired or revoked.
func (d *Directory) sharedToken(hash string) (token, bool) {
	ctx, cancel := sharedCtx()
	defer cancel()
	raw, found, err := d.Shared.Get(ctx, kindToken, hash)
	if err != nil || !found {
		return token{}, false // fail closed: a token that cannot be checked is no token
	}
	parts := strings.Split(raw, "|")
	if len(parts) != 3 {
		return token{}, false
	}
	issued, perr := strconv.ParseInt(parts[1], 10, 64)
	expires, eerr := strconv.ParseInt(parts[2], 10, 64)
	r, rerr := model.ParseRef(parts[0])
	if perr != nil || eerr != nil || rerr != nil {
		return token{}, false
	}
	mark, revoked, err := d.Shared.Get(ctx, kindRevoked, r.String())
	if err != nil {
		return token{}, false
	}
	if revoked {
		if before, _ := strconv.ParseInt(mark, 10, 64); issued <= before {
			return token{}, false
		}
	}
	return token{principal: r, expires: time.Unix(expires, 0), checked: d.now(), shared: true}, true
}

// shareRevocation tells the other processes that the principal's tokens issued up to
// now no longer count. If the store cannot be written they learn it only when the
// principal itself stops resolving there, which a suspension or a disabled user does.
func (d *Directory) shareRevocation(ref model.Ref) {
	if d.Shared == nil {
		return
	}
	ctx, cancel := sharedCtx()
	defer cancel()
	now := d.now()
	_ = d.Shared.Put(ctx, kindRevoked, ref.String(), strconv.FormatInt(now.Unix(), 10), now.Add(MaxTokenTTL+time.Minute))
}

// shareAdmitted tells the other processes about a person created at first sign-in.
func (d *Directory) shareAdmitted(id string) {
	if d.Shared == nil {
		return
	}
	ctx, cancel := sharedCtx()
	defer cancel()
	_ = d.Shared.Put(ctx, kindAdmitted, id, "1", d.now().Add(admittedFor))
}

// adopt takes over a person another process created at first sign-in, when this process
// does not hold them yet. It reports whether the directory holds the user afterwards.
func (d *Directory) adopt(id string) bool {
	d.mu.RLock()
	_, known := d.users[id]
	d.mu.RUnlock()
	if known || d.Shared == nil || !model.ValidID(id) {
		return known
	}
	ctx, cancel := sharedCtx()
	defer cancel()
	if _, ok, err := d.Shared.Get(ctx, kindAdmitted, id); err != nil || !ok {
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, ok := d.users[id]; ok {
		return true
	}
	if _, clash := d.sps[id]; clash {
		return false
	}
	d.users[id] = &SnapshotUser{ID: id, Active: true}
	d.admitted[id] = true
	return true
}
