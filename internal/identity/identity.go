// Package identity keeps users, groups and service principals in sync with
// the organisation's identity provider.
package identity

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/sanyaden/ostrog/internal/model"
	"github.com/sanyaden/ostrog/internal/shared"
)

// SnapshotUser is one user as the identity provider reports it.
type SnapshotUser struct {
	ID         string            `json:"id" yaml:"id"`
	Email      string            `json:"email,omitempty" yaml:"email,omitempty"`
	Active     bool              `json:"active" yaml:"active"`
	Groups     []string          `json:"groups,omitempty" yaml:"groups,omitempty"`
	Attributes map[string]string `json:"attributes,omitempty" yaml:"attributes,omitempty"`
}

// Snapshot is the full state of the identity provider at one moment.
type Snapshot struct {
	Users []SnapshotUser `json:"users" yaml:"users"`
	// Groups lists groups that exist but may have no members yet.
	Groups []string `json:"groups,omitempty" yaml:"groups,omitempty"`
}

// Provider reads a snapshot from an identity provider (SCIM, directory API, file).
type Provider interface {
	Snapshot(ctx context.Context) (Snapshot, error)
}

// Event is something identity sync wants written to the audit log.
type Event struct {
	Action string
	Object string
	Detail string
}

// SyncResult records one sync run.
type SyncResult struct {
	Started  time.Time `json:"started"`
	Finished time.Time `json:"finished"`
	Created  int       `json:"created"`
	Updated  int       `json:"updated"`
	Removed  int       `json:"removed"`
	Skipped  int       `json:"skipped"`
	Failed   bool      `json:"failed"`
	Error    string    `json:"error,omitempty"`
}

// ServicePrincipal is a non-human caller (an agent or a connector).
type ServicePrincipal struct {
	ID        string   `json:"id" yaml:"id"`
	Owner     string   `json:"owner" yaml:"owner"` // user id of the responsible human
	Groups    []string `json:"groups,omitempty" yaml:"groups,omitempty"`
	Suspended bool     `json:"suspended" yaml:"suspended"`
}

type token struct {
	principal model.Ref
	expires   time.Time
	// checked is when this process last read the token's state from the shared store;
	// shared marks a token that lives there.
	checked time.Time
	shared  bool
}

// DefaultTokenTTL is how long an issued token stays valid.
const DefaultTokenTTL = time.Hour

// MaxTokenTTL is the longest lifetime a token may be given.
const MaxTokenTTL = 24 * time.Hour

// maxRuns bounds the sync history kept in memory.
const maxRuns = 100

// Directory is the in-memory view of principals. It is safe for concurrent use.
type Directory struct {
	mu    sync.RWMutex
	users map[string]*SnapshotUser
	// admitted holds the users created at their first sign-in. A sync whose source does
	// not list them leaves them alone; once the source lists one, the source decides.
	admitted map[string]bool
	groups   map[string]bool
	sps      map[string]*ServicePrincipal
	tokens   map[string]token // sha256(token) -> principal; raw tokens are never stored
	onEvent  func(Event)
	runs     []SyncResult
	now      func() time.Time

	// Shared, when set, makes issued tokens, their revocation and the people created at
	// first sign-in known to every process that uses the same store. Set it before use.
	Shared *shared.Store

	// TokenTTL is the lifetime of issued tokens. Zero means DefaultTokenTTL.
	TokenTTL time.Duration
	// MaxRemoveFraction stops a sync that would deactivate more than this share of
	// the active users, unless the sync is forced. Zero means 0.5.
	MaxRemoveFraction float64
}

// NewDirectory returns an empty directory. onEvent may be nil.
func NewDirectory(onEvent func(Event)) *Directory {
	if onEvent == nil {
		onEvent = func(Event) {}
	}
	return &Directory{
		users:    map[string]*SnapshotUser{},
		admitted: map[string]bool{},
		groups:   map[string]bool{},
		sps:      map[string]*ServicePrincipal{},
		tokens:   map[string]token{},
		onEvent:  onEvent,
		now:      time.Now,
	}
}

// SetClock replaces the time source, for tests.
func (d *Directory) SetClock(now func() time.Time) { d.now = now }

func (d *Directory) recordRun(res SyncResult) {
	d.runs = append(d.runs, res)
	if len(d.runs) > maxRuns {
		d.runs = d.runs[len(d.runs)-maxRuns:]
	}
}

func (d *Directory) fail(res SyncResult, err error) SyncResult {
	res.Failed, res.Error, res.Finished = true, err.Error(), d.now()
	d.mu.Lock()
	d.recordRun(res)
	d.mu.Unlock()
	d.onEvent(Event{Action: "identity.sync_failed", Detail: err.Error()})
	return res
}

// Sync applies a provider snapshot. Users missing from the snapshot are treated as removed.
// If the provider fails, or the snapshot would deactivate an implausible share of the
// users, nothing changes and a failed run is recorded.
func (d *Directory) Sync(ctx context.Context, p Provider) SyncResult { return d.sync(ctx, p, false) }

// ForceSync is Sync without the mass-removal guard. Use it after a human has
// confirmed that the large removal is real.
func (d *Directory) ForceSync(ctx context.Context, p Provider) SyncResult {
	return d.sync(ctx, p, true)
}

func (d *Directory) sync(ctx context.Context, p Provider, force bool) SyncResult {
	res := SyncResult{Started: d.now()}
	snap, err := p.Snapshot(ctx)
	if err != nil {
		return d.fail(res, err)
	}
	// Validate before touching anything, so a bad snapshot changes nothing.
	seen := map[string]*SnapshotUser{}
	for i := range snap.Users {
		su := snap.Users[i]
		if !model.ValidID(su.ID) {
			res.Skipped++
			continue
		}
		ok := true
		for _, g := range su.Groups {
			if !model.ValidID(g) {
				ok = false
			}
		}
		if !ok || seen[su.ID] != nil {
			res.Skipped++
			continue
		}
		seen[su.ID] = &su
	}

	d.mu.Lock()
	active, removing := 0, 0
	for id, u := range d.users {
		if !u.Active {
			continue
		}
		active++
		if n, ok := seen[id]; (!ok && !d.admitted[id]) || (ok && !n.Active) {
			removing++
		}
	}
	limit := d.MaxRemoveFraction
	if limit <= 0 {
		limit = 0.5
	}
	if !force && active >= 2 && float64(removing) > limit*float64(active) {
		d.mu.Unlock()
		return d.fail(res, fmt.Errorf("snapshot would deactivate %d of %d active users; refusing without force", removing, active))
	}
	defer d.mu.Unlock()

	groups := map[string]bool{}
	for _, g := range snap.Groups {
		if model.ValidID(g) {
			groups[g] = true
		}
	}
	for id, su := range seen {
		for _, g := range su.Groups {
			groups[g] = true
		}
		if _, clash := d.sps[id]; clash {
			res.Skipped++
			d.onEvent(Event{Action: "identity.id_clash", Object: id, Detail: "a user and a service principal share this id; the user is ignored"})
			continue
		}
		cp := *su
		cp.Groups = append([]string(nil), su.Groups...)
		delete(d.admitted, id) // the source knows this person now, so it decides
		if u, ok := d.users[id]; ok {
			wasActive := u.Active
			d.users[id] = &cp
			res.Updated++
			if wasActive && !cp.Active {
				res.Removed++
				d.deactivateLocked(id)
			}
		} else {
			d.users[id] = &cp
			res.Created++
		}
	}
	for id, u := range d.users {
		if _, ok := seen[id]; !ok && u.Active && !d.admitted[id] {
			u.Active = false
			res.Removed++
			d.deactivateLocked(id)
		}
	}
	d.groups = groups
	res.Finished = d.now()
	d.recordRun(res)
	return res
}

// deactivateLocked revokes tokens and suspends service principals owned by the user.
func (d *Directory) deactivateLocked(id string) {
	d.revokeLocked(model.Ref{Kind: model.KindUser, ID: id})
	d.onEvent(Event{Action: "identity.user_disabled", Object: model.PrefixUser + id})
	ids := make([]string, 0, len(d.sps))
	for spID := range d.sps {
		ids = append(ids, spID)
	}
	sort.Strings(ids)
	for _, spID := range ids {
		sp := d.sps[spID]
		if sp.Owner == id && !sp.Suspended {
			sp.Suspended = true
			d.revokeLocked(model.Ref{Kind: model.KindServicePrincipal, ID: sp.ID})
			d.onEvent(Event{Action: "identity.service_principal_suspended", Object: model.PrefixSP + sp.ID, Detail: "owner " + id + " disabled"})
		}
	}
}

func (d *Directory) revokeLocked(ref model.Ref) {
	for h, t := range d.tokens {
		if t.principal == ref {
			delete(d.tokens, h)
		}
	}
	d.shareRevocation(ref)
}

// Runs returns the recorded sync runs, oldest first.
func (d *Directory) Runs() []SyncResult {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return append([]SyncResult(nil), d.runs...)
}

// ErrNoOwner is returned for a service principal without an active owner.
var ErrNoOwner = errors.New("service principal has no active owner")

// RegisterServicePrincipal adds or updates a service principal. Every service principal
// must name one human owner. If that owner is not an active user, the service principal
// is registered suspended, so that one departed owner cannot stop the service from starting.
func (d *Directory) RegisterServicePrincipal(sp ServicePrincipal) error {
	if !model.ValidID(sp.ID) {
		return fmt.Errorf("service principal id %q is invalid", sp.ID)
	}
	if sp.Owner == "" {
		return fmt.Errorf("service principal %q: %w", sp.ID, ErrNoOwner)
	}
	for _, g := range sp.Groups {
		if !model.ValidID(g) {
			return fmt.Errorf("service principal %q: invalid group %q", sp.ID, g)
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, clash := d.users[sp.ID]; clash {
		return fmt.Errorf("id %q is already a user", sp.ID)
	}
	cp := sp
	cp.Groups = append([]string(nil), sp.Groups...)
	if u, ok := d.users[sp.Owner]; !ok || !u.Active {
		if !cp.Suspended {
			cp.Suspended = true
			d.onEvent(Event{Action: "identity.service_principal_suspended", Object: model.PrefixSP + sp.ID, Detail: "owner " + sp.Owner + " is not an active user"})
		}
		d.revokeLocked(model.Ref{Kind: model.KindServicePrincipal, ID: sp.ID})
	}
	if cp.Suspended {
		d.revokeLocked(model.Ref{Kind: model.KindServicePrincipal, ID: sp.ID})
	}
	d.sps[sp.ID] = &cp
	return nil
}

// CanReceiveGrant returns nil if the typed reference may be granted privileges or own objects.
// Users must be active; service principals must have an active owner and not be suspended;
// groups must be known to the identity provider.
func (d *Directory) CanReceiveGrant(ref string) error {
	r, err := model.ParseRef(ref)
	if err != nil {
		return err
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	switch r.Kind {
	case model.KindUser:
		u, ok := d.users[r.ID]
		if !ok {
			return fmt.Errorf("unknown user %q", r.ID)
		}
		if !u.Active {
			return fmt.Errorf("user %q is not active", r.ID)
		}
	case model.KindServicePrincipal:
		sp, ok := d.sps[r.ID]
		if !ok {
			return fmt.Errorf("unknown service principal %q", r.ID)
		}
		if o, ok := d.users[sp.Owner]; !ok || !o.Active {
			return ErrNoOwner
		}
		if sp.Suspended {
			return fmt.Errorf("service principal %q is suspended", r.ID)
		}
	case model.KindGroup:
		if !d.groups[r.ID] && !d.spGroupLocked(r.ID) {
			return fmt.Errorf("unknown group %q", r.ID)
		}
	}
	return nil
}

func (d *Directory) spGroupLocked(g string) bool {
	for _, sp := range d.sps {
		for _, x := range sp.Groups {
			if x == g {
				return true
			}
		}
	}
	return false
}

// IsActiveUser reports whether id is an active user.
func (d *Directory) IsActiveUser(id string) bool {
	d.mu.RLock()
	defer d.mu.RUnlock()
	u, ok := d.users[id]
	return ok && u.Active
}

// ServicePrincipal returns a copy of the named service principal.
func (d *Directory) ServicePrincipal(id string) (ServicePrincipal, bool) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	sp, ok := d.sps[id]
	if !ok {
		return ServicePrincipal{}, false
	}
	cp := *sp
	cp.Groups = append([]string(nil), sp.Groups...)
	return cp, true
}

// User resolves an active user by id.
func (d *Directory) User(id string) (model.Principal, error) {
	d.adopt(id)
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.userLocked(id)
}

func (d *Directory) userLocked(id string) (model.Principal, error) {
	u, ok := d.users[id]
	if !ok {
		return model.Principal{}, fmt.Errorf("unknown user %q", id)
	}
	if !u.Active {
		return model.Principal{}, fmt.Errorf("user %q is not active", id)
	}
	groups := append([]string(nil), u.Groups...)
	sort.Strings(groups)
	attrs := make(map[string]string, len(u.Attributes))
	for k, v := range u.Attributes {
		attrs[k] = v
	}
	return model.Principal{ID: id, Kind: model.KindUser, Groups: groups, Attributes: attrs}, nil
}

// AdmitUser creates the user as active, with no groups and no attributes, when the
// directory does not hold them. It is for a person the identity provider has just signed
// in. A person the directory holds as inactive is not created again, and an id that
// belongs to a service principal is refused. It reports whether the user was created.
func (d *Directory) AdmitUser(id string) (bool, error) {
	if !model.ValidID(id) {
		return false, fmt.Errorf("%q is not a valid user id", id)
	}
	d.adopt(id) // another process may have created this person already
	d.mu.Lock()
	defer d.mu.Unlock()
	if u, ok := d.users[id]; ok {
		if !u.Active {
			return false, fmt.Errorf("user %q is not active", id)
		}
		return false, nil
	}
	if _, clash := d.sps[id]; clash {
		return false, fmt.Errorf("%q is the id of a service principal", id)
	}
	d.users[id] = &SnapshotUser{ID: id, Active: true}
	d.admitted[id] = true
	d.shareAdmitted(id)
	d.onEvent(Event{Action: "identity.user_created_at_sign_in", Object: model.PrefixUser + id,
		Detail: "signed in by the identity provider and not in the directory; created with no groups and no attributes"})
	return true, nil
}

// UserWithGroups resolves an active user by id and gives the principal the groups passed
// in, instead of the ones the directory holds. It is for deployments where a person's
// groups come from their token: the two sources are never merged. Group names that are
// not valid ids are dropped.
func (d *Directory) UserWithGroups(id string, groups []string) (model.Principal, error) {
	d.adopt(id)
	d.mu.RLock()
	defer d.mu.RUnlock()
	p, err := d.userLocked(id)
	if err != nil {
		return model.Principal{}, err
	}
	seen := map[string]bool{}
	p.Groups = p.Groups[:0]
	for _, g := range groups {
		if model.ValidID(g) && !seen[g] {
			seen[g] = true
			p.Groups = append(p.Groups, g)
		}
	}
	sort.Strings(p.Groups)
	return p, nil
}

// Agent resolves a usable service principal by id.
func (d *Directory) Agent(id string) (model.Principal, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.agentLocked(id)
}

func (d *Directory) agentLocked(id string) (model.Principal, error) {
	sp, ok := d.sps[id]
	if !ok {
		return model.Principal{}, fmt.Errorf("unknown service principal %q", id)
	}
	if sp.Suspended {
		return model.Principal{}, fmt.Errorf("service principal %q is suspended", id)
	}
	if o, ok := d.users[sp.Owner]; !ok || !o.Active {
		return model.Principal{}, fmt.Errorf("%w: %q", ErrNoOwner, id)
	}
	groups := append([]string(nil), sp.Groups...)
	sort.Strings(groups)
	return model.Principal{ID: id, Kind: model.KindServicePrincipal, Groups: groups}, nil
}

// Resolve resolves a typed reference ("user:ID" or "sp:ID") to a usable principal.
func (d *Directory) Resolve(ref string) (model.Principal, error) {
	r, err := model.ParseRef(ref)
	if err != nil {
		return model.Principal{}, err
	}
	if r.Kind == model.KindUser {
		d.adopt(r.ID)
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.resolveLocked(r)
}

func (d *Directory) resolveLocked(r model.Ref) (model.Principal, error) {
	switch r.Kind {
	case model.KindUser:
		return d.userLocked(r.ID)
	case model.KindServicePrincipal:
		return d.agentLocked(r.ID)
	}
	return model.Principal{}, fmt.Errorf("%s is not a user or a service principal", r)
}

func hashToken(tok string) string {
	sum := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(sum[:])
}

// IssueToken issues an opaque, short-lived bearer token for a usable principal
// named by a typed reference. Only a hash of the token is kept.
func (d *Directory) IssueToken(ref string) (string, time.Time, error) {
	r, err := model.ParseRef(ref)
	if err != nil {
		return "", time.Time{}, err
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", time.Time{}, err
	}
	tok := hex.EncodeToString(b)
	if r.Kind == model.KindUser {
		d.adopt(r.ID)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, err := d.resolveLocked(r); err != nil {
		return "", time.Time{}, err
	}
	ttl := d.TokenTTL
	if ttl <= 0 {
		ttl = DefaultTokenTTL
	}
	if ttl > MaxTokenTTL {
		ttl = MaxTokenTTL
	}
	now := d.now()
	for h, t := range d.tokens { // drop expired tokens while we hold the lock
		if !now.Before(t.expires) {
			delete(d.tokens, h)
		}
	}
	exp := now.Add(ttl)
	t := token{principal: r, expires: exp, checked: now, shared: d.Shared != nil}
	if err := d.shareToken(hashToken(tok), t, now); err != nil {
		return "", time.Time{}, fmt.Errorf("the token could not be stored, so it was not issued: %w", err)
	}
	d.tokens[hashToken(tok)] = t
	return tok, exp, nil
}

// ErrBadToken is returned for a token that is unknown, revoked or expired.
var ErrBadToken = errors.New("invalid, expired or revoked token")

// Authenticate resolves a token to its principal. The principal is resolved on
// every call, so group changes and suspensions take effect at once.
func (d *Directory) Authenticate(tok string) (model.Principal, error) {
	if tok == "" {
		return model.Principal{}, ErrBadToken
	}
	h := hashToken(tok)
	d.mu.RLock()
	t, ok := d.tokens[h]
	d.mu.RUnlock()
	now := d.now()
	if ok && !now.Before(t.expires) {
		return model.Principal{}, ErrBadToken
	}
	if d.Shared != nil && (!ok || (t.shared && now.Sub(t.checked) >= recheck)) {
		// Issued by another process, or due for another look at what the others know.
		fresh, live := d.sharedToken(h)
		d.mu.Lock()
		if live && now.Before(fresh.expires) {
			d.tokens[h] = fresh
		} else {
			live = false
			delete(d.tokens, h)
		}
		d.mu.Unlock()
		if !live {
			return model.Principal{}, ErrBadToken
		}
		t = fresh
	} else if !ok {
		return model.Principal{}, ErrBadToken
	}
	if t.principal.Kind == model.KindUser {
		d.adopt(t.principal.ID)
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.resolveLocked(t.principal)
}

// StaticProvider serves a fixed snapshot, for files and tests.
type StaticProvider struct {
	Snap Snapshot
	Err  error
}

// Snapshot implements Provider.
func (s StaticProvider) Snapshot(context.Context) (Snapshot, error) { return s.Snap, s.Err }

// Entry is one principal that can hold grants, for a person who gives them.
type Entry struct {
	Ref    string   `json:"ref"`
	Kind   string   `json:"kind"`
	Groups []string `json:"groups,omitempty"`
	// Members is how many active people a group has.
	Members int `json:"members,omitempty"`
}

// Entries lists the active users, the groups and the service principals, sorted by
// reference within each kind.
func (d *Directory) Entries() []Entry {
	d.mu.RLock()
	defer d.mu.RUnlock()
	members := map[string]int{}
	for g := range d.groups {
		members[g] = 0
	}
	out := []Entry{}
	for id, u := range d.users {
		if !u.Active {
			continue
		}
		out = append(out, Entry{Ref: model.PrefixUser + id, Kind: string(model.KindUser), Groups: append([]string(nil), u.Groups...)})
		for _, g := range u.Groups {
			members[g]++
		}
	}
	for id, sp := range d.sps {
		if !sp.Suspended {
			out = append(out, Entry{Ref: model.PrefixSP + id, Kind: string(model.KindServicePrincipal), Groups: append([]string(nil), sp.Groups...)})
		}
		for _, g := range sp.Groups {
			if _, ok := members[g]; !ok {
				members[g] = 0
			}
		}
	}
	for g, n := range members {
		out = append(out, Entry{Ref: model.PrefixGroup + g, Kind: string(model.KindGroup), Members: n})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].Ref < out[j].Ref
	})
	return out
}
