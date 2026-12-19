package config

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/sanyaden/ostrog/internal/audit"
	"github.com/sanyaden/ostrog/internal/identity"
	"github.com/sanyaden/ostrog/internal/testenv"
)

func withProvider(t *testing.T, extra string, edits ...string) (*Runtime, *testenv.OIDCProvider) {
	t.Helper()
	p := testenv.NewOIDCProvider(t)
	edits = append([]string{"  token_ttl: 1h\n", "  token_ttl: 1h\n" + p.YAML(extra)}, edits...)
	return build(t, edits...), p
}

func refusals(t *testing.T, rt *Runtime) []string {
	t.Helper()
	recs, err := rt.Audit.Query(ctx, audit.Filter{Action: "identity.token_refused"})
	if err != nil {
		t.Fatal(err)
	}
	out := make([]string, len(recs))
	for i, r := range recs {
		out[i] = string(r.Details)
	}
	return out
}

// Scenario: a person's token of the provider is accepted.
func TestProviderTokenOfAPerson(t *testing.T) {
	rt, p := withProvider(t, "")
	bob, err := rt.Authenticate(p.Token(t, map[string]any{"sub": "f81d4fae", "preferred_username": "bob", "azp": "ostrog-web", "groups": []string{"security"}}))
	if err != nil || bob.ID != "bob" || bob.Attributes["segment"] != "BUILDING" {
		t.Fatalf("bob: %+v %v", bob, err)
	}
	// Groups come from the directory: what the token says about groups is ignored.
	if strings.Join(bob.Groups, ",") != "sales,staff" {
		t.Fatalf("groups: %v", bob.Groups)
	}
	if len(refusals(t, rt)) != 0 {
		t.Fatal("an accepted token is not a refusal")
	}
}

func created(t *testing.T, rt *Runtime) []string {
	t.Helper()
	recs, err := rt.Audit.Query(ctx, audit.Filter{Action: "identity.user_created_at_sign_in"})
	if err != nil {
		t.Fatal(err)
	}
	out := make([]string, len(recs))
	for i, r := range recs {
		out[i] = r.Object
	}
	return out
}

// Scenarios: first sign-in; no access until something grants it; a disabled person is
// not created again; machine clients are never created.
func TestPersonCreatedAtFirstSignIn(t *testing.T) {
	rt, p := withProvider(t, "")
	tok := p.Token(t, map[string]any{"sub": "x", "preferred_username": "mallory", "azp": "ostrog-web", "groups": []string{"security"}})
	m, err := rt.Authenticate(tok)
	if err != nil || m.ID != "mallory" || len(m.Groups) != 0 || len(m.Attributes) != 0 {
		t.Fatalf("created with no groups and no attributes: %+v %v", m, err)
	}
	if _, err := rt.Authenticate(tok); err != nil {
		t.Fatal(err)
	}
	if got := created(t, rt); len(got) != 1 || got[0] != "user:mallory" {
		t.Fatalf("the creation is recorded once: %v", got)
	}
	// Nothing is granted to them: not even what all staff read.
	if _, d := rt.Authz.Read(m, "tpch.tiny.nation", nil); d.Allow {
		t.Fatal("a person created at sign-in must have no access")
	}
	// A person the directory holds as inactive is refused, not created again.
	res := rt.Directory.ForceSync(ctx, snapshot{Users: []identity.SnapshotUser{{ID: "alice", Active: true}, {ID: "mallory", Active: false}}})
	if res.Failed {
		t.Fatal(res.Error)
	}
	if _, err := rt.Authenticate(tok); !errors.Is(err, identity.ErrBadToken) {
		t.Fatalf("disabled: %v", err)
	}
	// A person cannot name themselves into a service principal, and a token that names nobody is refused.
	for _, c := range []map[string]any{
		{"sub": "x", "preferred_username": "research-agent", "azp": "ostrog-web"},
		{"sub": "x", "preferred_username": "not a valid id", "azp": "ostrog-web"},
		{"sub": "x"},
	} {
		if _, err := rt.Authenticate(p.Token(t, c)); !errors.Is(err, identity.ErrBadToken) {
			t.Errorf("%v: %v", c, err)
		}
	}
	if got := refusals(t, rt); len(got) != 4 || !strings.Contains(got[3], "neither a user") {
		t.Fatalf("every refusal is recorded with its reason: %v", got)
	}
	if got := created(t, rt); len(got) != 1 {
		t.Fatalf("nobody else was created: %v", got)
	}
}

type snapshot identity.Snapshot

func (s snapshot) Snapshot(context.Context) (identity.Snapshot, error) {
	return identity.Snapshot(s), nil
}

// Scenario: directory sync leaves a person created at sign-in alone until its source knows them.
func TestSyncAndPeopleCreatedAtSignIn(t *testing.T) {
	rt, p := withProvider(t, "")
	tok := p.Token(t, map[string]any{"sub": "x", "preferred_username": "mallory"})
	if _, err := rt.Authenticate(tok); err != nil {
		t.Fatal(err)
	}
	everyone := []identity.SnapshotUser{{ID: "alice", Active: true}, {ID: "bob", Active: true}, {ID: "carol", Active: true}, {ID: "rita", Active: true}, {ID: "dave", Active: true}}
	res := rt.Directory.Sync(ctx, snapshot{Users: everyone})
	if res.Failed || res.Removed != 0 {
		t.Fatalf("a source that does not list them leaves them alone: %+v", res)
	}
	if _, err := rt.Authenticate(tok); err != nil {
		t.Fatal(err)
	}
	// Once the source lists them, the source decides.
	res = rt.Directory.Sync(ctx, snapshot{Users: append(everyone, identity.SnapshotUser{ID: "mallory", Active: true, Groups: []string{"staff"}})})
	if m, err := rt.Authenticate(tok); res.Failed || err != nil || strings.Join(m.Groups, ",") != "staff" {
		t.Fatalf("%+v %+v %v", res, m, err)
	}
	res = rt.Directory.Sync(ctx, snapshot{Users: everyone})
	if res.Failed || res.Removed != 1 {
		t.Fatalf("now the source removes them: %+v", res)
	}
	if _, err := rt.Authenticate(tok); err == nil {
		t.Fatal("removed by the source, so refused and not created again")
	}
}

// Scenario: the setting is "refuse".
func TestUnknownPersonRefusedWhenConfigured(t *testing.T) {
	rt, p := withProvider(t, "    unknown_users: refuse\n")
	if _, err := rt.Authenticate(p.Token(t, map[string]any{"sub": "x", "preferred_username": "mallory", "azp": "ostrog-web"})); !errors.Is(err, identity.ErrBadToken) {
		t.Fatal(err)
	}
	if got := refusals(t, rt); len(got) != 1 || !strings.Contains(got[0], "mallory") {
		t.Fatalf("refusals: %v", got)
	}
	if len(created(t, rt)) != 0 {
		t.Fatal("nobody is created")
	}
}

// Scenario: an invalid token is refused and recorded.
func TestInvalidProviderTokenIsRefused(t *testing.T) {
	rt, p := withProvider(t, "")
	other := testenv.NewOIDCProvider(t)
	bad := map[string]string{
		"expired":        p.Token(t, map[string]any{"preferred_username": "bob", "exp": time.Now().Add(-time.Hour).Unix()}),
		"wrong audience": p.Token(t, map[string]any{"preferred_username": "bob", "aud": "another-service"}),
		"another issuer": other.Token(t, map[string]any{"preferred_username": "bob"}),
		"forged":         other.Token(t, map[string]any{"preferred_username": "bob", "iss": p.URL}),
	}
	for name, tok := range bad {
		if _, err := rt.Authenticate(tok); !errors.Is(err, identity.ErrBadToken) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if got := refusals(t, rt); len(got) != len(bad) {
		t.Fatalf("refusals: %v", got)
	}
	// Garbage that is not a token of the provider is refused without a record of its own.
	if _, err := rt.Authenticate("not-a-token"); !errors.Is(err, identity.ErrBadToken) {
		t.Fatal(err)
	}
	if _, err := rt.Authenticate(""); err == nil {
		t.Fatal("empty")
	}
}

// Scenario: a machine client's token maps to the service principal registered under the client's id.
func TestProviderTokenOfAMachineClient(t *testing.T) {
	rt, p := withProvider(t, "")
	for name, c := range map[string]map[string]any{
		"service account user": {"sub": "9b2c", "preferred_username": "service-account-research-agent", "azp": "research-agent"},
		"subject is client":    {"sub": "research-agent", "azp": "research-agent"},
	} {
		a, err := rt.Authenticate(p.Token(t, c))
		if err != nil || a.ID != "research-agent" || strings.Join(a.Groups, ",") != "agents" {
			t.Errorf("%s: %+v %v", name, a, err)
		}
	}
	// A client that is not registered as a service principal is refused.
	if _, err := rt.Authenticate(p.Token(t, map[string]any{"sub": "x", "preferred_username": "service-account-ghost", "azp": "ghost"})); !errors.Is(err, identity.ErrBadToken) {
		t.Fatal(err)
	}
	// A token without the user claim, issued through a client, is not that client's own.
	if _, err := rt.Authenticate(p.Token(t, map[string]any{"sub": "9b2c", "azp": "research-agent"})); !errors.Is(err, identity.ErrBadToken) {
		t.Fatal(err)
	}
	// A person signed in through a client does not become that client.
	bob, err := rt.Authenticate(p.Token(t, map[string]any{"sub": "u1", "preferred_username": "bob", "azp": "research-agent"}))
	if err != nil || bob.ID != "bob" {
		t.Fatalf("%+v %v", bob, err)
	}
	if got := refusals(t, rt); len(got) != 2 || !strings.Contains(got[0], "ghost") {
		t.Fatalf("refusals: %v", got)
	}
}

// Scenario: groups come from exactly one source.
func TestGroupsFromTheToken(t *testing.T) {
	rt, p := withProvider(t, "    groups_source: token\n    groups_claim: roles\n    user_claim: email_name\n    client_claim: client_id\n    service_account_prefix: svc-\n")
	bob, err := rt.Authenticate(p.Token(t, map[string]any{"sub": "u1", "email_name": "bob", "client_id": "ostrog-web",
		"roles": []string{"/security", "staff", "staff", "not a group"}, "groups": []string{"sales"}}))
	if err != nil || strings.Join(bob.Groups, ",") != "security,staff" || bob.Attributes["segment"] != "BUILDING" {
		t.Fatalf("groups are the token's, never merged with the directory's: %+v %v", bob, err)
	}
	// No groups claim: no groups.
	dave, err := rt.Authenticate(p.Token(t, map[string]any{"sub": "u2", "email_name": "dave"}))
	if err != nil || len(dave.Groups) != 0 {
		t.Fatalf("%+v %v", dave, err)
	}
	// A person created at sign-in gets the token's groups like anyone else.
	m, err := rt.Authenticate(p.Token(t, map[string]any{"sub": "u3", "email_name": "mallory", "roles": []string{"staff"}}))
	if err != nil || strings.Join(m.Groups, ",") != "staff" {
		t.Fatalf("%+v %v", m, err)
	}
	if _, d := rt.Authz.Read(m, "tpch.tiny.nation", nil); !d.Allow {
		t.Fatalf("staff reads reference data: %+v", d)
	}
	// A service principal's groups stay those of its registration.
	a, err := rt.Authenticate(p.Token(t, map[string]any{"sub": "s", "email_name": "svc-research-agent", "client_id": "research-agent", "roles": []string{"security"}}))
	if err != nil || strings.Join(a.Groups, ",") != "agents" {
		t.Fatalf("%+v %v", a, err)
	}
}

// Scenario: with a provider, ostrog's own tokens are off unless switched on.
func TestOwnTokensWithAProvider(t *testing.T) {
	rt, _ := withProvider(t, "")
	if rt.Config.OwnTokens() {
		t.Fatal("own tokens must be off by default with a provider")
	}
	if _, _, err := rt.IssueToken("user:bob"); !errors.Is(err, ErrOwnTokensOff) {
		t.Fatal(err)
	}
	tok, _, err := rt.Directory.IssueToken("user:bob")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rt.Authenticate(tok); !errors.Is(err, identity.ErrBadToken) {
		t.Fatalf("an own token must not be accepted: %v", err)
	}

	on, p := withProvider(t, "  own_tokens: true\n")
	tok, _, err = on.IssueToken("user:bob")
	if err != nil {
		t.Fatal(err)
	}
	if b, err := on.Authenticate(tok); err != nil || b.ID != "bob" {
		t.Fatalf("%+v %v", b, err)
	}
	if b, err := on.Authenticate(p.Token(t, map[string]any{"sub": "u", "preferred_username": "bob"})); err != nil || b.ID != "bob" {
		t.Fatalf("%+v %v", b, err)
	}

	// Without a provider nothing changes: own tokens work, and can be switched off.
	plain := build(t)
	tok, _, err = plain.IssueToken("user:bob")
	if err != nil {
		t.Fatal(err)
	}
	if b, err := plain.Authenticate(tok); err != nil || b.ID != "bob" {
		t.Fatalf("%+v %v", b, err)
	}
	off := build(t, "  token_ttl: 1h\n", "  token_ttl: 1h\n  own_tokens: false\n")
	if _, _, err := off.IssueToken("user:bob"); !errors.Is(err, ErrOwnTokensOff) {
		t.Fatal(err)
	}
}

// Scenario: a provider that cannot be reached refuses, it does not let anyone in.
func TestProviderUnreachableRefuses(t *testing.T) {
	p := testenv.NewOIDCProvider(t)
	rt := build(t, "  token_ttl: 1h\n", "  token_ttl: 1h\n  oidc: {issuer: 'http://127.0.0.1:1', audience: ostrog, insecure_http: true}\n")
	if _, err := rt.Authenticate(p.Token(t, map[string]any{"preferred_username": "bob", "iss": "http://127.0.0.1:1"})); !errors.Is(err, identity.ErrBadToken) {
		t.Fatal(err)
	}
	if got := refusals(t, rt); len(got) != 1 {
		t.Fatalf("refusals: %v", got)
	}
}

func TestOIDCValidation(t *testing.T) {
	at := "  token_ttl: 1h\n"
	bad := map[string]string{
		"no audience":         "  oidc: {issuer: 'https://idp.example.com/realms/data'}\n",
		"no issuer":           "  oidc: {audience: ostrog}\n",
		"http issuer":         "  oidc: {issuer: 'http://idp.example.com', audience: ostrog}\n",
		"http keys":           "  oidc: {issuer: 'https://idp.example.com', audience: ostrog, keys_url: 'http://idp.example.com/keys'}\n",
		"ftp issuer":          "  oidc: {issuer: 'ftp://idp.example.com', audience: ostrog}\n",
		"issuer with query":   "  oidc: {issuer: 'https://idp.example.com/?a=b', audience: ostrog}\n",
		"issuer not a url":    "  oidc: {issuer: 'idp', audience: ostrog}\n",
		"symmetric":           "  oidc: {issuer: 'https://idp.example.com', audience: ostrog, algorithms: [HS256]}\n",
		"unsigned":            "  oidc: {issuer: 'https://idp.example.com', audience: ostrog, algorithms: [none]}\n",
		"groups source":       "  oidc: {issuer: 'https://idp.example.com', audience: ostrog, groups_source: both}\n",
		"skew too long":       "  oidc: {issuer: 'https://idp.example.com', audience: ostrog, clock_skew: 1h}\n",
		"unknown oidc key":    "  oidc: {issuer: 'https://idp.example.com', audience: ostrog, secret: x}\n",
		"own tokens not bool": "  own_tokens: sometimes\n",
	}
	for name, block := range bad {
		if _, err := Load(testenv.Examples(t, "../..", at, at+block)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	good := "  oidc: {issuer: 'https://idp.example.com/realms/data', audience: ostrog, keys_url: 'https://idp.example.com/keys', algorithms: [RS256, PS256, ES384], groups_source: token, clock_skew: 1m, keys_refresh_interval: 5m}\n"
	cfg, err := Load(testenv.Examples(t, "../..", at, at+good))
	if err != nil {
		t.Fatal(err)
	}
	v := cfg.Identity.OIDC.verifier()
	if v.Skew != time.Minute || v.RefreshInterval != 5*time.Minute || len(v.Algorithms) != 3 || cfg.OwnTokens() {
		t.Fatalf("%+v", v)
	}
	// Sign-in to the web interface: built only when configured, with its secret from the environment.
	web := "  oidc: {issuer: 'https://idp.example.com', audience: ostrog, groups_source: token, browser: {client_id: ostrog-web, client_secret_env: OSTROG_TEST_WEB_SECRET, public_url: 'https://ostrog.example.com', scopes: [openid, profile, groups], session_ttl: 4h, idle_ttl: 10m}}\n"
	cfg, err = Load(testenv.Examples(t, "../..", at, at+web))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cfg.Build(ctx); err == nil {
		t.Fatal("a missing client secret must stop the start")
	}
	t.Setenv("OSTROG_TEST_WEB_SECRET", "0123456789abcdef0123")
	rt, err := cfg.Build(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	if m := rt.Sessions; m == nil || m.Cfg.ClientSecret == "" || m.Cfg.GroupsClaim != "groups" || m.IDTokens.Audience != "ostrog-web" || m.Admit == nil || m.Cfg.SessionTTL != 4*time.Hour {
		t.Fatalf("%+v", rt.Sessions)
	}
	if plain := build(t); plain.Sessions != nil {
		t.Fatal("no sign-in without configuration")
	}
	if clipDetail(strings.Repeat("x", 400)) != strings.Repeat("x", 300) {
		t.Fatal("clip")
	}
}

// Requirement: Accepted changes outlive a restart. Scenarios: Restart; Two processes.
func TestAcceptedChangesAreStoredBesideTheAuditLog(t *testing.T) {
	path := testenv.Examples(t, "../..")
	start := func() *Runtime {
		cfg, err := Load(path)
		if err != nil {
			t.Fatal(err)
		}
		rt, err := cfg.Build(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return rt
	}
	first := start()
	alice, _ := first.Directory.User("alice")
	text := "Orders, as changed in the interface"
	if changed, err := first.Authz.Edit(alice, "tpch.tiny.orders", &text, map[string]string{"domain": "reference"}); err != nil || !changed {
		t.Fatal(changed, err)
	}
	if _, err := first.Authz.SetClass(alice, "tpch.tiny.orders", "personal"); err != nil {
		t.Fatal(err)
	}
	// Each change has a version with the request id of its audit record.
	vs, err := first.Versions.List(ctx, "tpch.tiny.orders")
	if err != nil || len(vs) != 2 || vs[0].Number() != "1.1" || vs[1].Number() != "2.0" || vs[1].Actor != "user:alice" {
		t.Fatalf("%+v %v", vs, err)
	}
	recs, _ := first.Audit.Query(ctx, audit.Filter{Action: "object.class_change"})
	if len(recs) != 1 || recs[0].RequestID == "" || recs[0].RequestID != vs[1].RequestID {
		t.Fatalf("%+v", recs)
	}
	// A second process on the same database converges at its next refresh.
	second := start()
	if got, _ := second.Objects.Get("tpch.tiny.orders"); got.Comment != text || got.DataClass != "personal" || got.Tags["domain"] != "reference" {
		t.Fatalf("a process that starts later comes up in the stored state: %+v", got)
	}
	bob := "Changed by the first process"
	if _, err := first.Authz.Edit(alice, "tpch.tiny.nation", &bob, nil); err != nil {
		t.Fatal(err)
	}
	if got, _ := second.Objects.Get("tpch.tiny.nation"); got.Comment == bob {
		t.Fatal("not before the refresh")
	}
	if err := second.RefreshStored(ctx); err != nil {
		t.Fatal(err)
	}
	if got, _ := second.Objects.Get("tpch.tiny.nation"); got.Comment != bob {
		t.Fatalf("%+v", got)
	}
	_ = first.Close()
	_ = second.Close()
	// Restart: the changed description, tags and class are still there, with the history.
	again := start()
	defer again.Close()
	if got, _ := again.Objects.Get("tpch.tiny.orders"); got.Comment != text || got.DataClass != "personal" {
		t.Fatalf("after a restart: %+v", got)
	}
	if vs, _ := again.Versions.List(ctx, "tpch.tiny.orders"); len(vs) != 2 {
		t.Fatalf("%d", len(vs))
	}
	// The store cannot be written: the change is refused and nothing changes.
	_ = again.Audit.Close()
	other := "x"
	if _, err := again.Authz.Edit(alice, "tpch.tiny.orders", &other, nil); err == nil {
		t.Fatal("a change that cannot be stored was accepted")
	}
	if got, _ := again.Objects.Get("tpch.tiny.orders"); got.Comment != text {
		t.Fatalf("%+v", got)
	}
	if err := again.RefreshStored(ctx); err == nil {
		t.Fatal("a refresh that cannot read must say so")
	}
}

// Scenario: Restart - a request that was open is still open.
func TestChangeRequestsOutliveARestart(t *testing.T) {
	path := testenv.Examples(t, "../..")
	start := func() *Runtime {
		cfg, err := Load(path)
		if err != nil {
			t.Fatal(err)
		}
		rt, err := cfg.Build(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return rt
	}
	first := start()
	bob, _ := first.Directory.User("bob")
	text := "Proposed"
	r, err := first.Requests.File(ctx, bob, "tpch.tiny.orders", "description", &text, "Clearer")
	if err != nil {
		t.Fatal(err)
	}
	_ = first.Close()
	again := start()
	defer again.Close()
	list, err := again.Requests.List(ctx, bob, "tpch.tiny.orders")
	if err != nil || len(list) != 1 || list[0].ID != r.ID || list[0].Status != "open" || *list[0].Value != "Proposed" || list[0].Created.IsZero() {
		t.Fatalf("%+v %v", list, err)
	}
	alice, _ := again.Directory.User("alice")
	if done, err := again.Requests.Approve(ctx, alice, r.ID); err != nil || done.Status != "approved" || done.Decided == nil {
		t.Fatalf("%+v %v", done, err)
	}
	if recs, _ := again.Audit.Query(ctx, audit.Filter{Action: "request.approve"}); len(recs) != 1 || recs[0].Actor != "user:alice" {
		t.Fatalf("%+v", recs)
	}
}
