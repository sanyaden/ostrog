package config

import (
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

// Scenario: a token for a person the directory does not hold, or holds as inactive, is refused.
func TestProviderTokenOfAnUnknownPersonIsRefused(t *testing.T) {
	rt, p := withProvider(t, "")
	for _, c := range []map[string]any{
		{"sub": "x", "preferred_username": "mallory", "azp": "ostrog-web"},
		{"sub": "x", "preferred_username": "research-agent", "azp": "ostrog-web"}, // a person cannot name themselves into a service principal
		{"sub": "x"}, // names nobody
	} {
		if _, err := rt.Authenticate(p.Token(t, c)); !errors.Is(err, identity.ErrBadToken) {
			t.Errorf("%v: %v", c, err)
		}
	}
	if got := refusals(t, rt); len(got) != 3 || !strings.Contains(got[2], "neither a user") {
		t.Fatalf("every refusal is recorded with its reason: %v", got)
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
	// The person still has to be an active user of the directory.
	if _, err := rt.Authenticate(p.Token(t, map[string]any{"sub": "u3", "email_name": "mallory", "roles": []string{"security"}})); err == nil {
		t.Fatal("unknown user accepted")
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
	if clipDetail(strings.Repeat("x", 400)) != strings.Repeat("x", 300) {
		t.Fatal("clip")
	}
}
