package config

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/sanyaden/ostrog/internal/audit"
	"github.com/sanyaden/ostrog/internal/model"
	"github.com/sanyaden/ostrog/internal/testenv"
)

// bus is a stand-in for a trusted agent bus: it publishes one Ed25519 key and signs
// whatever claims a test asks for, as abus does by default.
type bus struct {
	URL string
	key ed25519.PrivateKey
}

const busAudience = "ostrog-mcp"

func newBus(t *testing.T) *bus {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b := &bus{key: priv}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/jwks.json" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
			"kty": "OKP", "crv": "Ed25519", "kid": "bus-1", "use": "sig", "alg": "EdDSA",
			"x": base64.RawURLEncoding.EncodeToString(pub),
		}}})
	}))
	t.Cleanup(srv.Close)
	b.URL = srv.URL
	return b
}

// YAML is the identity.delegation block for this bus, to be placed under "identity:".
func (b *bus) YAML(extra string) string {
	return "  delegation:\n    issuer: " + b.URL + "\n    audience: " + busAudience + "\n    keys_url: " + b.URL +
		"/.well-known/jwks.json\n    insecure_http: true\n" + extra
}

// abusClaims are the claims abus puts into a token for a run that acts for a person:
// the agent is the subject, the person is acting_for.sub.
const abusClaims = "    agent_claim: sub\n    user_claim: acting_for.sub\n    required_claims: {acting_for.tenant: default}\n"

func (b *bus) token(t *testing.T, claims map[string]any) string {
	t.Helper()
	now := time.Now()
	c := map[string]any{"iss": b.URL, "aud": busAudience, "iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(), "jti": "j1"}
	for k, v := range claims {
		if v == nil {
			delete(c, k)
		} else {
			c[k] = v
		}
	}
	enc := base64.RawURLEncoding.EncodeToString
	h, _ := json.Marshal(map[string]string{"alg": "EdDSA", "kid": "bus-1", "typ": "at+jwt"})
	p, _ := json.Marshal(c)
	signed := enc(h) + "." + enc(p)
	return signed + "." + enc(ed25519.Sign(b.key, []byte(signed)))
}

func withBus(t *testing.T, extra string) (*Runtime, *bus) {
	t.Helper()
	b := newBus(t)
	return build(t, "  token_ttl: 1h\n", "  token_ttl: 1h\n"+b.YAML(extra)), b
}

func delegatedRefusals(t *testing.T, rt *Runtime) []string {
	t.Helper()
	recs, err := rt.Audit.Query(ctx, audit.Filter{Action: "identity.delegated_token_refused"})
	if err != nil {
		t.Fatal(err)
	}
	out := make([]string, len(recs))
	for i, r := range recs {
		out[i] = string(r.Details)
	}
	return out
}

// Scenario: a token of abus names the agent and the person; ostrog resolves both in its
// own directory and grants only what both may do.
func TestDelegatedTokenOfAbus(t *testing.T) {
	rt, b := withBus(t, abusClaims)
	d, err := rt.AuthenticateDelegated(b.token(t, map[string]any{
		"sub": "research-agent", "acting_for": map[string]any{"sub": "bob", "tenant": "default"}, "run_id": "run-7f3a",
		"groups": []string{"security"}, // groups in the token are ignored
	}))
	if err != nil {
		t.Fatal(err)
	}
	if d.Agent.Kind != model.KindServicePrincipal || d.Agent.ID != "research-agent" || d.Agent.OnBehalfOf == nil || d.Agent.OnBehalfOf.ID != "bob" || d.Run != "run-7f3a" {
		t.Fatalf("delegated: %+v", d)
	}
	if strings.Join(d.Agent.OnBehalfOf.Groups, ",") != "sales,staff" || d.Agent.OnBehalfOf.Attributes["segment"] != "BUILDING" {
		t.Fatalf("the person's groups and attributes come from the directory: %+v", d.Agent.OnBehalfOf)
	}
	// The decision is the same as for the agent acting for bob with two tokens: the
	// intersection of what both may do.
	agent, _ := rt.Directory.Agent("research-agent")
	bob, _ := rt.Directory.User("bob")
	agent.OnBehalfOf = &bob
	for _, obj := range []string{"tpch.tiny.customer", "tpch.tiny.nation", "main.hr.candidates"} {
		_, got := rt.Authz.Read(d.Agent, obj, nil)
		_, want := rt.Authz.Read(agent, obj, nil)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %+v, want %+v", obj, got, want)
		}
		_, alone := rt.Authz.Read(bob, obj, nil)
		if got.Allow && !alone.Allow {
			t.Errorf("%s: the agent must not read what the person may not", obj)
		}
	}
	// The resolver given to the MCP listener returns the same.
	agentP, run, err := rt.Delegator()(b.token(t, map[string]any{"sub": "research-agent", "acting_for": map[string]any{"sub": "bob", "tenant": "default"}}))
	if err != nil || agentP.OnBehalfOf.ID != "bob" || run != "" {
		t.Fatalf("delegator: %+v %q %v", agentP, run, err)
	}
	if len(delegatedRefusals(t, rt)) != 0 {
		t.Fatal("an accepted token is not a refusal")
	}
}

// Scenario: the RFC 8693 form by default: the person is the subject, the agent the actor.
func TestDelegatedTokenRFC8693Defaults(t *testing.T) {
	rt, b := withBus(t, "")
	d, err := rt.AuthenticateDelegated(b.token(t, map[string]any{"sub": "carol", "act": map[string]any{"sub": "research-agent"}, "run_id": "r1"}))
	if err != nil || d.Agent.ID != "research-agent" || d.Agent.OnBehalfOf.ID != "carol" || d.Run != "r1" {
		t.Fatalf("%+v %v", d, err)
	}
	// A run id that is not a valid id is dropped, not recorded.
	d, err = rt.AuthenticateDelegated(b.token(t, map[string]any{"sub": "carol", "act": map[string]any{"sub": "research-agent"}, "run_id": "bad run\tid"}))
	if err != nil || d.Run != "" {
		t.Fatalf("%+v %v", d, err)
	}
}

// Scenario: a token that lacks the person or the agent, names unknown ones, names the
// same principal twice, swaps their kinds, fails a required claim, or is not the bus's
// own, is refused, and the refusal is recorded.
func TestDelegatedTokenRefusals(t *testing.T) {
	rt, b := withBus(t, abusClaims)
	other := newBus(t)
	person := func(sub string) map[string]any { return map[string]any{"sub": sub, "tenant": "default"} }
	cases := map[string]string{
		"no person":          b.token(t, map[string]any{"sub": "research-agent", "run_id": "r1"}),
		"no agent":           b.token(t, map[string]any{"acting_for": person("bob")}),
		"empty person":       b.token(t, map[string]any{"sub": "research-agent", "acting_for": person("")}),
		"unknown person":     b.token(t, map[string]any{"sub": "research-agent", "acting_for": person("mallory")}),
		"unknown agent":      b.token(t, map[string]any{"sub": "ghost", "acting_for": person("bob")}),
		"same principal":     b.token(t, map[string]any{"sub": "bob", "acting_for": person("bob")}),
		"person is an agent": b.token(t, map[string]any{"sub": "research-agent", "acting_for": person("conn-files")}),
		"agent is a person":  b.token(t, map[string]any{"sub": "alice", "acting_for": person("bob")}),
		"other tenant":       b.token(t, map[string]any{"sub": "research-agent", "acting_for": map[string]any{"sub": "bob", "tenant": "acme"}}),
		"wrong audience":     b.token(t, map[string]any{"sub": "research-agent", "acting_for": person("bob"), "aud": "mcp:other"}),
		"wrong issuer":       b.token(t, map[string]any{"sub": "research-agent", "acting_for": person("bob"), "iss": "https://bus.example.test"}),
		"expired":            b.token(t, map[string]any{"sub": "research-agent", "acting_for": person("bob"), "exp": time.Now().Add(-time.Hour).Unix()}),
		"another bus's key":  other.token(t, map[string]any{"iss": b.URL, "sub": "research-agent", "acting_for": person("bob")}),
		"opaque":             "not-a-signed-token",
	}
	for name, tok := range cases {
		if _, err := rt.AuthenticateDelegated(tok); !errors.Is(err, errBadDelegation) {
			t.Errorf("%s: want a refusal, got %v", name, err)
		}
	}
	got := delegatedRefusals(t, rt)
	if len(got) != len(cases) {
		t.Fatalf("every refusal is recorded: %d of %d", len(got), len(cases))
	}
	// A person the bus names is never created.
	if _, err := rt.Directory.User("mallory"); err == nil {
		t.Fatal("a person named by the bus must not be created")
	}
	// The bus's tokens are not accepted as anyone's token elsewhere.
	if _, err := rt.Authenticate(b.token(t, map[string]any{"sub": "research-agent", "acting_for": person("bob")})); err == nil {
		t.Fatal("a bus token is not a token of the REST API")
	}
}

func TestDelegationOffByDefault(t *testing.T) {
	rt := build(t)
	if rt.Delegator() != nil {
		t.Fatal("no delegation without configuration")
	}
	if _, err := rt.AuthenticateDelegated("a.b.c"); !errors.Is(err, ErrNoDelegation) {
		t.Fatal(err)
	}
}

func TestDelegationValidation(t *testing.T) {
	at := "  token_ttl: 1h\n"
	base := "issuer: 'https://bus.example.com', audience: ostrog, keys_url: 'https://bus.example.com/.well-known/jwks.json'"
	bad := map[string]string{
		"no issuer":            "  delegation: {audience: ostrog}\n",
		"no audience":          "  delegation: {issuer: 'https://bus.example.com', keys_url: 'https://bus.example.com/k'}\n",
		"no keys":              "  delegation: {issuer: 'https://bus.example.com', audience: ostrog}\n",
		"http issuer":          "  delegation: {issuer: 'http://bus.example.com', audience: ostrog, keys_url: 'https://bus.example.com/k'}\n",
		"http keys":            "  delegation: {issuer: 'https://bus.example.com', audience: ostrog, keys_url: 'http://bus.example.com/k'}\n",
		"keys with query":      "  delegation: {issuer: 'https://bus.example.com', audience: ostrog, keys_url: 'https://bus.example.com/k?a=b'}\n",
		"symmetric":            "  delegation: {" + base + ", algorithms: [HS256]}\n",
		"unsigned":             "  delegation: {" + base + ", algorithms: [none]}\n",
		"same claims":          "  delegation: {" + base + ", user_claim: sub, agent_claim: sub}\n",
		"bad claim path":       "  delegation: {" + base + ", user_claim: 'acting_for..sub'}\n",
		"empty required value": "  delegation: {" + base + ", required_claims: {tenant: ''}}\n",
		"skew too long":        "  delegation: {" + base + ", clock_skew: 1h}\n",
		"unknown key":          "  delegation: {" + base + ", secret: x}\n",
		"same issuer as oidc":  "  oidc: {issuer: 'https://bus.example.com', audience: ostrog}\n  delegation: {" + base + "}\n",
	}
	for name, block := range bad {
		if _, err := Load(testenv.Examples(t, "../..", at, at+block)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	good := "  delegation: {" + base + ", algorithms: [EdDSA], agent_claim: sub, user_claim: acting_for.sub, run_claim: run_id, required_claims: {acting_for.tenant: default}, clock_skew: 1m, keys_refresh_interval: 5m}\n"
	cfg, err := Load(testenv.Examples(t, "../..", at, at+good))
	if err != nil {
		t.Fatal(err)
	}
	v := cfg.Identity.Delegation.verifier()
	if v.Skew != time.Minute || v.RefreshInterval != 5*time.Minute || len(v.Algorithms) != 1 || v.Algorithms[0] != "EdDSA" {
		t.Fatalf("%+v", v)
	}
	if d := (Delegation{Issuer: "x"}); strings.Join(d.algorithms(), ",") != "EdDSA,RS256,ES256" || d.userClaim() != "sub" || d.agentClaim() != "act.sub" || d.runClaim() != "run_id" {
		t.Fatalf("defaults: %+v", d)
	}
}

// abusIssuerPrefix is how abus starts a person's name: "oidc:<issuer>:<subject>". Such
// a name cannot be a user id here (ids hold no ':' or '/'), so the configuration says
// how to read it.
const abusIssuerPrefix = "oidc:https://idp.example/realms/acme:"

const abusMapped = abusClaims + "    user_prefix: 'oidc:https://idp.example/realms/acme:'\n"

func abusPerson(sub string) map[string]any {
	return map[string]any{"sub": abusIssuerPrefix + sub, "tenant": "default"}
}

// Scenario: abus names the person "oidc:<issuer>:<subject>"; with user_prefix the
// subject is the directory's user, and the call is decided as for that user.
func TestDelegatedTokenWithUserPrefix(t *testing.T) {
	rt, b := withBus(t, abusMapped)
	d, err := rt.AuthenticateDelegated(b.token(t, map[string]any{"sub": "research-agent", "acting_for": abusPerson("bob"), "run_id": "5c2a6c88ec5c44048dc340e0d1492c0a"}))
	if err != nil {
		t.Fatalf("%v: %v", err, delegatedRefusals(t, rt))
	}
	if d.Agent.ID != "research-agent" || d.Agent.OnBehalfOf == nil || d.Agent.OnBehalfOf.ID != "bob" || d.Agent.OnBehalfOf.Kind != model.KindUser || d.Run != "5c2a6c88ec5c44048dc340e0d1492c0a" {
		t.Fatalf("delegated: %+v", d)
	}
	if strings.Join(d.Agent.OnBehalfOf.Groups, ",") != "sales,staff" || d.Agent.OnBehalfOf.Attributes["segment"] != "BUILDING" {
		t.Fatalf("the person is the directory's bob, with the directory's groups and attributes: %+v", d.Agent.OnBehalfOf)
	}
	// The same decision as with the directory's own id in the token.
	plainRT, plainBus := withBus(t, abusClaims)
	plain, err := plainRT.AuthenticateDelegated(plainBus.token(t, map[string]any{"sub": "research-agent", "acting_for": map[string]any{"sub": "bob", "tenant": "default"}}))
	if err != nil {
		t.Fatal(err)
	}
	for _, obj := range []string{"tpch.tiny.customer", "tpch.tiny.nation", "main.hr.candidates"} {
		_, got := rt.Authz.Read(d.Agent, obj, nil)
		_, want := plainRT.Authz.Read(plain.Agent, obj, nil)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %+v, want %+v", obj, got, want)
		}
	}
	if len(delegatedRefusals(t, rt)) != 0 {
		t.Fatal("an accepted token is not a refusal")
	}
}

// Scenario: with a mapping, the name in the token is never used as it stands, the
// mapping never yields something that is not an id, and people are still never created.
func TestDelegatedTokenUserPrefixRefusals(t *testing.T) {
	rt, b := withBus(t, abusMapped)
	named := func(sub string) string {
		return b.token(t, map[string]any{"sub": "research-agent", "acting_for": map[string]any{"sub": sub, "tenant": "default"}})
	}
	cases := map[string]string{
		"the directory's id without the prefix": named("bob"),
		"another issuer":                        named("oidc:https://idp.example/realms/other:bob"),
		"an issuer that only starts the same":   named("oidc:https://idp.example/realms/acme.evil.example:bob"),
		"another scheme":                        named("saml:https://idp.example/realms/acme:bob"),
		"the prefix alone":                      named(abusIssuerPrefix),
		"the prefix twice":                      named(abusIssuerPrefix + abusIssuerPrefix + "bob"),
		"a subject with a colon":                named(abusIssuerPrefix + "bob:admin"),
		"a subject with a slash":                named(abusIssuerPrefix + "../alice"),
		"a subject with a quote":                named(abusIssuerPrefix + "bob' or '1'='1"),
		"a subject with a space":                named(abusIssuerPrefix + "bob alice"),
		"a subject with a line break":           named(abusIssuerPrefix + "bob\nalice"),
		"a subject that is too long":            named(abusIssuerPrefix + strings.Repeat("a", 129)),
		"upper case prefix":                     named(strings.ToUpper(abusIssuerPrefix) + "bob"),
		"a person the directory does not hold":  named(abusIssuerPrefix + "mallory"),
		"a subject that is an agent":            named(abusIssuerPrefix + "conn-files"),
		"the calling agent as the person":       named(abusIssuerPrefix + "research-agent"),
		"a person that is not text":             b.token(t, map[string]any{"sub": "research-agent", "acting_for": map[string]any{"sub": []string{abusIssuerPrefix + "bob"}, "tenant": "default"}}),
	}
	for name, tok := range cases {
		if d, err := rt.AuthenticateDelegated(tok); !errors.Is(err, errBadDelegation) {
			t.Errorf("%s: want a refusal, got %+v %v", name, d, err)
		}
	}
	got := delegatedRefusals(t, rt)
	if len(got) != len(cases) {
		t.Fatalf("every refusal is recorded: %d of %d: %v", len(got), len(cases), got)
	}
	for _, id := range []string{"mallory", abusIssuerPrefix + "bob", abusIssuerPrefix + "mallory"} {
		if _, err := rt.Directory.User(id); err == nil {
			t.Fatalf("%q must not be a user", id)
		}
	}
	// The agent is not mapped: its claim is still the directory's id.
	if _, err := rt.AuthenticateDelegated(b.token(t, map[string]any{"sub": abusIssuerPrefix + "research-agent", "acting_for": abusPerson("bob")})); !errors.Is(err, errBadDelegation) {
		t.Fatal("the prefix is for people only")
	}
}

// Scenario: a directory keyed by user name and a bus that names the provider's subject:
// people are listed one by one. A listed name wins over the prefix; a name that is
// neither listed nor under the prefix is refused.
func TestDelegatedTokenWithListedUsers(t *testing.T) {
	subject := abusIssuerPrefix + "8f14e45f-ceea-467f-a9f5-4b1c9a7d3e21"
	listed := abusClaims + "    users:\n      '" + subject + "': bob\n      '" + abusIssuerPrefix + "carol': alice\n      'oidc:https://idp.example/realms/acme:ghost': mallory\n"
	rt, b := withBus(t, listed)
	who := func(sub string) (Delegated, error) {
		return rt.AuthenticateDelegated(b.token(t, map[string]any{"sub": "research-agent", "acting_for": map[string]any{"sub": sub, "tenant": "default"}}))
	}
	if d, err := who(subject); err != nil || d.Agent.OnBehalfOf.ID != "bob" {
		t.Fatalf("%+v %v", d, err)
	}
	for name, sub := range map[string]string{
		"the directory's id":           "bob",
		"under no prefix, not listed":  abusIssuerPrefix + "bob",
		"listed for a user who is not": abusIssuerPrefix + "ghost",
		"a listed name with a suffix":  subject + "x",
	} {
		if _, err := who(sub); !errors.Is(err, errBadDelegation) {
			t.Errorf("%s: want a refusal, got %v", name, err)
		}
	}
	// With both, a listed name is read first and the prefix serves everyone else.
	both, bb := withBus(t, listed+"    user_prefix: 'oidc:https://idp.example/realms/acme:'\n")
	for sub, want := range map[string]string{abusIssuerPrefix + "carol": "alice", abusIssuerPrefix + "bob": "bob", subject: "bob"} {
		d, err := both.AuthenticateDelegated(bb.token(t, map[string]any{"sub": "research-agent", "acting_for": map[string]any{"sub": sub, "tenant": "default"}}))
		if err != nil || d.Agent.OnBehalfOf.ID != want {
			t.Errorf("%s: %+v %v, want %s", sub, d, err, want)
		}
	}
}

func TestDirectoryUserMapping(t *testing.T) {
	prefix := Delegation{Issuer: "x", UserPrefix: "oidc:https://idp.example:"}
	listed := Delegation{Issuer: "x", Users: map[string]string{"oidc:https://idp.example:u-1": "bob"}}
	both := Delegation{Issuer: "x", UserPrefix: "oidc:https://idp.example:", Users: map[string]string{"oidc:https://idp.example:u-1": "bob", "other:carol": "carol"}}
	cases := []struct {
		d     Delegation
		named string
		want  string
		ok    bool
	}{
		{Delegation{Issuer: "x"}, "bob", "bob", true},
		{Delegation{Issuer: "x"}, "oidc:https://idp.example:bob", "oidc:https://idp.example:bob", true}, // no mapping: the directory refuses what is not its id
		{prefix, "oidc:https://idp.example:bob", "bob", true},
		{prefix, "oidc:https://idp.example:b.o_b@x+y-z", "b.o_b@x+y-z", true},
		{prefix, "bob", "", false},
		{prefix, "oidc:https://idp.example:", "", false},
		{prefix, "oidc:https://idp.example:-bob", "", false},
		{prefix, "oidc:https://idp.example:bob/..", "", false},
		{prefix, "oidc:https://idp.example.evil:bob", "", false},
		{prefix, "", "", false},
		{listed, "oidc:https://idp.example:u-1", "bob", true},
		{listed, "oidc:https://idp.example:u-2", "", false},
		{listed, "bob", "", false},
		{both, "oidc:https://idp.example:u-1", "bob", true},
		{both, "oidc:https://idp.example:u-2", "u-2", true},
		{both, "other:carol", "carol", true},
		{both, "other:dave", "", false},
	}
	for _, c := range cases {
		got, err := c.d.directoryUser(c.named)
		if (err == nil) != c.ok || got != c.want {
			t.Errorf("%q: %q %v, want %q ok=%v", c.named, got, err, c.want, c.ok)
		}
		if err == nil && c.d.mapsUsers() && !model.ValidID(got) {
			t.Errorf("%q: a mapping must yield an id, got %q", c.named, got)
		}
	}
}

func TestDelegationUserMappingValidation(t *testing.T) {
	at := "  token_ttl: 1h\n"
	base := "issuer: 'https://bus.example.com', audience: ostrog, keys_url: 'https://bus.example.com/.well-known/jwks.json'"
	bad := map[string]string{
		"prefix without the bus":         "  delegation: {user_prefix: 'oidc:https://idp.example.com:'}\n",
		"users without the bus":          "  delegation: {users: {'oidc:https://idp.example.com:u1': bob}}\n",
		"prefix ends inside an issuer":   "  delegation: {" + base + ", user_prefix: 'oidc:https://idp.example'}\n",
		"prefix ends with a dot":         "  delegation: {" + base + ", user_prefix: 'oidc:https://idp.example.'}\n",
		"prefix ends with a hyphen":      "  delegation: {" + base + ", user_prefix: 'oidc:https://idp-'}\n",
		"prefix with a space":            "  delegation: {" + base + ", user_prefix: 'oidc:https://idp example:'}\n",
		"prefix too long":                "  delegation: {" + base + ", user_prefix: '" + strings.Repeat("a", 256) + ":'}\n",
		"listed id is not an id":         "  delegation: {" + base + ", users: {'oidc:https://idp.example.com:u1': 'bob smith'}}\n",
		"listed id in the bus's form":    "  delegation: {" + base + ", users: {'oidc:https://idp.example.com:u1': 'oidc:https://idp.example.com:u1'}}\n",
		"listed id is empty":             "  delegation: {" + base + ", users: {'oidc:https://idp.example.com:u1': ''}}\n",
		"listed name with a space":       "  delegation: {" + base + ", users: {'oidc:https://idp.example.com:u 1': bob}}\n",
		"listed name is empty":           "  delegation: {" + base + ", users: {'': bob}}\n",
		"users is not a map of strings":  "  delegation: {" + base + ", users: [bob]}\n",
		"prefix is not a string":         "  delegation: {" + base + ", user_prefix: {a: b}}\n",
		"unknown mapping key":            "  delegation: {" + base + ", user_suffix: ':x'}\n",
		"prefix that is a control char":  "  delegation: {" + base + ", user_prefix: \"oidc:\\x07\"}\n",
		"listed name with a line break":  "  delegation: {" + base + ", users: {\"oidc:a\\nb\": bob}}\n",
		"listed name longer than a name": "  delegation: {" + base + ", users: {'" + strings.Repeat("a", 513) + "': bob}}\n",
	}
	for name, block := range bad {
		if _, err := Load(testenv.Examples(t, "../..", at, at+block)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for name, block := range map[string]string{
		"prefix ending with a colon": "  delegation: {" + base + ", user_claim: acting_for.sub, agent_claim: sub, user_prefix: 'oidc:https://idp.example.com/realms/acme:'}\n",
		"prefix ending with a slash": "  delegation: {" + base + ", user_prefix: 'https://idp.example.com/users/'}\n",
		"listed people":              "  delegation: {" + base + ", users: {'oidc:https://idp.example.com:8f14e45f-ceea': bob, 'oidc:https://idp.example.com:u2': alice}}\n",
		"both":                       "  delegation: {" + base + ", user_prefix: 'oidc:https://idp.example.com:', users: {'oidc:https://idp.example.com:u1': bob}}\n",
	} {
		cfg, err := Load(testenv.Examples(t, "../..", at, at+block))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if !cfg.Identity.Delegation.mapsUsers() {
			t.Errorf("%s: no mapping read", name)
		}
	}
	if (Delegation{Issuer: "x"}).mapsUsers() {
		t.Fatal("no mapping unless configured")
	}
}
