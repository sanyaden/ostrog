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
