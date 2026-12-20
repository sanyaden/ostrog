package oidctoken

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"testing"
)

func edJWK(kid string, k ed25519.PublicKey) map[string]string {
	return map[string]string{"kty": "OKP", "kid": kid, "use": "sig", "crv": "Ed25519", "x": b64(k)}
}

func signEd(t *testing.T, kid string, key ed25519.PrivateKey, c map[string]any) string {
	t.Helper()
	h, _ := json.Marshal(map[string]string{"alg": "EdDSA", "kid": kid, "typ": "at+jwt"})
	p, _ := json.Marshal(c)
	signed := b64(h) + "." + b64(p)
	return signed + "." + b64(ed25519.Sign(key, []byte(signed)))
}

// Scenario: a token signed with EdDSA (Ed25519), as an agent bus signs by default, is
// accepted when EdDSA is configured, and only then.
func TestEdDSATokenIsAcceptedWhenConfigured(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := t0
	p := newProvider(t, edJWK("ed1", pub), rsaJWK("k1", &rsaKey.PublicKey))
	v := p.verifier(&now)
	tok := signEd(t, "ed1", priv, claims(nil))

	refused(t, v, tok, "not accepted") // the default algorithms are RS256 and ES256

	v.Algorithms = []string{"EdDSA"}
	c, err := v.Verify(context.Background(), tok)
	if err != nil || c.Subject != "u-1" {
		t.Fatalf("EdDSA token: %+v %v", c, err)
	}

	// A token signed by another key under the same id does not verify.
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	refused(t, v, signEd(t, "ed1", other, claims(nil)), "does not verify")
	// An EdDSA header naming an RSA key is refused: the key is of another type.
	refused(t, v, signEd(t, "k1", priv, claims(nil)), "not of the algorithm's type")
	// A truncated signature is refused.
	refused(t, v, tok[:len(tok)-4], "")
}

func TestEdDSAKeysThatCannotBeUsedAreSkipped(t *testing.T) {
	for name, k := range map[string]map[string]string{
		"other curve": {"kty": "OKP", "kid": "x", "crv": "X25519", "x": b64(make([]byte, 32))},
		"short key":   {"kty": "OKP", "kid": "x", "crv": "Ed25519", "x": b64(make([]byte, 31))},
		"not base64":  {"kty": "OKP", "kid": "x", "crv": "Ed25519", "x": "@@"},
	} {
		if _, err := (jwk{Kty: k["kty"], Kid: k["kid"], Crv: k["crv"], X: k["x"]}).public(); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

// Scenario: nested claims, such as the actor of RFC 8693 or a bus's acting_for, are read
// by a dotted path; anything that is not a string there reads as empty.
func TestStringAtReadsNestedClaims(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	now := t0
	p := newProvider(t, edJWK("ed1", pub))
	v := p.verifier(&now)
	v.Algorithms = []string{"EdDSA"}
	tok := signEd(t, "ed1", priv, claims(map[string]any{
		"act":        map[string]any{"sub": "agent-1", "act": map[string]any{"sub": "agent-0"}},
		"acting_for": map[string]any{"sub": "w1", "tenant": "default", "n": 3},
		"run_id":     "run-42",
	}))
	c, err := v.Verify(context.Background(), tok)
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{
		"act.sub": "agent-1", "act.act.sub": "agent-0", "acting_for.sub": "w1", "acting_for.tenant": "default",
		"run_id": "run-42", "sub": "u-1", "acting_for.n": "", "acting_for": "", "act.nope": "", "run_id.x": "", "nope.sub": "",
	} {
		if got := c.StringAt(path); got != want {
			t.Errorf("StringAt(%q) = %q, want %q", path, got, want)
		}
	}
}
