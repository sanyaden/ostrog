package oidctoken

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	issuer   = "https://idp.example.test/realms/main"
	audience = "ostrog"
)

var (
	t0      = time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	rsaKey  = mustRSA(2048)
	rsaKey2 = mustRSA(2048)
	ecKey   = mustEC()
)

func mustRSA(bits int) *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		panic(err)
	}
	return k
}

func mustEC() *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	return k
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func rsaJWK(kid string, k *rsa.PublicKey) map[string]string {
	return map[string]string{"kty": "RSA", "kid": kid, "use": "sig", "n": b64(k.N.Bytes()), "e": b64(big.NewInt(int64(k.E)).Bytes())}
}

func ecJWK(kid string, k *ecdsa.PublicKey) map[string]string {
	raw, err := k.Bytes()
	if err != nil {
		panic(err)
	}
	return map[string]string{"kty": "EC", "kid": kid, "crv": "P-256", "x": b64(raw[1:33]), "y": b64(raw[33:])}
}

// provider is a fake identity provider that publishes a changeable key set.
type provider struct {
	srv   *httptest.Server
	keys  atomic.Value // []map[string]string
	reads atomic.Int32
	down  atomic.Bool
}

func newProvider(t *testing.T, keys ...map[string]string) *provider {
	t.Helper()
	p := &provider{}
	p.keys.Store(keys)
	p.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p.down.Load() {
			http.Error(w, "down", http.StatusBadGateway)
			return
		}
		switch r.URL.Path {
		case "/keys":
			p.reads.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": p.keys.Load()})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(p.srv.Close)
	return p
}

func (p *provider) verifier(now *time.Time) *Verifier {
	return &Verifier{Issuer: issuer, Audience: audience, KeysURL: p.srv.URL + "/keys", Now: func() time.Time { return *now }}
}

func claims(over map[string]any) map[string]any {
	c := map[string]any{"iss": issuer, "aud": audience, "sub": "u-1", "exp": t0.Add(5 * time.Minute).Unix(), "iat": t0.Unix(), "preferred_username": "alice"}
	for k, v := range over {
		if v == nil {
			delete(c, k)
		} else {
			c[k] = v
		}
	}
	return c
}

func sign(t *testing.T, alg, kid string, key any, c map[string]any) string {
	t.Helper()
	h, _ := json.Marshal(map[string]string{"alg": alg, "kid": kid, "typ": "JWT"})
	p, _ := json.Marshal(c)
	signed := b64(h) + "." + b64(p)
	digest := sha256.Sum256([]byte(signed))
	var sig []byte
	var err error
	switch k := key.(type) {
	case *rsa.PrivateKey:
		if strings.HasPrefix(alg, "PS") {
			sig, err = rsa.SignPSS(rand.Reader, k, crypto.SHA256, digest[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
		} else {
			sig, err = rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, digest[:])
		}
	case *ecdsa.PrivateKey:
		r, s, e := ecdsa.Sign(rand.Reader, k, digest[:])
		err = e
		sig = make([]byte, 64)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])
	case []byte:
		m := hmac.New(sha256.New, k)
		m.Write([]byte(signed))
		sig = m.Sum(nil)
	case nil:
	}
	if err != nil {
		t.Fatal(err)
	}
	return signed + "." + b64(sig)
}

func refused(t *testing.T, v *Verifier, token, why string) {
	t.Helper()
	_, err := v.Verify(context.Background(), token)
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("want a refusal (%s), got %v", why, err)
	}
	if !strings.Contains(err.Error(), why) {
		t.Fatalf("want reason %q, got %q", why, err)
	}
}

// Scenario: Valid token of an active user.
func TestValidTokenIsAccepted(t *testing.T) {
	now := t0
	p := newProvider(t, rsaJWK("k1", &rsaKey.PublicKey), ecJWK("e1", &ecKey.PublicKey))
	v := p.verifier(&now)
	for _, tok := range []string{
		sign(t, "RS256", "k1", rsaKey, claims(map[string]any{"groups": []string{"analysts", "web"}})),
		sign(t, "ES256", "e1", ecKey, claims(map[string]any{"aud": []string{"account", audience}})),
	} {
		c, err := v.Verify(context.Background(), tok)
		if err != nil {
			t.Fatal(err)
		}
		if c.Subject != "u-1" || c.String("preferred_username") != "alice" || !c.Expires.Equal(t0.Add(5*time.Minute)) {
			t.Fatalf("claims: %+v", c)
		}
	}
	c, _ := v.Verify(context.Background(), sign(t, "RS256", "k1", rsaKey, claims(map[string]any{"groups": []string{"analysts", "web"}, "one": "x", "n": 5})))
	if got := c.Strings("groups"); len(got) != 2 || got[0] != "analysts" {
		t.Fatalf("groups: %v", got)
	}
	if got := c.Strings("one"); len(got) != 1 || got[0] != "x" {
		t.Fatalf("a single string is a list of one: %v", got)
	}
	if c.Strings("n") != nil || c.Strings("absent") != nil || c.String("n") != "" || !c.Has("n") || c.Has("absent") {
		t.Fatal("claims of another type are empty, absent ones are absent")
	}
	if p.reads.Load() != 1 {
		t.Fatalf("keys are read once and cached, got %d reads", p.reads.Load())
	}
}

func TestPSSIsAcceptedOnlyWhenConfigured(t *testing.T) {
	now := t0
	p := newProvider(t, rsaJWK("k1", &rsaKey.PublicKey))
	tok := sign(t, "PS256", "k1", rsaKey, claims(nil))
	refused(t, p.verifier(&now), tok, "algorithm")
	v := p.verifier(&now)
	v.Algorithms = []string{"PS256"}
	if _, err := v.Verify(context.Background(), tok); err != nil {
		t.Fatal(err)
	}
	refused(t, v, sign(t, "RS256", "k1", rsaKey, claims(nil)), "algorithm")
}

// Scenario: Wrong issuer or audience.
func TestWrongIssuerOrAudienceIsRefused(t *testing.T) {
	now := t0
	v := newProvider(t, rsaJWK("k1", &rsaKey.PublicKey)).verifier(&now)
	refused(t, v, sign(t, "RS256", "k1", rsaKey, claims(map[string]any{"iss": "https://evil.example.test"})), "issuer")
	refused(t, v, sign(t, "RS256", "k1", rsaKey, claims(map[string]any{"iss": issuer + "/"})), "issuer")
	refused(t, v, sign(t, "RS256", "k1", rsaKey, claims(map[string]any{"aud": "another-service"})), "audience")
	refused(t, v, sign(t, "RS256", "k1", rsaKey, claims(map[string]any{"aud": []string{"a", "b"}})), "audience")
	refused(t, v, sign(t, "RS256", "k1", rsaKey, claims(map[string]any{"aud": nil})), "audience")
	empty := &Verifier{KeysURL: v.KeysURL, Now: v.Now}
	refused(t, empty, sign(t, "RS256", "k1", rsaKey, claims(map[string]any{"iss": "", "aud": ""})), "issuer")
}

// Scenario: Expired or not yet valid.
func TestValidityPeriodIsEnforcedWithSkew(t *testing.T) {
	now := t0
	v := newProvider(t, rsaJWK("k1", &rsaKey.PublicKey)).verifier(&now)
	tok := sign(t, "RS256", "k1", rsaKey, claims(nil))
	now = t0.Add(5*time.Minute + 29*time.Second)
	if _, err := v.Verify(context.Background(), tok); err != nil {
		t.Fatalf("inside the skew: %v", err)
	}
	now = t0.Add(5*time.Minute + 30*time.Second)
	refused(t, v, tok, "expired")
	now = t0
	refused(t, v, sign(t, "RS256", "k1", rsaKey, claims(map[string]any{"nbf": t0.Add(31 * time.Second).Unix()})), "not valid yet")
	refused(t, v, sign(t, "RS256", "k1", rsaKey, claims(map[string]any{"iat": t0.Add(time.Hour).Unix()})), "future")
	refused(t, v, sign(t, "RS256", "k1", rsaKey, claims(map[string]any{"exp": nil})), "no expiry")
	refused(t, v, sign(t, "RS256", "k1", rsaKey, claims(map[string]any{"exp": "soon"})), "no expiry")
	if _, err := v.Verify(context.Background(), sign(t, "RS256", "k1", rsaKey, claims(map[string]any{"nbf": t0.Add(10 * time.Second).Unix()}))); err != nil {
		t.Fatalf("nbf inside the skew: %v", err)
	}
}

// Scenario: Unsigned or symmetric algorithm. No key is consulted.
func TestUnsignedAndSymmetricTokensAreRefusedWithoutReadingKeys(t *testing.T) {
	now := t0
	p := newProvider(t, rsaJWK("k1", &rsaKey.PublicKey))
	v := p.verifier(&now)
	v.Algorithms = []string{"RS256", "none", "HS256"} // even a wrong configuration cannot enable them
	refused(t, v, sign(t, "none", "k1", nil, claims(nil)), "not a signed token")
	refused(t, v, sign(t, "none", "k1", nil, claims(nil))+"c2ln", "algorithm")
	// The classic confusion attack: the public key used as an HMAC secret.
	refused(t, v, sign(t, "HS256", "k1", rsaKey.N.Bytes(), claims(nil)), "algorithm")
	if p.reads.Load() != 0 {
		t.Fatalf("no key may be consulted, got %d reads", p.reads.Load())
	}
	if Supported("none") || Supported("HS256") || !Supported("ES384") {
		t.Fatal("only asymmetric algorithms are supported")
	}
}

func TestTamperedTokenIsRefused(t *testing.T) {
	now := t0
	v := newProvider(t, rsaJWK("k1", &rsaKey.PublicKey), ecJWK("e1", &ecKey.PublicKey)).verifier(&now)
	tok := sign(t, "RS256", "k1", rsaKey, claims(nil))
	parts := strings.Split(tok, ".")
	forged, _ := json.Marshal(claims(map[string]any{"preferred_username": "root"}))
	refused(t, v, parts[0]+"."+b64(forged)+"."+parts[2], "signature")
	refused(t, v, sign(t, "RS256", "k1", rsaKey2, claims(nil)), "signature")
	refused(t, v, sign(t, "ES256", "k1", ecKey, claims(nil)), "type")
	refused(t, v, sign(t, "RS256", "e1", rsaKey, claims(nil)), "type")
	ec := sign(t, "ES256", "e1", ecKey, claims(nil))
	refused(t, v, ec[:len(ec)-4], "length")
	other := mustEC()
	refused(t, v, sign(t, "ES256", "e1", other, claims(nil)), "signature")
	for tok, why := range map[string]string{
		"": "not a signed token", "a.b": "not a signed token", "a.b.c.d": "not a signed token", "..": "not a signed token",
		"!!.e30.c2ln": "header", parts[0] + ".!!." + parts[2]: "signature", parts[0] + "." + parts[1] + ".!!": "unreadable signature",
		strings.Repeat("a", maxTokenBytes+1): "too long",
	} {
		refused(t, v, tok, why)
	}
	junk := sign(t, "RS256", "k1", rsaKey, nil)
	jp := strings.Split(junk, ".")
	digest := sha256.Sum256([]byte(jp[0] + "." + b64([]byte("[1]"))))
	sig, _ := rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, digest[:])
	refused(t, v, jp[0]+"."+b64([]byte("[1]"))+"."+b64(sig), "claims")
}

// Scenario: Key rotated.
func TestRotatedKeyIsPickedUp(t *testing.T) {
	now := t0
	p := newProvider(t, rsaJWK("k1", &rsaKey.PublicKey))
	v := p.verifier(&now)
	if _, err := v.Verify(context.Background(), sign(t, "RS256", "k1", rsaKey, claims(nil))); err != nil {
		t.Fatal(err)
	}
	p.keys.Store([]map[string]string{rsaJWK("k2", &rsaKey2.PublicKey)})
	now = t0.Add(2 * time.Minute)
	if _, err := v.Verify(context.Background(), sign(t, "RS256", "k2", rsaKey2, claims(nil))); err != nil {
		t.Fatalf("the new key must be read: %v", err)
	}
	refused(t, v, sign(t, "RS256", "k1", rsaKey, claims(nil)), "unknown key")
	if p.reads.Load() != 2 {
		t.Fatalf("reads = %d", p.reads.Load())
	}
}

// Scenario: Unknown key flood.
func TestUnknownKeysReadTheProviderAtMostOncePerInterval(t *testing.T) {
	now := t0
	p := newProvider(t, rsaJWK("k1", &rsaKey.PublicKey))
	v := p.verifier(&now)
	for i := 0; i < 50; i++ {
		refused(t, v, sign(t, "RS256", "nope", rsaKey, claims(nil)), "unknown key")
	}
	if p.reads.Load() != 1 {
		t.Fatalf("50 unknown keys must cause one read, got %d", p.reads.Load())
	}
	now = t0.Add(DefaultRefreshInterval)
	refused(t, v, sign(t, "RS256", "nope", rsaKey, claims(nil)), "unknown key")
	if p.reads.Load() != 2 {
		t.Fatalf("after the interval one more read, got %d", p.reads.Load())
	}
}

// Scenario: Provider unreachable.
func TestProviderUnreachable(t *testing.T) {
	now := t0
	p := newProvider(t, rsaJWK("k1", &rsaKey.PublicKey))
	v := p.verifier(&now)
	p.down.Store(true)
	tok := sign(t, "RS256", "k1", rsaKey, claims(nil))
	refused(t, v, tok, "could not be read")
	refused(t, v, tok, "unknown key") // and the provider is not hammered meanwhile
	p.down.Store(false)
	now = t0.Add(DefaultRefreshInterval)
	if _, err := v.Verify(context.Background(), tok); err != nil {
		t.Fatal(err)
	}
	p.down.Store(true)
	now = t0.Add(3 * time.Minute)
	if _, err := v.Verify(context.Background(), tok); err != nil {
		t.Fatalf("a cached key keeps verifying while the provider is down: %v", err)
	}
}

func TestTokenWithoutKeyIDNeedsASingleKey(t *testing.T) {
	now := t0
	one := newProvider(t, map[string]string{"kty": "RSA", "n": b64(rsaKey.N.Bytes()), "e": "AQAB"}).verifier(&now)
	if _, err := one.Verify(context.Background(), sign(t, "RS256", "", rsaKey, claims(nil))); err != nil {
		t.Fatal(err)
	}
	two := newProvider(t, rsaJWK("k1", &rsaKey.PublicKey), rsaJWK("k2", &rsaKey2.PublicKey)).verifier(&now)
	refused(t, two, sign(t, "RS256", "", rsaKey, claims(nil)), "unknown key")
}

func TestUnusableKeysAreSkipped(t *testing.T) {
	now := t0
	weak := mustRSA(1024)
	p := newProvider(t,
		rsaJWK("weak", &weak.PublicKey),
		map[string]string{"kty": "RSA", "kid": "enc", "use": "enc", "n": b64(rsaKey.N.Bytes()), "e": "AQAB"},
		map[string]string{"kty": "RSA", "kid": "bad-n", "n": "!!", "e": "AQAB"},
		map[string]string{"kty": "RSA", "kid": "bad-e", "n": b64(rsaKey.N.Bytes()), "e": "AQ"},
		map[string]string{"kty": "EC", "kid": "curve", "crv": "secp256k1", "x": "AQ", "y": "AQ"},
		map[string]string{"kty": "EC", "kid": "off", "crv": "P-256", "x": "AQ", "y": "AQ"},
		map[string]string{"kty": "EC", "kid": "nox", "crv": "P-384", "x": "", "y": "AQ"},
		map[string]string{"kty": "EC", "kid": "noy", "crv": "P-521", "x": "AQ", "y": ""},
		map[string]string{"kty": "oct", "kid": "sym", "k": "c2VjcmV0"},
		rsaJWK("good", &rsaKey.PublicKey),
	)
	v := p.verifier(&now)
	if _, err := v.Verify(context.Background(), sign(t, "RS256", "good", rsaKey, claims(nil))); err != nil {
		t.Fatal(err)
	}
	for _, kid := range []string{"weak", "enc", "bad-n", "bad-e", "sym"} {
		refused(t, v, sign(t, "RS256", kid, weak, claims(nil)), "unknown key")
	}
	now = t0.Add(time.Hour)
	none := newProvider(t, map[string]string{"kty": "oct", "kid": "sym"}).verifier(&now)
	refused(t, none, sign(t, "RS256", "sym", rsaKey, claims(map[string]any{"exp": now.Add(time.Minute).Unix(), "iat": now.Unix()})), "no usable signing key")
}

func discoveryServer(t *testing.T, doc func(base string) map[string]string) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(doc(srv.URL))
		case "/jwks":
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{rsaJWK("k1", &rsaKey.PublicKey)}})
		case "/big":
			_, _ = w.Write([]byte(`{"keys":["` + strings.Repeat("a", maxKeysBytes) + `"]}`))
		case "/junk":
			_, _ = w.Write([]byte("not json"))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestKeysAreFoundThroughDiscovery(t *testing.T) {
	now := t0
	srv := discoveryServer(t, func(base string) map[string]string {
		return map[string]string{"issuer": base, "jwks_uri": base + "/jwks"}
	})
	v := &Verifier{Issuer: srv.URL, Audience: audience, Now: func() time.Time { return now }, Client: srv.Client()}
	if _, err := v.Verify(context.Background(), sign(t, "RS256", "k1", rsaKey, claims(map[string]any{"iss": srv.URL}))); err != nil {
		t.Fatal(err)
	}
}

func TestDiscoveryThatDoesNotMatchIsRefused(t *testing.T) {
	now := t0
	for why, doc := range map[string]func(string) map[string]string{
		"another issuer": func(b string) map[string]string {
			return map[string]string{"issuer": b + "/other", "jwks_uri": b + "/jwks"}
		},
		"no jwks_uri": func(b string) map[string]string { return map[string]string{"issuer": b} },
		"too large":   func(b string) map[string]string { return map[string]string{"issuer": b, "jwks_uri": b + "/big"} },
		"status 404":  func(b string) map[string]string { return map[string]string{"issuer": b, "jwks_uri": b + "/missing"} },
		"invalid":     func(b string) map[string]string { return map[string]string{"issuer": b, "jwks_uri": b + "/junk"} },
	} {
		srv := discoveryServer(t, doc)
		v := &Verifier{Issuer: srv.URL, Audience: audience, Now: func() time.Time { return now }}
		refused(t, v, sign(t, "RS256", "k1", rsaKey, claims(map[string]any{"iss": srv.URL})), why)
	}
	gone := &Verifier{Issuer: "http://127.0.0.1:1", Audience: audience, Now: func() time.Time { return now }}
	refused(t, gone, sign(t, "RS256", "k1", rsaKey, claims(map[string]any{"iss": "http://127.0.0.1:1"})), "discovery")
	bad := &Verifier{Issuer: issuer, Audience: audience, KeysURL: "http://[::1", Now: func() time.Time { return now }}
	refused(t, bad, sign(t, "RS256", "k1", rsaKey, claims(nil)), "could not be read")
}

func TestHTTPSIssuerNeedsHTTPSKeys(t *testing.T) {
	now := t0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": "https://" + r.Host, "jwks_uri": "http://" + r.Host + "/jwks"})
	}))
	t.Cleanup(srv.Close)
	v := &Verifier{Issuer: srv.URL, Audience: audience, Now: func() time.Time { return now }, Client: srv.Client()}
	refused(t, v, sign(t, "RS256", "k1", rsaKey, claims(map[string]any{"iss": srv.URL})), "not https")
}

func TestLooksLikeToken(t *testing.T) {
	for s, want := range map[string]bool{"a.b.c": true, "abcdef0123": false, "a.b": false, "a.b.c.d": false, "a. b.c": false, "": false} {
		if LooksLikeToken(s) != want {
			t.Errorf("%q: want %v", s, want)
		}
	}
}

func TestDefaultsApply(t *testing.T) {
	p := newProvider(t, rsaJWK("k1", &rsaKey.PublicKey))
	v := &Verifier{Issuer: issuer, Audience: audience, KeysURL: p.srv.URL + "/keys", Skew: time.Second, RefreshInterval: time.Hour}
	c := claims(map[string]any{"exp": time.Now().Add(time.Minute).Unix(), "iat": time.Now().Unix()})
	if _, err := v.Verify(context.Background(), sign(t, "RS256", "k1", rsaKey, c)); err != nil {
		t.Fatalf("real clock and default client: %v", err)
	}
	if got := clip(strings.Repeat("x", 200)); len(got) != 80 {
		t.Fatalf("clip: %d", len(got))
	}
}

func TestEndpointsComeFromDiscovery(t *testing.T) {
	srv := discoveryServer(t, func(b string) map[string]string {
		return map[string]string{"issuer": b, "authorization_endpoint": b + "/auth", "token_endpoint": b + "/token"}
	})
	e, err := (&Verifier{Issuer: srv.URL}).Endpoints(context.Background())
	if err != nil || e.Authorization != srv.URL+"/auth" || e.Token != srv.URL+"/token" {
		t.Fatalf("%+v %v", e, err)
	}
	for why, doc := range map[string]func(string) map[string]string{
		"another issuer": func(b string) map[string]string {
			return map[string]string{"issuer": b + "/x", "authorization_endpoint": b + "/auth", "token_endpoint": b + "/token"}
		},
		"no authorization or token endpoint": func(b string) map[string]string {
			return map[string]string{"issuer": b, "authorization_endpoint": b + "/auth"}
		},
	} {
		srv := discoveryServer(t, doc)
		if _, err := (&Verifier{Issuer: srv.URL}).Endpoints(context.Background()); err == nil || !strings.Contains(err.Error(), why) {
			t.Errorf("%s: %v", why, err)
		}
	}
	if _, err := (&Verifier{Issuer: "http://127.0.0.1:1"}).Endpoints(context.Background()); err == nil {
		t.Fatal("unreachable")
	}
	tls := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": "https://" + r.Host, "authorization_endpoint": "https://" + r.Host + "/auth", "token_endpoint": "http://" + r.Host + "/token"})
	}))
	t.Cleanup(tls.Close)
	if _, err := (&Verifier{Issuer: tls.URL, Client: tls.Client()}).Endpoints(context.Background()); err == nil || !strings.Contains(err.Error(), "not https") {
		t.Fatalf("%v", err)
	}
}
