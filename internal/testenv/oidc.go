package testenv

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// OIDCProvider is a stand-in for an OpenID Connect provider: it publishes one signing
// key and signs whatever claims a test asks for.
type OIDCProvider struct {
	URL string // the issuer
	key *rsa.PrivateKey

	// SignInAs is the person the provider signs in at its authorization endpoint.
	SignInAs string
	// IDClaims replace claims of the ID tokens it issues; a nil value removes a claim.
	IDClaims map[string]any
	// Refuse makes the authorization endpoint answer with an error instead of a code.
	Refuse bool

	mu    sync.Mutex
	codes map[string]codeGrant
}

type codeGrant struct{ client, redirect, challenge, nonce string }

// OIDCAudience is the audience the stand-in provider puts into its tokens.
const OIDCAudience = "ostrog"

// NewOIDCProvider starts the stand-in provider. It stops when the test ends.
func NewOIDCProvider(t testing.TB) *OIDCProvider {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p := &OIDCProvider{key: key, SignInAs: "bob", codes: map[string]codeGrant{}}
	b64 := base64.RawURLEncoding.EncodeToString
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": p.URL, "jwks_uri": p.URL + "/keys",
			"authorization_endpoint": p.URL + "/authorize", "token_endpoint": p.URL + "/token"})
	})
	// The authorization endpoint signs SignInAs in without asking and sends the browser back.
	mux.HandleFunc("GET /authorize", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("response_type") != "code" || q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" || !strings.Contains(q.Get("scope"), "openid") {
			http.Error(w, "bad authorization request", http.StatusBadRequest)
			return
		}
		back := url.Values{"state": {q.Get("state")}}
		if p.Refuse {
			back.Set("error", "access_denied")
		} else {
			b := make([]byte, 16)
			_, _ = rand.Read(b)
			code := b64(b)
			p.mu.Lock()
			p.codes[code] = codeGrant{q.Get("client_id"), q.Get("redirect_uri"), q.Get("code_challenge"), q.Get("nonce")}
			p.mu.Unlock()
			back.Set("code", code)
		}
		http.Redirect(w, r, q.Get("redirect_uri")+"?"+back.Encode(), http.StatusFound)
	})
	// The token endpoint checks the code, the client and the PKCE verifier. A code works once.
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		p.mu.Lock()
		g, ok := p.codes[r.PostForm.Get("code")]
		delete(p.codes, r.PostForm.Get("code"))
		p.mu.Unlock()
		sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		if !ok || r.PostForm.Get("grant_type") != "authorization_code" || g.client != r.PostForm.Get("client_id") ||
			g.redirect != r.PostForm.Get("redirect_uri") || b64(sum[:]) != g.challenge {
			http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
			return
		}
		claims := map[string]any{"aud": g.client, "sub": "sub-" + p.SignInAs, "preferred_username": p.SignInAs, "nonce": g.nonce}
		for k, v := range p.IDClaims {
			claims[k] = v
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"token_type": "Bearer", "access_token": "opaque", "id_token": p.Token(t, claims)})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
			"kty": "RSA", "kid": "k1", "use": "sig", "alg": "RS256",
			"n": b64(key.N.Bytes()), "e": b64(big.NewInt(int64(key.E)).Bytes()),
		}}})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	p.URL = srv.URL
	return p
}

// YAML is the identity.oidc block for this provider, to be placed under "identity:".
func (p *OIDCProvider) YAML(extra string) string {
	return "  oidc:\n    issuer: " + p.URL + "\n    audience: " + OIDCAudience + "\n    insecure_http: true\n" + extra
}

// Token signs an access token. Claims passed in replace the defaults; a nil value
// removes a claim.
func (p *OIDCProvider) Token(t testing.TB, claims map[string]any) string {
	t.Helper()
	now := time.Now()
	c := map[string]any{"iss": p.URL, "aud": OIDCAudience, "iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix()}
	for k, v := range claims {
		if v == nil {
			delete(c, k)
		} else {
			c[k] = v
		}
	}
	b64 := base64.RawURLEncoding.EncodeToString
	head, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": "k1", "typ": "JWT"})
	body, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	signed := b64(head) + "." + b64(body)
	sum := sha256.Sum256([]byte(signed))
	sig, err := rsa.SignPKCS1v15(rand.Reader, p.key, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return signed + "." + b64(sig)
}
