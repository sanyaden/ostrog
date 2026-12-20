// Package oidctoken validates access tokens issued by an OpenID Connect provider.
//
// It only validates: it never issues the provider's tokens, never sees a password and
// never calls the provider with a user's credentials. A token is accepted when its
// signature verifies against the provider's published keys, its algorithm is one of the
// configured asymmetric algorithms, its issuer and audience are the configured ones, and
// it is inside its validity period.
package oidctoken

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Limits on what is read from callers and from the provider.
const (
	maxTokenBytes = 16 << 10
	maxKeysBytes  = 1 << 20
	minRSABits    = 2048
)

// Defaults for a Verifier's optional settings.
const (
	DefaultSkew            = 30 * time.Second
	DefaultRefreshInterval = time.Minute
	DefaultHTTPTimeout     = 5 * time.Second
)

// ErrInvalid is returned for every token that is not accepted. The wrapped text says
// why, for the audit log; callers are told only that the token is invalid.
var ErrInvalid = errors.New("invalid token")

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, a...))
}

// algorithm describes one supported signature algorithm. Only asymmetric algorithms
// exist here: "none" and the HMAC family cannot be configured or accepted.
type algorithm struct {
	hash crypto.Hash
	new  func() hash.Hash
	kind string // "RSA", "PSS", "EC" or "OKP" (EdDSA, which signs the message itself)
	crv  string // for EC
	size int    // byte length of one EC coordinate
}

var algorithms = map[string]algorithm{
	"RS256": {crypto.SHA256, sha256.New, "RSA", "", 0},
	"RS384": {crypto.SHA384, sha512.New384, "RSA", "", 0},
	"RS512": {crypto.SHA512, sha512.New, "RSA", "", 0},
	"PS256": {crypto.SHA256, sha256.New, "PSS", "", 0},
	"PS384": {crypto.SHA384, sha512.New384, "PSS", "", 0},
	"PS512": {crypto.SHA512, sha512.New, "PSS", "", 0},
	"ES256": {crypto.SHA256, sha256.New, "EC", "P-256", 32},
	"ES384": {crypto.SHA384, sha512.New384, "EC", "P-384", 48},
	"ES512": {crypto.SHA512, sha512.New, "EC", "P-521", 66},
	// EdDSA with Ed25519 (RFC 8037). Only accepted when configured.
	"EdDSA": {0, nil, "OKP", "Ed25519", 0},
}

// Supported reports whether alg is a signature algorithm this package can verify.
func Supported(alg string) bool {
	_, ok := algorithms[alg]
	return ok
}

// Claims are the validated claims of a token.
type Claims struct {
	Issuer  string
	Subject string
	Expires time.Time
	raw     map[string]json.RawMessage
}

// String returns a string claim, or "" when it is absent or not a string.
func (c Claims) String(name string) string {
	var s string
	if raw, ok := c.raw[name]; ok && json.Unmarshal(raw, &s) == nil {
		return s
	}
	return ""
}

// Strings returns a claim that is a list of strings, or one string. Anything else is empty.
func (c Claims) Strings(name string) []string {
	raw, ok := c.raw[name]
	if !ok {
		return nil
	}
	var list []string
	if json.Unmarshal(raw, &list) == nil {
		return list
	}
	var one string
	if json.Unmarshal(raw, &one) == nil && one != "" {
		return []string{one}
	}
	return nil
}

// StringAt returns a string found by a dotted path through nested objects, such as
// "act.sub" or "acting_for.sub", or "" when any step is absent or the value is not a
// string. A path without a dot is the same as String.
func (c Claims) StringAt(path string) string {
	names := strings.Split(path, ".")
	raw, ok := c.raw[names[0]]
	if !ok {
		return ""
	}
	for _, name := range names[1:] {
		var obj map[string]json.RawMessage
		if json.Unmarshal(raw, &obj) != nil {
			return ""
		}
		if raw, ok = obj[name]; !ok {
			return ""
		}
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	return ""
}

// Has reports whether the token carries the claim at all.
func (c Claims) Has(name string) bool {
	_, ok := c.raw[name]
	return ok
}

// Verifier validates tokens of one issuer for one audience. It is safe for concurrent use.
type Verifier struct {
	// Issuer is the exact "iss" value accepted.
	Issuer string
	// Audience is the value that must be among the token's "aud".
	Audience string
	// KeysURL is where the provider publishes its keys (a JWK Set). When empty it is
	// read from the provider's discovery document under Issuer.
	KeysURL string
	// Algorithms are the accepted "alg" values. Empty means RS256 and ES256.
	Algorithms []string
	// Skew is the tolerated clock difference. Zero means DefaultSkew.
	Skew time.Duration
	// RefreshInterval is the shortest time between two reads of the keys.
	// Zero means DefaultRefreshInterval.
	RefreshInterval time.Duration
	// Client is used to read the keys. Nil means a client with DefaultHTTPTimeout.
	Client *http.Client
	// Now is the clock. Nil means time.Now.
	Now func() time.Time

	mu       sync.Mutex
	keys     map[string]crypto.PublicKey
	lastRead time.Time
	keysURL  string
}

func (v *Verifier) now() time.Time {
	if v.Now != nil {
		return v.Now()
	}
	return time.Now()
}

func (v *Verifier) allowed(alg string) bool {
	if len(v.Algorithms) == 0 {
		return alg == "RS256" || alg == "ES256"
	}
	for _, a := range v.Algorithms {
		if a == alg {
			return true
		}
	}
	return false
}

// LooksLikeToken reports whether s has the three-part shape of a signed token. It says
// nothing about validity; it only tells such tokens from opaque ones.
func LooksLikeToken(s string) bool {
	return strings.Count(s, ".") == 2 && !strings.ContainsAny(s, " \t\r\n")
}

type header struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
}

func decodePart(part string, out any) error {
	b, err := base64.RawURLEncoding.DecodeString(part)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, out)
}

// Verify validates a token and returns its claims.
func (v *Verifier) Verify(ctx context.Context, token string) (Claims, error) {
	if len(token) > maxTokenBytes {
		return Claims{}, invalid("token is too long")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return Claims{}, invalid("not a signed token")
	}
	var h header
	if err := decodePart(parts[0], &h); err != nil {
		return Claims{}, invalid("unreadable header")
	}
	// The algorithm is checked before any key is looked at: "none" and symmetric
	// algorithms are not in the table and are refused here.
	alg, known := algorithms[h.Alg]
	if !known || !v.allowed(h.Alg) {
		return Claims{}, invalid("algorithm %q is not accepted", clip(h.Alg))
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return Claims{}, invalid("unreadable signature")
	}
	key, err := v.key(ctx, h.Kid)
	if err != nil {
		return Claims{}, err
	}
	if err := verifySignature(alg, key, []byte(parts[0]+"."+parts[1]), sig); err != nil {
		return Claims{}, err
	}

	var raw map[string]json.RawMessage
	if err := decodePart(parts[1], &raw); err != nil {
		return Claims{}, invalid("unreadable claims")
	}
	c := Claims{raw: raw}
	c.Issuer = c.String("iss")
	c.Subject = c.String("sub")
	if v.Issuer == "" || c.Issuer != v.Issuer {
		return Claims{}, invalid("issuer %q is not the configured one", clip(c.Issuer))
	}
	if v.Audience == "" || !contains(c.Strings("aud"), v.Audience) {
		return Claims{}, invalid("audience does not include the configured one")
	}
	skew := v.Skew
	if skew <= 0 {
		skew = DefaultSkew
	}
	now := v.now()
	exp, ok := numericDate(raw["exp"])
	if !ok {
		return Claims{}, invalid("no expiry")
	}
	if !now.Before(exp.Add(skew)) {
		return Claims{}, invalid("expired")
	}
	if nbf, ok := numericDate(raw["nbf"]); ok && now.Add(skew).Before(nbf) {
		return Claims{}, invalid("not valid yet")
	}
	if iat, ok := numericDate(raw["iat"]); ok && now.Add(skew).Before(iat) {
		return Claims{}, invalid("issued in the future")
	}
	c.Expires = exp
	return c, nil
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func clip(s string) string {
	if len(s) > 80 {
		return s[:80]
	}
	return s
}

func numericDate(raw json.RawMessage) (time.Time, bool) {
	if raw == nil {
		return time.Time{}, false
	}
	var f float64
	if err := json.Unmarshal(raw, &f); err != nil || f <= 0 || f > 1e12 {
		return time.Time{}, false
	}
	return time.Unix(int64(f), 0), true
}

func verifySignature(alg algorithm, key crypto.PublicKey, signed, sig []byte) error {
	if alg.kind == "OKP" {
		pub, ok := key.(ed25519.PublicKey)
		if !ok {
			return invalid("the key is not of the algorithm's type")
		}
		if len(sig) != ed25519.SignatureSize || !ed25519.Verify(pub, signed, sig) {
			return invalid("signature does not verify")
		}
		return nil
	}
	h := alg.new()
	h.Write(signed)
	digest := h.Sum(nil)
	switch alg.kind {
	case "RSA", "PSS":
		pub, ok := key.(*rsa.PublicKey)
		if !ok {
			return invalid("the key is not of the algorithm's type")
		}
		var err error
		if alg.kind == "RSA" {
			err = rsa.VerifyPKCS1v15(pub, alg.hash, digest, sig)
		} else {
			err = rsa.VerifyPSS(pub, alg.hash, digest, sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
		}
		if err != nil {
			return invalid("signature does not verify")
		}
	case "EC":
		pub, ok := key.(*ecdsa.PublicKey)
		if !ok || pub.Curve.Params().Name != alg.crv {
			return invalid("the key is not of the algorithm's type")
		}
		if len(sig) != 2*alg.size {
			return invalid("signature has the wrong length")
		}
		r := new(big.Int).SetBytes(sig[:alg.size])
		s := new(big.Int).SetBytes(sig[alg.size:])
		if !ecdsa.Verify(pub, digest, r, s) {
			return invalid("signature does not verify")
		}
	}
	return nil
}

// key returns the key with the given id, reading the provider's keys again when the id
// is unknown, at most once per RefreshInterval.
func (v *Verifier) key(ctx context.Context, kid string) (crypto.PublicKey, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if k, ok := v.lookup(kid); ok {
		return k, nil
	}
	interval := v.RefreshInterval
	if interval <= 0 {
		interval = DefaultRefreshInterval
	}
	now := v.now()
	if !v.lastRead.IsZero() && now.Sub(v.lastRead) < interval {
		return nil, invalid("unknown key")
	}
	v.lastRead = now // also after a failure, so a flood of bad tokens cannot hammer the provider
	keys, err := v.readKeys(ctx)
	if err != nil {
		return nil, invalid("the provider's keys could not be read: %v", err)
	}
	v.keys = keys
	if k, ok := v.lookup(kid); ok {
		return k, nil
	}
	return nil, invalid("unknown key")
}

// lookup finds a key by id. A token without a key id is matched only when the provider
// publishes exactly one key.
func (v *Verifier) lookup(kid string) (crypto.PublicKey, bool) {
	if kid == "" {
		if len(v.keys) == 1 {
			for _, k := range v.keys {
				return k, true
			}
		}
		return nil, false
	}
	k, ok := v.keys[kid]
	return k, ok
}

func (v *Verifier) client() *http.Client {
	if v.Client != nil {
		return v.Client
	}
	return &http.Client{Timeout: DefaultHTTPTimeout}
}

func (v *Verifier) getJSON(ctx context.Context, url string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	res, err := v.client().Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d", res.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, maxKeysBytes+1))
	if err != nil {
		return err
	}
	if len(body) > maxKeysBytes {
		return errors.New("answer is too large")
	}
	return json.Unmarshal(body, out)
}

// Endpoints are the provider's addresses a sign-in in the browser needs.
type Endpoints struct {
	Authorization string
	Token         string
}

// Endpoints reads the provider's discovery document. The document must name this
// verifier's issuer, and an https issuer must publish https endpoints.
func (v *Verifier) Endpoints(ctx context.Context) (Endpoints, error) {
	var doc struct {
		Issuer string `json:"issuer"`
		Auth   string `json:"authorization_endpoint"`
		Token  string `json:"token_endpoint"`
	}
	if err := v.getJSON(ctx, strings.TrimRight(v.Issuer, "/")+"/.well-known/openid-configuration", &doc); err != nil {
		return Endpoints{}, fmt.Errorf("discovery: %w", err)
	}
	if doc.Issuer != v.Issuer {
		return Endpoints{}, errors.New("discovery: the document names another issuer")
	}
	if doc.Auth == "" || doc.Token == "" {
		return Endpoints{}, errors.New("discovery: no authorization or token endpoint")
	}
	if strings.HasPrefix(v.Issuer, "https://") && (!strings.HasPrefix(doc.Auth, "https://") || !strings.HasPrefix(doc.Token, "https://")) {
		return Endpoints{}, errors.New("discovery: an endpoint is not https")
	}
	return Endpoints{Authorization: doc.Auth, Token: doc.Token}, nil
}

type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

func (v *Verifier) readKeys(ctx context.Context) (map[string]crypto.PublicKey, error) {
	if v.keysURL == "" {
		v.keysURL = v.KeysURL
	}
	if v.keysURL == "" {
		var doc struct {
			Issuer  string `json:"issuer"`
			JWKSURI string `json:"jwks_uri"`
		}
		if err := v.getJSON(ctx, strings.TrimRight(v.Issuer, "/")+"/.well-known/openid-configuration", &doc); err != nil {
			return nil, fmt.Errorf("discovery: %w", err)
		}
		if doc.Issuer != v.Issuer {
			return nil, errors.New("discovery: the document names another issuer")
		}
		if doc.JWKSURI == "" {
			return nil, errors.New("discovery: no jwks_uri")
		}
		if strings.HasPrefix(v.Issuer, "https://") && !strings.HasPrefix(doc.JWKSURI, "https://") {
			return nil, errors.New("discovery: jwks_uri is not https")
		}
		v.keysURL = doc.JWKSURI
	}
	var set struct {
		Keys []jwk `json:"keys"`
	}
	if err := v.getJSON(ctx, v.keysURL, &set); err != nil {
		return nil, err
	}
	keys := map[string]crypto.PublicKey{}
	for i, k := range set.Keys {
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		pub, err := k.public()
		if err != nil {
			continue // a key this package cannot use does not make the others unusable
		}
		id := k.Kid
		if id == "" {
			id = fmt.Sprintf("\x00unnamed-%d", i) // reachable only through the single-key rule
		}
		keys[id] = pub
	}
	if len(keys) == 0 {
		return nil, errors.New("the provider publishes no usable signing key")
	}
	return keys, nil
}

func b64int(s string) (*big.Int, error) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(b) == 0 {
		return nil, errors.New("bad number")
	}
	return new(big.Int).SetBytes(b), nil
}

func (k jwk) public() (crypto.PublicKey, error) {
	switch k.Kty {
	case "RSA":
		n, err := b64int(k.N)
		if err != nil {
			return nil, err
		}
		e, err := b64int(k.E)
		if err != nil || !e.IsInt64() || e.Int64() < 3 || e.Int64() > 1<<31-1 {
			return nil, errors.New("bad exponent")
		}
		if n.BitLen() < minRSABits {
			return nil, errors.New("RSA key is too short")
		}
		return &rsa.PublicKey{N: n, E: int(e.Int64())}, nil
	case "OKP":
		if k.Crv != "Ed25519" {
			return nil, errors.New("unsupported curve")
		}
		x, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil || len(x) != ed25519.PublicKeySize {
			return nil, errors.New("bad Ed25519 key")
		}
		return ed25519.PublicKey(x), nil
	case "EC":
		var curve elliptic.Curve
		switch k.Crv {
		case "P-256":
			curve = elliptic.P256()
		case "P-384":
			curve = elliptic.P384()
		case "P-521":
			curve = elliptic.P521()
		default:
			return nil, errors.New("unsupported curve")
		}
		x, err := b64int(k.X)
		if err != nil {
			return nil, err
		}
		y, err := b64int(k.Y)
		if err != nil {
			return nil, err
		}
		size := (curve.Params().BitSize + 7) / 8
		point := make([]byte, 1+2*size)
		point[0] = 4
		x.FillBytes(point[1 : 1+size])
		y.FillBytes(point[1+size:])
		pub, err := ecdsa.ParseUncompressedPublicKey(curve, point)
		if err != nil {
			return nil, errors.New("point is not on the curve")
		}
		return pub, nil
	}
	return nil, errors.New("unsupported key type")
}
