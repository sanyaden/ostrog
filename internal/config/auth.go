package config

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/sanyaden/ostrog/internal/identity"
	"github.com/sanyaden/ostrog/internal/model"
	"github.com/sanyaden/ostrog/internal/oidctoken"
)

// OIDC configures the OpenID Connect provider whose access tokens ostrog accepts.
// Ostrog only validates tokens. People and machine clients get them from the provider.
type OIDC struct {
	// Issuer is the provider's issuer URL, exactly as it stands in the tokens' "iss".
	Issuer string `yaml:"issuer"`
	// Audience must be among a token's "aud".
	Audience string `yaml:"audience"`
	// KeysURL is the provider's key set. Empty means: read it from the discovery
	// document under the issuer.
	KeysURL string `yaml:"keys_url"`
	// Algorithms are the accepted signature algorithms. Empty means RS256 and ES256.
	Algorithms []string `yaml:"algorithms"`
	// UserClaim names the claim that holds a person's user id, as the directory knows
	// it. Empty means preferred_username.
	UserClaim string `yaml:"user_claim"`
	// ClientClaim names the claim that holds the client a token was issued to.
	// Empty means azp.
	ClientClaim string `yaml:"client_claim"`
	// ServiceAccountPrefix: a token whose user claim is this prefix followed by its
	// client id is the client's own token. Empty means "service-account-".
	ServiceAccountPrefix string `yaml:"service_account_prefix"`
	// GroupsSource says where a person's groups come from: "directory" (default) or
	// "token". They are never merged.
	GroupsSource string `yaml:"groups_source"`
	// GroupsClaim names the claim that lists groups when GroupsSource is "token".
	// Empty means groups.
	GroupsClaim string `yaml:"groups_claim"`
	// ClockSkew is the tolerated clock difference. Zero means 30s; at most 5m.
	ClockSkew Duration `yaml:"clock_skew"`
	// KeysRefreshInterval is the shortest time between two reads of the provider's
	// keys. Zero means 1m.
	KeysRefreshInterval Duration `yaml:"keys_refresh_interval"`
	// InsecureHTTP allows an http:// issuer. For local development only.
	InsecureHTTP bool `yaml:"insecure_http"`
}

// Enabled reports whether a provider is configured.
func (o OIDC) Enabled() bool { return o.Issuer != "" }

func (o OIDC) userClaim() string {
	if o.UserClaim != "" {
		return o.UserClaim
	}
	return "preferred_username"
}

func (o OIDC) clientClaim() string {
	if o.ClientClaim != "" {
		return o.ClientClaim
	}
	return "azp"
}

func (o OIDC) serviceAccountPrefix() string {
	if o.ServiceAccountPrefix != "" {
		return o.ServiceAccountPrefix
	}
	return "service-account-"
}

func (o OIDC) groupsClaim() string {
	if o.GroupsClaim != "" {
		return o.GroupsClaim
	}
	return "groups"
}

func (o OIDC) problems() []string {
	var out []string
	if !o.Enabled() {
		if o.Audience != "" || o.KeysURL != "" || len(o.Algorithms) > 0 || o.GroupsSource != "" {
			out = append(out, "issuer is required when any other oidc setting is given")
		}
		return out
	}
	if o.Audience == "" {
		out = append(out, "audience is required")
	}
	for name, raw := range map[string]string{"issuer": o.Issuer, "keys_url": o.KeysURL} {
		if raw == "" {
			continue
		}
		u, err := url.Parse(raw)
		switch {
		case err != nil || u.Host == "" || u.Fragment != "" || u.RawQuery != "":
			out = append(out, fmt.Sprintf("%s: %q is not a plain URL", name, raw))
		case u.Scheme == "https":
		case u.Scheme == "http" && o.InsecureHTTP:
		case u.Scheme == "http":
			out = append(out, fmt.Sprintf("%s must be https (insecure_http allows http for local development)", name))
		default:
			out = append(out, fmt.Sprintf("%s: %q is not an https URL", name, raw))
		}
	}
	for _, a := range o.Algorithms {
		if !oidctoken.Supported(a) {
			out = append(out, fmt.Sprintf("algorithm %q is not accepted: only asymmetric signature algorithms are", a))
		}
	}
	switch o.GroupsSource {
	case "", "directory", "token":
	default:
		out = append(out, fmt.Sprintf("groups_source must be \"directory\" or \"token\", got %q", o.GroupsSource))
	}
	if d := time.Duration(o.ClockSkew); d < 0 || d > 5*time.Minute {
		out = append(out, "clock_skew must be between 0 and 5m")
	}
	if d := time.Duration(o.KeysRefreshInterval); d < 0 {
		out = append(out, "keys_refresh_interval must not be negative")
	}
	return out
}

func (o OIDC) verifier() *oidctoken.Verifier {
	if !o.Enabled() {
		return nil
	}
	return &oidctoken.Verifier{
		Issuer: o.Issuer, Audience: o.Audience, KeysURL: o.KeysURL, Algorithms: o.Algorithms,
		Skew: time.Duration(o.ClockSkew), RefreshInterval: time.Duration(o.KeysRefreshInterval),
	}
}

// OwnTokens reports whether ostrog issues and accepts its own opaque tokens.
func (c *Config) OwnTokens() bool {
	if c.Identity.OwnTokens != nil {
		return *c.Identity.OwnTokens
	}
	return !c.Identity.OIDC.Enabled()
}

// ErrOwnTokensOff is returned when a token is asked of ostrog while it accepts only the
// identity provider's tokens.
var ErrOwnTokensOff = errors.New("ostrog does not issue its own tokens here: get a token from the identity provider")

// IssueToken issues one of ostrog's own tokens, when they are enabled.
func (rt *Runtime) IssueToken(ref string) (string, time.Time, error) {
	if !rt.Config.OwnTokens() {
		return "", time.Time{}, ErrOwnTokensOff
	}
	return rt.Directory.IssueToken(ref)
}

// tokenTimeout bounds one validation, which may have to read the provider's keys.
const tokenTimeout = 10 * time.Second

// Authenticate resolves a bearer token to a principal. A token of the identity provider
// is validated and mapped to an active user of the directory or to a registered service
// principal; one of ostrog's own tokens is looked up, when those are enabled. The
// principal is resolved on every call, so a disabled user or a suspended service
// principal is refused at once. A refused provider token is recorded.
func (rt *Runtime) Authenticate(tok string) (model.Principal, error) {
	if rt.verifier != nil && oidctoken.LooksLikeToken(tok) {
		p, err := rt.fromProvider(tok)
		if err != nil {
			rt.sys("identity.token_refused", "anonymous", "", clipDetail(err.Error()))
			return model.Principal{}, identity.ErrBadToken
		}
		return p, nil
	}
	if !rt.Config.OwnTokens() {
		return model.Principal{}, identity.ErrBadToken
	}
	return rt.Directory.Authenticate(tok)
}

func clipDetail(s string) string {
	if len(s) > 300 {
		return s[:300]
	}
	return s
}

func (rt *Runtime) fromProvider(tok string) (model.Principal, error) {
	ctx, cancel := context.WithTimeout(context.Background(), tokenTimeout)
	defer cancel()
	claims, err := rt.verifier.Verify(ctx, tok)
	if err != nil {
		return model.Principal{}, err
	}
	o := rt.Config.Identity.OIDC
	user := claims.String(o.userClaim())
	client := claims.String(o.clientClaim())

	// A client's own token: issued to the client itself, not to a person through it.
	// Only then is the client claim trusted to name a service principal. A person's
	// token also names the client they signed in through, and must never turn into
	// that client's service principal.
	// A token that merely lacks the user claim proves nothing either way: a person can
	// often ask for a token without their profile, so it is refused below.
	machine := client != "" && (claims.Subject == client || user == o.serviceAccountPrefix()+client)
	if machine {
		p, err := rt.Directory.Agent(client)
		if err != nil {
			return model.Principal{}, fmt.Errorf("client %q: %w", clipDetail(client), err)
		}
		return p, nil
	}
	if user == "" {
		return model.Principal{}, fmt.Errorf("the token names neither a user (%s) nor a client of its own (%s)", o.userClaim(), o.clientClaim())
	}
	if o.GroupsSource == "token" {
		groups := claims.Strings(o.groupsClaim())
		for i, g := range groups {
			groups[i] = strings.TrimPrefix(g, "/") // some providers send group paths
		}
		return rt.Directory.UserWithGroups(user, groups)
	}
	return rt.Directory.User(user)
}
