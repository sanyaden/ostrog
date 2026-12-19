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
	"github.com/sanyaden/ostrog/internal/websession"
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
	// UnknownUsers says what happens to a person the provider signs in and the directory
	// does not hold: "create" (default) makes them an active user with no groups and no
	// attributes, "refuse" turns them away. A machine client is never created.
	UnknownUsers string `yaml:"unknown_users"`
	// ClockSkew is the tolerated clock difference. Zero means 30s; at most 5m.
	ClockSkew Duration `yaml:"clock_skew"`
	// KeysRefreshInterval is the shortest time between two reads of the provider's
	// keys. Zero means 1m.
	KeysRefreshInterval Duration `yaml:"keys_refresh_interval"`
	// InsecureHTTP allows an http:// issuer and an http:// public address of the web
	// interface. For local development only.
	InsecureHTTP bool `yaml:"insecure_http"`
	// Browser, when its client is set, lets people sign in to the web interface.
	Browser Browser `yaml:"browser"`
}

// Browser configures sign-in to the web interface: the authorization code flow with
// PKCE against the same provider.
type Browser struct {
	// ClientID is the provider's client for the web interface.
	ClientID string `yaml:"client_id"`
	// ClientSecretEnv names the variable with the client's secret. Leave it out for a
	// public client.
	ClientSecretEnv string `yaml:"client_secret_env"`
	// PublicURL is the address people open the service at: scheme and host, no path.
	// The provider must allow <public_url>/ui/auth/callback as a redirect address.
	PublicURL string `yaml:"public_url"`
	// Scopes asked of the provider. Empty means openid and profile.
	Scopes []string `yaml:"scopes"`
	// SessionTTL bounds a session's life (default 8h, at most 24h); IdleTTL ends it
	// after this long without a request (default 30m).
	SessionTTL Duration `yaml:"session_ttl"`
	IdleTTL    Duration `yaml:"idle_ttl"`
}

// Enabled reports whether sign-in to the web interface is configured.
func (b Browser) Enabled() bool { return b.ClientID != "" }

func (o OIDC) browserProblems() []string {
	b := o.Browser
	var out []string
	if !b.Enabled() {
		if b.PublicURL != "" || b.ClientSecretEnv != "" || len(b.Scopes) > 0 || b.SessionTTL != 0 || b.IdleTTL != 0 {
			out = append(out, "browser.client_id is required when any other browser setting is given")
		}
		return out
	}
	u, err := url.Parse(b.PublicURL)
	switch {
	case b.PublicURL == "":
		out = append(out, "browser.public_url is required")
	case err != nil || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil:
		out = append(out, fmt.Sprintf("browser.public_url: %q must be a scheme and a host, with no path", b.PublicURL))
	case u.Scheme == "https":
	case u.Scheme == "http" && o.InsecureHTTP:
	default:
		out = append(out, "browser.public_url must be https: the session cookie is sent over HTTPS only (insecure_http allows http for local development)")
	}
	openid := len(b.Scopes) == 0
	for _, s := range b.Scopes {
		if s == "openid" {
			openid = true
		}
		if s == "" || strings.ContainsAny(s, " \t\"\\") {
			out = append(out, fmt.Sprintf("browser.scopes: %q is not a scope", s))
		}
	}
	if !openid {
		out = append(out, "browser.scopes must include openid")
	}
	ttl, idle := time.Duration(b.SessionTTL), time.Duration(b.IdleTTL)
	if ttl < 0 || ttl > 24*time.Hour {
		out = append(out, "browser.session_ttl must be between 0 and 24h")
	}
	if idle < 0 || (ttl > 0 && idle > ttl) || idle > 24*time.Hour {
		out = append(out, "browser.idle_ttl must not be negative or longer than the session")
	}
	return out
}

// sessions builds the sign-in manager of the web interface, or nil when it is not configured.
func (rt *Runtime) sessions() (*websession.Manager, error) {
	o := rt.Config.Identity.OIDC
	if !o.Enabled() || !o.Browser.Enabled() {
		return nil, nil
	}
	secret, err := Secret("identity.oidc.browser.client_secret_env", o.Browser.ClientSecretEnv, 16)
	if err != nil {
		return nil, err
	}
	ids := o.verifier()
	ids.Audience = o.Browser.ClientID
	m := &websession.Manager{
		Cfg: websession.Config{ClientID: o.Browser.ClientID, ClientSecret: secret, PublicURL: o.Browser.PublicURL,
			Scopes: o.Browser.Scopes, SessionTTL: time.Duration(o.Browser.SessionTTL), IdleTTL: time.Duration(o.Browser.IdleTTL),
			UserClaim: o.userClaim()},
		IDTokens: ids,
		Resolve: func(user string, groups []string, fromToken bool) (model.Principal, error) {
			if fromToken {
				return rt.Directory.UserWithGroups(user, groups)
			}
			return rt.Directory.User(user)
		},
		Record: func(action, actor, detail string) { rt.sys(action, actor, "", clipDetail(detail)) },
		Store:  rt.Shared,
	}
	if o.GroupsSource == "token" {
		m.Cfg.GroupsClaim = o.groupsClaim()
	}
	if o.createsUnknownUsers() {
		m.Admit = func(user string) error {
			_, err := rt.Directory.AdmitUser(user)
			return err
		}
	}
	return m, nil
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

// createsUnknownUsers reports whether a person the directory does not hold is created at sign-in.
func (o OIDC) createsUnknownUsers() bool { return o.UnknownUsers != "refuse" }

func (o OIDC) problems() []string {
	var out []string
	if !o.Enabled() {
		if o.Audience != "" || o.KeysURL != "" || len(o.Algorithms) > 0 || o.GroupsSource != "" || o.UnknownUsers != "" || o.Browser.Enabled() || o.Browser.PublicURL != "" {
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
	switch o.UnknownUsers {
	case "", "create", "refuse":
	default:
		out = append(out, fmt.Sprintf("unknown_users must be \"create\" or \"refuse\", got %q", o.UnknownUsers))
	}
	if d := time.Duration(o.ClockSkew); d < 0 || d > 5*time.Minute {
		out = append(out, "clock_skew must be between 0 and 5m")
	}
	if d := time.Duration(o.KeysRefreshInterval); d < 0 {
		out = append(out, "keys_refresh_interval must not be negative")
	}
	return append(out, o.browserProblems()...)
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
	if o.createsUnknownUsers() {
		if _, err := rt.Directory.AdmitUser(user); err != nil {
			return model.Principal{}, err
		}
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
