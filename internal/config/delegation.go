package config

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/sanyaden/ostrog/internal/mcpserver"
	"github.com/sanyaden/ostrog/internal/model"
	"github.com/sanyaden/ostrog/internal/oidctoken"
)

// Delegation configures a trusted agent bus (for example abus) whose tokens name both
// the agent that calls and the person it acts for. Such a token replaces the pair of a
// user token and an agent token on the MCP listener: ostrog still resolves both
// principals in its own directory and grants only what both may do.
//
// The bus is trusted to say which person an agent acts for. It is not an identity
// provider: a person it names must already be an active user of the directory, and a
// person's groups and attributes still come from the directory, never from the token.
type Delegation struct {
	// Issuer is the bus's issuer, exactly as it stands in the tokens' "iss". It must
	// differ from the OpenID Connect issuer.
	Issuer string `yaml:"issuer"`
	// Audience must be among a token's "aud". The bus must mint tokens for this
	// audience only for calls to ostrog.
	Audience string `yaml:"audience"`
	// KeysURL is the bus's key set (JWKS). Required: the bus is not asked for a
	// discovery document.
	KeysURL string `yaml:"keys_url"`
	// Algorithms are the accepted signature algorithms. Empty means EdDSA, RS256 and
	// ES256. Only asymmetric algorithms are accepted.
	Algorithms []string `yaml:"algorithms"`
	// UserClaim is the dotted path of the claim that holds the person's user id.
	// Empty means "sub" (RFC 8693: the subject is the person).
	UserClaim string `yaml:"user_claim"`
	// AgentClaim is the dotted path of the claim that holds the agent's service
	// principal id. Empty means "act.sub" (RFC 8693: the current actor).
	AgentClaim string `yaml:"agent_claim"`
	// RunClaim is the dotted path of the claim that holds the id of the run (or
	// correlation id) the call belongs to. It is recorded in the audit log. Empty
	// means "run_id". A token without it is still accepted.
	RunClaim string `yaml:"run_claim"`
	// RequiredClaims are claims (dotted paths) that must hold exactly the given string,
	// for example a tenant: {"acting_for.tenant": "default"}.
	RequiredClaims map[string]string `yaml:"required_claims"`
	// ClockSkew is the tolerated clock difference. Zero means 30s; at most 5m.
	ClockSkew Duration `yaml:"clock_skew"`
	// KeysRefreshInterval is the shortest time between two reads of the bus's keys.
	// Zero means 1m.
	KeysRefreshInterval Duration `yaml:"keys_refresh_interval"`
	// InsecureHTTP allows an http:// issuer and key set. For local development only.
	InsecureHTTP bool `yaml:"insecure_http"`
	// UserPrefix is what the person's name in the token must start with; what follows it
	// is the user id the directory holds. A bus may name people in a form of its own
	// that cannot be an id here: abus names a person "oidc:<issuer>:<subject>", so with
	// user_prefix "oidc:<issuer>:" the subject is looked up. A name without the prefix
	// is refused: only the people of that one issuer are accepted.
	UserPrefix string `yaml:"user_prefix"`
	// Users names people one by one: the person's name exactly as the token holds it,
	// and the user id the directory holds. It is read before UserPrefix. Use it when
	// the directory does not know people by the identifier the bus uses, for example a
	// directory keyed by user name and a bus that names the provider's subject.
	Users map[string]string `yaml:"users"`
}

// Enabled reports whether a trusted bus is configured.
func (d Delegation) Enabled() bool { return d.Issuer != "" }

func (d Delegation) userClaim() string {
	if d.UserClaim != "" {
		return d.UserClaim
	}
	return "sub"
}

func (d Delegation) agentClaim() string {
	if d.AgentClaim != "" {
		return d.AgentClaim
	}
	return "act.sub"
}

func (d Delegation) runClaim() string {
	if d.RunClaim != "" {
		return d.RunClaim
	}
	return "run_id"
}

func (d Delegation) algorithms() []string {
	if len(d.Algorithms) == 0 {
		return []string{"EdDSA", "RS256", "ES256"}
	}
	return d.Algorithms
}

// mapsUsers reports whether the person's name in a token is translated before the
// directory is asked.
func (d Delegation) mapsUsers() bool { return d.UserPrefix != "" || len(d.Users) > 0 }

// errUserNotMapped is the refusal of a person the configured mapping does not cover.
// The name itself is not repeated: it is whatever the token held.
var errUserNotMapped = errors.New("the user the token names is neither listed in delegation.users nor under delegation.user_prefix")

// directoryUser turns the person a bus's token names into the id of a directory user.
// Without a mapping the name is the id. With one, the name is never used as it stands:
// it must be listed in Users, or start with UserPrefix and be followed by a valid id.
// Nothing here widens what an id may be: the result is looked up in the directory like
// any other id, and the directory holds valid ids only.
func (d Delegation) directoryUser(named string) (string, error) {
	if !d.mapsUsers() {
		return named, nil
	}
	if id, ok := d.Users[named]; ok {
		return id, nil
	}
	if d.UserPrefix == "" {
		return "", errUserNotMapped
	}
	rest, ok := strings.CutPrefix(named, d.UserPrefix)
	if !ok {
		return "", errUserNotMapped
	}
	if !model.ValidID(rest) {
		return "", errors.New("what follows delegation.user_prefix in the user the token names is not a user id")
	}
	return rest, nil
}

// plainText reports whether s is printable text without spaces: what a name of a
// person in a token may be.
func plainText(s string, limit int) bool {
	if s == "" || len(s) > limit {
		return false
	}
	for _, r := range s {
		if r <= ' ' || r == 0x7f || r == 0xfffd {
			return false
		}
	}
	return true
}

func validClaimPath(p string) bool {
	if p == "" || len(p) > 128 {
		return false
	}
	for _, part := range strings.Split(p, ".") {
		if part == "" || strings.ContainsAny(part, " \t\r\n\"\\") {
			return false
		}
	}
	return true
}

func (d Delegation) problems(oidcIssuer string) []string {
	var out []string
	if !d.Enabled() {
		if d.Audience != "" || d.KeysURL != "" || len(d.Algorithms) > 0 || d.UserClaim != "" || d.AgentClaim != "" || d.RunClaim != "" || len(d.RequiredClaims) > 0 || d.mapsUsers() {
			out = append(out, "delegation.issuer is required when any other delegation setting is given")
		}
		return out
	}
	if d.Audience == "" {
		out = append(out, "delegation.audience is required")
	}
	if d.KeysURL == "" {
		out = append(out, "delegation.keys_url is required")
	}
	if d.Issuer == oidcIssuer {
		out = append(out, "delegation.issuer must differ from identity.oidc.issuer: a bus's tokens and the provider's tokens must not be confused")
	}
	for name, raw := range map[string]string{"delegation.issuer": d.Issuer, "delegation.keys_url": d.KeysURL} {
		if raw == "" {
			continue
		}
		u, err := url.Parse(raw)
		switch {
		case err != nil || u.Host == "" || u.Fragment != "" || u.RawQuery != "":
			out = append(out, fmt.Sprintf("%s: %q is not a plain URL", name, raw))
		case u.Scheme == "https":
		case u.Scheme == "http" && d.InsecureHTTP:
		case u.Scheme == "http":
			out = append(out, fmt.Sprintf("%s must be https (insecure_http allows http for local development)", name))
		default:
			out = append(out, fmt.Sprintf("%s: %q is not an https URL", name, raw))
		}
	}
	for _, a := range d.Algorithms {
		if !oidctoken.Supported(a) {
			out = append(out, fmt.Sprintf("delegation: algorithm %q is not accepted: only asymmetric signature algorithms are", a))
		}
	}
	paths := map[string]string{"user_claim": d.userClaim(), "agent_claim": d.agentClaim(), "run_claim": d.runClaim()}
	for name, p := range paths {
		if !validClaimPath(p) {
			out = append(out, fmt.Sprintf("delegation.%s: %q is not a claim path", name, p))
		}
	}
	if d.userClaim() == d.agentClaim() {
		out = append(out, "delegation.user_claim and delegation.agent_claim must differ")
	}
	for p, v := range d.RequiredClaims {
		if !validClaimPath(p) || v == "" {
			out = append(out, fmt.Sprintf("delegation.required_claims: %q must be a claim path with a value", p))
		}
	}
	if d.UserPrefix != "" {
		switch last := d.UserPrefix[len(d.UserPrefix)-1:]; {
		case !plainText(d.UserPrefix, 256):
			out = append(out, "delegation.user_prefix must be printable text without spaces, at most 256 bytes")
		case model.ValidID(last) || strings.ContainsAny(last, "._@+-"):
			// "oidc:https://idp.example" would also match "oidc:https://idp.example.evil:x".
			out = append(out, "delegation.user_prefix must end with a character an id cannot hold, such as ':' or '/', so that it cannot match the start of a longer issuer")
		}
	}
	for name, id := range d.Users {
		if !plainText(name, 512) {
			out = append(out, fmt.Sprintf("delegation.users: %q is not a name a token can hold (printable text without spaces, at most 512 bytes)", name))
		}
		if !model.ValidID(id) {
			out = append(out, fmt.Sprintf("delegation.users: %q is not a user id", id))
		}
	}
	if dur := time.Duration(d.ClockSkew); dur < 0 || dur > 5*time.Minute {
		out = append(out, "delegation.clock_skew must be between 0 and 5m")
	}
	if dur := time.Duration(d.KeysRefreshInterval); dur < 0 {
		out = append(out, "delegation.keys_refresh_interval must not be negative")
	}
	return out
}

func (d Delegation) verifier() *oidctoken.Verifier {
	if !d.Enabled() {
		return nil
	}
	return &oidctoken.Verifier{
		Issuer: d.Issuer, Audience: d.Audience, KeysURL: d.KeysURL, Algorithms: d.algorithms(),
		Skew: time.Duration(d.ClockSkew), RefreshInterval: time.Duration(d.KeysRefreshInterval),
	}
}

// ErrNoDelegation is returned by AuthenticateDelegated when no trusted bus is configured.
var ErrNoDelegation = errors.New("no trusted agent bus is configured")

// errBadDelegation is what a caller is told for every refused bus token; the reason is
// recorded in the audit log only.
var errBadDelegation = errors.New("invalid delegated token")

// Delegated is what a trusted bus's token resolves to: the agent, acting for the user,
// and the run the call belongs to.
type Delegated struct {
	// Agent is the service principal, with OnBehalfOf set to the user.
	Agent model.Principal
	// Run is the run or correlation id the token carries, or "" when it carries none
	// or one that is not a valid id.
	Run string
}

// AuthenticateDelegated validates a token of the trusted bus and resolves the agent and
// the person it names, both in the directory, on every call. The token is refused when
// either is missing, unknown, disabled or suspended, when both name the same principal,
// or when a required claim does not match. A refusal is recorded.
func (rt *Runtime) AuthenticateDelegated(tok string) (Delegated, error) {
	if rt.delegation == nil {
		return Delegated{}, ErrNoDelegation
	}
	d, err := rt.fromBus(tok)
	if err != nil {
		rt.sys("identity.delegated_token_refused", "anonymous", "", clipDetail(err.Error()))
		return Delegated{}, errBadDelegation
	}
	return d, nil
}

func (rt *Runtime) fromBus(tok string) (Delegated, error) {
	if !oidctoken.LooksLikeToken(tok) {
		return Delegated{}, errors.New("not a signed token")
	}
	ctx, cancel := context.WithTimeout(context.Background(), tokenTimeout)
	defer cancel()
	claims, err := rt.delegation.Verify(ctx, tok)
	if err != nil {
		return Delegated{}, err
	}
	cfg := rt.Config.Identity.Delegation
	for p, want := range cfg.RequiredClaims {
		if claims.StringAt(p) != want {
			return Delegated{}, fmt.Errorf("claim %s does not hold the required value", p)
		}
	}
	userID := claims.StringAt(cfg.userClaim())
	agentID := claims.StringAt(cfg.agentClaim())
	if userID == "" {
		return Delegated{}, fmt.Errorf("the token names no user (%s)", cfg.userClaim())
	}
	if agentID == "" {
		return Delegated{}, fmt.Errorf("the token names no agent (%s)", cfg.agentClaim())
	}
	if userID == agentID {
		return Delegated{}, errors.New("the token names the same principal as user and agent")
	}
	// The bus's own name of the person becomes the directory's id, when configured.
	if userID, err = cfg.directoryUser(userID); err != nil {
		return Delegated{}, err
	}
	if userID == agentID {
		return Delegated{}, errors.New("the token names the same principal as user and agent")
	}
	// Never created here: the bus is trusted to say whom an agent acts for, not to
	// bring new people in.
	user, err := rt.Directory.User(userID)
	if err != nil {
		return Delegated{}, fmt.Errorf("user: %w", err)
	}
	agent, err := rt.Directory.Agent(agentID)
	if err != nil {
		return Delegated{}, fmt.Errorf("agent: %w", err)
	}
	if user.Kind != model.KindUser || agent.Kind != model.KindServicePrincipal {
		return Delegated{}, errors.New("the user or the agent is of the wrong kind")
	}
	agent.OnBehalfOf = &user
	run := claims.StringAt(cfg.runClaim())
	if !model.ValidID(run) {
		run = ""
	}
	return Delegated{Agent: agent, Run: run}, nil
}

// Delegator returns the resolver of a trusted bus's tokens for the MCP listener, or nil
// when no bus is trusted, so that only the two-token path is offered.
func (rt *Runtime) Delegator() mcpserver.Delegator {
	if rt.delegation == nil {
		return nil
	}
	return func(tok string) (model.Principal, string, error) {
		d, err := rt.AuthenticateDelegated(tok)
		return d.Agent, d.Run, err
	}
}
