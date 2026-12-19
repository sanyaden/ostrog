// Package websession signs a person in to the web interface through an OpenID Connect
// provider (authorization code flow with PKCE) and keeps their session.
//
// The browser gets an opaque random cookie that scripts cannot read. No token of the
// provider reaches the page: the code is exchanged here, the ID token is validated here
// and then dropped. A session names a person; who that person is and whether they are
// still active is asked of the directory on every request.
//
// Sessions live in the memory of one process.
package websession

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/sanyaden/ostrog/internal/model"
	"github.com/sanyaden/ostrog/internal/oidctoken"
)

// Paths of the sign-in routes, and the header a changing request carries.
const (
	LoginPath    = "/ui/auth/login"
	CallbackPath = "/ui/auth/callback"
	LogoutPath   = "/ui/auth/logout"
	RefusedPath  = "/ui/sign-in-refused"
	HomePath     = "/ui/"
	CSRFHeader   = "X-Ostrog-CSRF"
)

// Defaults and bounds.
const (
	DefaultSessionTTL = 8 * time.Hour
	DefaultIdleTTL    = 30 * time.Minute
	pendingTTL        = 10 * time.Minute
	maxPending        = 10000
	maxSessions       = 100000
	maxTokenAnswer    = 1 << 20
)

// Reasons a sign-in is refused. The interface shows a text for each.
const (
	ReasonState    = "state"    // the answer does not belong to a sign-in this browser started
	ReasonProvider = "provider" // the provider refused, or could not be reached
	ReasonToken    = "token"    // the provider's answer did not validate
	ReasonPerson   = "person"   // the person is not an active user of the directory
)

// Config is what a Manager needs to know.
type Config struct {
	ClientID     string
	ClientSecret string // empty for a public client; PKCE is used either way
	// PublicURL is the address people open, scheme and host, without a path.
	PublicURL string
	Scopes    []string // empty means openid and profile
	// SessionTTL bounds a session's life; IdleTTL ends it after a time without requests.
	SessionTTL time.Duration
	IdleTTL    time.Duration
	// UserClaim names the ID token claim that holds the person's user id.
	UserClaim string
	// GroupsClaim, when set, takes the person's groups from this claim of the ID token
	// for the life of the session. Empty means the directory's groups.
	GroupsClaim string
}

// Resolver turns a user id into an active principal. groups is nil when the directory's
// groups apply.
type Resolver func(user string, groups []string, fromToken bool) (model.Principal, error)

// Manager runs sign-in and keeps sessions. It is safe for concurrent use.
type Manager struct {
	Cfg Config
	// IDTokens validates ID tokens: the provider's issuer, the client id as audience.
	IDTokens *oidctoken.Verifier
	Resolve  Resolver
	// Admit, when set, is called at sign-in before Resolve, so that a person the
	// directory does not hold yet can be created. It refuses a disabled person.
	Admit func(user string) error
	// Record writes an audit record. It never gets a token, a code or a cookie value.
	Record func(action, actor, detail string)
	Client *http.Client     // nil means a client with a 10 s timeout
	Now    func() time.Time // nil means time.Now

	mu        sync.Mutex
	pending   map[string]pending
	sessions  map[string]*session
	endpoints *oidctoken.Endpoints
}

type pending struct {
	binding  [32]byte // hash of the value in this browser's login cookie
	nonce    string
	verifier string
	back     string
	expires  time.Time
}

type session struct {
	user      string
	groups    []string
	fromToken bool
	csrf      string
	created   time.Time
	seen      time.Time
}

func (m *Manager) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

func (m *Manager) client() *http.Client {
	if m.Client != nil {
		return m.Client
	}
	return &http.Client{Timeout: 10 * time.Second}
}

func (m *Manager) sessionTTL() time.Duration {
	if m.Cfg.SessionTTL > 0 {
		return m.Cfg.SessionTTL
	}
	return DefaultSessionTTL
}

func (m *Manager) idleTTL() time.Duration {
	if m.Cfg.IdleTTL > 0 {
		return m.Cfg.IdleTTL
	}
	return DefaultIdleTTL
}

func (m *Manager) secure() bool { return strings.HasPrefix(m.Cfg.PublicURL, "https://") }

// Cookie names. The __Host- prefix makes a browser accept the cookie only over HTTPS,
// for this host alone and for the whole site.
func (m *Manager) sessionCookie() string {
	if m.secure() {
		return "__Host-ostrog-session"
	}
	return "ostrog-session"
}

func (m *Manager) loginCookie() string {
	if m.secure() {
		return "__Host-ostrog-login"
	}
	return "ostrog-login"
}

func (m *Manager) setCookie(w http.ResponseWriter, name, value string, maxAge int) {
	// Secure is off only when the public address is http, which the configuration
	// accepts only with the development override.
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", MaxAge: maxAge, // #nosec G124
		HttpOnly: true, Secure: m.secure(), SameSite: http.SameSiteLaxMode})
}

func random() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err) // the system's random source is broken; nothing sensible can continue
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func (m *Manager) record(action, actor, detail string) {
	if m.Record != nil {
		m.Record(action, actor, detail)
	}
}

// localPath keeps the way back inside the interface.
func localPath(p string) string {
	if !strings.HasPrefix(p, HomePath) || strings.HasPrefix(p, "/ui/auth/") || strings.ContainsAny(p, "\\\r\n") || strings.Contains(p, "//") || strings.Contains(p, "..") {
		return HomePath
	}
	return p
}

func (m *Manager) providerEndpoints(ctx context.Context) (oidctoken.Endpoints, error) {
	m.mu.Lock()
	known := m.endpoints
	m.mu.Unlock()
	if known != nil {
		return *known, nil
	}
	e, err := m.IDTokens.Endpoints(ctx)
	if err != nil {
		return oidctoken.Endpoints{}, err
	}
	m.mu.Lock()
	m.endpoints = &e
	m.mu.Unlock()
	return e, nil
}

func (m *Manager) refuse(w http.ResponseWriter, r *http.Request, reason, actor, detail string) {
	m.record("web.sign_in_refused", actor, reason+": "+detail)
	m.setCookie(w, m.loginCookie(), "", -1)
	http.Redirect(w, r, RefusedPath+"?reason="+reason, http.StatusFound)
}

// Login starts a sign-in: it sends the browser to the provider.
func (m *Manager) Login(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	ep, err := m.providerEndpoints(ctx)
	if err != nil {
		m.refuse(w, r, ReasonProvider, "", err.Error())
		return
	}
	state, binding := random(), random()
	p := pending{binding: sha256.Sum256([]byte(binding)), nonce: random(), verifier: random(),
		back: localPath(r.URL.Query().Get("return")), expires: m.now().Add(pendingTTL)}

	m.mu.Lock()
	if m.pending == nil {
		m.pending = map[string]pending{}
	}
	for k, v := range m.pending {
		if !m.now().Before(v.expires) {
			delete(m.pending, k)
		}
	}
	full := len(m.pending) >= maxPending
	if !full {
		m.pending[state] = p
	}
	m.mu.Unlock()
	if full {
		http.Error(w, "too many sign-ins in progress; try again in a few minutes", http.StatusServiceUnavailable)
		return
	}

	challenge := sha256.Sum256([]byte(p.verifier))
	scopes := m.Cfg.Scopes
	if len(scopes) == 0 {
		scopes = []string{"openid", "profile"}
	}
	q := url.Values{
		"response_type": {"code"}, "client_id": {m.Cfg.ClientID}, "redirect_uri": {m.Cfg.PublicURL + CallbackPath},
		"scope": {strings.Join(scopes, " ")}, "state": {state}, "nonce": {p.nonce},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(challenge[:])}, "code_challenge_method": {"S256"},
	}
	sep := "?"
	if strings.Contains(ep.Authorization, "?") {
		sep = "&"
	}
	m.setCookie(w, m.loginCookie(), binding, int(pendingTTL.Seconds()))
	http.Redirect(w, r, ep.Authorization+sep+q.Encode(), http.StatusFound)
}

// Callback finishes a sign-in: it takes the provider's answer and opens a session.
func (m *Manager) Callback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	state := q.Get("state")
	m.mu.Lock()
	p, ok := m.pending[state]
	delete(m.pending, state) // a state works once
	m.mu.Unlock()
	c, err := r.Cookie(m.loginCookie())
	if !ok || state == "" || err != nil || !m.now().Before(p.expires) {
		m.refuse(w, r, ReasonState, "", "unknown, used or expired state")
		return
	}
	if got := sha256.Sum256([]byte(c.Value)); subtle.ConstantTimeCompare(got[:], p.binding[:]) != 1 {
		m.refuse(w, r, ReasonState, "", "the state belongs to another browser")
		return
	}
	if e := q.Get("error"); e != "" || q.Get("code") == "" {
		m.refuse(w, r, ReasonProvider, "", "the provider returned no code")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	idToken, err := m.exchange(ctx, q.Get("code"), p.verifier)
	if err != nil {
		m.refuse(w, r, ReasonProvider, "", err.Error())
		return
	}
	claims, err := m.IDTokens.Verify(ctx, idToken)
	if err != nil {
		m.refuse(w, r, ReasonToken, "", err.Error())
		return
	}
	if n := claims.String("nonce"); n == "" || subtle.ConstantTimeCompare([]byte(n), []byte(p.nonce)) != 1 {
		m.refuse(w, r, ReasonToken, "", "the nonce does not match")
		return
	}
	s := &session{user: claims.String(m.Cfg.UserClaim), csrf: random(), created: m.now(), seen: m.now()}
	if m.Cfg.GroupsClaim != "" {
		s.fromToken = true
		for _, g := range claims.Strings(m.Cfg.GroupsClaim) {
			s.groups = append(s.groups, strings.TrimPrefix(g, "/"))
		}
	}
	if !model.ValidID(s.user) {
		m.refuse(w, r, ReasonPerson, "", "the token names no user")
		return
	}
	if m.Admit != nil {
		if err := m.Admit(s.user); err != nil {
			m.refuse(w, r, ReasonPerson, s.user, err.Error())
			return
		}
	}
	if _, err := m.Resolve(s.user, s.groups, s.fromToken); err != nil {
		m.refuse(w, r, ReasonPerson, s.user, err.Error())
		return
	}
	id := random()
	m.mu.Lock()
	if m.sessions == nil {
		m.sessions = map[string]*session{}
	}
	m.sweepLocked()
	full := len(m.sessions) >= maxSessions
	if !full {
		m.sessions[key(id)] = s
	}
	m.mu.Unlock()
	if full {
		m.refuse(w, r, ReasonProvider, s.user, "too many sessions")
		return
	}
	m.record("web.sign_in", s.user, "")
	m.setCookie(w, m.loginCookie(), "", -1)
	m.setCookie(w, m.sessionCookie(), id, int(m.sessionTTL().Seconds()))
	http.Redirect(w, r, p.back, http.StatusFound)
}

func key(cookie string) string {
	h := sha256.Sum256([]byte(cookie))
	return string(h[:])
}

func (m *Manager) sweepLocked() {
	now := m.now()
	for k, s := range m.sessions {
		if now.Sub(s.created) >= m.sessionTTL() || now.Sub(s.seen) >= m.idleTTL() {
			delete(m.sessions, k)
		}
	}
}

func (m *Manager) exchange(ctx context.Context, code, verifier string) (string, error) {
	ep, err := m.providerEndpoints(ctx)
	if err != nil {
		return "", err
	}
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code},
		"redirect_uri": {m.Cfg.PublicURL + CallbackPath}, "client_id": {m.Cfg.ClientID}, "code_verifier": {verifier}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ep.Token, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if m.Cfg.ClientSecret != "" {
		req.SetBasicAuth(url.QueryEscape(m.Cfg.ClientID), url.QueryEscape(m.Cfg.ClientSecret))
	}
	res, err := m.client().Do(req)
	if err != nil {
		return "", errors.New("the token endpoint could not be reached")
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(res.Body, maxTokenAnswer))
	if err != nil || res.StatusCode != http.StatusOK {
		return "", fmt.Errorf("the token endpoint answered with status %d", res.StatusCode)
	}
	var out struct {
		IDToken string `json:"id_token"`
	}
	if err := json.Unmarshal(body, &out); err != nil || out.IDToken == "" {
		return "", errors.New("the token endpoint returned no ID token")
	}
	return out.IDToken, nil
}

// Session is what a request's cookie resolves to.
type Session struct {
	Principal model.Principal
	CSRF      string
}

// ErrNoSession means the request carries no live session.
var ErrNoSession = errors.New("not signed in")

// Session resolves the request's session cookie. The person is looked up in the
// directory every time, so a disabled person is refused at once.
func (m *Manager) Session(r *http.Request) (Session, error) {
	c, err := r.Cookie(m.sessionCookie())
	if err != nil || c.Value == "" {
		return Session{}, ErrNoSession
	}
	k := key(c.Value)
	m.mu.Lock()
	m.sweepLocked()
	s, ok := m.sessions[k]
	if ok {
		s.seen = m.now()
	}
	m.mu.Unlock()
	if !ok {
		return Session{}, ErrNoSession
	}
	p, err := m.Resolve(s.user, s.groups, s.fromToken)
	if err != nil {
		m.mu.Lock()
		delete(m.sessions, k)
		m.mu.Unlock()
		m.record("web.session_ended", s.user, "the person is no longer an active user")
		return Session{}, ErrNoSession
	}
	return Session{Principal: p, CSRF: s.csrf}, nil
}

// MayChange reports whether a request that changes something comes from the interface
// itself: it carries the session's anti-forgery value and this service's own origin.
func (m *Manager) MayChange(r *http.Request, s Session) bool {
	if r.Header.Get("Origin") != m.Cfg.PublicURL {
		return false
	}
	got := r.Header.Get(CSRFHeader)
	return got != "" && subtle.ConstantTimeCompare([]byte(got), []byte(s.CSRF)) == 1
}

// Logout ends the request's session.
func (m *Manager) Logout(w http.ResponseWriter, r *http.Request) {
	s, err := m.Session(r)
	if err != nil {
		http.Error(w, "not signed in", http.StatusUnauthorized)
		return
	}
	if !m.MayChange(r, s) {
		http.Error(w, "the request does not come from the interface", http.StatusForbidden)
		return
	}
	c, _ := r.Cookie(m.sessionCookie())
	m.mu.Lock()
	delete(m.sessions, key(c.Value))
	m.mu.Unlock()
	m.record("web.sign_out", s.Principal.ID, "")
	m.setCookie(w, m.sessionCookie(), "", -1)
	w.WriteHeader(http.StatusNoContent)
}
