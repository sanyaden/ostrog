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
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/sanyaden/ostrog/internal/model"
	"github.com/sanyaden/ostrog/internal/oidctoken"
	"github.com/sanyaden/ostrog/internal/shared"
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

	// Store keeps sign-ins in progress and sessions. With a store in the audit log's
	// database every process of the deployment sees them, so a person signed in through
	// one process is signed in on all. Nil means this process's memory.
	Store *shared.Store

	mu        sync.Mutex
	endpoints *oidctoken.Endpoints
}

// The kinds of entries the manager keeps in the store.
const (
	kindLogin   = "web_login"
	kindSession = "web_session"
)

// pending is a sign-in between the redirect to the provider and its answer.
type pending struct {
	Binding  string `json:"binding"` // hash of the value in this browser's login cookie
	Nonce    string `json:"nonce"`
	Verifier string `json:"verifier"`
	Back     string `json:"back"`
}

type session struct {
	User      string    `json:"user"`
	Groups    []string  `json:"groups,omitempty"`
	FromToken bool      `json:"from_token,omitempty"`
	CSRF      string    `json:"csrf"`
	Created   time.Time `json:"created"`
	Seen      time.Time `json:"seen"`
}

// store returns the manager's store, making one in memory when none was given.
func (m *Manager) store() *shared.Store {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.Store == nil {
		m.Store = shared.Memory()
		m.Store.SetClock(m.now)
	}
	return m.Store
}

// ends says when a session stops being one: at the end of its life or of its idle time.
func (m *Manager) ends(s session) time.Time {
	end, idle := s.Created.Add(m.sessionTTL()), s.Seen.Add(m.idleTTL())
	if idle.Before(end) {
		return idle
	}
	return end
}

func hashed(v string) string {
	h := sha256.Sum256([]byte(v))
	return hex.EncodeToString(h[:])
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
	p := pending{Binding: hashed(binding), Nonce: random(), Verifier: random(), Back: localPath(r.URL.Query().Get("return"))}
	raw, _ := json.Marshal(p)
	switch err := m.store().Add(ctx, kindLogin, hashed(state), string(raw), m.now().Add(pendingTTL), maxPending); {
	case errors.Is(err, shared.ErrFull):
		http.Error(w, "too many sign-ins in progress; try again in a few minutes", http.StatusServiceUnavailable)
		return
	case err != nil:
		slog.Error("sign-in could not be started", "err", err)
		http.Error(w, "sign-in is unavailable just now", http.StatusServiceUnavailable)
		return
	}

	challenge := sha256.Sum256([]byte(p.Verifier))
	scopes := m.Cfg.Scopes
	if len(scopes) == 0 {
		scopes = []string{"openid", "profile"}
	}
	q := url.Values{
		"response_type": {"code"}, "client_id": {m.Cfg.ClientID}, "redirect_uri": {m.Cfg.PublicURL + CallbackPath},
		"scope": {strings.Join(scopes, " ")}, "state": {state}, "nonce": {p.Nonce},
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
	var p pending
	raw, ok, err := m.store().Take(r.Context(), kindLogin, hashed(state)) // a state works once, on whichever process
	if err != nil {
		slog.Error("sign-in state could not be read", "err", err)
		ok = false
	}
	if ok && json.Unmarshal([]byte(raw), &p) != nil {
		ok = false
	}
	c, err := r.Cookie(m.loginCookie())
	if !ok || state == "" || err != nil {
		m.refuse(w, r, ReasonState, "", "unknown, used or expired state")
		return
	}
	if subtle.ConstantTimeCompare([]byte(hashed(c.Value)), []byte(p.Binding)) != 1 {
		m.refuse(w, r, ReasonState, "", "the state belongs to another browser")
		return
	}
	if e := q.Get("error"); e != "" || q.Get("code") == "" {
		m.refuse(w, r, ReasonProvider, "", "the provider returned no code")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	idToken, err := m.exchange(ctx, q.Get("code"), p.Verifier)
	if err != nil {
		m.refuse(w, r, ReasonProvider, "", err.Error())
		return
	}
	claims, err := m.IDTokens.Verify(ctx, idToken)
	if err != nil {
		m.refuse(w, r, ReasonToken, "", err.Error())
		return
	}
	if n := claims.String("nonce"); n == "" || subtle.ConstantTimeCompare([]byte(n), []byte(p.Nonce)) != 1 {
		m.refuse(w, r, ReasonToken, "", "the nonce does not match")
		return
	}
	s := session{User: claims.String(m.Cfg.UserClaim), CSRF: random(), Created: m.now(), Seen: m.now()}
	if m.Cfg.GroupsClaim != "" {
		s.FromToken = true
		for _, g := range claims.Strings(m.Cfg.GroupsClaim) {
			s.Groups = append(s.Groups, strings.TrimPrefix(g, "/"))
		}
	}
	if !model.ValidID(s.User) {
		m.refuse(w, r, ReasonPerson, "", "the token names no user")
		return
	}
	if m.Admit != nil {
		if err := m.Admit(s.User); err != nil {
			m.refuse(w, r, ReasonPerson, s.User, err.Error())
			return
		}
	}
	if _, err := m.Resolve(s.User, s.Groups, s.FromToken); err != nil {
		m.refuse(w, r, ReasonPerson, s.User, err.Error())
		return
	}
	id := random()
	stored, _ := json.Marshal(s)
	if err := m.store().Add(ctx, kindSession, hashed(id), string(stored), m.ends(s), maxSessions); err != nil {
		reason := "too many sessions"
		if !errors.Is(err, shared.ErrFull) {
			slog.Error("the session could not be stored", "err", err)
			reason = "the session could not be stored"
		}
		m.refuse(w, r, ReasonProvider, s.User, reason)
		return
	}
	m.record("web.sign_in", s.User, "")
	m.setCookie(w, m.loginCookie(), "", -1)
	m.setCookie(w, m.sessionCookie(), id, int(m.sessionTTL().Seconds()))
	http.Redirect(w, r, p.Back, http.StatusFound)
}

// touchEvery is how stale a shared session's time of last use may get before a request
// writes it again: a write on every request would be one more thing for the database to do.
func (m *Manager) touchEvery() time.Duration {
	if !m.store().InDatabase() {
		return 0
	}
	if d := m.idleTTL() / 4; d < time.Minute {
		return d
	}
	return time.Minute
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
	k, st, ctx := hashed(c.Value), m.store(), r.Context()
	raw, ok, err := st.Get(ctx, kindSession, k)
	if err != nil {
		// Fail closed: a session that cannot be read is no session.
		slog.Error("the session could not be read", "err", err)
		return Session{}, ErrNoSession
	}
	var s session
	now := m.now()
	if !ok || json.Unmarshal([]byte(raw), &s) != nil || !now.Before(m.ends(s)) {
		return Session{}, ErrNoSession
	}
	p, err := m.Resolve(s.User, s.Groups, s.FromToken)
	if err != nil {
		if derr := st.Delete(ctx, kindSession, k); derr != nil {
			slog.Error("an ended session could not be removed", "err", derr)
		}
		m.record("web.session_ended", s.User, "the person is no longer an active user")
		return Session{}, ErrNoSession
	}
	if now.Sub(s.Seen) >= m.touchEvery() {
		s.Seen = now
		stored, _ := json.Marshal(s)
		if err := st.Put(ctx, kindSession, k, string(stored), m.ends(s)); err != nil {
			slog.Error("the session's last use could not be stored", "err", err)
		}
	}
	return Session{Principal: p, CSRF: s.CSRF}, nil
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
	if err := m.store().Delete(r.Context(), kindSession, hashed(c.Value)); err != nil {
		slog.Error("the session could not be ended", "err", err)
		http.Error(w, "sign-out is unavailable just now", http.StatusServiceUnavailable)
		return
	}
	m.record("web.sign_out", s.Principal.ID, "")
	m.setCookie(w, m.sessionCookie(), "", -1)
	w.WriteHeader(http.StatusNoContent)
}
