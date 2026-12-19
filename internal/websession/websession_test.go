package websession_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sanyaden/ostrog/internal/audit"
	"github.com/sanyaden/ostrog/internal/model"
	"github.com/sanyaden/ostrog/internal/oidctoken"
	"github.com/sanyaden/ostrog/internal/shared"
	"github.com/sanyaden/ostrog/internal/testenv"
	"github.com/sanyaden/ostrog/internal/websession"
)

type fixture struct {
	t        *testing.T
	m        *websession.Manager
	p        *testenv.OIDCProvider
	srv      *httptest.Server
	mu       sync.Mutex
	records  []string
	disabled map[string]bool
	now      time.Time
	// other, when set, is a second process: requests go to the two managers in turn.
	other *websession.Manager
	turn  int
}

// pick returns the manager that takes the next request.
func (f *fixture) pick() *websession.Manager {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.other == nil {
		return f.m
	}
	f.turn++
	if f.turn%2 == 0 {
		return f.other
	}
	return f.m
}

func (f *fixture) recorded(action string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, r := range f.records {
		if strings.HasPrefix(r, action+"|") {
			out = append(out, r)
		}
	}
	return out
}

func newFixture(t *testing.T, edit func(*websession.Manager)) *fixture {
	t.Helper()
	f := &fixture{t: t, p: testenv.NewOIDCProvider(t), disabled: map[string]bool{}, now: time.Now()}
	mux := http.NewServeMux()
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	f.m = &websession.Manager{
		Cfg:      websession.Config{ClientID: "ostrog-web", PublicURL: f.srv.URL, UserClaim: "preferred_username"},
		IDTokens: &oidctoken.Verifier{Issuer: f.p.URL, Audience: "ostrog-web"},
		Resolve: func(user string, groups []string, fromToken bool) (model.Principal, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			if user == "mallory" || f.disabled[user] {
				return model.Principal{}, errors.New("not an active user")
			}
			if !fromToken {
				groups = []string{"staff"}
			}
			return model.Principal{ID: user, Kind: model.KindUser, Groups: groups}, nil
		},
		Record: func(action, actor, detail string) {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.records = append(f.records, action+"|"+actor+"|"+detail)
		},
		Now: func() time.Time {
			f.mu.Lock()
			defer f.mu.Unlock()
			return f.now
		},
	}
	if edit != nil {
		edit(f.m)
	}
	mux.HandleFunc("GET "+websession.LoginPath, func(w http.ResponseWriter, r *http.Request) { f.pick().Login(w, r) })
	mux.HandleFunc("GET "+websession.CallbackPath, func(w http.ResponseWriter, r *http.Request) { f.pick().Callback(w, r) })
	mux.HandleFunc("POST "+websession.LogoutPath, func(w http.ResponseWriter, r *http.Request) { f.pick().Logout(w, r) })
	mux.HandleFunc("/whoami", func(w http.ResponseWriter, r *http.Request) {
		m := f.pick()
		s, err := m.Session(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		if r.Method != http.MethodGet && !m.MayChange(r, s) {
			http.Error(w, "forged", http.StatusForbidden)
			return
		}
		w.Header().Set("X-CSRF", s.CSRF)
		_, _ = io.WriteString(w, s.Principal.ID+" "+strings.Join(s.Principal.Groups, ","))
	})
	mux.HandleFunc("/ui/", func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "page "+r.URL.Path) })
	return f
}

func (f *fixture) advance(d time.Duration) {
	f.mu.Lock()
	f.now = f.now.Add(d)
	f.mu.Unlock()
}

// browser is a client with its own cookies that does not follow redirects by itself.
type browser struct {
	t *testing.T
	c *http.Client
}

func newBrowser(t *testing.T) *browser {
	jar, _ := cookiejar.New(nil)
	return &browser{t: t, c: &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

// answer is a response that has been read and closed.
type answer struct {
	StatusCode int
	Header     http.Header
	URL        *url.URL
	cookies    []*http.Cookie
}

func (a answer) Cookies() []*http.Cookie { return a.cookies }

func (b *browser) do(method, target string, hdr map[string]string) (answer, string) {
	b.t.Helper()
	req, err := http.NewRequest(method, target, nil)
	if err != nil {
		b.t.Fatal(err)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	res, err := b.c.Do(req)
	if err != nil {
		b.t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	body, _ := io.ReadAll(res.Body)
	return answer{res.StatusCode, res.Header, res.Request.URL, res.Cookies()}, string(body)
}

// walk follows redirects from target and returns every address visited and the last answer.
func (b *browser) walk(target string) ([]string, answer, string) {
	b.t.Helper()
	var seen []string
	for i := 0; i < 8; i++ {
		seen = append(seen, target)
		res, body := b.do("GET", target, nil)
		if res.StatusCode != http.StatusFound {
			return seen, res, body
		}
		next, err := res.URL.Parse(res.Header.Get("Location"))
		if err != nil {
			b.t.Fatal(err)
		}
		target = next.String()
	}
	b.t.Fatal("too many redirects")
	return nil, answer{}, ""
}

func (f *fixture) signIn(b *browser) (string, string) {
	f.t.Helper()
	seen, res, body := b.walk(f.srv.URL + websession.LoginPath)
	if res.StatusCode != 200 || body != "page /ui/" {
		f.t.Fatalf("sign-in: %v %d %q", seen, res.StatusCode, body)
	}
	who, text := b.do("GET", f.srv.URL+"/whoami", nil)
	if who.StatusCode != 200 {
		f.t.Fatalf("whoami: %d %s", who.StatusCode, text)
	}
	return text, who.Header.Get("X-CSRF")
}

// Scenario: Starting sign-in.
func TestStartingSignIn(t *testing.T) {
	f := newFixture(t, nil)
	b := newBrowser(t)
	res, _ := b.do("GET", f.srv.URL+websession.LoginPath, nil)
	to, err := url.Parse(res.Header.Get("Location"))
	if err != nil || res.StatusCode != http.StatusFound || !strings.HasPrefix(to.String(), f.p.URL+"/authorize?") {
		t.Fatalf("%d %v", res.StatusCode, to)
	}
	q := to.Query()
	if q.Get("response_type") != "code" || q.Get("client_id") != "ostrog-web" || q.Get("redirect_uri") != f.srv.URL+websession.CallbackPath ||
		q.Get("scope") != "openid profile" || q.Get("code_challenge_method") != "S256" || len(q.Get("code_challenge")) != 43 || len(q.Get("state")) != 43 || len(q.Get("nonce")) != 43 {
		t.Fatalf("authorization request: %v", q)
	}
	cs := res.Cookies()
	if len(cs) != 1 || cs[0].Name != "ostrog-login" || !cs[0].HttpOnly || cs[0].SameSite != http.SameSiteLaxMode || cs[0].Path != "/" || cs[0].Domain != "" {
		t.Fatalf("the state is bound to this browser by a cookie scripts cannot read: %+v", cs)
	}
	if strings.Contains(to.String(), cs[0].Value) {
		t.Fatal("the binding value must not travel to the provider")
	}
}

// Scenarios: Returning from the provider; Cookie attributes; The interface shows who is signed in.
func TestReturningFromTheProviderOpensASession(t *testing.T) {
	f := newFixture(t, nil)
	b := newBrowser(t)
	who, csrf := f.signIn(b)
	if who != "bob staff" || len(csrf) != 43 {
		t.Fatalf("%q %q", who, csrf)
	}
	u, _ := url.Parse(f.srv.URL)
	var ses *http.Cookie
	for _, c := range b.c.Jar.Cookies(u) {
		if c.Name == "ostrog-session" {
			ses = c
		}
		if c.Name == "ostrog-login" {
			t.Fatal("the login cookie must be gone after sign-in")
		}
	}
	if ses == nil || len(ses.Value) != 43 || ses.Value == csrf {
		t.Fatalf("session cookie: %+v", ses)
	}
	if got := f.recorded("web.sign_in"); len(got) != 1 || got[0] != "web.sign_in|bob|" {
		t.Fatalf("recorded: %v", got)
	}
	for _, r := range f.records {
		if strings.Contains(r, ses.Value) || strings.Contains(r, csrf) {
			t.Fatal("a record must not hold a cookie value")
		}
	}
}

// Scenario: Cookie attributes, over HTTPS.
func TestCookiesOverHTTPS(t *testing.T) {
	f := newFixture(t, func(m *websession.Manager) { m.Cfg.PublicURL = "https://ostrog.example.com" })
	rec := httptest.NewRecorder()
	f.m.Login(rec, httptest.NewRequest("GET", "https://ostrog.example.com"+websession.LoginPath, nil))
	cs := rec.Result().Cookies()
	if len(cs) != 1 || cs[0].Name != "__Host-ostrog-login" || !cs[0].Secure || !cs[0].HttpOnly || cs[0].SameSite != http.SameSiteLaxMode || cs[0].Path != "/" || cs[0].Domain != "" {
		t.Fatalf("%+v", cs)
	}
}

// Scenario: A state that does not belong to this browser.
func TestForeignStateIsRefused(t *testing.T) {
	f := newFixture(t, nil)
	victim, attacker := newBrowser(t), newBrowser(t)
	// The attacker starts a sign-in and gets as far as the provider's answer...
	res, _ := attacker.do("GET", f.srv.URL+websession.LoginPath, nil)
	res, _ = attacker.do("GET", res.Header.Get("Location"), nil)
	callback := res.Header.Get("Location")
	// ...and makes the victim's browser open it.
	seen, _, _ := victim.walk(callback)
	if last := seen[len(seen)-1]; !strings.HasSuffix(last, websession.RefusedPath+"?reason=state") {
		t.Fatalf("%v", seen)
	}
	if res, _ := victim.do("GET", f.srv.URL+"/whoami", nil); res.StatusCode != http.StatusUnauthorized {
		t.Fatal("no session may be opened")
	}
	// The state was used up: it does not work for the attacker either.
	seen, _, _ = attacker.walk(callback)
	if last := seen[len(seen)-1]; !strings.HasSuffix(last, "reason=state") {
		t.Fatalf("a state works once: %v", seen)
	}
	// Missing and unknown states.
	for _, q := range []string{"", "?state=nope&code=x", "?code=x"} {
		b := newBrowser(t)
		_, _ = b.do("GET", f.srv.URL+websession.LoginPath, nil)
		seen, _, _ := b.walk(f.srv.URL + websession.CallbackPath + q)
		if last := seen[len(seen)-1]; !strings.HasSuffix(last, "reason=state") {
			t.Errorf("%q: %v", q, seen)
		}
	}
	if got := f.recorded("web.sign_in_refused"); len(got) != 5 {
		t.Fatalf("every refusal is recorded: %v", got)
	}
	// An expired sign-in.
	b := newBrowser(t)
	res, _ = b.do("GET", f.srv.URL+websession.LoginPath, nil)
	res, _ = b.do("GET", res.Header.Get("Location"), nil)
	f.advance(11 * time.Minute)
	seen, _, _ = b.walk(res.Header.Get("Location"))
	if last := seen[len(seen)-1]; !strings.HasSuffix(last, "reason=state") {
		t.Fatalf("expired: %v", seen)
	}
}

// Scenario: A person the directory does not hold (or holds as inactive).
func TestPersonTheDirectoryRefuses(t *testing.T) {
	f := newFixture(t, nil)
	f.p.SignInAs = "mallory"
	b := newBrowser(t)
	seen, _, _ := b.walk(f.srv.URL + websession.LoginPath)
	if last := seen[len(seen)-1]; !strings.HasSuffix(last, "reason=person") {
		t.Fatalf("%v", seen)
	}
	if got := f.recorded("web.sign_in_refused"); len(got) != 1 || !strings.HasPrefix(got[0], "web.sign_in_refused|mallory|person: ") {
		t.Fatalf("%v", got)
	}
	// Admit runs first and its refusal is final.
	f.m.Admit = func(string) error { return errors.New("user is not active") }
	f.p.SignInAs = "bob"
	seen, _, _ = newBrowser(t).walk(f.srv.URL + websession.LoginPath)
	if last := seen[len(seen)-1]; !strings.HasSuffix(last, "reason=person") {
		t.Fatalf("%v", seen)
	}
	// A token that names nobody.
	f.m.Admit = nil
	f.p.IDClaims = map[string]any{"preferred_username": nil}
	seen, _, _ = newBrowser(t).walk(f.srv.URL + websession.LoginPath)
	if last := seen[len(seen)-1]; !strings.HasSuffix(last, "reason=person") {
		t.Fatalf("%v", seen)
	}
}

// Scenario: a person created at first sign-in gets a session.
func TestAdmitIsAskedBeforeTheDirectory(t *testing.T) {
	var admitted []string
	f := newFixture(t, func(m *websession.Manager) {
		m.Admit = func(u string) error { admitted = append(admitted, u); return nil }
	})
	if who, _ := f.signIn(newBrowser(t)); who != "bob staff" || len(admitted) != 1 || admitted[0] != "bob" {
		t.Fatalf("%q %v", who, admitted)
	}
}

// The provider's answer has to validate: nonce, audience, and a provider that says no.
func TestProviderAnswersThatDoNotValidate(t *testing.T) {
	f := newFixture(t, nil)
	for name, c := range map[string]struct {
		claims map[string]any
		reason string
	}{
		"another nonce":    {map[string]any{"nonce": "another"}, "token"},
		"no nonce":         {map[string]any{"nonce": nil}, "token"},
		"another audience": {map[string]any{"aud": "another-client"}, "token"},
		"expired":          {map[string]any{"exp": 1}, "token"},
	} {
		f.p.IDClaims = c.claims
		seen, _, _ := newBrowser(t).walk(f.srv.URL + websession.LoginPath)
		if last := seen[len(seen)-1]; !strings.HasSuffix(last, "reason="+c.reason) {
			t.Errorf("%s: %v", name, seen)
		}
	}
	f.p.IDClaims = nil
	f.p.Refuse = true
	seen, _, _ := newBrowser(t).walk(f.srv.URL + websession.LoginPath)
	if last := seen[len(seen)-1]; !strings.HasSuffix(last, "reason=provider") {
		t.Fatalf("%v", seen)
	}
	// A code that the token endpoint does not accept.
	f.p.Refuse = false
	b := newBrowser(t)
	res, _ := b.do("GET", f.srv.URL+websession.LoginPath, nil)
	to, _ := url.Parse(res.Header.Get("Location"))
	seen, _, _ = b.walk(f.srv.URL + websession.CallbackPath + "?code=forged&state=" + to.Query().Get("state"))
	if last := seen[len(seen)-1]; !strings.HasSuffix(last, "reason=provider") {
		t.Fatalf("%v", seen)
	}
	for _, r := range f.recorded("web.sign_in_refused") {
		if strings.Contains(r, "forged") {
			t.Fatal("a record must not hold a code")
		}
	}
}

func TestProviderUnreachable(t *testing.T) {
	f := newFixture(t, func(m *websession.Manager) {
		m.IDTokens = &oidctoken.Verifier{Issuer: "http://127.0.0.1:1", Audience: "ostrog-web"}
	})
	seen, _, _ := newBrowser(t).walk(f.srv.URL + websession.LoginPath)
	if last := seen[len(seen)-1]; !strings.HasSuffix(last, "reason=provider") {
		t.Fatalf("%v", seen)
	}
}

// Scenario: A disabled person.
func TestDisabledPersonLosesTheSession(t *testing.T) {
	f := newFixture(t, nil)
	b := newBrowser(t)
	f.signIn(b)
	f.mu.Lock()
	f.disabled["bob"] = true
	f.mu.Unlock()
	if res, _ := b.do("GET", f.srv.URL+"/whoami", nil); res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("%d", res.StatusCode)
	}
	// The session is gone for good, even if the person is enabled again.
	f.mu.Lock()
	f.disabled["bob"] = false
	f.mu.Unlock()
	if res, _ := b.do("GET", f.srv.URL+"/whoami", nil); res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("%d", res.StatusCode)
	}
	if got := f.recorded("web.session_ended"); len(got) != 1 {
		t.Fatalf("%v", got)
	}
}

// Scenario: Expiry.
func TestSessionsExpire(t *testing.T) {
	f := newFixture(t, func(m *websession.Manager) { m.Cfg.SessionTTL = time.Hour; m.Cfg.IdleTTL = 10 * time.Minute })
	idle, busy := newBrowser(t), newBrowser(t)
	f.signIn(idle)
	f.signIn(busy)
	for i := 0; i < 6; i++ {
		f.advance(9 * time.Minute)
		if res, _ := busy.do("GET", f.srv.URL+"/whoami", nil); res.StatusCode != 200 {
			t.Fatalf("a session in use lives up to its absolute lifetime: step %d", i)
		}
		if i == 1 {
			if res, _ := idle.do("GET", f.srv.URL+"/whoami", nil); res.StatusCode != http.StatusUnauthorized {
				t.Fatal("an idle session must end")
			}
		}
	}
	f.advance(9 * time.Minute)
	if res, _ := busy.do("GET", f.srv.URL+"/whoami", nil); res.StatusCode != http.StatusUnauthorized {
		t.Fatal("the absolute lifetime ends a session that is in use")
	}
}

// Scenario: A forged request.
func TestChangingRequestsProveTheyComeFromTheInterface(t *testing.T) {
	f := newFixture(t, nil)
	b := newBrowser(t)
	_, csrf := f.signIn(b)
	for name, hdr := range map[string]map[string]string{
		"nothing":        nil,
		"header only":    {websession.CSRFHeader: csrf},
		"origin only":    {"Origin": f.srv.URL},
		"foreign origin": {websession.CSRFHeader: csrf, "Origin": "https://evil.example"},
		"wrong value":    {websession.CSRFHeader: "guess", "Origin": f.srv.URL},
	} {
		if res, _ := b.do("POST", f.srv.URL+"/whoami", hdr); res.StatusCode != http.StatusForbidden {
			t.Errorf("%s: %d", name, res.StatusCode)
		}
	}
	if res, _ := b.do("POST", f.srv.URL+"/whoami", map[string]string{websession.CSRFHeader: csrf, "Origin": f.srv.URL}); res.StatusCode != 200 {
		t.Fatalf("the interface's own request: %d", res.StatusCode)
	}
}

// Scenario: Sign-out.
func TestSignOutEndsTheSession(t *testing.T) {
	f := newFixture(t, nil)
	b := newBrowser(t)
	_, csrf := f.signIn(b)
	u, _ := url.Parse(f.srv.URL)
	old := b.c.Jar.Cookies(u)
	if res, _ := b.do("POST", f.srv.URL+websession.LogoutPath, nil); res.StatusCode != http.StatusForbidden {
		t.Fatalf("another site must not be able to sign a person out: %d", res.StatusCode)
	}
	res, _ := b.do("POST", f.srv.URL+websession.LogoutPath, map[string]string{websession.CSRFHeader: csrf, "Origin": f.srv.URL})
	if res.StatusCode != http.StatusNoContent || len(res.Cookies()) != 1 || res.Cookies()[0].MaxAge >= 0 {
		t.Fatalf("%d %+v", res.StatusCode, res.Cookies())
	}
	// The old cookie value no longer works.
	fresh := newBrowser(t)
	fresh.c.Jar.SetCookies(u, old)
	if res, _ := fresh.do("GET", f.srv.URL+"/whoami", nil); res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("%d", res.StatusCode)
	}
	if res, _ := fresh.do("POST", f.srv.URL+websession.LogoutPath, nil); res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("%d", res.StatusCode)
	}
	if got := f.recorded("web.sign_out"); len(got) != 1 || got[0] != "web.sign_out|bob|" {
		t.Fatalf("%v", got)
	}
}

// Scenario: A foreign return address.
func TestTheWayBackIsLocal(t *testing.T) {
	f := newFixture(t, nil)
	for back, want := range map[string]string{
		"/ui/catalog":              "page /ui/catalog",
		"https://evil.example/ui/": "page /ui/",
		"//evil.example/ui/":       "page /ui/",
		"/ui//evil.example":        "page /ui/",
		"/ui/../v1/tokens":         "page /ui/",
		"/ui/auth/login":           "page /ui/",
		"/v1/audit":                "page /ui/",
		"/ui/\\evil":               "page /ui/",
	} {
		_, _, body := newBrowser(t).walk(f.srv.URL + websession.LoginPath + "?return=" + url.QueryEscape(back))
		if body != want {
			t.Errorf("%q: %q", back, body)
		}
	}
}

// Groups from the token are those of sign-in, for the life of the session.
func TestGroupsFromTheTokenAtSignIn(t *testing.T) {
	f := newFixture(t, func(m *websession.Manager) { m.Cfg.GroupsClaim = "groups"; m.Cfg.Scopes = []string{"openid", "groups"} })
	f.p.IDClaims = map[string]any{"groups": []string{"/sales", "leads"}}
	if who, _ := f.signIn(newBrowser(t)); who != "bob sales,leads" {
		t.Fatalf("%q", who)
	}
}

// A confidential client authenticates at the token endpoint.
func TestClientSecretIsSentToTheTokenEndpoint(t *testing.T) {
	var auth string
	f := newFixture(t, func(m *websession.Manager) {
		m.Cfg.ClientSecret = "s3cret-value-0123456789"
		m.Client = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			if strings.HasSuffix(r.URL.Path, "/token") {
				auth = r.Header.Get("Authorization")
			}
			return http.DefaultTransport.RoundTrip(r)
		})}
	})
	f.signIn(newBrowser(t))
	if !strings.HasPrefix(auth, "Basic ") {
		t.Fatalf("authorization: %q", auth)
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Two processes with one store in the audit log's database: a person who signed in
// through one is signed in on both, and signing out through one ends the session on both.
func TestSessionsAreSharedBetweenProcesses(t *testing.T) {
	log, err := audit.Open(filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	open := func() *shared.Store {
		st, err := shared.Open(context.Background(), log.DB(), false)
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	f := newFixture(t, func(m *websession.Manager) {
		m.Store = open()
		m.Cfg.IdleTTL = 20 * time.Minute
	})
	f.m.Store.SetClock(f.m.Now)
	f.other = &websession.Manager{Cfg: f.m.Cfg, IDTokens: f.m.IDTokens, Resolve: f.m.Resolve, Record: f.m.Record, Now: f.m.Now, Store: open()}
	f.other.Store.SetClock(f.m.Now)

	// The sign-in starts on one process and returns to the other; so does every request after.
	b := newBrowser(t)
	who, csrf := f.signIn(b)
	if who != "bob staff" {
		t.Fatalf("%q", who)
	}
	for i := 0; i < 4; i++ {
		res, text := b.do("GET", f.srv.URL+"/whoami", nil)
		if res.StatusCode != 200 || text != who || res.Header.Get("X-CSRF") != csrf {
			t.Fatalf("request %d: %d %q", i, res.StatusCode, text)
		}
	}
	// A session in use stays alive past its idle time, though its last use is stored only now and then.
	for i := 0; i < 6; i++ {
		f.advance(8 * time.Minute)
		if res, _ := b.do("GET", f.srv.URL+"/whoami", nil); res.StatusCode != 200 {
			t.Fatalf("after %d steps: %d", i+1, res.StatusCode)
		}
	}
	// A state works once, whichever process gets the answer.
	second := newBrowser(t)
	start, _ := second.do("GET", f.srv.URL+websession.LoginPath, nil)
	atProvider, _ := second.do("GET", start.Header.Get("Location"), nil)
	back := atProvider.Header.Get("Location")
	if res, _ := second.do("GET", back, nil); res.StatusCode != http.StatusFound || res.Header.Get("Location") != "/ui/" {
		t.Fatalf("the answer on the other process: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	if res, _ := second.do("GET", back, nil); !strings.Contains(res.Header.Get("Location"), "reason=state") {
		t.Fatalf("a state used twice: %s", res.Header.Get("Location"))
	}
	// Signing out through one process ends the session on the other.
	u, _ := url.Parse(f.srv.URL)
	old := b.c.Jar.Cookies(u)
	if res, _ := b.do("POST", f.srv.URL+websession.LogoutPath, map[string]string{websession.CSRFHeader: csrf, "Origin": f.srv.URL}); res.StatusCode != http.StatusNoContent {
		t.Fatalf("%d", res.StatusCode)
	}
	fresh := newBrowser(t)
	fresh.c.Jar.SetCookies(u, old)
	for i := 0; i < 2; i++ {
		if res, _ := fresh.do("GET", f.srv.URL+"/whoami", nil); res.StatusCode != http.StatusUnauthorized {
			t.Fatalf("the ended session on process %d: %d", i, res.StatusCode)
		}
	}
	// An idle session ends on both.
	_, _ = f.signIn(second)
	f.advance(21 * time.Minute)
	for i := 0; i < 2; i++ {
		if res, _ := second.do("GET", f.srv.URL+"/whoami", nil); res.StatusCode != http.StatusUnauthorized {
			t.Fatalf("an idle session on process %d: %d", i, res.StatusCode)
		}
	}
	// Without the database nobody is signed in and no sign-in starts: closed, not open.
	third := newBrowser(t)
	_, csrf3 := f.signIn(third)
	_ = log.Close()
	if res, _ := third.do("GET", f.srv.URL+"/whoami", nil); res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("a session without its store: %d", res.StatusCode)
	}
	if res, _ := third.do("POST", f.srv.URL+websession.LogoutPath, map[string]string{websession.CSRFHeader: csrf3, "Origin": f.srv.URL}); res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("%d", res.StatusCode)
	}
	if res, _ := newBrowser(t).do("GET", f.srv.URL+websession.LoginPath, nil); res.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("a sign-in without the store: %d", res.StatusCode)
	}
}
