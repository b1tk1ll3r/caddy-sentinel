package sentinel

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/b1tk1ll3r/caddy-sentinel/sentinel/protocol"
)

type magicHarness struct {
	t     *testing.T
	h     *Handler
	c     *core
	priv  ed25519.PrivateKey
	steps []protocol.AuthRequest
	reply func(protocol.AuthRequest) protocol.AuthResponse
}

func newMagicHarness(t *testing.T, features []string, auth protocol.AuthPolicy) *magicHarness {
	t.Helper()
	x := &magicHarness{t: t}
	panel := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/agent/auth" {
			http.NotFound(w, r)
			return
		}
		var ar protocol.AuthRequest
		_ = json.NewDecoder(r.Body).Decode(&ar)
		x.steps = append(x.steps, ar)
		_ = json.NewEncoder(w).Encode(x.reply(ar))
	}))
	t.Cleanup(panel.Close)
	x.c = &core{panel: panel.URL, token: "agent", log: zap.NewNop(), client: panel.Client(), started: time.Now(),
		rl: newRateLimiter(), bots: newBotVerifier(), queue: make(chan protocol.Request, 1000), counters: map[counterKey]*protocol.Counter{}}
	x.h = &Handler{core: x.c, log: zap.NewNop()}
	pub, priv, _ := ed25519.GenerateKey(nil)
	x.priv = priv
	auth.Enabled, auth.SessionHours = true, 8
	pol := &protocol.Policy{ID: "wiki", Name: "Wiki", Enabled: true, Auth: auth}
	st, err := safeCompile(&protocol.State{Policies: map[string]*protocol.Policy{"wiki": pol}, Hosts: map[string]string{"wiki.lan": "wiki"},
		SessionKey: base64.StdEncoding.EncodeToString(pub), AuthSources: []string{"local"}, AuthFeatures: features,
		ChallengeSecret: "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	x.c.state.Store(st)
	return x
}

func (x *magicHarness) do(method, path string, form url.Values) *httptest.ResponseRecorder {
	x.t.Helper()
	var r *http.Request
	if form != nil {
		r = httptest.NewRequest(method, "https://wiki.lan"+path, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", "https://wiki.lan")
	} else {
		r = httptest.NewRequest(method, "https://wiki.lan"+path, nil)
	}
	r.RemoteAddr = "192.0.2.4:40000"
	w := httptest.NewRecorder()
	if err := x.h.ServeHTTP(w, r, handlerFunc(func(w http.ResponseWriter, r *http.Request) error { return nil })); err != nil {
		x.t.Fatalf("ServeHTTP: %v", err)
	}
	return w
}

func (x *magicHarness) session(user string) string {
	now := time.Now().Unix()
	return protocol.SignSession(x.priv, &protocol.SiteSession{U: user, P: "wiki", H: "wiki.lan", S: "local", F: 1, Iat: now, Exp: now + 3600, J: "j1"})
}

func TestMagicLinkAgentFlow(t *testing.T) {
	x := newMagicHarness(t, []string{"magic"}, protocol.AuthPolicy{})
	x.reply = func(ar protocol.AuthRequest) protocol.AuthResponse {
		switch ar.Step {
		case "magic_request":
			return protocol.AuthResponse{Status: "ok", Ticket: "TICKET", Message: "Wenn es ein passendes Zugangskonto gibt …"}
		case "magic_check":
			return protocol.AuthResponse{Status: "ok", User: &protocol.AuthUser{Name: "erika"}, Message: "Angefordert von 192.0.2.4."}
		case "magic", "magic_code":
			if ar.Step == "magic_code" && ar.Code != "12345678" {
				return protocol.AuthResponse{Status: "denied", Ticket: ar.Ticket, Message: "Der Code stimmt nicht."}
			}
			return protocol.AuthResponse{Status: "ok", User: &protocol.AuthUser{Name: "erika"}, Session: x.session("erika"), RD: "/wiki/Start"}
		}
		return protocol.AuthResponse{Status: "denied", Message: "?"}
	}
	// the login page offers it
	w := x.do("GET", "/.sentinel/auth/login?rd=/wiki/Start", nil)
	if !strings.Contains(w.Body.String(), "Ohne Passwort per E-Mail anmelden") || !strings.Contains(w.Body.String(), "/.sentinel/auth/magic?rd=%2fwiki%2fStart") {
		t.Fatalf("login page without e-mail link option:\n%s", w.Body.String())
	}
	// request form
	w = x.do("GET", "/.sentinel/auth/magic?rd=/wiki/Start", nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `name="username"`) {
		t.Fatalf("request form: %d", w.Code)
	}
	// request: waiting page with code form and ticket
	w = x.do("POST", "/.sentinel/auth/magic", url.Values{"username": {"erika"}, "rd": {"/wiki/Start"}})
	body := w.Body.String()
	if !strings.Contains(body, `name="ticket" value="TICKET"`) || !strings.Contains(body, `name="code"`) {
		t.Fatalf("waiting page:\n%s", body)
	}
	if last := x.steps[len(x.steps)-1]; last.Step != "magic_request" || last.Username != "erika" || last.RD != "/wiki/Start" {
		t.Fatalf("request sent: %+v", last)
	}
	// wrong code: stays on the waiting page
	w = x.do("POST", "/.sentinel/auth/magic", url.Values{"step": {"code"}, "ticket": {"TICKET"}, "code": {"0000 0000"}})
	if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), `value="TICKET"`) {
		t.Fatalf("wrong code: %d", w.Code)
	}
	// right code (with blank): session cookie and stored target
	w = x.do("POST", "/.sentinel/auth/magic", url.Values{"step": {"code"}, "ticket": {"TICKET"}, "code": {"1234 5678"}})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/wiki/Start" || !strings.Contains(w.Header().Get("Set-Cookie"), "sentinel") {
		t.Fatalf("code login: %d %v", w.Code, w.Header())
	}
	// opening the link: only a confirmation page (GET never signs in)
	n := len(x.steps)
	w = x.do("GET", "/.sentinel/auth/magic?t=TOKEN", nil)
	if w.Code != 200 || w.Header().Get("Set-Cookie") != "" || !strings.Contains(w.Body.String(), "Jetzt anmelden") || !strings.Contains(w.Body.String(), `name="t" value="TOKEN"`) {
		t.Fatalf("confirm page: %d\n%s", w.Code, w.Body.String())
	}
	if x.steps[n].Step != "magic_check" {
		t.Fatalf("GET sent %q", x.steps[n].Step)
	}
	// confirming signs in
	w = x.do("POST", "/.sentinel/auth/magic", url.Values{"t": {"TOKEN"}})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/wiki/Start" {
		t.Fatalf("link login: %d %v", w.Code, w.Header())
	}
	// cross-site posts are refused
	r := httptest.NewRequest("POST", "https://wiki.lan/.sentinel/auth/magic", strings.NewReader("t=TOKEN"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", "https://evil.example")
	r.RemoteAddr = "192.0.2.4:40000"
	rw := httptest.NewRecorder()
	_ = x.h.ServeHTTP(rw, r, handlerFunc(func(w http.ResponseWriter, r *http.Request) error { return nil }))
	if rw.Code != http.StatusForbidden {
		t.Fatalf("cross-site post: %d", rw.Code)
	}
}

func TestMagicLinkAgentOff(t *testing.T) {
	// feature off in the panel
	x := newMagicHarness(t, nil, protocol.AuthPolicy{})
	x.reply = func(protocol.AuthRequest) protocol.AuthResponse { return protocol.AuthResponse{Status: "ok"} }
	if w := x.do("GET", "/.sentinel/auth/login", nil); strings.Contains(w.Body.String(), "per E-Mail anmelden") {
		t.Fatal("option shown with the feature off")
	}
	if w := x.do("GET", "/.sentinel/auth/magic", nil); w.Code != http.StatusNotFound {
		t.Fatalf("magic page with feature off: %d", w.Code)
	}
	// switched off in the policy
	x = newMagicHarness(t, []string{"magic"}, protocol.AuthPolicy{NoMagicLink: true})
	x.reply = func(protocol.AuthRequest) protocol.AuthResponse { return protocol.AuthResponse{Status: "ok"} }
	if w := x.do("GET", "/.sentinel/auth/login", nil); strings.Contains(w.Body.String(), "per E-Mail anmelden") {
		t.Fatal("option shown with the policy switch off")
	}
	if w := x.do("POST", "/.sentinel/auth/magic", url.Values{"t": {"TOKEN"}}); w.Code != http.StatusNotFound || len(x.steps) != 0 {
		t.Fatalf("redeem with policy switch off: %d %d", w.Code, len(x.steps))
	}
	// only directory accounts on this site
	x = newMagicHarness(t, []string{"magic"}, protocol.AuthPolicy{Sources: []string{"directory"}})
	x.reply = func(protocol.AuthRequest) protocol.AuthResponse { return protocol.AuthResponse{Status: "ok"} }
	if w := x.do("GET", "/.sentinel/auth/magic", nil); w.Code != http.StatusNotFound {
		t.Fatalf("magic page without local accounts: %d", w.Code)
	}
}

func TestMagicLinkAgentSecondFactor(t *testing.T) {
	x := newMagicHarness(t, []string{"magic"}, protocol.AuthPolicy{})
	x.reply = func(ar protocol.AuthRequest) protocol.AuthResponse {
		return protocol.AuthResponse{Status: "totp", Ticket: "T2", User: &protocol.AuthUser{Name: "erika"}, RD: "/.sentinel/oidc/authorize?client_id=app"}
	}
	w := x.do("POST", "/.sentinel/auth/magic", url.Values{"t": {"TOKEN"}})
	body := w.Body.String()
	if w.Code != 200 || !strings.Contains(body, `name="ticket" value="T2"`) || !strings.Contains(body, "/.sentinel/oidc/authorize?client_id=app") || w.Header().Get("Set-Cookie") != "" {
		t.Fatalf("second factor page must carry the stored target: %d\n%s", w.Code, body)
	}
}
