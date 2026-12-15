package sentinel

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/b1tk1ll3r/caddy-sentinel/sentinel/protocol"
)

// userinfo may be called by GET or POST, the token in the Authorization
// header; a POST needs no form body (OIDC Core 5.3.1).
func TestOIDCUserinfoPOSTWithoutForm(t *testing.T) {
	x := newMagicHarness(t, nil, protocol.AuthPolicy{Sources: []string{"local"}})
	st := x.c.state.Load()
	raw := *st.raw
	raw.IdP = &protocol.IdPState{Host: "wiki.lan"}
	st2, err := safeCompile(&raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	x.c.state.Store(st2)
	x.reply = func(ar protocol.AuthRequest) protocol.AuthResponse {
		return protocol.AuthResponse{Status: "ok", OIDC: &protocol.OIDCReply{Kind: "http", Status: 200, CType: "application/json", Body: `{"sub":"anna"}`}}
	}
	call := func(method, ctype, body string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, "https://wiki.lan"+protocol.OIDCUserinfo, strings.NewReader(body))
		if ctype != "" {
			r.Header.Set("Content-Type", ctype)
		}
		r.Header.Set("Authorization", "Bearer tok123")
		r.RemoteAddr = "192.0.2.4:40000"
		w := httptest.NewRecorder()
		if err := x.h.ServeHTTP(w, r, handlerFunc(func(http.ResponseWriter, *http.Request) error { return nil })); err != nil {
			t.Fatal(err)
		}
		return w
	}
	for _, c := range []struct{ method, ctype, body string }{
		{"GET", "", ""},
		{"POST", "", ""},
		{"POST", "application/json", "{}"},
		{"POST", "text/plain", ""},
		{"POST", "application/x-www-form-urlencoded", "access_token=tok123"},
	} {
		x.steps = nil
		w := call(c.method, c.ctype, c.body)
		if w.Code != 200 || w.Body.String() != `{"sub":"anna"}` {
			t.Fatalf("%+v: %d %s", c, w.Code, w.Body.String())
		}
		if len(x.steps) != 1 || x.steps[0].OIDC == nil || x.steps[0].OIDC.Endpoint != "userinfo" || x.steps[0].OIDC.Authorization != "Bearer tok123" {
			t.Fatalf("%+v: forwarded %+v", c, x.steps)
		}
		wantForm := ""
		if strings.HasPrefix(c.ctype, "application/x-www-form-urlencoded") {
			wantForm = c.body
		}
		if x.steps[0].OIDC.Form != wantForm {
			t.Fatalf("%+v: form %q", c, x.steps[0].OIDC.Form)
		}
	}
	// the token endpoint keeps insisting on a form
	r := httptest.NewRequest("POST", "https://wiki.lan"+protocol.OIDCToken, strings.NewReader(`{"grant_type":"authorization_code"}`))
	r.Header.Set("Content-Type", "application/json")
	r.RemoteAddr = "192.0.2.4:40000"
	w := httptest.NewRecorder()
	_ = x.h.ServeHTTP(w, r, handlerFunc(func(http.ResponseWriter, *http.Request) error { return nil }))
	if w.Code != 400 {
		t.Fatalf("token with JSON: %d", w.Code)
	}
}
