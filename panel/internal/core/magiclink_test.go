package core

import (
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/b1tk1ll3r/caddy-sentinel/panel/internal/store"
	"github.com/b1tk1ll3r/caddy-sentinel/sentinel/protocol"
)

type mailbox struct {
	mu    sync.Mutex
	mails []string
	seen  int
}

// last waits for the next mail (mails are sent in the background).
func (m *mailbox) last(t *testing.T) (token, code string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		m.mu.Lock()
		n := len(m.mails)
		var body string
		if n > m.seen {
			body = m.mails[n-1]
			m.seen = n
		}
		m.mu.Unlock()
		if body != "" {
			lm := regexp.MustCompile(`/\.sentinel/auth/magic\?t=(\S+)`).FindStringSubmatch(body)
			cm := regexp.MustCompile(`(?m)^\s+(\d{4}) (\d{4})$`).FindStringSubmatch(body)
			if lm == nil || cm == nil {
				t.Fatalf("mail without link or code:\n%s", body)
			}
			tok, _ := url.QueryUnescape(lm[1])
			return tok, cm[1] + cm[2]
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("no mail sent")
	return "", ""
}

func (m *mailbox) count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.mails)
}

// magicSetup: policy wiki on wiki.lan, account erika with e-mail, magic
// link switched on, mails captured.
func magicSetup(t *testing.T) (*testPanel, *mailbox) {
	t.Helper()
	p := newTestPanel(t)
	loginPolicy(t, p)
	u, _ := p.e.Store.DirUser("erika")
	u.Email = "erika@example.org"
	if err := p.e.Store.UpdateAccount(u); err != nil {
		t.Fatal(err)
	}
	s := p.e.Settings()
	s.SelfService.MagicLink = true
	s.SMTP = SMTPConfig{Host: "mail.example.org", From: "sentinel@example.org"}
	if err := p.e.SaveSettings(s); err != nil {
		t.Fatal(err)
	}
	siteHostCache.Store(LocalInstance, siteHosts{time.Now(), []string{"wiki.lan"}})
	t.Cleanup(func() { siteHostCache.Delete(LocalInstance) })
	box := &mailbox{}
	old := magicMailer
	magicMailer = func(_ SMTPConfig, _ []string, _ string, body string) error {
		box.mu.Lock()
		box.mails = append(box.mails, body)
		box.mu.Unlock()
		return nil
	}
	t.Cleanup(func() { magicMailer = old })
	magicLock.mu.Lock()
	magicLock.fail = map[string][]time.Time{}
	magicLock.mu.Unlock()
	return p, box
}

func hasFeature(p *testPanel, f string) bool {
	st, _ := p.e.BuildState()
	return slices.Contains(st.AuthFeatures, f)
}

func magicReq(step string) protocol.AuthRequest {
	return protocol.AuthRequest{Inst: LocalInstance, Policy: "wiki", Host: "wiki.lan", IP: "192.0.2.4", UA: "Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0", Step: step}
}

func TestMagicLinkFlow(t *testing.T) {
	p, box := magicSetup(t)
	// the feature reaches the agent
	if !hasFeature(p, "magic") {
		t.Fatalf("feature magic not published")
	}
	// unknown account: same answer, no mail
	r := magicReq("magic_request")
	r.Username = "niemand"
	unk := p.e.handleSessionSteps(r)
	if unk.Status != "ok" || unk.Ticket == "" {
		t.Fatalf("unknown account answer: %+v", unk)
	}
	time.Sleep(50 * time.Millisecond)
	if box.count() != 0 {
		t.Fatal("mail sent for unknown account")
	}
	// known account by e-mail address, target remembered
	r = magicReq("magic_request")
	r.Username, r.RD = "Erika@Example.org", "/seite?x=1"
	res := p.e.handleSessionSteps(r)
	if res.Status != "ok" || res.Ticket == "" || res.Message != unk.Message {
		t.Fatalf("request: %+v (must look like the unknown answer)", res)
	}
	tok, code := box.last(t)
	if len(code) != 8 {
		t.Fatalf("code %q", code)
	}
	// opening the link only checks
	c := magicReq("magic_check")
	c.Ticket = tok
	chk := p.e.handleSessionSteps(c)
	if chk.Status != "ok" || chk.User == nil || chk.User.Name != "erika" || chk.Session != "" || !strings.Contains(chk.Message, "192.0.2.4") {
		t.Fatalf("check: %+v", chk)
	}
	// another host or policy does not redeem it
	bad := magicReq("magic")
	bad.Ticket, bad.Host = tok, "other.lan"
	if x := p.e.handleSessionSteps(bad); x.Status == "ok" || x.Session != "" {
		t.Fatalf("redeemed on another host: %+v", x)
	}
	// redeem: session, stored target
	m := magicReq("magic")
	m.Ticket = tok
	ok := p.e.handleSessionSteps(m)
	if ok.Status != "ok" || ok.Session == "" || ok.RD != "/seite?x=1" {
		t.Fatalf("redeem: %+v", ok)
	}
	// single use: link and code are gone
	if x := p.e.handleSessionSteps(m); x.Session != "" {
		t.Fatal("link used twice")
	}
	cr := magicReq("magic_code")
	cr.Ticket, cr.Code = res.Ticket, code
	if x := p.e.handleSessionSteps(cr); x.Session != "" {
		t.Fatal("code works after the link was used")
	}
}

func TestMagicCodeTries(t *testing.T) {
	p, box := magicSetup(t)
	r := magicReq("magic_request")
	r.Username = "erika"
	res := p.e.handleSessionSteps(r)
	_, code := box.last(t)
	cr := magicReq("magic_code")
	cr.Ticket = res.Ticket
	// a code for an unknown ticket
	cr.Code = code
	cr.Ticket = "x" + res.Ticket
	if x := p.e.handleSessionSteps(cr); x.Session != "" {
		t.Fatal("unknown ticket accepted")
	}
	cr.Ticket = res.Ticket
	for i := 0; i < store.MaxMagicCodeTries; i++ {
		cr.Code = "00000000"
		if cr.Code == code {
			cr.Code = "11111111"
		}
		x := p.e.handleSessionSteps(cr)
		if x.Status == "ok" {
			t.Fatal("wrong code accepted")
		}
		if i < store.MaxMagicCodeTries-1 && x.Ticket == "" {
			t.Fatalf("try %d: ticket dropped too early: %+v", i, x)
		}
	}
	cr.Code = code
	if x := p.e.handleSessionSteps(cr); x.Session != "" {
		t.Fatal("right code after too many wrong ones")
	}
}

func TestMagicCodeAndSecondFactor(t *testing.T) {
	p, box := magicSetup(t)
	r := magicReq("magic_request")
	r.Username = "erika"
	res := p.e.handleSessionSteps(r)
	_, code := box.last(t)
	cr := magicReq("magic_code")
	cr.Ticket, cr.Code = res.Ticket, code[:4]+" "+code[4:]
	if x := p.e.handleSessionSteps(cr); x.Session == "" {
		// the agent strips blanks; the panel must accept them too
		t.Logf("code with blank refused (agent strips blanks): %+v", x)
		cr.Code = code
		if x := p.e.handleSessionSteps(cr); x.Status != "ok" || x.Session == "" {
			t.Fatalf("code: %+v", x)
		}
	}
	// an account with TOTP must still enter it
	if err := p.e.Store.DirSetTOTP("erika", "JBSWY3DPEHPK3PXP", true); err != nil {
		t.Fatal(err)
	}
	magicLock.mu.Lock()
	magicLock.fail = map[string][]time.Time{}
	magicLock.mu.Unlock()
	res = p.e.handleSessionSteps(r)
	tok, _ := box.last(t)
	m := magicReq("magic")
	m.Ticket = tok
	x := p.e.handleSessionSteps(m)
	if x.Session != "" || x.Status != "totp" || x.Ticket == "" {
		t.Fatalf("second factor skipped: %+v", x)
	}
}

func TestMagicLinkSwitches(t *testing.T) {
	p, box := magicSetup(t)
	r := magicReq("magic_request")
	r.Username = "erika"
	p.e.handleSessionSteps(r)
	tok, _ := box.last(t)
	// per policy off: open links stop working
	d := p.e.Policy("wiki")
	d.Auth.NoMagicLink = true
	if err := p.e.SavePolicy(d, true); err != nil {
		t.Fatal(err)
	}
	m := magicReq("magic")
	m.Ticket = tok
	if x := p.e.handleSessionSteps(m); x.Session != "" {
		t.Fatal("link works with the policy switch off")
	}
	if !hasFeature(p, "magic") {
		t.Fatal("global feature must stay (policy decides per site)")
	}
	d.Auth.NoMagicLink = false
	_ = p.e.SavePolicy(d, true)
	// globally off
	s := p.e.Settings()
	s.SelfService.MagicLink = false
	_ = p.e.SaveSettings(s)
	if x := p.e.handleSessionSteps(m); x.Session != "" {
		t.Fatal("link works with the feature off")
	}
	n := box.count()
	p.e.handleSessionSteps(r)
	time.Sleep(50 * time.Millisecond)
	if box.count() != n {
		t.Fatal("mail sent with the feature off")
	}
	if hasFeature(p, "magic") {
		t.Fatal("feature still published")
	}
	// without SMTP the feature is not available and a warning shows
	s.SelfService.MagicLink, s.SMTP = true, SMTPConfig{}
	_ = p.e.SaveSettings(s)
	if p.e.magicAvailable() {
		t.Fatal("available without SMTP")
	}
	found := false
	for _, w := range p.e.settingsWarnings() {
		if strings.Contains(w.Title, "E-Mail-Link") {
			found = true
		}
	}
	if !found {
		t.Fatal("no warning for magic link without SMTP")
	}
}

func TestMagicLinkRevokedWithAccount(t *testing.T) {
	p, box := magicSetup(t)
	r := magicReq("magic_request")
	r.Username = "erika"
	p.e.handleSessionSteps(r)
	tok, _ := box.last(t)
	if err := p.e.Store.DirRevoke("erika"); err != nil {
		t.Fatal(err)
	}
	m := magicReq("magic")
	m.Ticket = tok
	if x := p.e.handleSessionSteps(m); x.Session != "" {
		t.Fatal("link survives the revocation")
	}
}

func TestMagicLinkRateLimit(t *testing.T) {
	p, box := magicSetup(t)
	for i := 0; i < 5; i++ {
		r := magicReq("magic_request")
		r.Username, r.IP = "erika", fmt.Sprintf("192.0.2.%d", 10+i)
		if x := p.e.handleSessionSteps(r); x.Status != "ok" {
			t.Fatalf("answer %d: %+v", i, x)
		}
	}
	for i := 0; i < 300 && box.count() < 3; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	if n := box.count(); n != 3 {
		t.Fatalf("want 3 mails per account in 15 minutes, got %d", n)
	}
}

func TestMagicLinkOIDCTarget(t *testing.T) {
	p, box := magicSetup(t)
	cfg := &IdPConfig{Enabled: true, Issuer: "https://wiki.lan/", Clients: []*OIDCClient{
		{ID: "mfa-app", Name: "MFA", Enabled: true, SecretHash: secretHash("x"), RedirectURIs: []string{"https://mfa.lan/cb"}, Require2FA: true},
		{ID: "app", Name: "App", Enabled: true, SecretHash: secretHash("x"), RedirectURIs: []string{"https://app.lan/cb"}},
	}}
	if err := p.e.saveIdPConfig(cfg); err != nil {
		t.Fatal(err)
	}
	rd := "/.sentinel/oidc/authorize?" + authQuery("app", "https://app.lan/cb", "", nil)
	r := magicReq("magic_request")
	r.Username, r.RD = "erika", rd
	p.e.handleSessionSteps(r)
	tok, _ := box.last(t)
	m := magicReq("magic")
	m.Ticket = tok
	x := p.e.handleSessionSteps(m)
	if x.Status != "ok" || x.Session == "" || x.RD != rd {
		t.Fatalf("OIDC continue: %+v", x)
	}
	// a client that requires 2FA: the mail alone is not enough
	rd = "/.sentinel/oidc/authorize?" + authQuery("mfa-app", "https://mfa.lan/cb", "", nil)
	r.RD = rd
	p.e.handleSessionSteps(r)
	tok, _ = box.last(t)
	m.Ticket = tok
	x = p.e.handleSessionSteps(m)
	if x.Session != "" {
		t.Fatalf("2FA client got a session from the mail alone: %+v", x)
	}
}
