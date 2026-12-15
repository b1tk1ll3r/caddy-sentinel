package core

// Sign-in by e-mail ("magic link"): access accounts with an e-mail address
// request a link that signs them in without a password. The mail also
// carries a code for the waiting page, so a link read on the phone can
// sign in the browser on the desktop. It counts as one factor: an account
// with a second factor (or a policy that requires one) still needs it.

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/big"
	"net/url"
	"strings"
	"time"

	"github.com/b1tk1ll3r/caddy-sentinel/panel/internal/store"
	"github.com/b1tk1ll3r/caddy-sentinel/sentinel/protocol"
)

var magicLock = &lockout{fail: map[string][]time.Time{}}

// magicMailer sends the sign-in mail (replaced in tests).
var magicMailer = sendMail

// magicAvailable: switched on in the settings and mail can be sent.
func (e *Engine) magicAvailable() bool {
	s := e.Settings()
	return s.SelfService.MagicLink && s.SMTP.Host != "" && s.SMTP.From != ""
}

func (e *Engine) magicMinutes() int {
	m := e.Settings().SelfService.MagicMinutes
	if m <= 0 {
		return 15
	}
	return min(max(m, 5), 60)
}

func magicHash(kind, v string) string {
	sum := sha256.Sum256([]byte("sentinel-magic-" + kind + ":" + v))
	return hex.EncodeToString(sum[:])
}

// magicCode: eight digits, typed on the waiting page.
func magicCode() string {
	n, _ := rand.Int(rand.Reader, big.NewInt(100000000))
	return fmt.Sprintf("%08d", n.Int64())
}

// magicAllowed: the policy offers the sign-in by e-mail.
func (e *Engine) magicAllowed(a protocol.AuthPolicy) bool {
	return e.magicAvailable() && !a.NoMagicLink && protocol.SourceAllowed(a, "local")
}

func (e *Engine) magicLink(req protocol.AuthRequest, pol *PolicyDoc) *protocol.AuthResponse {
	invalid := deny("Der Link oder Code ist ungültig, abgelaufen oder wurde schon benutzt. Bitte einen neuen anfordern.")
	switch req.Step {
	case "magic_request":
		a := protocol.EffectiveAuth(pol.Auth, pol.RuleByID(req.Rule))
		if !a.Enabled || !e.magicAllowed(a) {
			return deny("Die Anmeldung per E-Mail ist für diese Seite nicht eingerichtet.")
		}
		return e.magicRequest(req)
	case "magic_check", "magic":
		m, err := e.Store.MagicLinkByHash(magicHash("link", req.Ticket))
		if err != nil {
			return invalid
		}
		return e.magicRedeem(req, pol, m, req.Step == "magic_check", "E-Mail-Link")
	case "magic_code":
		m, err := e.Store.MagicLinkByTicket(magicHash("ticket", req.Ticket))
		if err != nil {
			return invalid
		}
		tries, ok := e.Store.MagicCodeTry(m.Hash)
		if !ok {
			return invalid
		}
		code := strings.ReplaceAll(strings.TrimSpace(req.Code), " ", "")
		if magicHash("code", m.Ticket+":"+code) != m.CodeHash {
			e.access(req, m.Username, "fail", "E-Mail-Code falsch")
			res := deny("Der Code stimmt nicht. Bitte den Code aus der neuesten E-Mail eingeben.")
			if tries < store.MaxMagicCodeTries {
				res.Ticket = req.Ticket // stay on the waiting page
			} else {
				res.Message = "Zu viele falsche Codes – bitte einen neuen Link anfordern."
			}
			return res
		}
		return e.magicRedeem(req, pol, m, false, "E-Mail-Code")
	}
	return deny("Unbekannter Schritt.")
}

// magicRequest sends the mail. The answer never tells whether an account
// exists: it always carries a ticket for the waiting page.
func (e *Engine) magicRequest(req protocol.AuthRequest) *protocol.AuthResponse {
	ticket := RandomToken(24)
	generic := &protocol.AuthResponse{Status: "ok", Ticket: ticket,
		Message: fmt.Sprintf("Wenn es ein passendes Zugangskonto mit E-Mail-Adresse gibt, ist eine E-Mail mit Anmeldelink und Code unterwegs. Beides gilt %d Minuten und nur einmal.", e.magicMinutes())}
	in := strings.TrimSpace(req.Username)
	if in == "" {
		return deny("Bitte Benutzername oder E-Mail-Adresse eingeben.")
	}
	key := strings.ToLower(in)
	if magicLock.locked(key, req.IP, 3, 15*time.Minute) {
		return generic // quietly: no hint whether the account exists
	}
	magicLock.add(key, req.IP)
	var u *store.DirUser
	if strings.Contains(in, "@") {
		u, _ = e.Store.LocalAccountByEmail(in)
	}
	if u == nil {
		if x, err := e.Store.DirUser(in); err == nil && x.Source == store.SourceLocal {
			u = x
		}
	}
	if u == nil || u.Email == "" || u.Disabled || (u.Expires > 0 && u.Expires <= time.Now().Unix()) {
		e.access(req, key, "magic", "Anmeldelink angefordert – kein passendes Konto mit E-Mail")
		return generic
	}
	if e.Store.RecentMagicLinks(u.Username, time.Now().Add(-15*time.Minute).Unix()) >= 3 {
		e.access(req, u.Username, "magic", "Anmeldelink angefordert – Grenze erreicht (3 in 15 Minuten)")
		return generic
	}
	// links only to hosts Caddy serves by name (not to whatever Host a
	// client sent to a catch-all site)
	if !e.siteHostKnown(req.Inst, req.Host) {
		e.access(req, u.Username, "magic", "Anmeldelink abgelehnt – Host „"+truncateStr(req.Host, 80)+"“ ist keine konfigurierte Site")
		return generic
	}
	tok, code := RandomToken(24), magicCode()
	th := magicHash("ticket", ticket)
	rd := req.RD
	if !strings.HasPrefix(rd, "/") || strings.HasPrefix(rd, "//") || len(rd) > 2048 {
		rd = "/"
	}
	minutes := e.magicMinutes()
	if err := e.Store.CreateMagicLink(store.MagicLink{Hash: magicHash("link", tok), Ticket: th, CodeHash: magicHash("code", th+":"+code),
		Username: u.Username, Host: req.Host, Policy: req.Policy, Rule: req.Rule, RD: rd, IP: req.IP, UA: truncateStr(req.UA, 300),
		Expires: time.Now().Add(time.Duration(minutes) * time.Minute).Unix()}); err != nil {
		e.log.Warn("magic link", "err", err)
		return generic
	}
	link := resetOrigin(req) + "/.sentinel/auth/magic?t=" + url.QueryEscape(tok)
	name := u.Display
	if name == "" {
		name = u.Username
	}
	from := req.IP
	if d := deviceLabel(req.UA); d != "" {
		from += ", " + d
	}
	body := fmt.Sprintf("Hallo %s,\n\nmit diesem Link meldest du dich als „%s“ auf %s an – ohne Passwort (gültig %d Minuten, nur einmal):\n%s\n\nOder gib auf der geöffneten Anmeldeseite diesen Code ein:\n\n    %s %s\n\nWenn du das nicht angefordert hast, ignoriere diese E-Mail. Ohne Link oder Code meldet sich niemand an.\nAngefordert von %s.\n",
		name, u.Username, req.Host, minutes, link, code[:4], code[4:], from)
	smtp, to, send := e.Settings().SMTP, u.Email, magicMailer
	go func() {
		if err := send(smtp, []string{to}, "Anmeldung bei "+req.Host, body); err != nil {
			e.log.Warn("magic link mail", "err", err)
			e.AddEvent(store.Event{Type: "alert", Severity: 2, Host: req.Host, Title: "Anmelde-E-Mail konnte nicht gesendet werden", Detail: mustJSONDetail(err.Error())}, false)
		}
	}()
	e.access(req, u.Username, "magic", "Anmeldelink per E-Mail angefordert")
	return generic
}

// magicRedeem continues an e-mail sign-in like a verified password: the
// account must still be valid, the site and policy the same as when it was
// requested. check only reports the account (confirmation page) – a link
// is redeemed by an explicit click, so mail scanners that open links do
// not use it up.
func (e *Engine) magicRedeem(req protocol.AuthRequest, pol *PolicyDoc, m *store.MagicLink, check bool, via string) *protocol.AuthResponse {
	invalid := deny("Der Link oder Code ist ungültig, abgelaufen oder wurde schon benutzt. Bitte einen neuen anfordern.")
	if !strings.EqualFold(m.Host, req.Host) || m.Policy != req.Policy || pol.ID != m.Policy {
		return invalid
	}
	a := protocol.EffectiveAuth(pol.Auth, pol.RuleByID(m.Rule))
	if !a.Enabled || !e.magicAllowed(a) {
		return deny("Die Anmeldung per E-Mail ist für diese Seite nicht mehr eingerichtet.")
	}
	u, err := e.Store.DirUser(m.Username)
	if err != nil || u.Source != store.SourceLocal || u.Email == "" || u.Disabled || (u.Expires > 0 && u.Expires <= time.Now().Unix()) {
		return invalid
	}
	au := &protocol.AuthUser{Name: u.Username, Display: u.Display}
	if check {
		from := m.IP
		if d := deviceLabel(m.UA); d != "" {
			from += " (" + d + ")"
		}
		return &protocol.AuthResponse{Status: "ok", User: au, Message: "Angefordert " + time.Unix(m.Created, 0).Format("02.01.2006 15:04") + " von " + from + "."}
	}
	if ok, _ := e.Store.UseMagicLink(m.Hash); !ok {
		return invalid
	}
	// the stored target and path rule decide (an OIDC authorization may
	// ask for a second factor)
	req.Rule, req.RD, req.Username = m.Rule, m.RD, u.Username
	e.idpTightenLogin(req, &a)
	// an account that has a second factor must use it – the mailbox alone
	// is no more than the password
	if e.hasSecondFactor(u) {
		a.RequireTOTP, a.TOTPSkipNetworks = true, nil
	}
	id := &DirIdentity{Username: u.Username, Display: u.Display, Email: u.Email, Groups: u.Groups}
	res := e.afterPrimary(req, a, id, via, 1)
	res.RD = m.RD
	return res
}
