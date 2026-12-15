package core

// Password policy for every password set in Sentinel (panel users, site
// accounts, self-service changes and resets): see package pwcheck.

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/b1tk1ll3r/caddy-sentinel/panel/internal/pwcheck"
)

func (e *Engine) passwordConfig() pwcheck.Config {
	e.setMu.RLock()
	c := e.pwCfg
	e.setMu.RUnlock()
	if c != nil {
		return *c
	}
	cfg := pwcheck.Default()
	_, _ = e.Store.GetSetting("passwords", &cfg)
	e.setMu.Lock()
	e.pwCfg = &cfg
	e.setMu.Unlock()
	return cfg
}

// pwClient: the same target guard as monitors and feeds also behind a
// proxy (audit M-18); redirects only to https (or back to the configured
// http mirror's host).
var pwClient = &http.Client{Timeout: 6 * time.Second,
	Transport: &http.Transport{Proxy: guardedProxy, DialContext: noMetadataDialer().DialContext},
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 3 {
			return errors.New("zu viele Weiterleitungen")
		}
		if req.URL.Scheme != "https" && !(req.URL.Scheme == "http" && req.URL.Host == via[0].URL.Host) {
			return errors.New("Weiterleitung auf unverschlüsselte Adresse abgelehnt")
		}
		return nil
	}}

// validatePasswordConfig checks and normalises the password rules (from
// the interface or a backup – audit M-13).
func validatePasswordConfig(cfgp *pwcheck.Config) error {
	cfg := *cfgp
	defer func() { *cfgp = cfg }()
	cfg.Words = cleanList(cfg.Words)
	if len(cfg.Words) > 500 {
		return errors.New("höchstens 500 Sperrwörter")
	}
	switch cfg.HIBP {
	case "", "off":
		cfg.HIBP = "off"
	case "online":
		if cfg.HIBPURL == "" {
			cfg.HIBPURL = pwcheck.DefaultRangeURL
		}
		u, err := url.Parse(cfg.HIBPURL)
		if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil {
			return errors.New("Range-API: https-URL")
		}
		// plain http only for a mirror in the own network (audit M-18)
		if u.Scheme == "http" && !internalHost(u.Hostname()) {
			return errors.New("Range-API: unverschlüsseltes http nur für einen Spiegel im eigenen Netz (private Adresse oder localhost) – sonst https")
		}
	case "file":
		if st, err := os.Stat(cfg.HIBPFile); err != nil || st.IsDir() {
			return errors.New("Hash-Datei nicht lesbar: " + cfg.HIBPFile)
		}
		if err := pwcheck.CheckFile(cfg.HIBPFile); err != nil {
			return errors.New("Hash-Datei: " + err.Error())
		}
	default:
		return errors.New("Pwned Passwords: off, online oder file")
	}
	if cfg.HIBPMin < 1 {
		cfg.HIBPMin = 1
	}
	return nil
}

// internalHost: an IP of a private/loopback range or localhost.
func internalHost(h string) bool {
	if h == "localhost" {
		return true
	}
	a, err := netip.ParseAddr(h)
	return err == nil && (a.IsPrivate() || a.IsLoopback())
}

// checkNewPassword applies the policy to a password a person chose.
func (e *Engine) checkNewPassword(ctx context.Context, pw, username string) error {
	return pwcheck.Check(ctx, e.passwordConfig(), pw, username, pwClient, func(err error) {
		if ok, _ := throttle.allow("pwcheck-unreachable", time.Hour); ok {
			e.log.Warn("password check", "err", err)
		}
	})
}

func (s *Server) passwordRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /api/settings/passwords", s.admin(s.handlePasswordPolicy))
	m.HandleFunc("PUT /api/settings/passwords", s.admin(s.handlePasswordPolicySave))
	m.HandleFunc("POST /api/settings/passwords/test", s.admin(s.handlePasswordPolicyTest))
}

func (s *Server) handlePasswordPolicy(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"config": s.e.passwordConfig(), "common_count": pwcheck.Count(), "default_url": pwcheck.DefaultRangeURL})
}

func (s *Server) handlePasswordPolicySave(w http.ResponseWriter, r *http.Request) {
	cfg := pwcheck.Default()
	if err := readJSON(r, &cfg); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := validatePasswordConfig(&cfg); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := s.e.Store.SetSetting("passwords", cfg); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.e.setMu.Lock()
	s.e.pwCfg = &cfg
	s.e.setMu.Unlock()
	writeJSON(w, 200, map[string]any{"ok": true})
}

// handlePasswordPolicyTest checks a password against the current rules
// (nothing is stored or logged).
func (s *Server) handlePasswordPolicyTest(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Password string `json:"password"`
		Username string `json:"username"`
	}
	if err := readJSON(r, &req); err != nil || req.Password == "" {
		writeErr(w, 400, "Passwort fehlt")
		return
	}
	cfg := s.e.passwordConfig()
	var warn error
	err := pwcheck.Check(r.Context(), cfg, req.Password, req.Username, pwClient, func(e error) { warn = e })
	out := map[string]any{"ok": err == nil}
	if err != nil {
		out["error"] = err.Error()
	}
	if warn != nil {
		out["warning"] = "Online-Prüfung nicht erreichbar – das Passwort würde angenommen: " + strings.TrimPrefix(warn.Error(), pwcheck.ErrUnreachable.Error()+": ")
	}
	if len(req.Password) < 10 {
		out["ok"], out["error"] = false, "Mindestens 10 Zeichen."
	}
	writeJSON(w, 200, out)
}

func init() {
	auditLabels["PUT /api/settings/passwords"] = "Passwortregeln gespeichert"
}
