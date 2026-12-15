package sentinel

import (
	"errors"
	"fmt"
	"html"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"go.uber.org/zap"

	"github.com/b1tk1ll3r/caddy-sentinel/sentinel/protocol"
	"github.com/b1tk1ll3r/caddy-sentinel/sentinel/wafconf"
)

func init() {
	caddy.RegisterModule(Handler{})
}

// Handler enforces Sentinel policies for a site and reports telemetry.
//
//	sentinel [<policy-id>]
//
// Without an argument the policy is chosen by the request host (as
// configured in the panel), falling back to the default policy.
type Handler struct {
	// Policy forces a specific policy ID. If the state does not contain
	// it (deleted, or limited to other instances), requests are refused
	// with 503 instead of falling back to another policy (audit H-04).
	Policy string `json:"policy,omitempty"`
	// MaxStateAge overrides the global max_state_age for this site.
	MaxStateAge caddy.Duration `json:"max_state_age,omitempty"`

	core *core
	log  *zap.Logger
}

func (Handler) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.sentinel",
		New: func() caddy.Module { return new(Handler) },
	}
}

func (h *Handler) Provision(ctx caddy.Context) error {
	appIface, err := ctx.App("sentinel")
	if err != nil {
		return fmt.Errorf("loading sentinel app: %v", err)
	}
	h.core = appIface.(*App).core
	h.log = ctx.Logger()
	label := h.Policy
	if label == "" {
		label = "auto"
	}
	h.core.sites.Store(label, struct{}{})
	return nil
}

type reqInfo struct {
	rec    protocol.Request
	start  time.Time
	policy *cpolicy
	secRel bool
	html   bool        // browser navigation: answer blocks with an HTML page
	wafTx  *wafconf.Tx // open WAF transaction for response inspection
	device string      // approved device the request came from (device approval)
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	c := h.core
	start := time.Now()
	clientIP, _ := caddyhttp.GetVar(r.Context(), caddyhttp.ClientIPVarKey).(string)
	if clientIP == "" {
		clientIP, _, _ = net.SplitHostPort(r.RemoteAddr)
	}
	addr := parseAddr(clientIP)
	host := truncate(hostOnly(r.Host), 253)

	// Match rules against the path the backend will resolve: "/a/../b",
	// "//b" and "/./b" all mean "/b" to file servers, PHP and most proxies.
	// Only rewritten when needed, so encoded paths stay untouched.
	if cp := canonicalPath(r.URL.Path); cp != r.URL.Path {
		r.URL.Path, r.URL.RawPath = cp, ""
	}
	// identity headers only ever come from Sentinel's own login – for every
	// host, policy and source, also in their "Remote_User" spelling
	stripAuthHeaders(r)

	info := &reqInfo{start: start, html: wantsHTML(r) && r.Method != http.MethodHead}
	info.rec = protocol.Request{
		T:       start.UnixMilli(),
		Host:    host,
		Method:  r.Method,
		Path:    truncate(r.URL.Path, 512),
		IP:      addr.String(),
		UA:      truncate(r.UserAgent(), 256),
		Referer: truncate(refererFor(r.Referer()), 256),
		Proto:   r.Proto,
		TLS:     protocol.TLSLabel(r.TLS),
	}
	switch la := r.Context().Value(http.LocalAddrContextKey).(type) {
	case *net.TCPAddr:
		info.rec.Port = la.Port
	case *net.UDPAddr:
		info.rec.Port = la.Port
	}

	st := c.state.Load()
	if st == nil {
		if c.failClosed.Load() && !isACME(r.URL.Path) {
			info.rec.Why = "Sentinel hat noch keinen Zustand vom Panel (fail closed)"
			return h.finish(w, info, http.StatusServiceUnavailable, protocol.ActionStale, "sentinel has no state yet", 0)
		}
		return h.passThrough(w, r, next, info)
	}
	if maxAge := h.maxStateAge(); maxAge > 0 && !isACME(r.URL.Path) {
		if age := c.stateAge(start); age > maxAge {
			info.rec.Why = fmt.Sprintf("Zustand veraltet: Panel seit %s nicht erreicht (Grenze %s)", age.Round(time.Second), maxAge)
			return h.finish(w, info, http.StatusServiceUnavailable, protocol.ActionStale, "sentinel state is stale", 0)
		}
	}
	if st.raw.Telemetry.ReportQuery {
		info.rec.Query = truncate(protocol.RedactQuery(r.URL.Path, r.URL.RawQuery), 512)
		if ref := r.Referer(); ref != "" {
			if u, err := url.Parse(ref); err == nil && u.RawQuery != "" {
				u.RawQuery = protocol.RedactQuery(u.Path, u.RawQuery)
				info.rec.Referer = truncate(u.String(), 256)
			}
		}
	}

	if g := c.geo.Load(); g != nil && addr.IsValid() {
		gr, ok := c.geoCache.Get(addr)
		if !ok {
			gr = g.Lookup(addr)
			c.geoCache.Put(addr, gr)
		}
		info.rec.Country, info.rec.ASN, info.rec.ASOrg = gr.Country, gr.ASN, truncate(gr.ASOrg, 80)
	}

	pol := st.policyFor(host, h.Policy)
	if h.Policy != "" && pol == nil && !isACME(r.URL.Path) {
		// explicit policy missing: never silently fall back to a weaker one
		info.rec.Policy = h.Policy
		info.rec.Why = "Policy „" + truncate(h.Policy, 64) + "“ fehlt im Zustand dieser Instanz"
		return h.finish(w, info, http.StatusServiceUnavailable, protocol.ActionPolicyMissing, "sentinel policy missing", 0)
	}
	info.policy = pol
	if pol != nil {
		info.rec.Policy = pol.p.ID
	}

	// device reports: on every Sentinel site, also from trusted networks
	// (the device approval is about the address the report comes from)
	if r.URL.Path == protocol.DevicePath {
		if b, ok := st.banned(addr, start.Unix()); ok {
			return h.block(w, info, pol, protocol.ActionBanned, b.Reason, http.StatusForbidden)
		}
		return h.serveDevice(w, r, info, st, addr)
	}

	// trusted sources bypass everything – except Sentinel's own pages:
	// people in trusted networks still sign in to applications (OIDC) and
	// open their account page
	if _, ok := st.trusted.lookup(addr); ok {
		if pol != nil && pol.p.Enabled && !badPath(r.URL.Path) {
			if isOIDCRequest(st, host, r.URL.Path) {
				return h.serveOIDC(w, r, info, st, pol, addr)
			}
			if pol.anyAuth && strings.HasPrefix(r.URL.Path, authPrefix) {
				return h.serveAuth(w, r, info, st, pol, addr)
			}
		}
		return h.passThrough(w, r, next, info)
	}

	now := start.Unix()
	// IPS: global bans
	if b, ok := st.banned(addr, now); ok {
		return h.block(w, info, pol, protocol.ActionBanned, b.Reason, http.StatusForbidden)
	}
	if v, ok := c.localBans.Load(localBanKey(st, addr)); ok && v.(int64) >= now {
		return h.block(w, info, pol, protocol.ActionBanned, "rate limit ban", http.StatusForbidden)
	}

	if pol == nil || !pol.p.Enabled {
		return h.passThrough(w, r, next, info)
	}
	if badPath(r.URL.Path) {
		// segments that Java servers ("..;"), Windows ("\\") or C code (NUL)
		// resolve differently than the rules below see them
		info.rec.Why = "Pfad mit „..;“, „\\“ oder NUL"
		return h.block(w, info, pol, protocol.ActionPathBlock, "bad request path", http.StatusBadRequest)
	}
	if pol.broken && !isACME(r.URL.Path) {
		// a restricting rule could not be compiled and there is no earlier
		// version of it: fail closed instead of leaving the area open
		info.rec.Why = "Regel der Policy fehlerhaft: " + pol.brokenWhy
		return h.finish(w, info, http.StatusServiceUnavailable, protocol.ActionPathBlock, "service unavailable", 0)
	}
	p := pol.p

	if r.URL.Path == challengePath && r.Method == http.MethodPost {
		return h.verifyChallenge(w, r, info, st, pol, addr.String())
	}

	// path rules (exceptions, areas with/without login, API keys …)
	var rule *protocol.CompiledRule
	var pr *protocol.PathRule
	// Sentinel's own pages (login, challenge) are checked against the rule
	// of their target in serveAuth; everything else under /.sentinel/ goes
	// through the rules like any other path.
	own := pol.anyAuth && strings.HasPrefix(r.URL.Path, authPrefix)
	if len(pol.rules) > 0 && !own {
		rule = protocol.MatchRequest(pol.rules, r.URL.Path, r.Method, addr)
	}
	// testMark records what a check in test mode would have done; the first
	// such decision is kept, the request continues.
	testMark := func(action, detail, why string) {
		if strings.HasPrefix(info.rec.Action, protocol.TestPrefix) {
			return
		}
		info.rec.Action, info.rec.Detail, info.rec.Why = protocol.TestPrefix+action, detail, why
		info.secRel = true
	}
	apiKeyOK := false
	if rule != nil {
		pr = rule.R
		info.rec.Rule = pr.ID
		for k, v := range pr.ResponseHeaders {
			w.Header().Set(k, v)
		}
		blocked := false
		if !rule.AllowedFrom(addr) {
			if !pr.Test {
				info.rec.Detail = pr.Name
				return h.block(w, info, pol, protocol.ActionIPDeny, "nur aus freigegebenen Netzen", http.StatusForbidden)
			}
			testMark(protocol.ActionIPDeny, pr.Name, "nur aus freigegebenen Netzen")
			blocked = true
		}
		switch pr.Action {
		case "block":
			if !pr.Test {
				info.rec.Detail = pr.Name
				return h.block(w, info, pol, protocol.ActionPathBlock, "blocked by path rule", http.StatusForbidden)
			}
			testMark(protocol.ActionPathBlock, pr.Name, "")
			blocked = true
		case "redirect":
			return h.redirect(w, r, info, pr)
		}
		if rule.HasAPIKeys() && !blocked {
			if !rule.CheckAPIKey(r.Header.Get(rule.KeyHeader())) {
				if !pr.Test {
					info.rec.Detail = pr.Name
					if strings.EqualFold(rule.KeyHeader(), "Authorization") {
						w.Header().Set("WWW-Authenticate", `Bearer realm="`+info.rec.Host+`"`)
					}
					return h.finish(w, info, http.StatusUnauthorized, protocol.ActionAPIKey, "API key required ("+rule.KeyHeader()+")", 0)
				}
				testMark(protocol.ActionAPIKey, pr.Name, "Header "+rule.KeyHeader())
			} else {
				apiKeyOK = true
				// the key is Sentinel's credential, not the backend's
				r.Header.Del(rule.KeyHeader())
			}
		}
	}
	allow := pr != nil && pr.Action == "allow"

	if p.MaintenanceActive(now) && !allow && (pr == nil || !pr.SkipMaintenance) {
		if _, ok := pol.maintAllow.lookup(addr); !ok {
			msg := p.MaintenanceMessage
			if msg == "" {
				msg = "Wartungsarbeiten – bitte später erneut versuchen."
			}
			retry := 300
			if p.MaintenanceUntil > 0 {
				msg += " Voraussichtlich wieder erreichbar ab " + localTime(p.MaintenanceUntil) + "."
				if d := int(p.MaintenanceUntil - now); d > 0 && d < 86400 {
					retry = d
				}
			}
			w.Header().Set("Retry-After", strconv.Itoa(retry))
			return h.finish(w, info, http.StatusServiceUnavailable, protocol.ActionMaintenance, msg, 0)
		}
	}

	if !pol.deny.empty() {
		if entry, ok := pol.deny.lookup(addr); ok {
			if !p.Test.IP {
				info.rec.Why = "Eintrag " + entry
				return h.block(w, info, pol, protocol.ActionIPDeny, "deny list", http.StatusForbidden)
			}
			testMark(protocol.ActionIPDeny, "deny list", "Eintrag "+entry)
		}
	}
	if p.IP.Mode == "allowlist" && !allow {
		if _, ok := pol.allow.lookup(addr); !ok {
			if !p.Test.IP {
				return h.block(w, info, pol, protocol.ActionIPDeny, "not in allow list", http.StatusForbidden)
			}
			testMark(protocol.ActionIPDeny, "not in allow list", "")
		}
	}
	// device approval: only addresses of approved devices (instead of, in
	// addition to or as an alternative to the login). Machine endpoints of
	// the OpenID Provider stay reachable for the applications' servers.
	deviceLogin := false
	if dm := p.Devices.Mode; dm != protocol.DeviceModeOff && !allow && !isACME(r.URL.Path) && !pathExempt(pol.authExempt, r.URL.Path) &&
		!(isOIDCRequest(st, host, r.URL.Path) && r.URL.Path != protocol.OIDCAuthorize && r.URL.Path != protocol.OIDCLogout) {
		dev, ok := c.deviceFor(st, addr, p.Devices.Groups, now)
		switch {
		case ok:
			// a path rule with its own login requirement (groups, users,
			// second factor, explicit login) still asks for the login
			deviceLogin = (dm == protocol.DeviceModeOnly || dm == protocol.DeviceModeOr) &&
				(pr == nil || (pr.Auth != "on" && len(pr.AuthGroups) == 0 && len(pr.AuthUsers) == 0 && pr.TOTP != "on"))
			info.device = dev.name()
		case dm == protocol.DeviceModeOr && protocol.EffectiveAuth(p.Auth, pr).Enabled:
			// the login decides (without a login the device is required)
		case p.Test.IP:
			testMark(protocol.ActionDevice, "", "kein freigegebenes Gerät")
		default:
			info.rec.Why = "Adresse keines freigegebenen Geräts"
			return h.block(w, info, pol, protocol.ActionDevice, "device not approved", http.StatusForbidden)
		}
	}
	// geo and threat-intelligence feeds
	needChallenge := false
	if !allow && (p.Geo.Mode == "deny" || p.Geo.Mode == "allow" || len(pol.asns) > 0) {
		hit, why := geoMatch(pol, info.rec.Country, info.rec.ASN)
		if hit {
			switch {
			case p.Test.Geo:
				testMark(map[bool]string{true: protocol.ActionChallenge, false: protocol.ActionGeo}[p.Geo.Action == "challenge"], why, "")
			case p.Geo.Action == "challenge":
				info.rec.Detail = why
				needChallenge = true
			default:
				info.rec.Detail = why
				return h.block(w, info, pol, protocol.ActionGeo, why, http.StatusForbidden)
			}
		}
	}
	for _, fr := range p.FeedRules {
		if allow {
			break
		}
		set := c.feedSet(fr.Feed)
		if set == nil || !set.Contains(addr) {
			continue
		}
		switch {
		case fr.Action == "block" && p.Test.Geo:
			testMark(protocol.ActionFeed, fr.Feed, "")
		case fr.Action == "block":
			info.rec.Detail = fr.Feed
			return h.block(w, info, pol, protocol.ActionFeed, "feed "+fr.Feed, http.StatusForbidden)
		case fr.Action == "challenge" && p.Test.Geo:
			testMark(protocol.ActionChallenge, fr.Feed, "Feed-Treffer")
		case fr.Action == "challenge":
			needChallenge = true
			info.rec.Detail = fr.Feed
		default:
			if info.rec.Action == "" {
				info.rec.Action, info.rec.Detail = protocol.ActionFeedMatch, fr.Feed
			}
			info.secRel = true
		}
	}

	if len(pol.methods) > 0 && !pol.methods[r.Method] && !allow {
		if !p.Test.Filters {
			w.Header().Set("Allow", strings.Join(p.AllowedMethods, ", "))
			return h.finish(w, info, http.StatusMethodNotAllowed, protocol.ActionMethod, "method not allowed", 0)
		}
		testMark(protocol.ActionMethod, "method not allowed", "")
	}
	if len(pol.uas) > 0 && !allow {
		ua := strings.ToLower(r.UserAgent())
		for _, s := range pol.uas {
			if strings.Contains(ua, s) {
				if !p.Test.Filters {
					return h.block(w, info, pol, protocol.ActionUserAgent, "user agent: "+s, http.StatusForbidden)
				}
				testMark(protocol.ActionUserAgent, "user agent: "+s, "")
				break
			}
		}
	}
	pathVariants := protocol.MatchVariants(r.URL.Path)
	hasPrefix := func(p string) bool {
		for _, v := range pathVariants {
			if strings.HasPrefix(v, p) {
				return true
			}
		}
		return false
	}
	for _, hp := range pol.honeypots {
		if allow {
			break
		}
		if hasPrefix(hp) {
			if !p.Test.Filters {
				info.rec.Detail = hp
				return h.finish(w, info, http.StatusNotFound, protocol.ActionHoneypot, "Not Found", 0)
			}
			testMark(protocol.ActionHoneypot, hp, "")
			break
		}
	}
	if p.MaxBodyBytes > 0 {
		if r.ContentLength > p.MaxBodyBytes {
			why := fmt.Sprintf("%d Bytes > erlaubt %d Bytes", r.ContentLength, p.MaxBodyBytes)
			if !p.Test.Filters {
				info.rec.Why = why
				return h.finish(w, info, http.StatusRequestEntityTooLarge, protocol.ActionBodyLimit, "request body too large", 0)
			}
			testMark(protocol.ActionBodyLimit, "", why)
		} else if !p.Test.Filters {
			r.Body = http.MaxBytesReader(w, r.Body, p.MaxBodyBytes)
		}
	}

	// AI/SEO crawlers and fake search engine bots
	if bp := p.Bots; !allow && (bp.VerifySearch || (bp.AI != "" && bp.AI != "allow") || (bp.SEO != "" && bp.SEO != "allow")) {
		if b := protocol.ClassifyBot(r.UserAgent()); b != nil {
			act := ""
			switch b.Class {
			case "ai":
				act = bp.AI
			case "seo":
				act = bp.SEO
			case "search":
				if bp.VerifySearch {
					if ok, host := c.bots.verify(addr, b); !ok {
						why := "gibt sich als " + b.Name + " aus, Reverse-DNS passt nicht"
						if host != "" {
							why += " (" + host + ")"
						}
						if p.Test.Filters {
							testMark(protocol.ActionBotFake, b.Name, why)
						} else {
							info.rec.Detail, info.rec.Why = b.Name, why
							return h.block(w, info, pol, protocol.ActionBotFake, "fake crawler", http.StatusForbidden)
						}
					}
				}
			}
			label := map[string]string{"ai": "KI-Crawler", "seo": "SEO-Crawler"}[b.Class]
			switch act {
			case "block":
				if p.Test.Filters {
					testMark(protocol.ActionBot, b.Name, label)
				} else {
					info.rec.Detail, info.rec.Why = b.Name, label+" gesperrt (Bot-Einstellungen der Policy)"
					return h.block(w, info, pol, protocol.ActionBot, label+" blocked", http.StatusForbidden)
				}
			case "limit":
				n := bp.LimitPerMinute
				if n <= 0 {
					n = 10
				}
				if ok, _, retry := c.rl.allow(p.ID+"|bot|"+b.Name+"|"+rlClient(addr), n, time.Minute, start); !ok {
					why := fmt.Sprintf("%s: mehr als %d Anfragen pro Minute", label, n)
					if p.Test.Filters {
						testMark(protocol.ActionBotLimit, b.Name, why)
					} else {
						info.rec.Detail, info.rec.Why = b.Name, why
						w.Header().Set("Retry-After", strconv.Itoa(retry))
						return h.finish(w, info, http.StatusTooManyRequests, protocol.ActionBotLimit, "too many requests", 0)
					}
				}
			}
		}
	}

	// rate limits
	skipRL := allow || (pr != nil && pr.SkipRateLimits)
	userKey, userKeyDone := "", false
	for _, l := range pol.rateLimits {
		if skipRL {
			break
		}
		if !l.matches(r) {
			continue
		}
		if l.rl.Key == "user" && !userKeyDone {
			userKeyDone = true
			if sess := st.session(r, pol, host, addr.String(), start); sess != nil {
				userKey = sess.U
			} else if t := st.token(bearer(r), now); t != nil {
				userKey = t.User
			}
		}
		key := l.key(p.ID, rlClient(addr), userKey, r)
		if key == "" {
			continue
		}
		ok, _, retry := c.rl.allow(key, l.rl.Requests, l.window, start)
		if ok {
			continue
		}
		why := fmt.Sprintf("mehr als %d Anfragen in %s (gezählt pro %s)", l.rl.Requests, l.window, rlKeyLabel(l.rl.Key))
		if l.rl.Test {
			act := protocol.ActionRateLimit
			_, never := st.neverBan.lookup(addr)
			if l.rl.Action == "ban" && l.rl.Key != "global" && !never {
				act = protocol.ActionRateBan
			}
			testMark(act, l.rl.Name, why)
			continue
		}
		info.rec.Detail = l.rl.Name
		info.rec.Why = why
		w.Header().Set("Retry-After", strconv.Itoa(retry))
		_, never := st.neverBan.lookup(addr)
		if l.rl.Action == "ban" && l.rl.Key != "global" && !never {
			secs := l.rl.BanSeconds
			if secs <= 0 {
				secs = 600
			}
			c.localBans.Store(localBanKey(st, addr), now+int64(secs))
			info.rec.Detail = fmt.Sprintf("%s|%d", l.rl.Name, secs)
			return h.finish(w, info, http.StatusTooManyRequests, protocol.ActionRateBan, "too many requests", 0)
		}
		return h.finish(w, info, http.StatusTooManyRequests, protocol.ActionRateLimit, "too many requests", 0)
	}

	// OpenID Provider on the issuer host: after bans, rules, filters and
	// rate limits, before the bot challenge (applications call the token
	// endpoint server to server) and the login gate (own authentication)
	if isOIDCRequest(st, host, r.URL.Path) {
		return h.serveOIDC(w, r, info, st, pol, addr)
	}

	// bot challenge
	chMode := p.Challenge.Mode
	if pr != nil && pr.Challenge != "" {
		chMode = pr.Challenge
	}
	if allow || (pr != nil && pr.Challenge == "off") {
		needChallenge, chMode = false, "off"
	}
	if st.secret != nil && (needChallenge || chMode == "always" || (chMode == "suspicious" && st.challenged(addr, now))) && !pathExempt(pol.exempt, r.URL.Path) && !isACME(r.URL.Path) {
		if !validPass(r, st.secret, addr.String(), challengeScope(pol, host), start) {
			switch {
			case needChallenge && info.rec.Detail != "":
				info.rec.Why = "Geo/Feed-Treffer: " + info.rec.Detail
			case chMode == "always":
				info.rec.Why = "Challenge für alle Besucher aktiv"
			default:
				info.rec.Why = "IP vom IDS als verdächtig markiert"
			}
			if !challengeAccepts(r) {
				info.rec.Detail = "kein Browser-Request"
				return h.block(w, info, pol, protocol.ActionChallenge, "challenge required", http.StatusForbidden)
			}
			diff := challengeDifficulty(pol)
			n := renderChallenge(w, newToken(st.secret, addr.String(), challengeScope(pol, host), diff, start), diff, r.URL.RequestURI())
			info.rec.Status, info.rec.Action, info.rec.Bytes = http.StatusForbidden, protocol.ActionChallenge, int64(n)
			info.rec.Dur = float64(time.Since(start).Microseconds()) / 1000
			c.report(info.rec, true)
			return nil
		}
	}

	// site login (AD/LDAP + TOTP)
	if pol.anyAuth {
		if strings.HasPrefix(r.URL.Path, authPrefix) {
			return h.serveAuth(w, r, info, st, pol, addr)
		}
	}
	if eff := protocol.EffectiveAuth(p.Auth, pr); eff.Enabled && !apiKeyOK && !deviceLogin {
		if handled, err := h.authGate(w, r, info, st, pol, addr, eff); handled {
			return err
		}
	}
	if deviceLogin && info.rec.User == "" && info.device != "" {
		info.rec.User = "Gerät " + truncate(info.device, 80)
	}

	// WAF
	wafMode := pol.wafMode
	if pr != nil && pr.WAF != "" {
		wafMode = pr.WAF
	}
	if allow {
		wafMode = "off"
	}
	if pol.waf != nil && (wafMode == "detect" || wafMode == "block") {
		res, tx, err := wafconf.InspectKeep(pol.waf, r, addr.String(), p.WAF.InspectResponse)
		info.wafTx = tx
		if err != nil && !res.Interrupted {
			// the request could not be inspected completely (body read or
			// spool error): in block mode it is never passed on unchecked
			// (audit H-05); detect mode reports it
			h.log.Debug("sentinel: waf inspection error", zap.Error(err))
			info.rec.Why = "WAF-Prüfung fehlgeschlagen: " + truncate(err.Error(), 120)
			info.secRel = true
			if wafMode == "block" {
				if tx != nil {
					tx.Close()
					info.wafTx = nil
				}
				return h.finish(w, info, http.StatusBadRequest, protocol.ActionWAFError, "request could not be inspected", 0)
			}
		}
		if len(res.Hits) > 0 {
			info.rec.Hits = res.Hits
			info.rec.WAFScore = res.Score
			info.secRel = true
		}
		if res.Interrupted && wafMode == "block" {
			info.rec.Detail = strconv.Itoa(res.RuleID)
			info.rec.Why = fmt.Sprintf("Anomalie-Score %d", res.Score)
			status := res.Status
			if status < 400 {
				status = http.StatusForbidden
			}
			if status == http.StatusRequestEntityTooLarge {
				// "Zu große Bodys: ablehnen"
				info.rec.Why = fmt.Sprintf("Body größer als die Prüfgrenze (%d Bytes)", wafconf.Normalize(p.WAF).BodyLimit)
				return h.finish(w, info, status, protocol.ActionBodyLimit, "request body too large", 0)
			}
			return h.block(w, info, pol, protocol.ActionWAFBlock, "request blocked by WAF", status)
		}
		if len(res.Hits) > 0 && (info.rec.Action == "" || info.rec.Action == protocol.ActionFeedMatch) {
			info.rec.Action = protocol.ActionWAFDetect
		}
	}

	if p.SecurityHeaders.Enabled {
		applySecurityHeaders(w.Header(), p.SecurityHeaders, isSecure(r))
	}
	return h.passThrough(w, r, next, info)
}

func (h *Handler) maxStateAge() time.Duration {
	if h.MaxStateAge > 0 {
		return time.Duration(h.MaxStateAge)
	}
	return time.Duration(h.core.maxStateAge.Load())
}

func (h *Handler) passThrough(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler, info *reqInfo) error {
	stripSentinelCredentials(r)
	var tee *responseTee
	if info.wafTx != nil {
		defer info.wafTx.Close()
		tee = &responseTee{ResponseWriter: w, limit: wafconf.Normalize(info.policy.p.WAF).BodyLimit}
		w = tee
	}
	rec := caddyhttp.NewResponseRecorder(w, nil, nil)
	err := next.ServeHTTP(rec, r)
	if tee != nil && err == nil {
		h.inspectResponse(info, tee, rec.Status())
	}
	status := rec.Status()
	if err != nil {
		var he caddyhttp.HandlerError
		if errors.As(err, &he) && he.StatusCode != 0 {
			status = he.StatusCode
		} else {
			status = http.StatusInternalServerError
		}
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			info.rec.Action = protocol.ActionBodyLimit
			status = http.StatusRequestEntityTooLarge
		}
	}
	if status == 0 {
		status = http.StatusOK
	}
	info.rec.Status = status
	info.rec.Bytes = int64(rec.Size())
	info.rec.Dur = float64(time.Since(info.start).Microseconds()) / 1000
	h.core.report(info.rec, info.secRel || status >= 400 || info.rec.Action != "")
	return err
}

func (h *Handler) block(w http.ResponseWriter, info *reqInfo, pol *cpolicy, action, detail string, status int) error {
	msg := "Forbidden"
	if pol != nil && pol.p.BlockStatus >= 400 && action != protocol.ActionWAFBlock {
		status = pol.p.BlockStatus
	}
	if pol != nil && pol.p.BlockMessage != "" {
		msg = pol.p.BlockMessage
	}
	if info.rec.Detail == "" {
		info.rec.Detail = detail
	}
	return h.finish(w, info, status, action, msg, 0)
}

func (h *Handler) finish(w http.ResponseWriter, info *reqInfo, status int, action, msg string, _ int) error {
	ref := newRef()
	info.rec.Ref = ref
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Sentinel-Ref", ref)
	var body []byte
	switch {
	case action == "" || action == protocol.ActionHoneypot:
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		body = []byte(msg)
	case info.html:
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'")
		body = blockPage(status, action, msg, ref, info.start)
	default:
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		body = []byte(fmt.Sprintf("%d %s\n%s\nRef: %s\n", status, http.StatusText(status), msg, ref))
	}
	w.WriteHeader(status)
	n, _ := w.Write(body)
	info.rec.Status = status
	info.rec.Action = action
	info.rec.Bytes = int64(n)
	info.rec.Dur = float64(time.Since(info.start).Microseconds()) / 1000
	h.core.report(info.rec, true)
	return nil
}

// newRef returns a short reference that users can read out and admins can
// search for in the panel (unambiguous characters only).
// localTime formats a unix time for visitors (time zone of the schedules).
func localTime(unix int64) string {
	t := time.Unix(unix, 0)
	if loc, err := time.LoadLocation(protocol.DefaultTZ); err == nil {
		t = t.In(loc)
	}
	if time.Until(t) < 20*time.Hour {
		return t.Format("15:04") + " Uhr"
	}
	return t.Format("02.01. 15:04") + " Uhr"
}

func newRef() string {
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	b := make([]byte, 8)
	for i := range b {
		b[i] = alphabet[mrand.IntN(len(alphabet))]
	}
	return string(b[:4]) + "-" + string(b[4:])
}

func rlKeyLabel(k string) string {
	switch {
	case k == "" || k == "ip":
		return "IP"
	case k == "ip_path":
		return "IP und Pfad"
	case k == "global":
		return "alle Clients zusammen"
	case k == "user":
		return "angemeldetem Benutzer"
	case strings.HasPrefix(k, "header:"):
		return "Header " + strings.TrimPrefix(k, "header:")
	}
	return k
}

// blockPage renders a neutral error page for browsers. It names the kind of
// block but not the concrete rule, and shows the reference for support.
func blockPage(status int, action, msg, ref string, at time.Time) []byte {
	title := "Zugriff verweigert"
	hint := "Diese Anfrage wurde aus Sicherheitsgründen abgelehnt."
	switch action {
	case protocol.ActionRateLimit, protocol.ActionRateBan, protocol.ActionBotLimit:
		title, hint = "Zu viele Anfragen", "Bitte warte einen Moment und versuche es dann erneut."
	case protocol.ActionMaintenance:
		title, hint = "Wartungsarbeiten", "Diese Seite ist vorübergehend nicht erreichbar."
	case protocol.ActionMethod:
		title = "Methode nicht erlaubt"
	case protocol.ActionBodyLimit:
		title, hint = "Anfrage zu groß", "Die gesendeten Daten überschreiten die erlaubte Größe."
	case protocol.ActionAPIKey, protocol.ActionAuth, protocol.ActionToken:
		title, hint = "Anmeldung erforderlich", "Für diesen Bereich ist eine Anmeldung bzw. ein Zugangsschlüssel nötig."
	case protocol.ActionStale, protocol.ActionPolicyMissing:
		title, hint = "Vorübergehend nicht verfügbar", "Der Schutzdienst dieser Seite ist gerade nicht einsatzbereit. Bitte versuche es in einigen Minuten erneut."
		msg = ""
	case protocol.ActionWAFError:
		title, hint = "Anfrage nicht prüfbar", "Die Anfrage konnte nicht vollständig geprüft werden und wurde deshalb abgelehnt. Bitte erneut versuchen."
		msg = ""
	case protocol.ActionDevice:
		title, hint = "Gerät nicht freigegeben", "Diese Seite ist nur von freigegebenen Geräten erreichbar. Läuft der Sentinel-Geräte-Client auf deinem Gerät? Nach dem Start oder einem Netzwechsel kann die Freigabe bis zu einer Minute dauern."
	}
	if msg != "" && msg != "Forbidden" && action != protocol.ActionRateLimit && action != protocol.ActionRateBan && action != protocol.ActionBotLimit {
		hint = msg
	}
	esc := html.EscapeString
	return []byte(`<!doctype html><html lang="de"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex">
<title>` + esc(title) + `</title><style>
:root{color-scheme:light dark;--bg:#f5f6f8;--card:#fff;--ink:#1d2330;--mute:#5d6577;--line:#dfe3ea;--acc:#c2410c}
@media (prefers-color-scheme:dark){:root{--bg:#12151c;--card:#1b2029;--ink:#e6e9ef;--mute:#9aa3b5;--line:#2c3340;--acc:#fb923c}}
body{margin:0;min-height:100vh;display:grid;place-items:center;background:var(--bg);color:var(--ink);font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;padding:16px;box-sizing:border-box}
main{max-width:460px;width:100%;background:var(--card);border:1px solid var(--line);border-radius:14px;padding:28px}
.code{font:600 13px ui-monospace,monospace;color:var(--acc)}h1{font-size:21px;margin:6px 0 10px}p{margin:0 0 16px;color:var(--mute)}
.ref{border-top:1px solid var(--line);padding-top:14px;font-size:13px;color:var(--mute)}.ref b{font:600 15px ui-monospace,monospace;color:var(--ink);letter-spacing:.04em}
</style></head><body><main><div class="code">` + strconv.Itoa(status) + ` ` + esc(http.StatusText(status)) + `</div><h1>` + esc(title) + `</h1><p>` + esc(hint) + `</p>
<div class="ref">Referenz <b>` + esc(ref) + `</b> · ` + at.Format("02.01.2006 15:04:05") + `<br>Wenn du glaubst, dass das ein Fehler ist, nenne dem Administrator diese Referenz.</div></main></body></html>`)
}

func (l *crl) matches(r *http.Request) bool {
	if len(l.methods) > 0 && !l.methods[r.Method] {
		return false
	}
	// limits count every form the backend may resolve the path to:
	// "/Login" and "/;x/login" are "/login" for IIS or Tomcat
	vs := protocol.MatchVariants(r.URL.Path)
	if len(l.rl.PathPrefixes) > 0 {
		ok := false
		for _, p := range l.rl.PathPrefixes {
			for _, v := range vs {
				if strings.HasPrefix(v, p) {
					ok = true
				}
			}
		}
		if !ok {
			return false
		}
	}
	if l.re != nil {
		ok := false
		for _, v := range vs {
			ok = ok || l.re.MatchString(v)
		}
		if !ok {
			return false
		}
	}
	return true
}

func (l *crl) key(policy, ip, user string, r *http.Request) string {
	base := policy + "|" + l.rl.ID + "|"
	switch {
	case l.rl.Key == "" || l.rl.Key == "ip":
		return base + ip
	case l.rl.Key == "user":
		if user == "" {
			return base + ip
		}
		return base + "u:" + strings.ToLower(user)
	case l.rl.Key == "ip_path":
		return base + ip + "|" + truncate(r.URL.Path, 256)
	case l.rl.Key == "global":
		return base + "*"
	case strings.HasPrefix(l.rl.Key, "header:"):
		v := r.Header.Get(strings.TrimPrefix(l.rl.Key, "header:"))
		if v == "" {
			return base + ip
		}
		return base + "h:" + truncate(v, 256)
	}
	return base + ip
}

func applySecurityHeaders(hdr http.Header, s protocol.SecurityHeaders, tls bool) {
	if s.HSTS && tls {
		hdr.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
	}
	if s.FrameOptions != "" {
		hdr.Set("X-Frame-Options", s.FrameOptions)
	}
	if s.NoSniff {
		hdr.Set("X-Content-Type-Options", "nosniff")
	}
	if s.ReferrerPolicy != "" {
		hdr.Set("Referrer-Policy", s.ReferrerPolicy)
	}
	if s.PermissionsPolicy != "" {
		hdr.Set("Permissions-Policy", s.PermissionsPolicy)
	}
	if s.ContentSecurityPolicy != "" {
		hdr.Set("Content-Security-Policy", s.ContentSecurityPolicy)
	}
	if s.HideServer {
		hdr.Del("Server")
		hdr["Server"] = nil
	}
}

func hostOnly(h string) string {
	if strings.HasPrefix(h, "[") {
		if i := strings.Index(h, "]"); i > 0 {
			return h[1:i]
		}
	}
	if i := strings.LastIndexByte(h, ':'); i > 0 && strings.Count(h, ":") == 1 {
		return strings.ToLower(h[:i])
	}
	return strings.ToLower(h)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

var (
	_ caddyhttp.MiddlewareHandler = (*Handler)(nil)
	_ caddy.Provisioner           = (*Handler)(nil)
)

func pathExempt(prefixes []string, path string) bool {
	for _, p := range prefixes {
		if p != "" && strings.HasPrefix(path, p) {
			return true
		}
	}
	return false
}

// geoMatch evaluates the geo rules of a policy.
func geoMatch(pol *cpolicy, country string, asn int) (bool, string) {
	g := pol.p.Geo
	if asn != 0 && pol.asns[asn] {
		return true, fmt.Sprintf("AS%d", asn)
	}
	switch g.Mode {
	case "deny":
		if country != "" && pol.countries[country] {
			return true, "Land " + country
		}
	case "allow":
		if country == "" {
			if g.AllowUnknown {
				return false, ""
			}
			return true, "Land unbekannt"
		}
		if !pol.countries[country] {
			return true, "Land " + country
		}
	}
	return false, ""
}

func (h *Handler) verifyChallenge(w http.ResponseWriter, r *http.Request, info *reqInfo, st *runtimeState, pol *cpolicy, ip string) error {
	if st.secret == nil {
		return h.finish(w, info, http.StatusServiceUnavailable, protocol.ActionChallenge, "challenge unavailable", 0)
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil {
		return h.finish(w, info, http.StatusBadRequest, protocol.ActionChallenge, "bad request", 0)
	}
	now := time.Now()
	scope := challengeScope(pol, info.rec.Host)
	if err := verifySolution(st.secret, ip, scope, challengeDifficulty(pol), r.PostFormValue("token"), r.PostFormValue("counter"), now); err != nil {
		info.rec.Detail = err.Error()
		return h.finish(w, info, http.StatusForbidden, protocol.ActionChallenge, "Challenge fehlgeschlagen – bitte Seite neu laden.", 0)
	}
	ttl := time.Duration(pol.p.Challenge.TTLSeconds) * time.Second
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	http.SetCookie(w, passCookie(st.secret, ip, scope, ttl, now, isSecure(r)))
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, safeReturn(r.PostFormValue("return")), http.StatusSeeOther)
	info.rec.Status, info.rec.Action = http.StatusSeeOther, protocol.ActionChallengeOK
	info.rec.Dur = float64(time.Since(info.start).Microseconds()) / 1000
	h.core.report(info.rec, true)
	return nil
}

// challengeScope binds challenge tokens and passes to policy and host.
func challengeScope(pol *cpolicy, host string) string {
	return pol.p.ID + "@" + strings.ToLower(host)
}

// challengeDifficulty is the proof-of-work difficulty of a policy.
func challengeDifficulty(pol *cpolicy) int {
	d := pol.p.Challenge.Difficulty
	if d <= 0 || d > 26 {
		d = 16
	}
	return d
}

// redirect answers a path rule with action "redirect".
func (h *Handler) redirect(w http.ResponseWriter, r *http.Request, info *reqInfo, pr *protocol.PathRule) error {
	status := pr.RedirectStatus
	switch status {
	case 301, 302, 303, 307, 308:
	default:
		status = http.StatusFound
	}
	target := strings.NewReplacer(
		"{path}", r.URL.EscapedPath(),
		"{query}", r.URL.RawQuery,
		"{uri}", r.URL.RequestURI(),
		"{host}", info.rec.Host,
	).Replace(pr.RedirectURL)
	// browsers drop tabs and newlines in URLs ("/\t/evil" is "//evil"):
	// no control characters, and a relative target must stay local
	for i := 0; i < len(target); i++ {
		if target[i] < 0x20 || target[i] == 0x7f {
			target = "/"
			break
		}
	}
	if !strings.Contains(target, "://") {
		target = safeReturn(target)
	}
	w.Header().Set("Location", target)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	info.rec.Status, info.rec.Action, info.rec.Detail = status, protocol.ActionRedirect, pr.Name
	info.rec.Dur = float64(time.Since(info.start).Microseconds()) / 1000
	h.core.report(info.rec, false)
	return nil
}

// stripAuthHeaders removes identity headers a client may have sent – in any
// spelling: FastCGI/CGI map "Remote_User" and "Remote-User" to the same
// HTTP_REMOTE_USER variable.
func stripAuthHeaders(r *http.Request) {
	for k := range r.Header {
		n := strings.ToLower(strings.ReplaceAll(k, "_", "-"))
		if strings.HasPrefix(n, "remote-") && authHeaderSet[n] {
			delete(r.Header, k)
		}
	}
}

var authHeaderSet = func() map[string]bool {
	m := map[string]bool{}
	for _, h := range authHeaders {
		m[strings.ToLower(h)] = true
	}
	return m
}()

// badPath reports paths whose meaning differs between Sentinel and common
// backends: backslashes (Windows), NUL and dot segments with path
// parameters ("/static/..;/admin" is "/admin" for Tomcat and Jetty).
func badPath(p string) bool {
	if strings.ContainsAny(p, "\\\x00") {
		return true
	}
	if !strings.Contains(p, ";") {
		return false
	}
	for _, seg := range strings.Split(p, "/") {
		if i := strings.IndexByte(seg, ';'); i >= 0 && (seg[:i] == "." || seg[:i] == "..") {
			return true
		}
	}
	return false
}

// isACME reports an HTTP-01 challenge request: exactly one token segment.
func isACME(p string) bool {
	const pre = "/.well-known/acme-challenge/"
	if !strings.HasPrefix(p, pre) || len(p) == len(pre) {
		return false
	}
	for _, c := range p[len(pre):] {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// refererFor drops the query of a Referer unless queries are reported (it
// may carry tokens of the previous page); see ServeHTTP for the redacted form.
func refererFor(ref string) string {
	if i := strings.IndexAny(ref, "?#"); i >= 0 {
		return ref[:i]
	}
	return ref
}

// stripSentinelCredentials keeps Sentinel's own credentials away from the
// upstream: the login and SSO cookies (an application below the SSO domain
// could otherwise replay them on other sites) and site access tokens –
// also on paths without login, where the auth gate does not run.
func stripSentinelCredentials(r *http.Request) {
	if bearer(r) != "" {
		r.Header.Del("Authorization")
	}
	cs := r.Cookies()
	if len(cs) == 0 {
		return
	}
	keep := make([]string, 0, len(cs))
	removed := false
	for _, c := range cs {
		if strings.HasPrefix(c.Name, "__sentinel_") {
			removed = true
			continue
		}
		keep = append(keep, c.Name+"="+c.Value)
	}
	if !removed {
		return
	}
	r.Header.Del("Cookie")
	if len(keep) > 0 {
		r.Header.Set("Cookie", strings.Join(keep, "; "))
	}
}

// canonicalPath resolves "." and ".." segments and merges slashes; a
// trailing slash is kept. Non-absolute paths ("*" for OPTIONS) stay as they are.
func canonicalPath(p string) string {
	if !strings.HasPrefix(p, "/") {
		return p
	}
	if !strings.Contains(p, "//") && !strings.Contains(p, "/.") {
		return p
	}
	c := path.Clean(p)
	if strings.HasSuffix(p, "/") && c != "/" {
		c += "/"
	}
	return c
}

// rlClient is the client identity for rate limits: the address for IPv4,
// the /64 network for IPv6 (one subscriber usually owns a whole /64, so
// rotating addresses inside it must not reset the counters).
func rlClient(a netip.Addr) string {
	if a.Is6() && !a.Is4In6() {
		if p, err := a.Prefix(64); err == nil {
			return p.String()
		}
	}
	return a.String()
}

// localBanKey is the key of a local rate-limit ban: the address, or for IPv6
// the network the rate limiter counted (/64 by default), so a client cannot
// escape the ban by switching addresses within its prefix.
func localBanKey(st *runtimeState, a netip.Addr) string {
	if a.Is6() && !a.Is4In6() {
		bits := st.raw.BanIPv6Prefix
		if bits > 0 && bits < 128 {
			if p, err := a.Prefix(bits); err == nil {
				return p.String()
			}
		}
	}
	return a.String()
}
