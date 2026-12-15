package core

// Threat history: the IDS hands every address it finds suspicious to the
// history (table threats) every 20 seconds. The history outlives the
// decaying scores and bans: firewall block lists, campaigns, "new this
// week" and the attacker list are built from it. Addresses are checked for
// research scanners (Censys, Shodan, Shadowserver …) by reverse DNS with a
// forward confirmation, and named web attacks (Krawl rules) are recorded.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/b1tk1ll3r/caddy-sentinel/panel/internal/store"
	"github.com/b1tk1ll3r/caddy-sentinel/panel/internal/webrules"
	"github.com/b1tk1ll3r/caddy-sentinel/sentinel/protocol"
)

// ThreatConfig is the setting "threats".
type ThreatConfig struct {
	// RetentionDays: addresses stay this long after they were last seen.
	RetentionDays int `json:"retention_days"`
	// MinScore: an address enters the history from this score on (a ban,
	// a honeypot hit or an exploit attempt always counts).
	MinScore float64 `json:"min_score"`
	// WebRules: name web attacks with the Krawl rules (and score them).
	WebRules bool `json:"web_rules"`
	// Research: check addresses for research scanners (reverse DNS).
	Research bool         `json:"research"`
	Lookups  LookupConfig `json:"lookups"`
}

// LookupConfig: DNS based lookups on the IP page.
type LookupConfig struct {
	// Resolver: DNS server for all lookups ("" = the system's resolver;
	// "127.0.0.1" for an own Unbound, also "host:port").
	Resolver string `json:"resolver"`
	Cymru    bool   `json:"cymru"`    // netblock, AS (Team Cymru)
	Abusix   bool   `json:"abusix"`   // abuse contact (Abusix)
	DroneBL  bool   `json:"dronebl"`  // drones, proxies, botnets
	Spamhaus bool   `json:"spamhaus"` // ZEN (needs an own resolver)
}

func defaultThreatConfig() ThreatConfig {
	return ThreatConfig{RetentionDays: 90, MinScore: 20, WebRules: true, Research: true,
		Lookups: LookupConfig{Cymru: true, Abusix: true, DroneBL: true}}
}

func (c *ThreatConfig) validate() error {
	if c.RetentionDays < 1 || c.RetentionDays > 3650 {
		return errors.New("Aufbewahrung: 1 bis 3650 Tage")
	}
	if c.MinScore < 1 || c.MinScore > 10000 {
		return errors.New("Mindest-Score: 1 bis 10000")
	}
	if r := strings.TrimSpace(c.Lookups.Resolver); r != "" {
		if _, err := resolverAddr(r); err != nil {
			return errors.New("DNS-Server: IP-Adresse oder IP:Port")
		}
		c.Lookups.Resolver = r
	}
	return nil
}

func (e *Engine) threatConfig() ThreatConfig {
	e.setMu.RLock()
	c := e.thrCfg
	e.setMu.RUnlock()
	if c != nil {
		return *c
	}
	cfg := defaultThreatConfig()
	_, _ = e.Store.GetSetting("threats", &cfg)
	e.setMu.Lock()
	e.thrCfg = &cfg
	e.setMu.Unlock()
	return cfg
}

func (e *Engine) saveThreatConfig(cfg ThreatConfig) error {
	if err := cfg.validate(); err != nil {
		return err
	}
	if err := e.Store.SetSetting("threats", cfg); err != nil {
		return err
	}
	e.setMu.Lock()
	e.thrCfg = &cfg
	e.setMu.Unlock()
	return nil
}

// resolverAddr normalises "ip" or "ip:port" / "[v6]:port".
func resolverAddr(s string) (string, error) {
	if a, err := netip.ParseAddr(s); err == nil {
		return netip.AddrPortFrom(a, 53).String(), nil
	}
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return "", err
	}
	return ap.String(), nil
}

// resolver returns the DNS resolver for lookups.
func (e *Engine) resolver() *net.Resolver {
	addr, err := resolverAddr(e.threatConfig().Lookups.Resolver)
	if err != nil || e.threatConfig().Lookups.Resolver == "" {
		return net.DefaultResolver
	}
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}}
}

// ---------------------------------------------------------------- never block

// NeverBlockEntry is a built-in address that is never banned automatically
// and never put on a firewall list: big public DNS resolvers. A spoofed or
// forged record must not make firewalls cut off name resolution.
type NeverBlockEntry struct {
	Net  string `json:"net"`
	Name string `json:"name"`
}

var BuiltinNeverBlock = []NeverBlockEntry{
	{"1.1.1.1", "Cloudflare DNS"}, {"1.0.0.1", "Cloudflare DNS"}, {"2606:4700:4700::1111", "Cloudflare DNS"}, {"2606:4700:4700::1001", "Cloudflare DNS"},
	{"8.8.8.8", "Google Public DNS"}, {"8.8.4.4", "Google Public DNS"}, {"2001:4860:4860::8888", "Google Public DNS"}, {"2001:4860:4860::8844", "Google Public DNS"},
	{"9.9.9.9", "Quad9"}, {"149.112.112.112", "Quad9"}, {"9.9.9.10", "Quad9"}, {"9.9.9.11", "Quad9"}, {"2620:fe::fe", "Quad9"}, {"2620:fe::9", "Quad9"},
	{"208.67.222.222", "OpenDNS"}, {"208.67.220.220", "OpenDNS"}, {"2620:119:35::35", "OpenDNS"}, {"2620:119:53::53", "OpenDNS"},
	{"4.2.2.1", "Level3/Lumen DNS"}, {"4.2.2.2", "Level3/Lumen DNS"}, {"4.2.2.3", "Level3/Lumen DNS"}, {"4.2.2.4", "Level3/Lumen DNS"},
	{"94.140.14.14", "AdGuard DNS"}, {"94.140.15.15", "AdGuard DNS"}, {"2a10:50c0::ad1:ff", "AdGuard DNS"}, {"2a10:50c0::ad2:ff", "AdGuard DNS"},
	{"84.200.69.80", "DNS.WATCH"}, {"84.200.70.40", "DNS.WATCH"},
	{"185.228.168.9", "CleanBrowsing"}, {"185.228.169.9", "CleanBrowsing"},
	{"76.76.2.0", "Control D"}, {"76.76.10.0", "Control D"},
	{"77.88.8.8", "Yandex DNS"}, {"77.88.8.1", "Yandex DNS"},
	{"193.110.81.0", "dns0.eu"}, {"185.253.5.0", "dns0.eu"},
	{"86.54.11.1", "DNS4EU"}, {"86.54.11.100", "DNS4EU"},
}

var builtinNB = func() map[netip.Addr]bool {
	m := map[netip.Addr]bool{}
	for _, e := range BuiltinNeverBlock {
		if a, err := netip.ParseAddr(e.Net); err == nil {
			m[a] = true
		}
	}
	return m
}()

func builtinNeverBlock(a netip.Addr) bool { return builtinNB[a.Unmap()] }

// reservedNets: addresses that never belong on a list for an edge firewall
// (private, loopback, link-local, CGNAT, documentation, multicast …).
var reservedNets = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24",
		"192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
		"::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8", "2001:db8::/32", "64:ff9b:1::/48", "100::/64"} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

func reservedAddr(a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range reservedNets {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------- research scanners

// Research scanners are recognised by the reverse DNS of the address
// (forward-confirmed, so nobody can claim it) or by the network owner the
// GeoIP database names. A user agent alone proves nothing.
var researchDomains = []struct{ suffix, name string }{
	{"censys-scanner.com", "Censys"}, {"censys.io", "Censys"}, {"shodan.io", "Shodan"}, {"shadowserver.org", "Shadowserver"},
	{"binaryedge.ninja", "BinaryEdge"}, {"binaryedge.io", "BinaryEdge"}, {"stretchoid.com", "Stretchoid"},
	{"internet-measurement.com", "Driftnet"}, {"driftnet.io", "Driftnet"}, {"onyphe.net", "ONYPHE"}, {"onyphe.io", "ONYPHE"},
	{"leakix.net", "LeakIX"}, {"criminalip.com", "Criminal IP"}, {"criminalip.io", "Criminal IP"}, {"recyber.net", "ReCyber"},
	{"netsystemsresearch.com", "Net Systems Research"}, {"alphastrike.io", "AlphaStrike"}, {"bitsight.com", "BitSight"},
	{"rapid7.com", "Rapid7"}, {"academyforinternetresearch.org", "Academy for Internet Research"}, {"internettl.org", "InterNet TL"},
	{"quadmetrics.com", "QuadMetrics"}, {"modat.io", "Modat"}, {"hadrian.io", "Hadrian"}, {"securitytrails.com", "SecurityTrails"},
	{"ipip.net", "IPIP.net"}, {"zoomeye.org", "ZoomEye"}, {"fofa.info", "FOFA"}, {"natlas.io", "Natlas"},
	{"intrinsec.com", "Intrinsec"}, {"cypex.ai", "Cypex"}, {"probe.netcraft.com", "Netcraft"},
}

var researchOrgRe = regexp.MustCompile(`(?i)\b(censys|shadowserver|binaryedge|stretchoid|onyphe|leakix|driftnet|internet measurement|recyber|criminal ?ip|bitsight|alpha ?strike|shodan|modat|hadrian)\b`)

func researchByName(host string) string {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, d := range researchDomains {
		if host == d.suffix || strings.HasSuffix(host, "."+d.suffix) {
			return d.name
		}
	}
	return ""
}

func researchByOrg(org string) string {
	if m := researchOrgRe.FindString(org); m != "" {
		return strings.TrimSpace(org)
	}
	return ""
}

// Research check results (audit M-05): only a forward-confirmed reverse
// DNS name is a verification; the network owner's name is a heuristic.
const (
	researchVerified  = "verified"
	researchHeuristic = "heuristic"
	researchNone      = "none"
	researchFailed    = "failed"
)

// checkResearch looks an address up; it returns the first PTR name, the
// scanner (if any) and how it was recognised.
func (e *Engine) checkResearch(ctx context.Context, ip, aso string) (rdns, research, kind string) {
	kind = researchNone
	if r := researchByOrg(aso); r != "" {
		research, kind = r, researchHeuristic
	}
	res := e.resolver()
	c, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	names, err := res.LookupAddr(c, ip)
	if err != nil {
		var de *net.DNSError
		if errors.As(err, &de) && de.IsNotFound {
			return "", research, kind
		}
		if kind == researchNone {
			kind = researchFailed
		}
		return "", research, kind
	}
	if len(names) == 0 {
		return "", research, kind
	}
	rdns = strings.TrimSuffix(names[0], ".")
	for _, n := range names {
		name := researchByName(n)
		if name == "" {
			continue
		}
		// forward confirmation: the name must resolve back to the address
		addrs, err := res.LookupIPAddr(c, strings.TrimSuffix(n, "."))
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if a.IP.String() == ip || (a.IP.To4() == nil && net.ParseIP(ip).Equal(a.IP)) {
				return strings.TrimSuffix(n, "."), name, researchVerified
			}
		}
	}
	return rdns, research, kind
}

// ---------------------------------------------------------------- web rules

func webRule(id string) *webrules.Rule {
	if id == "" {
		return nil
	}
	return webrules.Default().Rule(id)
}

// matchWebRules names the web attacks of a batch (Request.Attack).
func (e *Engine) matchWebRules(reqs []protocol.Request) {
	on := e.threatConfig().WebRules
	eng := webrules.Default()
	for i := range reqs {
		r := &reqs[i]
		r.Attack = "" // never taken from an agent
		if !on || r.Path == "" || strings.HasPrefix(r.Path, "/.sentinel/") {
			continue
		}
		if m := eng.Match(webrules.Request{Method: r.Method, Path: r.Path, Query: r.Query, UA: r.UA}, 1); len(m) > 0 {
			r.Attack = m[0].ID
		}
	}
}

// ---------------------------------------------------------------- IDS -> history

var pathDigitsRe = regexp.MustCompile(`[0-9]+`)

// normPath folds the parts of a path that differ between otherwise equal
// scans (numbers, long random tokens) and drops the query.
func normPath(p string) string {
	if i := strings.IndexByte(p, '?'); i >= 0 {
		p = p[:i]
	}
	if len(p) > 200 {
		p = p[:200]
	}
	parts := strings.Split(p, "/")
	for i, s := range parts {
		if len(s) >= 20 && !strings.Contains(s, ".") {
			parts[i] = "*"
		}
	}
	return strings.ToLower(pathDigitsRe.ReplaceAllString(strings.Join(parts, "/"), "0"))
}

func pathsFingerprint(paths []string) string {
	if len(paths) < 3 {
		return ""
	}
	ps := append([]string{}, paths...)
	sort.Strings(ps)
	h := sha256.Sum256([]byte(strings.Join(ps, "\n")))
	return hex.EncodeToString(h[:8])
}

// noteBan records a ban for the history (the ban then resets the score).
func (d *IDS) noteBan(ip string, score float64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if t := d.ip[ip]; t != nil {
		t.bans++
		t.peakBan = max(t.peakBan, score)
		d.dirty[ip] = true
	}
}

// flushThreats collects what changed since the last flush. enforce: the
// IDS is not in test mode (only then the evidence counts for firewalls).
func (d *IDS) flushThreats(minScore float64, enforce bool) []store.ThreatDelta {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []store.ThreatDelta
	for ip := range d.dirty {
		t := d.ip[ip]
		delete(d.dirty, ip)
		if t == nil {
			continue
		}
		score := max(t.Score, t.peakBan, t.flushPeak)
		if !t.recorded && score < minScore && t.bans == 0 && t.Counts["honeypot"] == 0 && t.Counts["web_exploit"] == 0 {
			continue
		}
		dl := store.ThreatDelta{IP: ip, At: t.Updated.Unix(), First: t.FirstSeen.Unix(), Score: t.Score, Peak: score, Requests: t.Requests - t.flushReq,
			Signals: map[string]int64{}, Attacks: map[string]int64{}, Country: t.CC, ASN: t.ASN, ASOrg: t.ASOrg, UA: t.LastUA, Bans: t.bans,
			Scope: t.banScope(), Enforce: enforce}
		if t.flushCnt == nil {
			t.flushCnt = map[string]int64{}
		}
		for k, v := range t.Counts {
			if n := v - t.flushCnt[k]; n > 0 {
				dl.Signals[k] = n
			}
			t.flushCnt[k] = v
		}
		if t.flushAtk == nil {
			t.flushAtk = map[string]int64{}
		}
		for k, v := range t.attacks {
			if n := v - t.flushAtk[k]; n > 0 {
				dl.Attacks[k] = n
			}
			t.flushAtk[k] = v
		}
		for p := range t.paths {
			dl.Paths = append(dl.Paths, p)
		}
		sort.Strings(dl.Paths)
		dl.FP = pathsFingerprint(dl.Paths)
		for h := range t.Hosts {
			if h != otherHosts {
				dl.Hosts = append(dl.Hosts, h)
			}
		}
		for i := range t.Insts {
			if i != "" {
				dl.Insts = append(dl.Insts, i)
			}
		}
		t.flushReq, t.bans, t.peakBan, t.flushPeak, t.recorded = t.Requests, 0, 0, t.Score, true
		out = append(out, dl)
	}
	return out
}

// threatLoop writes the history, checks for research scanners and prunes.
func (e *Engine) threatLoop(ctx context.Context) {
	flush := time.NewTicker(20 * time.Second)
	defer flush.Stop()
	check := time.NewTicker(time.Minute)
	defer check.Stop()
	var pruned time.Time
	for {
		select {
		case <-ctx.Done():
			e.flushThreatsNow()
			return
		case <-flush.C:
			e.flushThreatsNow()
		case now := <-check.C:
			cfg := e.threatConfig()
			if cfg.Research {
				e.researchBatch(ctx, now)
			}
			if now.Sub(pruned) >= time.Hour {
				pruned = now
				if n, err := e.Store.PruneThreats(now.AddDate(0, 0, -cfg.RetentionDays).Unix()); err == nil && n > 0 {
					e.log.Info("threat history pruned", "addresses", n)
				}
				e.Store.PruneSeenKeys(now.AddDate(-1, 0, 0).Unix())
				e.Store.PruneAgentMinutes(now.AddDate(0, 0, -max(e.Settings().Retention.RollupDays, 7)).Unix() / 60)
			}
		}
	}
}

// maxPendingDeltas bounds the deltas kept for the next try after a failed
// write of the history.
const maxPendingDeltas = 100000

func (e *Engine) flushThreatsNow() {
	cfg := e.threatConfig()
	fresh := e.IDS.flushThreats(cfg.MinScore, !e.Settings().IDS.DryRun)
	e.thrMu.Lock()
	defer e.thrMu.Unlock()
	// deltas of a failed write go first: the history applies them in
	// order, each exactly once (audit M-09)
	ds := append(e.thrPending, fresh...)
	e.thrPending = nil
	if len(ds) == 0 {
		return
	}
	newIPs, err := e.Store.UpsertThreats(ds)
	if err != nil {
		if over := len(ds) - maxPendingDeltas; over > 0 {
			ds = ds[over:]
			e.thrLost.Add(int64(over))
		}
		e.thrPending = ds
		e.log.Warn("threat history: write failed, kept for the next try", "deltas", len(ds), "lost", e.thrLost.Load(), "err", err)
		return
	}
	// first sightings (for "new this week")
	isNew := map[string]bool{}
	for _, ip := range newIPs {
		isNew[ip] = true
	}
	cc, asn, atk, fp := map[string]int64{}, map[string]int64{}, map[string]int64{}, map[string]int64{}
	for _, d := range ds {
		if isNew[d.IP] {
			if d.Country != "" {
				cc[d.Country]++
			}
			if d.ASN != 0 {
				asn[strconv.Itoa(d.ASN)+" "+d.ASOrg]++
			}
		}
		for k := range d.Attacks {
			if r := webRule(k); r != nil {
				atk[r.Type]++
			}
		}
		if d.FP != "" && isNew[d.IP] {
			fp[d.FP]++
		}
	}
	now := time.Now().Unix()
	_ = e.Store.SeenKeys("country", cc, now)
	_ = e.Store.SeenKeys("asn", asn, now)
	_ = e.Store.SeenKeys("attack", atk, now)
	_ = e.Store.SeenKeys("paths", fp, now)
}

// researchBatch checks up to 240 addresses a minute with four parallel
// lookups; unchecked addresses first, failed lookups again after an hour.
func (e *Engine) researchBatch(ctx context.Context, now time.Time) {
	ips, err := e.Store.ThreatsToCheck(now.Add(-7*24*time.Hour).Unix(), now.Add(-time.Hour).Unix(), 240)
	if err != nil || len(ips) == 0 {
		return
	}
	work := make(chan string)
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ip := range work {
				t, err := e.Store.GetThreat(ip)
				if err != nil {
					continue
				}
				rdns, research, kind := e.checkResearch(ctx, ip, t.ASOrg)
				_ = e.Store.SetThreatResearch(ip, rdns, research, kind, time.Now().Unix())
			}
		}()
	}
	for _, ip := range ips {
		if ctx.Err() != nil {
			break
		}
		work <- ip
	}
	close(work)
	wg.Wait()
}

// ---------------------------------------------------------------- API

func (s *Server) threatRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /api/threats", s.auth(s.handleThreats))
	m.HandleFunc("GET /api/threats/settings", s.auth(s.handleThreatSettings))
	m.HandleFunc("PUT /api/threats/settings", s.admin(s.handleThreatSettingsSave))
	m.HandleFunc("GET /api/threats/ip/{ip}", s.auth(s.handleThreat))
	m.HandleFunc("PUT /api/threats/ip/{ip}/manual", s.auth(s.handleThreatManual))
	m.HandleFunc("POST /api/threats/manual/clear", s.auth(s.handleThreatManualClear))
	m.HandleFunc("GET /api/threats/rules/{id}", s.auth(s.handleWebRule))
}

// threatView adds what the UI needs to a history entry.
type threatView struct {
	*store.Threat
	Rules  []ruleView `json:"rules"`
	Banned bool       `json:"banned"`
}

type ruleView struct {
	ID    string `json:"id"`
	Type  string `json:"type"`
	Cat   string `json:"cat"`
	Sev   int    `json:"sev"`
	CVE   string `json:"cve,omitempty"`
	Desc  string `json:"desc"`
	MITRE string `json:"mitre,omitempty"`
	Count int64  `json:"count,omitempty"`
}

func ruleInfo(r *webrules.Rule) ruleView {
	return ruleView{ID: r.ID, Type: r.Type, Cat: r.Cat, Sev: r.Sev, CVE: r.CVE, Desc: r.Desc, MITRE: r.MITRE}
}

func (s *Server) threatViews(ts []*store.Threat) []threatView {
	banned := map[string]bool{}
	if bans, err := s.e.Store.ActiveBans(); err == nil {
		for _, b := range bans {
			banned[b.IP] = true
		}
	}
	out := make([]threatView, 0, len(ts))
	for _, t := range ts {
		v := threatView{Threat: t, Rules: []ruleView{}, Banned: banned[t.IP] || banned[banTarget(t.IP, s.e.Settings().IDS.IPv6Prefix)]}
		for id, n := range t.Attacks {
			if r := webRule(id); r != nil {
				rv := ruleInfo(r)
				rv.Count = n
				v.Rules = append(v.Rules, rv)
			}
		}
		sort.Slice(v.Rules, func(i, j int) bool { return v.Rules[i].Count > v.Rules[j].Count })
		out = append(out, v)
	}
	return out
}

func (s *Server) handleThreats(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	days, _ := strconv.Atoi(q.Get("days"))
	if days <= 0 {
		days = 30
	}
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 {
		limit = 100
	}
	offset, _ := strconv.Atoi(q.Get("offset"))
	minPeak, _ := strconv.ParseFloat(q.Get("min_score"), 64)
	f := store.ThreatFilter{Since: time.Now().AddDate(0, 0, -days).Unix(), MinPeak: minPeak, Manual: q.Get("manual"), Query: q.Get("q"),
		Sort: q.Get("sort"), Limit: min(max(limit, 1), 500), Offset: max(offset, 0)}
	if q.Get("new") == "1" {
		f.NewSince = f.Since
	}
	if f.Manual != "" {
		f.Since = 0
	}
	ts, total, err := s.e.Store.Threats(f)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"threats": s.threatViews(ts), "total": total})
}

func (s *Server) handleThreat(w http.ResponseWriter, r *http.Request) {
	a, err := netip.ParseAddr(r.PathValue("ip"))
	if err != nil {
		writeErr(w, 400, "ungültige IP")
		return
	}
	t, err := s.e.Store.GetThreat(a.Unmap().String())
	if errors.Is(err, store.ErrNotFound) {
		writeJSON(w, 200, map[string]any{"threat": nil})
		return
	} else if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"threat": s.threatViews([]*store.Threat{t})[0]})
}

// handleThreatManualClear: POST /api/threats/manual/clear {ips} – removes
// "always block"/"never block" from several addresses at once.
func (s *Server) handleThreatManualClear(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IPs []string `json:"ips"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if len(req.IPs) == 0 || len(req.IPs) > 5000 {
		writeErr(w, 400, "1 bis 5000 Adressen")
		return
	}
	ips := make([]string, 0, len(req.IPs))
	for _, x := range req.IPs {
		a, err := netip.ParseAddr(strings.TrimSpace(x))
		if err != nil {
			writeErr(w, 400, "ungültige IP: "+x)
			return
		}
		ips = append(ips, a.Unmap().String())
	}
	n, err := s.e.Store.ClearThreatManualMany(ips, userFrom(r).Username, time.Now().Unix())
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.e.bumpExport()
	w.Header().Set(auditOutcomeHeader, fmt.Sprintf("Markierung von %d Adressen entfernt", n))
	writeJSON(w, 200, map[string]any{"ok": true, "count": n})
}

func (s *Server) handleThreatManual(w http.ResponseWriter, r *http.Request) {
	a, err := netip.ParseAddr(r.PathValue("ip"))
	if err != nil {
		writeErr(w, 400, "ungültige IP")
		return
	}
	var req struct {
		Manual string `json:"manual"`
		Note   string `json:"note"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	switch req.Manual {
	case "", "block", "allow":
	default:
		writeErr(w, 400, "manual: block, allow oder leer")
		return
	}
	ip := a.Unmap().String()
	if req.Manual == "block" {
		if err := s.e.checkBanTarget(ip, userFrom(r).Role, clientIP(r)); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	}
	if err := s.e.Store.SetThreatManual(ip, req.Manual, cleanDeviceText(req.Note, 300), userFrom(r).Username, time.Now().Unix()); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.e.bumpExport()
	w.Header().Set(auditOutcomeHeader, ip+" → "+map[string]string{"": "automatisch", "block": "immer sperren", "allow": "nie sperren"}[req.Manual])
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) handleWebRule(w http.ResponseWriter, r *http.Request) {
	rule := webRule(r.PathValue("id"))
	if rule == nil {
		writeErr(w, 404, "Regel unbekannt")
		return
	}
	writeJSON(w, 200, ruleInfo(rule))
}

func (s *Server) handleThreatSettings(w http.ResponseWriter, r *http.Request) {
	eng := webrules.Default()
	writeJSON(w, 200, map[string]any{
		"config": s.e.threatConfig(), "never_block": BuiltinNeverBlock,
		"rules": map[string]any{"count": eng.Count(), "source": eng.Source, "commit": eng.Commit, "converted": eng.Converted, "license": eng.License},
	})
}

func (s *Server) handleThreatSettingsSave(w http.ResponseWriter, r *http.Request) {
	cfg := defaultThreatConfig()
	if err := readJSON(r, &cfg); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := s.e.saveThreatConfig(cfg); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	s.e.bumpExport()
	writeJSON(w, 200, map[string]any{"ok": true})
}

func init() {
	patternCap["PUT /api/threats/ip/{ip}/manual"] = "firewall"
	patternCap["POST /api/threats/manual/clear"] = "firewall"
	auditLabels["POST /api/threats/manual/clear"] = "Firewall-Listen: Markierungen entfernt"
	auditLabels["PUT /api/threats/settings"] = "Angreifer-Historie: Einstellungen gespeichert"
	auditLabels["PUT /api/threats/ip/{ip}/manual"] = "Firewall-Listen: Eintrag für IP"
}
