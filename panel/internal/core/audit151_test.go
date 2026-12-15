package core

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/b1tk1ll3r/caddy-sentinel/panel/internal/store"
	"github.com/b1tk1ll3r/caddy-sentinel/sentinel/protocol"
)

// Regression tests for the findings of the v1.5.0 audit (T-numbers refer
// to its test plan).

func listed(t *testing.T, p *testPanel, c BlocklistConfig) map[string]string {
	t.Helper()
	es, _, err := p.e.blocklistEntries(c)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, e := range es {
		got[e.text()] = e.reason
	}
	return got
}

func newFeed(t *testing.T, p *testPanel, cfg string) string {
	t.Helper()
	admin := p.session(fmt.Sprintf("adm%d", time.Now().UnixNano()), "admin")
	c, b := p.do(admin, "POST", "/api/blocklists", `{"name":"FW","cfg":`+cfg+`}`)
	if c != 200 {
		t.Fatalf("create list: %d %s", c, b)
	}
	var res struct{ Token string }
	_ = json.Unmarshal([]byte(b), &res)
	return res.Token
}

func feedGet(p *testPanel, path string, hdr ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", path, nil)
	r.RemoteAddr = "192.0.2.5:1234"
	for i := 0; i+1 < len(hdr); i += 2 {
		r.Header.Set(hdr[i], hdr[i+1])
	}
	w := httptest.NewRecorder()
	p.s.ServeHTTP(w, r)
	return w
}

const feedCfg = `{"min_score":100,"days":14,"include_bans":true,"hold_unchecked":true,"ipv4":true,"ipv6":true,"v6_prefix":64,"max":1000}`

// T06 / H-06: a protection that cannot be read fails the list – no list
// without its protections reaches a firewall.
func TestFeedProtectorFailsClosed(t *testing.T) {
	p := newTestPanel(t)
	seedThreat(t, p, "45.13.200.10", 500, nil)
	tok := newFeed(t, p, feedCfg)
	if w := feedGet(p, "/feed/"+tok+"/txt"); w.Code != 200 || w.Body.String() != "45.13.200.10\n" {
		t.Fatalf("feed: %d %q", w.Code, w.Body.String())
	}
	for _, table := range []string{"infra_addrs", "temp_entries"} {
		q := newTestPanel(t)
		seedThreat(t, q, "45.13.200.10", 500, nil)
		qt := newFeed(t, q, feedCfg)
		if _, err := q.e.Store.DB.Exec(`DROP TABLE ` + table); err != nil {
			t.Fatal(err)
		}
		if _, _, err := q.e.blocklistEntries(defaultBlocklistConfig()); err == nil {
			t.Errorf("%s unreadable: list built anyway", table)
		}
		if w := feedGet(q, "/feed/"+qt+"/txt"); w.Code != 503 || strings.Contains(w.Body.String(), "45.13.200.10") {
			t.Errorf("%s unreadable: feed %d %q", table, w.Code, w.Body.String())
		}
	}
}

// T07 / H-07: evidence of a single remote instance and bans limited to it
// stay off lists that did not select that instance.
func TestFeedScopedEvidence(t *testing.T) {
	p := newTestPanel(t)
	seedThreat(t, p, "45.13.200.30", 500, func(d *store.ThreatDelta) { d.Scope, d.Insts = "edge1", []string{"edge1"} })
	seedThreat(t, p, "45.13.200.31", 500, func(d *store.ThreatDelta) { d.Insts = []string{"edge1", "edge2"} }) // several instances agree
	_ = p.e.Store.PutBan(store.Ban{IP: "45.13.200.32", Reason: "x", Source: "ids", Inst: "edge1", Created: time.Now().Unix(), Until: time.Now().Add(time.Hour).Unix()})
	got := listed(t, p, defaultBlocklistConfig())
	if _, ok := got["45.13.200.30"]; ok {
		t.Error("evidence of one remote instance on a global list")
	}
	if _, ok := got["45.13.200.32"]; ok {
		t.Error("instance-scoped ban on a global list")
	}
	if _, ok := got["45.13.200.31"]; !ok {
		t.Errorf("multi-instance evidence missing: %v", got)
	}
	c := defaultBlocklistConfig()
	c.Insts = []string{"edge1"}
	got = listed(t, p, c)
	for _, ip := range []string{"45.13.200.30", "45.13.200.31", "45.13.200.32"} {
		if _, ok := got[ip]; !ok {
			t.Errorf("list for edge1: %s missing (%v)", ip, got)
		}
	}
}

// T08 / H-08 / M-10: only evidence within the list's window counts – an
// old high score or an old ban plus a harmless recent sighting is not
// enough; a ban only qualifies with "include bans".
func TestFeedWindowSemantics(t *testing.T) {
	p := newTestPanel(t)
	old := time.Now().AddDate(0, 0, -30).Unix()
	now := time.Now().Unix()
	up := func(d store.ThreatDelta) {
		t.Helper()
		d.Signals, d.Attacks, d.Enforce = map[string]int64{}, map[string]int64{}, true
		if _, err := p.e.Store.UpsertThreats([]store.ThreatDelta{d}); err != nil {
			t.Fatal(err)
		}
		_ = p.e.Store.SetThreatResearch(d.IP, "", "", researchNone, now)
	}
	up(store.ThreatDelta{IP: "45.13.200.40", At: old, First: old, Score: 500, Peak: 500})
	up(store.ThreatDelta{IP: "45.13.200.40", At: now, Score: 5, Peak: 5})
	up(store.ThreatDelta{IP: "45.13.200.41", At: old, First: old, Score: 10, Peak: 10, Bans: 1})
	up(store.ThreatDelta{IP: "45.13.200.41", At: now, Score: 5, Peak: 5})
	up(store.ThreatDelta{IP: "45.13.200.42", At: now, First: now, Score: 10, Peak: 10, Bans: 1})
	th, _ := p.e.Store.GetThreat("45.13.200.40")
	if th.Peak != 500 || th.LastSeen != now {
		t.Fatalf("history: %+v", th)
	}
	got := listed(t, p, defaultBlocklistConfig())
	for _, ip := range []string{"45.13.200.40", "45.13.200.41"} {
		if _, ok := got[ip]; ok {
			t.Errorf("%s listed on old evidence (%v)", ip, got)
		}
	}
	if _, ok := got["45.13.200.42"]; !ok {
		t.Errorf("recent IDS ban missing: %v", got)
	}
	c := defaultBlocklistConfig()
	c.IncludeBans = false
	if _, ok := listed(t, p, c)["45.13.200.42"]; ok {
		t.Error("ban counted although include_bans is off")
	}
	c = defaultBlocklistConfig()
	c.Days = 60
	if _, ok := listed(t, p, c)["45.13.200.40"]; !ok {
		t.Error("60-day list misses the old peak")
	}
}

// M-10: a score peak between two flushes is not lost.
func TestFlushKeepsPeakBetweenFlushes(t *testing.T) {
	p := newTestPanel(t)
	ip := "45.13.200.45"
	reqs := []protocol.Request{}
	for i := 0; i < 20; i++ {
		reqs = append(reqs, protocol.Request{T: time.Now().UnixMilli(), Host: "a", Method: "GET", Path: fmt.Sprintf("/p%d", i), IP: ip, Status: 404, Inst: LocalInstance})
	}
	p.e.IDS.Observe(reqs)
	var peak float64
	for _, s := range p.e.IDS.Top(5) {
		if s.IP == ip {
			peak = s.Score
		}
	}
	// the score decays (simulated) before the flush
	p.e.IDS.mu.Lock()
	p.e.IDS.ip[ip].Score = 1
	p.e.IDS.mu.Unlock()
	p.e.flushThreatsNow()
	th, err := p.e.Store.GetThreat(ip)
	if err != nil || th.Peak < peak || peak < 40 {
		t.Fatalf("peak %v, history %+v %v", peak, th, err)
	}
}

// T09 / H-09: evidence collected in the IDS test mode does not reach the
// firewall lists, and the test mode sends no challenges.
func TestFeedIgnoresDryRun(t *testing.T) {
	p := newTestPanel(t)
	st := p.e.Settings()
	st.IDS.DryRun = true
	if err := p.e.SaveSettings(st); err != nil {
		t.Fatal(err)
	}
	ip := "45.13.200.50"
	hp := []protocol.Request{{T: time.Now().UnixMilli(), Host: "a", Method: "GET", Path: "/wp-login.php", IP: ip, Action: protocol.ActionHoneypot, Status: 403, Inst: LocalInstance}}
	p.e.IDS.Observe(hp)
	ch := []protocol.Request{}
	for i := 0; i < 12; i++ {
		ch = append(ch, protocol.Request{T: time.Now().UnixMilli(), Host: "a", Method: "GET", Path: fmt.Sprintf("/x%d", i), IP: "45.13.200.51", Status: 404, Inst: LocalInstance})
	}
	p.e.IDS.Observe(ch)
	if c := p.e.IDS.Challenges(); len(c) != 0 {
		t.Errorf("challenges in test mode: %v", c)
	}
	time.Sleep(50 * time.Millisecond) // the (dry) ban decision runs async
	p.e.flushThreatsNow()
	if th, err := p.e.Store.GetThreat(ip); err != nil || th.Peak < 100 {
		t.Fatalf("history (display) missing: %+v %v", th, err)
	}
	_ = p.e.Store.SetThreatResearch(ip, "", "", researchNone, time.Now().Unix())
	if _, ok := listed(t, p, defaultBlocklistConfig())[ip]; ok {
		t.Error("test-mode evidence exported")
	}
	st.IDS.DryRun = false
	_ = p.e.SaveSettings(st)
	p.e.IDS.Observe([]protocol.Request{{T: time.Now().UnixMilli(), Host: "a", Method: "GET", Path: "/xmlrpc.php", IP: ip, Action: protocol.ActionHoneypot, Status: 403, Inst: LocalInstance}})
	time.Sleep(50 * time.Millisecond)
	p.e.flushThreatsNow()
	if _, ok := listed(t, p, defaultBlocklistConfig())[ip]; !ok {
		t.Error("enforced evidence not exported")
	}
}

// T10 / H-10: campaign bans and "always block" pass the same checks as a
// manual ban.
func TestBanManyValidates(t *testing.T) {
	p := newTestPanel(t)
	st := p.e.Settings()
	st.Trusted = append(st.Trusted, "46.4.1.0/24")
	_ = p.e.SaveSettings(st)
	res, err := p.e.BanMany([]string{"45.13.200.60", "9.9.9.9", "46.4.1.7", "192.0.2.77", "8.0.0.0/6", "garbage"}, "t", "campaign", "ed", "editor", "192.0.2.77", 600)
	if err != nil {
		t.Fatal(err)
	}
	if res.Count != 1 || res.Skipped["resolver"] != 1 || res.Skipped["protected"] != 1 || res.Skipped["own"] != 1 || res.Skipped["too_large"] != 1 || res.Skipped["invalid"] != 1 {
		t.Errorf("result: %+v", res)
	}
	if _, err := p.e.BanMany([]string{"45.13.200.61"}, "t", "campaign", "ed", "editor", "", -5); err == nil {
		t.Error("negative duration accepted")
	}
	// agent addresses are infrastructure
	p.e.agents.update(protocol.AgentStatus{ID: "edge", Addrs: []string{"46.4.2.9"}}, "46.4.2.8", "edge1")
	for _, ip := range []string{"46.4.2.8", "46.4.2.9", "46.4.2.0/24"} {
		if err := p.e.checkBanTarget(ip, "admin", ""); err == nil {
			t.Errorf("instance address %s bannable", ip)
		}
	}
	admin := p.session("root", "admin")
	if c, b := p.do(admin, "POST", "/api/bans", `{"ip":"45.13.200.62","seconds":-1}`); c != 400 {
		t.Errorf("negative ban duration: %d %s", c, b)
	}
}

// M-03: addresses of instances stay protected after a restart of the
// panel (registry empty) and include the reported interface addresses.
func TestFeedProtectsInstanceAddrs(t *testing.T) {
	p := newTestPanel(t)
	seedThreat(t, p, "46.4.3.8", 500, nil)
	seedThreat(t, p, "46.4.3.9", 500, nil)
	_ = p.e.Ingest(&protocol.Ingest{Agent: protocol.AgentStatus{ID: "edge", Addrs: []string{"46.4.3.9"}}}, "46.4.3.8", "edge1")
	p.e.agents = newAgentRegistry() // "restart"
	got := listed(t, p, defaultBlocklistConfig())
	if _, ok := got["46.4.3.8"]; ok {
		t.Error("agent connection address listed")
	}
	if _, ok := got["46.4.3.9"]; ok {
		t.Error("agent interface address listed")
	}
}

// T16 / M-04: networks overlapping a reserved range or too broad are not
// listed, even when their first address is public.
func TestFeedReservedOverlap(t *testing.T) {
	p := newTestPanel(t)
	now := time.Now()
	_ = p.e.Store.PutBan(store.Ban{IP: "8.0.0.0/7", Reason: "x", Source: "manual", Created: now.Unix(), Until: now.Add(time.Hour).Unix()})
	_ = p.e.Store.PutBan(store.Ban{IP: "45.12.0.0/15", Reason: "x", Source: "manual", Created: now.Unix(), Until: now.Add(time.Hour).Unix()})
	_ = p.e.Store.PutBan(store.Ban{IP: "45.13.0.0/16", Reason: "x", Source: "manual", Created: now.Unix(), Until: now.Add(time.Hour).Unix()})
	c := defaultBlocklistConfig()
	got := listed(t, p, c)
	if _, ok := got["8.0.0.0/7"]; ok {
		t.Error("network overlapping 10.0.0.0/8 listed")
	}
	if _, ok := got["45.12.0.0/15"]; ok {
		t.Error("network broader than /16 listed")
	}
	if _, ok := got["45.13.0.0/16"]; !ok {
		t.Errorf("/16 missing: %v", got)
	}
	if !reservedPrefix(mustPrefix("8.0.0.0/6")) || reservedPrefix(mustPrefix("45.13.0.0/16")) {
		t.Error("reservedPrefix")
	}
}

// T17 / M-05: unchecked addresses wait for the research check; a research
// scanner's active ban follows the same rule.
func TestFeedResearchAndUnchecked(t *testing.T) {
	p := newTestPanel(t)
	_, _ = p.e.Store.UpsertThreats([]store.ThreatDelta{{IP: "45.13.200.70", At: time.Now().Unix(), Score: 300, Peak: 300, Enforce: true, Signals: map[string]int64{}, Attacks: map[string]int64{}}})
	if _, ok := listed(t, p, defaultBlocklistConfig())["45.13.200.70"]; ok {
		t.Error("unchecked address listed")
	}
	c := defaultBlocklistConfig()
	c.HoldUnchecked = false
	if _, ok := listed(t, p, c)["45.13.200.70"]; !ok {
		t.Error("hold off: address missing")
	}
	_ = p.e.Store.SetThreatResearch("45.13.200.70", "", "", researchFailed, time.Now().Unix())
	if _, ok := listed(t, p, defaultBlocklistConfig())["45.13.200.70"]; !ok {
		t.Error("failed lookup must not hold an address forever")
	}
	seedThreat(t, p, "45.13.200.71", 300, nil)
	_ = p.e.Store.SetThreatResearch("45.13.200.71", "", "Censys Inc.", researchHeuristic, time.Now().Unix())
	_ = p.e.Store.PutBan(store.Ban{IP: "45.13.200.71", Reason: "x", Source: "ids", Created: time.Now().Unix(), Until: time.Now().Add(time.Hour).Unix()})
	if _, ok := listed(t, p, defaultBlocklistConfig())["45.13.200.71"]; ok {
		t.Error("research scanner listed via its active ban")
	}
}

// T15 / M-01 / M-02: a new "never block" entry takes effect at once
// (cached lists are rebuilt); equal effective requests share one cache
// entry, built once.
func TestFeedCacheGeneration(t *testing.T) {
	p := newTestPanel(t)
	seedThreat(t, p, "45.13.200.80", 500, nil)
	tok := newFeed(t, p, feedCfg)
	if w := feedGet(p, "/feed/"+tok+"/txt"); !strings.Contains(w.Body.String(), "45.13.200.80") {
		t.Fatalf("feed: %q", w.Body.String())
	}
	ed := p.session("ed", "editor")
	if c, b := p.do(ed, "PUT", "/api/threats/ip/45.13.200.80/manual", `{"manual":"allow"}`); c != 200 {
		t.Fatalf("allow: %d %s", c, b)
	}
	if w := feedGet(p, "/feed/"+tok+"/txt"); strings.Contains(w.Body.String(), "45.13.200.80") {
		t.Error("allowed address still served from the cache")
	}
	// parallel requests with irrelevant parameters: one entry
	blCache.Lock()
	before := len(blCache.m)
	blCache.Unlock()
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			feedGet(p, fmt.Sprintf("/feed/%s/txt?x=%d&min_score=1", tok, i))
		}(i)
	}
	wg.Wait()
	blCache.Lock()
	after := len(blCache.m)
	blCache.Unlock()
	if after-before > 1 {
		t.Errorf("cache entries for equal lists: %d", after-before)
	}
	// ETag / 304
	w := feedGet(p, "/feed/"+tok+"/txt")
	if et := w.Header().Get("ETag"); et == "" || feedGet(p, "/feed/"+tok+"/txt", "If-None-Match", et).Code != 304 {
		t.Errorf("etag: %q", et)
	}
}

// T29 / L-01: list names cannot break the XML comment of firewalld.
func TestFirewalldCommentValid(t *testing.T) {
	es := []blEntry{{net: mustPrefix("45.13.200.5/32"), reason: "score"}}
	b, err := renderBlocklist("firewalld", es, renderOpts{name: "a--b <x> & -", family: "inet"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Entries []string `xml:"entry"`
	}
	if err := xml.Unmarshal(b, &v); err != nil || len(v.Entries) != 1 {
		t.Errorf("invalid XML: %v\n%s", err, b)
	}
}

// T18 / M-06: MikroTik and Windows replace the old entries only after the
// new ones exist; Windows lists do not share one rule group.
func TestFirewallScriptsKeepOldOnError(t *testing.T) {
	es := []blEntry{{net: mustPrefix("45.13.200.5/32"), reason: "score"}}
	mt, _ := renderBlocklist("mikrotik", es, renderOpts{listName: "cs"}, time.Now())
	s := string(mt)
	if strings.Contains(s, "on-error") {
		t.Error("mikrotik: errors swallowed")
	}
	if strings.Index(s, "add list=cs-new") > strings.Index(s, "remove [find list=cs]\n") {
		t.Error("mikrotik: old list removed before the new one was built")
	}
	a, _ := renderBlocklist("windows", es, renderOpts{id: "bl-a"}, time.Now())
	b, _ := renderBlocklist("windows", es, renderOpts{id: "bl-b"}, time.Now())
	if !strings.Contains(string(a), "'Caddy Sentinel bl-a'") || !strings.Contains(string(b), "'Caddy Sentinel bl-b'") {
		t.Error("windows: one group per list")
	}
	ws := string(a)
	if strings.Index(ws, "New-NetFirewallRule") > strings.Index(ws, "-notlike") {
		t.Error("windows: old rules removed before the new ones exist")
	}
}

// T03 / H-03: a state missing bans or revocations is not published.
func TestRebuildKeepsStateOnReadError(t *testing.T) {
	p := newTestPanel(t)
	p.e.Rebuild("test")
	_, v1, _ := p.e.State()
	if _, err := p.e.Store.DB.Exec(`DROP TABLE revoked_sessions`); err != nil {
		t.Fatal(err)
	}
	p.e.Rebuild("test")
	_, v2, _ := p.e.State()
	if v2 != v1 {
		t.Error("state with missing revocations published")
	}
	if msg, _ := p.e.StateBuildError(); msg == "" {
		t.Error("failure not reported")
	}
	found := false
	for _, w := range p.e.Warnings(t.Context(), "") {
		found = found || w.Kind == "state"
	}
	if !found {
		t.Error("no warning")
	}
}

// T20 / M-09: deltas of a failed history write are kept and written
// exactly once with the next flush.
func TestThreatFlushRetry(t *testing.T) {
	p := newTestPanel(t)
	ip := "45.13.200.90"
	scan := func(n int, pre string) []protocol.Request {
		var out []protocol.Request
		for i := 0; i < n; i++ {
			out = append(out, attackReqs(ip, 1, fmt.Sprintf("/%s%d", pre, i))...)
		}
		return out
	}
	p.e.IDS.Observe(scan(15, "a"))
	if _, err := p.e.Store.DB.Exec(`CREATE TRIGGER fail_days BEFORE INSERT ON threats BEGIN SELECT RAISE(ABORT, 'disk full'); END`); err != nil {
		t.Fatal(err)
	}
	p.e.flushThreatsNow()
	if _, err := p.e.Store.GetThreat(ip); err == nil {
		t.Fatal("write should have failed")
	}
	_, _ = p.e.Store.DB.Exec(`DROP TRIGGER fail_days`)
	p.e.IDS.Observe(scan(5, "b"))
	p.e.flushThreatsNow()
	th, err := p.e.Store.GetThreat(ip)
	if err != nil || th.Requests != 20 {
		t.Fatalf("requests after retry: %+v %v", th, err)
	}
	p.e.flushThreatsNow()
	th, _ = p.e.Store.GetThreat(ip)
	if th.Requests != 20 {
		t.Errorf("written twice: %d", th.Requests)
	}
}

func mustPrefix(s string) netip.Prefix { return netip.MustParsePrefix(s) }

// T30 / L-02: a 200 answer cut off by the backend is not OK; a keyword
// behind the read limit is reported as such.
func TestMonitorTruncatedAnswer(t *testing.T) {
	p := newTestPanel(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/long" {
			_, _ = w.Write([]byte(strings.Repeat("x", monitorBodyLimit+10) + "READY"))
			return
		}
		hj, _ := w.(http.Hijacker)
		conn, buf, _ := hj.Hijack()
		_, _ = buf.WriteString("HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\npartial")
		_ = buf.Flush()
		_ = conn.Close()
	}))
	defer srv.Close()
	c := p.e.mon.CheckOnce(t.Context(), store.Monitor{ID: "m", URL: srv.URL + "/cut", TimeoutS: 5})
	if c.OK || !strings.Contains(c.Error, "abgebrochen") {
		t.Errorf("cut answer: %+v", c)
	}
	c = p.e.mon.CheckOnce(t.Context(), store.Monitor{ID: "m", URL: srv.URL + "/long", TimeoutS: 5, Keyword: "READY"})
	if c.OK || !strings.Contains(c.Error, "ersten") {
		t.Errorf("keyword behind limit: %+v", c)
	}
}

// T25 / M-15: a JSON body with trailing data is refused.
func TestReadJSONStrict(t *testing.T) {
	var v map[string]any
	for body, ok := range map[string]bool{`{"a":1}`: true, `{"a":1}  ` + "\n": true, `{"a":1}{"b":2}`: false, `{"a":1} x`: false} {
		r := httptest.NewRequest("POST", "/", strings.NewReader(body))
		if err := readJSON(r, &v); (err == nil) != ok {
			t.Errorf("%q: %v", body, err)
		}
	}
	r := httptest.NewRequest("POST", "/", strings.NewReader(`{"a":"`+strings.Repeat("x", maxJSONBody)+`"}`))
	r.ContentLength = -1
	if err := readJSON(r, &v); err != errBodyTooLarge {
		t.Errorf("oversized chunked body: %v", err)
	}
}

// T23 / M-13 / L-03: an invalid backup changes nothing; unknown versions
// are refused; a dry run reports the plan.
func TestRestoreValidatesFirst(t *testing.T) {
	p := newTestPanel(t)
	admin := p.session("root", "admin")
	hash := strings.Repeat("ab", 32)
	bad := `{"backup":{"format":"caddy-sentinel-backup","version":3,
		"policies":[{"id":"neu","name":"Neu"}],
		"blocklists":[{"id":"bl-x","name":"X","config":{"max":-5,"days":14,"ipv4":true,"v6_prefix":20},"token_hash":"` + hash + `"}],
		"password_config":{"hibp":"carrier-pigeon"}},"settings":true}`
	c, b := p.do(admin, "POST", "/api/backup/restore", bad)
	if c != 400 || !strings.Contains(b, "Firewall-Liste") || !strings.Contains(b, "Passwortregeln") {
		t.Fatalf("invalid backup: %d %s", c, b)
	}
	if p.e.Policy("neu") != nil {
		t.Error("policy of an invalid backup applied")
	}
	if c, b := p.do(admin, "POST", "/api/backup/restore", `{"backup":{"format":"caddy-sentinel-backup","version":99}}`); c != 400 || !strings.Contains(b, "99") {
		t.Errorf("future version: %d %s", c, b)
	}
	good := `{"backup":{"format":"caddy-sentinel-backup","version":2,"policies":[{"id":"neu","name":"Neu"}],
		"blocklists":[{"id":"bl-x","name":"X--Y","config":{"max":100,"days":14,"ipv4":true,"v6_prefix":64},"token_hash":"` + hash + `"}]}`
	if c, b := p.do(admin, "POST", "/api/backup/restore", good[:len(good)]+`,"dry_run":true}`); c != 200 || !strings.Contains(b, `"dry_run":true`) || p.e.Policy("neu") != nil {
		t.Errorf("dry run: %d %s", c, b)
	}
	if c, b := p.do(admin, "POST", "/api/backup/restore", good+`}`); c != 200 || p.e.Policy("neu") == nil {
		t.Errorf("valid backup: %d %s", c, b)
	}
	// export: version 3
	_, b = p.do(admin, "GET", "/api/backup", ``)
	if !strings.Contains(b, `"version": 3`) && !strings.Contains(b, `"version":3`) {
		t.Errorf("export version: %.200s", b)
	}
}

// An agent cannot shield arbitrary many addresses from the lists by
// reporting them as its own.
func TestInfraAddrsBounded(t *testing.T) {
	p := newTestPanel(t)
	var addrs []string
	for i := 0; i < 200; i++ {
		addrs = append(addrs, fmt.Sprintf("46.5.%d.%d", i/250, i%250+1))
	}
	for i := 0; i < len(addrs); i += 50 {
		_ = p.e.Store.NoteInfraAddrs("edge9", addrs[i:i+50], time.Now().Unix()+int64(i))
	}
	got, _ := p.e.Store.InfraAddrs(0)
	if len(got) > store.MaxInfraAddrsPerInst {
		t.Errorf("remembered %d addresses", len(got))
	}
}
