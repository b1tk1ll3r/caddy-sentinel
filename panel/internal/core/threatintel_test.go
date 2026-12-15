package core

import (
	"encoding/json"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/b1tk1ll3r/caddy-sentinel/panel/internal/store"
	"github.com/b1tk1ll3r/caddy-sentinel/sentinel/protocol"
)

func attackReqs(ip string, n int, path string) []protocol.Request {
	var out []protocol.Request
	for i := 0; i < n; i++ {
		out = append(out, protocol.Request{T: time.Now().UnixMilli(), Host: "www.example.org", Method: "GET", Path: path, IP: ip, UA: "Go-http-client/1.1",
			Status: 404, Country: "NL", ASN: 64500, ASOrg: "Example Hosting", Inst: LocalInstance})
	}
	return out
}

func TestWebRulesScoreAndHistory(t *testing.T) {
	p := newTestPanel(t)
	reqs := []protocol.Request{
		{T: time.Now().UnixMilli(), Host: "a", Method: "GET", Path: "/.env", IP: "203.0.113.50", Status: 404},
		{T: time.Now().UnixMilli(), Host: "a", Method: "GET", Path: "/cgi-bin/.%2e/.%2e/.%2e/etc/passwd", IP: "203.0.113.50", Status: 400},
		{T: time.Now().UnixMilli(), Host: "a", Method: "GET", Path: "/cgi-bin/.%2e/.%2e/.%2e/etc/passwd", IP: "203.0.113.51", Status: 200}, // served: label only
		{T: time.Now().UnixMilli(), Host: "a", Method: "GET", Path: "/index.html", IP: "203.0.113.52", Status: 200, Attack: "forged-by-agent"},
	}
	p.e.matchWebRules(reqs)
	if reqs[0].Attack == "" || reqs[1].Attack == "" || reqs[2].Attack == "" {
		t.Fatalf("not matched: %q %q %q", reqs[0].Attack, reqs[1].Attack, reqs[2].Attack)
	}
	if reqs[3].Attack != "" {
		t.Fatalf("agent value kept: %q", reqs[3].Attack)
	}
	p.e.IDS.Observe(reqs)
	sc := map[string]float64{}
	for _, s := range p.e.IDS.Top(10) {
		sc[s.IP] = s.Score
	}
	if sc["203.0.113.50"] < 40 {
		t.Errorf("failed exploit not scored: %v", sc)
	}
	if sc["203.0.113.51"] >= 40 {
		t.Errorf("served request scored as exploit: %v", sc["203.0.113.51"])
	}
	p.e.flushThreatsNow()
	th, err := p.e.Store.GetThreat("203.0.113.50")
	if err != nil {
		t.Fatalf("not in history: %v", err)
	}
	if len(th.Attacks) < 2 || th.Signals["web_exploit"] == 0 {
		t.Errorf("history entry: %+v", th)
	}
	if _, err := p.e.Store.GetThreat("203.0.113.52"); err == nil {
		t.Error("harmless address recorded")
	}
	// a second flush adds only the difference
	p.e.IDS.Observe(attackReqs("203.0.113.50", 2, "/nothing-here"))
	p.e.flushThreatsNow()
	th2, _ := p.e.Store.GetThreat("203.0.113.50")
	if th2.Requests != th.Requests+2 {
		t.Errorf("requests %d -> %d", th.Requests, th2.Requests)
	}
	// first sightings were recorded
	keys, _ := p.e.Store.NewKeys(0, 100)
	if len(keys) == 0 {
		t.Error("no first sightings")
	}
}

func seedThreat(t *testing.T, p *testPanel, ip string, peak float64, extra func(*store.ThreatDelta)) {
	t.Helper()
	d := store.ThreatDelta{IP: ip, At: time.Now().Unix(), First: time.Now().Unix(), Score: peak, Requests: 10, Signals: map[string]int64{"not_found": 10},
		Country: "NL", ASN: 64500, ASOrg: "Example Hosting", UA: "evil-bot/1.0", Paths: []string{"/a", "/b", "/c"}, FP: "fp1", Insts: []string{LocalInstance},
		Enforce: true}
	if extra != nil {
		extra(&d)
	}
	if _, err := p.e.Store.UpsertThreats([]store.ThreatDelta{d}); err != nil {
		t.Fatal(err)
	}
	// research check done (nothing found)
	if err := p.e.Store.SetThreatResearch(ip, "", "", researchNone, time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
}

func TestBlocklistEntriesAndProtection(t *testing.T) {
	p := newTestPanel(t)
	st := p.e.Settings()
	st.IDS.NeverBan = append(st.IDS.NeverBan, "46.4.0.0/24")
	_ = p.e.SaveSettings(st)
	seedThreat(t, p, "45.13.200.10", 500, nil)
	seedThreat(t, p, "45.13.200.11", 50, nil) // below min score
	seedThreat(t, p, "46.4.0.7", 900, nil)    // never ban network
	seedThreat(t, p, "8.8.8.8", 900, nil)     // public resolver
	seedThreat(t, p, "10.1.2.3", 900, nil)    // private
	seedThreat(t, p, "2001:db8:1:2::5", 300, nil)
	seedThreat(t, p, "2a00:1450:1:2::5", 300, nil)
	seedThreat(t, p, "2a00:1450:1:2::6", 400, nil)
	seedThreat(t, p, "45.13.200.20", 400, func(d *store.ThreatDelta) {})
	_ = p.e.Store.SetThreatResearch("45.13.200.20", "scan-1.censys-scanner.com", "Censys", researchVerified, time.Now().Unix())
	seedThreat(t, p, "45.13.200.21", 400, func(d *store.ThreatDelta) { d.Signals["honeypot"] = 1 })
	_ = p.e.Store.SetThreatResearch("45.13.200.21", "x.shodan.io", "Shodan", researchVerified, time.Now().Unix())
	_ = p.e.Store.SetThreatManual("45.13.200.99", "block", "manuell", "root", time.Now().Unix())
	_ = p.e.Store.SetThreatManual("45.13.200.10", "allow", "Partner", "root", time.Now().Unix())
	_ = p.e.Store.PutBan(store.Ban{IP: "45.13.201.200", Reason: "x", Source: "manual", Created: time.Now().Unix(), Until: time.Now().Add(time.Hour).Unix()})

	es, _, err := p.e.blocklistEntries(defaultBlocklistConfig())
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, e := range es {
		got[e.text()] = e.reason
	}
	want := map[string]bool{"45.13.200.99": true, "2a00:1450:1:2::/64": true, "45.13.200.21": true, "45.13.201.200": true}
	for k := range want {
		if _, ok := got[k]; !ok {
			t.Errorf("missing %s in %v", k, got)
		}
	}
	for _, k := range []string{"45.13.200.10", "45.13.200.11", "46.4.0.7", "8.8.8.8", "10.1.2.3", "45.13.200.20", "2001:db8:1:2::/64"} {
		if _, ok := got[k]; ok {
			t.Errorf("%s must not be listed (%v)", k, got)
		}
	}
	if got["45.13.200.99"] != "manual" {
		t.Errorf("manual reason: %v", got)
	}
	// private ranges only on request; research only on request
	c := defaultBlocklistConfig()
	c.IncludePrivate, c.IncludeResearch, c.V6Prefix = true, true, 128
	es, _, _ = p.e.blocklistEntries(c)
	got = map[string]string{}
	for _, e := range es {
		got[e.text()] = e.reason
	}
	for _, k := range []string{"10.1.2.3", "45.13.200.20", "2a00:1450:1:2::5", "2a00:1450:1:2::6", "45.13.201.200", "2001:db8:1:2::5"} {
		if _, ok := got[k]; !ok {
			t.Errorf("with private/research/v6 128: %s missing (%v)", k, got)
		}
	}
	if _, ok := got["8.8.8.8"]; ok {
		t.Error("public resolver listed with include_private")
	}
	// cap keeps the highest scores
	c = defaultBlocklistConfig()
	c.Max = 1
	es, _, _ = p.e.blocklistEntries(c)
	if len(es) != 1 || es[0].text() != "45.13.200.99" {
		t.Errorf("cap: %v", es)
	}
}

func TestBlocklistFormats(t *testing.T) {
	es := []blEntry{
		{net: netip.MustParsePrefix("45.13.200.5/32"), score: 200, last: 1700000000, cc: "NL", asn: 64500, reason: "score"},
		{net: netip.MustParsePrefix("2a00:1450:1:2::/64"), score: 120, last: 1700000000, reason: "ban"},
	}
	o := renderOpts{id: "bl-t", name: "Test", table: "inet filter", set4: "s4", set6: "s6", family: "inet", listName: "caddy-sentinel", duration: "24h"}
	checks := map[string][]string{
		"txt":        {"45.13.200.5\n2a00:1450:1:2::/64\n"},
		"cidr":       {"45.13.200.5/32\n", "2a00:1450:1:2::/64"},
		"csv":        {"ip,score,last_seen,country,asn,reason", "45.13.200.5,200,2023-11-14T22:13:20Z,NL,64500,score"},
		"json":       {`"ip": "45.13.200.5"`, `"count": 2`},
		"crowdsec":   {`"value":"45.13.200.5","scope":"ip","type":"ban","duration":"24h"`, `"scope":"range"`},
		"nft":        {"delete table inet caddy_sentinel", "type ipv4_addr", "45.13.200.5", "2a00:1450:1:2::/64", "hook input", "hook forward", "ip saddr @blocklist4"},
		"nftset":     {"flush set inet filter s4", "add element inet filter s4 { 45.13.200.5 }", "add element inet filter s6 { 2a00:1450:1:2::/64 }"},
		"ipset":      {"create caddy-sentinel4 hash:net family inet", "add caddy-sentinel4-tmp 45.13.200.5", "swap caddy-sentinel6-tmp caddy-sentinel6", "family inet6"},
		"firewalld":  {`<ipset type="hash:net">`, `<option name="family" value="inet"/>`, "<entry>45.13.200.5</entry>"},
		"mikrotik":   {"/ip firewall address-list remove [find list=caddy-sentinel-new]", "add list=caddy-sentinel-new address=45.13.200.5", "/ipv6 firewall address-list", "set [find list=caddy-sentinel-new] list=caddy-sentinel"},
		"windows":    {"New-NetFirewallRule", "'45.13.200.5',\n'2a00:1450:1:2::/64'", "Remove-NetFirewallRule", "$group = 'Caddy Sentinel bl-t'", "catch {"},
		"checkpoint": {"#!UNIQ-NAME,VALUE,TYPE,CONFIDENCE,SEVERITY,PRODUCT,COMMENT", "45.13.200.5,IP,high,high,AB", "2a00:1450:1:2::-2a00:1450:1:2:ffff:ffff:ffff:ffff,IP Range"},
		"nginx":      {"deny 45.13.200.5;", "deny 2a00:1450:1:2::/64;"},
	}
	for _, f := range BlocklistFormats {
		if _, ok := checks[f.ID]; !ok {
			t.Errorf("format %s untested", f.ID)
		}
	}
	for f, subs := range checks {
		b, err := renderBlocklist(f, es, o, time.Unix(1700000000, 0))
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		for _, s := range subs {
			if !strings.Contains(string(b), s) {
				t.Errorf("%s: missing %q in\n%s", f, s, b)
			}
		}
	}
	// firewalld v6
	b, _ := renderBlocklist("firewalld", es, renderOpts{name: "x", family: "inet6"}, time.Now())
	if strings.Contains(string(b), "45.13.200.5") || !strings.Contains(string(b), "2a00:1450:1:2::/64") {
		t.Errorf("firewalld inet6: %s", b)
	}
	// json is valid
	b, _ = renderBlocklist("crowdsec", es, o, time.Now())
	var v []map[string]string
	if err := json.Unmarshal(b, &v); err != nil || len(v) != 2 {
		t.Errorf("crowdsec json: %v %s", err, b)
	}
	// empty lists still render valid nft
	b, _ = renderBlocklist("nft", nil, o, time.Now())
	if strings.Contains(string(b), "elements = {") {
		t.Errorf("empty elements: %s", b)
	}
}

func TestBlocklistFeedHTTP(t *testing.T) {
	p := newTestPanel(t)
	admin := p.session("root", "admin")
	seedThreat(t, p, "45.13.200.10", 500, nil)
	seedThreat(t, p, "45.13.200.11", 150, nil)
	if c, _ := p.do(p.session("ed", "editor"), "POST", "/api/blocklists", `{"name":"x"}`); c != 403 {
		t.Errorf("editor creates list: %d", c)
	}
	c, b := p.do(admin, "POST", "/api/blocklists", `{"name":"Firewall","cfg":{"min_score":100,"days":14,"include_bans":true,"ipv4":true,"ipv6":true,"v6_prefix":64,"max":1000,"allow_from":["192.0.2.0/24","127.0.0.1"]}}`)
	if c != 200 {
		t.Fatalf("create: %d %s", c, b)
	}
	var res struct{ ID, Token string }
	_ = json.Unmarshal([]byte(b), &res)
	get := func(path, remote string, hdr ...string) (int, string, string) {
		r := httptest.NewRequest("GET", path, nil)
		r.RemoteAddr = remote
		for i := 0; i+1 < len(hdr); i += 2 {
			r.Header.Set(hdr[i], hdr[i+1])
		}
		w := httptest.NewRecorder()
		p.s.ServeHTTP(w, r)
		return w.Code, w.Body.String(), w.Header().Get("Content-Type")
	}
	code, body, ct := get("/feed/"+res.Token+"/txt", "192.0.2.5:1234")
	if code != 200 || body != "45.13.200.10\n45.13.200.11\n" || !strings.HasPrefix(ct, "text/plain") {
		t.Fatalf("txt: %d %q %s", code, body, ct)
	}
	if code, body, _ = get("/feed/"+res.Token+"/txt?min_score=200", "192.0.2.5:1234"); body != "45.13.200.10\n" {
		t.Errorf("narrowed: %d %q", code, body)
	}
	if _, body, _ = get("/feed/"+res.Token+"/txt?min_score=1", "192.0.2.5:1234"); strings.Count(body, "\n") != 2 {
		t.Errorf("widened: %q", body)
	}
	if code, _, _ = get("/feed/"+res.Token+"/txt", "198.51.100.1:1234"); code != 403 {
		t.Errorf("fetch from foreign network: %d", code)
	}
	if code, _, _ = get("/feed/txt", "192.0.2.5:1234", "Authorization", "Bearer "+res.Token); code != 200 {
		t.Errorf("bearer: %d", code)
	}
	r := httptest.NewRequest("GET", "/feed/csv", nil)
	r.RemoteAddr = "192.0.2.5:1"
	r.SetBasicAuth("firewall", res.Token)
	w := httptest.NewRecorder()
	p.s.ServeHTTP(w, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "ip,score") {
		t.Errorf("basic: %d", w.Code)
	}
	if code, _, _ = get("/feed/txt", "192.0.2.5:1234"); code != 401 {
		t.Errorf("no token: %d", code)
	}
	if code, _, _ = get("/feed/"+res.Token+"/exe", "192.0.2.5:1234"); code != 404 {
		t.Errorf("unknown format: %d", code)
	}
	if code, _, _ = get("/feed/"+res.Token+"/nftset?table=inet%3Bdrop", "192.0.2.5:1234"); code != 400 {
		t.Errorf("injection in table: %d", code)
	}
	// wrong tokens are limited per address
	for i := 0; i < 20; i++ {
		get("/feed/sbl_wrongwrongwrong/txt", "192.0.2.77:1")
	}
	if code, _, _ = get("/feed/"+res.Token+"/txt", "192.0.2.77:1"); code != 429 {
		t.Errorf("after failures: %d", code)
	}
	// token renewal
	c, b = p.do(admin, "POST", "/api/blocklists/"+res.ID+"/token", ``)
	var nt struct{ Token string }
	_ = json.Unmarshal([]byte(b), &nt)
	if code, _, _ = get("/feed/"+res.Token+"/txt", "192.0.2.6:1"); code != 404 {
		t.Errorf("old token: %d", code)
	}
	if code, _, _ = get("/feed/"+nt.Token+"/txt", "192.0.2.6:1"); code != 200 {
		t.Errorf("new token: %d", code)
	}
	// list shows no token, records the fetch
	_, b = p.do(admin, "GET", "/api/blocklists", ``)
	if strings.Contains(b, nt.Token) || !strings.Contains(b, `"fetches"`) || !strings.Contains(b, `"last_ip":"192.0.2.6"`) {
		t.Errorf("list: %s", b)
	}
	if c, b = p.do(admin, "GET", "/api/blocklists/"+res.ID+"/preview", ``); c != 200 || !strings.Contains(b, `"total":2`) {
		t.Errorf("preview: %d %s", c, b)
	}
}

func TestCampaignsAndActions(t *testing.T) {
	p := newTestPanel(t)
	sup := p.session("sup", "support")
	view := p.session("view", "viewer")
	for _, ip := range []string{"45.13.200.1", "45.13.200.2", "45.13.200.3"} {
		seedThreat(t, p, ip, 120, nil)
	}
	cs, err := p.e.Campaigns(30, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]int{}
	for _, c := range cs {
		kinds[c.Kind] = c.IPs
	}
	if kinds["paths"] != 3 || kinds["ua"] != 3 || kinds["net"] != 3 || kinds["asn"] != 3 {
		t.Fatalf("groups: %v", kinds)
	}
	if c, _ := p.do(view, "POST", "/api/threats/campaigns/act", `{"kind":"ua","key":"evil-bot/1.0","action":"ban","seconds":3600}`); c != 403 {
		t.Errorf("viewer acts: %d", c)
	}
	// mass actions need the firewall capability (not support; audit H-10)
	if c, _ := p.do(sup, "POST", "/api/threats/campaigns/act", `{"kind":"ua","key":"evil-bot/1.0","action":"ban","seconds":3600}`); c != 403 {
		t.Errorf("support acts on a campaign: %d", c)
	}
	ed := p.session("ed", "editor")
	hash := map[string]string{}
	for _, c := range cs {
		hash[c.Kind] = c.Hash
	}
	// the action is bound to the members shown (audit M-07)
	if c, _ := p.do(ed, "POST", "/api/threats/campaigns/act", `{"kind":"ua","key":"evil-bot/1.0","action":"ban","seconds":3600}`); c != 409 {
		t.Errorf("action without hash: %d", c)
	}
	if c, _ := p.do(ed, "POST", "/api/threats/campaigns/act", `{"kind":"ua","key":"evil-bot/1.0","action":"ban","seconds":-1,"hash":"`+hash["ua"]+`"}`); c != 400 {
		t.Errorf("negative duration: %d", c)
	}
	c, b := p.do(ed, "POST", "/api/threats/campaigns/act", `{"kind":"ua","key":"evil-bot/1.0","action":"ban","seconds":3600,"hash":"`+hash["ua"]+`"}`)
	if c != 200 || !strings.Contains(b, `"count":3`) {
		t.Fatalf("ban: %d %s", c, b)
	}
	bans, _ := p.e.Store.ActiveBans()
	if len(bans) != 3 {
		t.Errorf("bans: %d", len(bans))
	}
	if c, b = p.do(ed, "POST", "/api/threats/campaigns/act", `{"kind":"net","key":"45.13.200.0/24","action":"firewall","hash":"`+hash["net"]+`"}`); c != 200 || !strings.Contains(b, `"count":3`) {
		t.Errorf("firewall: %d %s", c, b)
	}
	th, _ := p.e.Store.GetThreat("45.13.200.2")
	if th.Manual != "block" {
		t.Errorf("manual: %q", th.Manual)
	}
	// the list shows how many the group put on the firewall lists
	var lst struct {
		Campaigns []Campaign `json:"campaigns"`
	}
	_, b = p.do(ed, "GET", "/api/threats/campaigns?days=30", "")
	_ = json.Unmarshal([]byte(b), &lst)
	for _, c := range lst.Campaigns {
		if c.Kind == "net" && c.Key == "45.13.200.0/24" && c.Firewall != 3 {
			t.Errorf("firewall count %d", c.Firewall)
		}
	}
	// an address marked by hand with another note stays when the group is taken back
	_ = p.e.Store.SetThreatManual("45.13.200.3", "block", "Ticket 4711", "ed", time.Now().Unix())
	if c, b = p.do(sup, "POST", "/api/threats/campaigns/act", `{"kind":"net","key":"45.13.200.0/24","action":"unfirewall"}`); c != 403 {
		t.Errorf("support takes back: %d", c)
	}
	if c, b = p.do(ed, "POST", "/api/threats/campaigns/act", `{"kind":"net","key":"45.13.200.0/24","action":"unfirewall"}`); c != 200 || !strings.Contains(b, `"count":2`) {
		t.Errorf("unfirewall: %d %s", c, b)
	}
	if th, _ := p.e.Store.GetThreat("45.13.200.2"); th.Manual != "" {
		t.Errorf("not taken back: %q", th.Manual)
	}
	if th, _ := p.e.Store.GetThreat("45.13.200.3"); th.Manual != "block" || th.Note != "Ticket 4711" {
		t.Errorf("hand-made marking lost: %+v", th)
	}
	// bulk clear from the list
	if c, b = p.do(ed, "POST", "/api/threats/manual/clear", `{"ips":["45.13.200.3","::ffff:45.13.200.2"]}`); c != 200 || !strings.Contains(b, `"count":1`) {
		t.Errorf("clear: %d %s", c, b)
	}
	if th, _ := p.e.Store.GetThreat("45.13.200.3"); th.Manual != "" {
		t.Errorf("not cleared: %q", th.Manual)
	}
	for _, bad := range []string{`{"ips":[]}`, `{"ips":["kaputt"]}`} {
		if c, _ := p.do(ed, "POST", "/api/threats/manual/clear", bad); c != 400 {
			t.Errorf("accepted %s: %d", bad, c)
		}
	}
	if c, _ := p.do(view, "POST", "/api/threats/manual/clear", `{"ips":["45.13.200.3"]}`); c != 403 {
		t.Errorf("viewer clears: %d", c)
	}
}

func TestAgentGaps(t *testing.T) {
	p := newTestPanel(t)
	now := time.Now().Unix() / 60
	for m := now - 60; m <= now; m++ {
		if m >= now-40 && m < now-30 { // 10 minutes offline
			continue
		}
		p.e.Store.MarkAgentMinute(LocalInstance, m)
	}
	gaps := p.e.agentGaps((now-60)*60, now*60, "")
	if len(gaps) != 1 || gaps[0][0] != (now-40)*60 || gaps[0][1] != (now-30)*60 {
		t.Fatalf("gaps: %v", gaps)
	}
	// before the first recorded minute nothing is a gap
	if g := p.e.agentGaps((now-600)*60, (now-61)*60, ""); len(g) != 0 {
		t.Errorf("before recording: %v", g)
	}
}

func TestPasswordPolicyApplies(t *testing.T) {
	p := newTestPanel(t)
	admin := p.session("root", "admin")
	if c, b := p.do(admin, "POST", "/api/users", `{"username":"anna","password":"1234567890","role":"viewer"}`); c != 400 || !strings.Contains(b, "häufig") {
		t.Errorf("common password accepted: %d %s", c, b)
	}
	if c, b := p.do(admin, "PUT", "/api/settings/passwords", `{"common":true,"no_username":true,"words":["Beispielfirma"],"hibp":"off"}`); c != 200 {
		t.Fatalf("save: %d %s", c, b)
	}
	if c, b := p.do(admin, "POST", "/api/users", `{"username":"anna","password":"Beispielfirma#2026","role":"viewer"}`); c != 400 || !strings.Contains(b, "Beispielfirma") {
		t.Errorf("forbidden word accepted: %d %s", c, b)
	}
	if c, b := p.do(admin, "POST", "/api/users", `{"username":"anna","password":"Anna-Garten-Haus-17","role":"viewer"}`); c != 400 {
		t.Errorf("username accepted: %d %s", c, b)
	}
	if c, b := p.do(admin, "POST", "/api/users", `{"username":"anna","password":"Wolke-Fluss-Berg-17","role":"viewer"}`); c != 200 {
		t.Errorf("good password refused: %d %s", c, b)
	}
	if c, b := p.do(admin, "POST", "/api/settings/passwords/test", `{"password":"qwertzuiop"}`); c != 200 || !strings.Contains(b, `"ok":false`) {
		t.Errorf("test endpoint: %d %s", c, b)
	}
	if c, _ := p.do(admin, "PUT", "/api/settings/passwords", `{"hibp":"file","hibp_file":"/does/not/exist"}`); c != 400 {
		t.Errorf("missing file accepted: %d", c)
	}
}

func TestThreatManualAndNeverBlockBuiltin(t *testing.T) {
	p := newTestPanel(t)
	sup := p.session("sup", "support")
	if c, _ := p.do(sup, "PUT", "/api/threats/ip/45.13.200.9/manual", `{"manual":"block"}`); c != 403 {
		t.Errorf("support marks for firewalls: %d", c)
	}
	ed := p.session("ed", "editor")
	if c, _ := p.do(ed, "PUT", "/api/threats/ip/9.9.9.9/manual", `{"manual":"block"}`); c != 400 {
		t.Errorf("public resolver blockable: %d", c)
	}
	if c, _ := p.do(ed, "PUT", "/api/threats/ip/45.13.200.9/manual", `{"manual":"block","note":"x"}`); c != 200 {
		t.Errorf("manual: %d", c)
	}
	if !p.e.IDS.isNeverBanLocked("1.1.1.1") {
		t.Error("IDS may ban 1.1.1.1")
	}
	c, b := p.do(sup, "GET", "/api/threats?days=30&manual=block", ``)
	if c != 200 || !strings.Contains(b, "45.13.200.9") {
		t.Errorf("list: %d %s", c, b)
	}
}
