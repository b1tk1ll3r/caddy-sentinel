package core

// Campaigns: addresses of the threat history that belong together – the
// same web attack, the same set of probed paths, the same user agent, the
// same network block or AS. One botnet shows up as one group; a group can
// be banned or put on the firewall lists with one click.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/b1tk1ll3r/caddy-sentinel/panel/internal/store"
	"github.com/b1tk1ll3r/caddy-sentinel/panel/internal/webrules"
)

// Campaign is one group.
type Campaign struct {
	Kind      string         `json:"kind"` // attack | paths | ua | net | asn
	Key       string         `json:"key"`
	Label     string         `json:"label"`
	Detail    string         `json:"detail,omitempty"`
	CVE       string         `json:"cve,omitempty"`
	IPs       int            `json:"ips"`
	Sample    []string       `json:"sample"`
	First     int64          `json:"first"`
	Last      int64          `json:"last"`
	Peak      float64        `json:"peak"`
	Requests  int64          `json:"requests"`
	Countries map[string]int `json:"countries"`
	Banned    int            `json:"banned"`
	Firewall  int            `json:"firewall"` // marked "always block" by this group
	Paths     []string       `json:"paths,omitempty"`
	// Hash identifies the members: an action names the hash it was shown,
	// a group that changed since needs a new confirmation (audit M-07).
	Hash string `json:"hash"`
	all  []string
}

func membersHash(ips []string) string {
	s := append([]string{}, ips...)
	sort.Strings(s)
	h := sha256.Sum256([]byte(strings.Join(s, "\n")))
	return hex.EncodeToString(h[:8])
}

func netKey(ip string) (string, bool) {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return "", false
	}
	a = a.Unmap()
	bits := 24
	if a.Is6() {
		bits = 48
	}
	p, _ := a.Prefix(bits)
	return p.String(), true
}

// Campaigns groups the history of the last days (groups of at least min
// addresses; min is raised to 3 for AS groups).
func (e *Engine) Campaigns(days int, kind string, minIPs int) ([]*Campaign, error) {
	rows, _, err := e.Store.Threats(store.ThreatFilter{Since: time.Now().AddDate(0, 0, -days).Unix(), Limit: 50000})
	if err != nil {
		return nil, err
	}
	banned := map[string]bool{}
	if bans, err := e.Store.ActiveBans(); err == nil {
		for _, b := range bans {
			banned[b.IP] = true
		}
	}
	v6p := e.Settings().IDS.IPv6Prefix
	groups := map[string]*Campaign{}
	addTo := func(kind, key, label string, t *store.Threat) {
		if key == "" {
			return
		}
		id := kind + "|" + key
		c := groups[id]
		if c == nil {
			c = &Campaign{Kind: kind, Key: key, Label: label, First: t.FirstSeen, Countries: map[string]int{}}
			groups[id] = c
		}
		c.IPs++
		c.all = append(c.all, t.IP)
		if len(c.Sample) < 50 {
			c.Sample = append(c.Sample, t.IP)
		}
		c.First = min(c.First, t.FirstSeen)
		c.Last = max(c.Last, t.LastSeen)
		c.Peak = max(c.Peak, t.Peak)
		c.Requests += t.Requests
		if t.Country != "" {
			c.Countries[t.Country]++
		}
		if banned[t.IP] || banned[banTarget(t.IP, v6p)] {
			c.Banned++
		}
		if kind == "paths" && c.Paths == nil {
			c.Paths = t.Paths
		}
	}
	want := func(k string) bool { return kind == "" || kind == "all" || kind == k }
	for _, t := range rows {
		if t.Manual == "allow" {
			continue
		}
		if want("attack") {
			types := map[string]bool{}
			for id := range t.Attacks {
				if r := webRule(id); r != nil && !r.Benign && !types[r.Type] {
					types[r.Type] = true
					addTo("attack", r.Type, r.Type, t)
				}
			}
		}
		if want("paths") && t.FP != "" {
			addTo("paths", t.FP, fmt.Sprintf("%d gleiche Pfade", len(t.Paths)), t)
		}
		if want("ua") && t.UA != "" {
			addTo("ua", t.UA, truncateStr(t.UA, 120), t)
		}
		if want("net") {
			if k, ok := netKey(t.IP); ok {
				addTo("net", k, k, t)
			}
		}
		if want("asn") && t.ASN != 0 {
			addTo("asn", strconv.Itoa(t.ASN), fmt.Sprintf("AS%d %s", t.ASN, t.ASOrg), t)
		}
	}
	// attack groups with exactly the same addresses are one campaign that
	// tried several things: merge them (key = first type alphabetically)
	same := map[string][]*Campaign{}
	for id, c := range groups {
		if c.Kind != "attack" {
			continue
		}
		ips := append([]string{}, c.all...)
		sort.Strings(ips)
		h := strings.Join(ips, ",")
		same[h] = append(same[h], c)
		delete(groups, id)
	}
	for _, cs := range same {
		sort.Slice(cs, func(i, j int) bool { return cs[i].Key < cs[j].Key })
		m := cs[0]
		if len(cs) > 1 {
			var types []string
			for _, c := range cs {
				types = append(types, c.Key)
			}
			m.Label = fmt.Sprintf("%d Angriffsarten: %s", len(cs), strings.Join(types, ", "))
		}
		groups["attack|"+m.Key] = m
	}
	out := []*Campaign{}
	for _, c := range groups {
		need := max(minIPs, 2)
		if c.Kind == "asn" {
			need = max(need, 3)
		}
		if c.IPs < need {
			continue
		}
		if c.Kind == "attack" && !strings.Contains(c.Label, "Angriffsarten") {
			for _, r := range webrules.Default().ByType(c.Key) {
				c.Detail, c.CVE = r.Desc, r.CVE
				break
			}
		}
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IPs != out[j].IPs {
			return out[i].IPs > out[j].IPs
		}
		return out[i].Last > out[j].Last
	})
	for _, c := range out {
		c.Hash = membersHash(c.all)
	}
	return out, nil
}

// BulkResult is the outcome of a mass action: what was done, what was left
// out and why (audit M-08).
type BulkResult struct {
	Count   int            `json:"count"`
	Skipped map[string]int `json:"skipped,omitempty"`
}

// BanMany bans addresses at once – every target passes the same checks as
// a single manual ban (audit H-10), all are stored in one transaction (all
// or none), one event, one rebuild.
func (e *Engine) BanMany(ips []string, reason, source, by, role, client string, seconds int) (BulkResult, error) {
	res := BulkResult{Skipped: map[string]int{}}
	if err := validBanSeconds(seconds); err != nil {
		return res, err
	}
	now := time.Now()
	until := int64(0)
	if seconds > 0 {
		until = now.Add(time.Duration(seconds) * time.Second).Unix()
	}
	var bans []store.Ban
	for _, ip := range ips {
		if err := e.checkBanTarget(ip, role, client); err != nil {
			res.Skipped[banErrCode(err)]++
			continue
		}
		bans = append(bans, store.Ban{IP: ip, Reason: reason, Source: source, Created: now.Unix(), Until: until, Author: by})
	}
	if len(bans) == 0 {
		return res, nil
	}
	if err := e.Store.PutBans(bans); err != nil {
		return res, err
	}
	res.Count = len(bans)
	detail, _ := json.Marshal(map[string]any{"reason": reason, "source": source, "seconds": seconds, "count": res.Count, "skipped": res.Skipped, "by": by})
	ev := store.Event{TS: now.UnixMilli(), Type: "ban", Severity: 3, Title: fmt.Sprintf("%d Adressen gesperrt: %s", res.Count, reason), Detail: detail}
	_ = e.Store.AddEvents([]store.Event{ev})
	e.Notify.Send(ev)
	e.Live.Publish("event", ev)
	e.Rebuild("campaign ban")
	return res, nil
}

func (d *IDS) isNeverBanLocked(ip string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if strings.Contains(ip, "/") {
		p, err := netip.ParsePrefix(ip)
		if err != nil {
			return true
		}
		for _, q := range d.neverBan {
			if q.Overlaps(p) {
				return true
			}
		}
		return false
	}
	return d.isNeverBan(ip)
}

func (s *Server) campaignRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /api/threats/campaigns", s.auth(s.handleCampaigns))
	m.HandleFunc("POST /api/threats/campaigns/act", s.auth(s.handleCampaignAct))
}

func (s *Server) handleCampaigns(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	days, _ := strconv.Atoi(q.Get("days"))
	if days <= 0 || days > 3650 {
		days = 30
	}
	minIPs, _ := strconv.Atoi(q.Get("min"))
	cs, err := s.e.Campaigns(days, q.Get("kind"), minIPs)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	counts := map[string]int{}
	for _, c := range cs {
		counts[c.Kind]++
	}
	if len(cs) > 300 {
		cs = cs[:300]
	}
	notes := make([]string, 0, len(cs))
	for _, c := range cs {
		notes = append(notes, campaignNote(c))
	}
	if fw, err := s.e.Store.ThreatBlockCountsByNote(notes); err == nil {
		for _, c := range cs {
			c.Firewall = fw[campaignNote(c)]
		}
	}
	writeJSON(w, 200, map[string]any{"campaigns": cs, "counts": counts})
}

// handleCampaignAct: ban the addresses of a group (or its network) in
// Caddy, or put them on the firewall lists ("always block").
func (s *Server) handleCampaignAct(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Kind    string `json:"kind"`
		Key     string `json:"key"`
		Days    int    `json:"days"`
		Action  string `json:"action"` // ban | ban_net | firewall | unfirewall
		Seconds int    `json:"seconds"`
		Hash    string `json:"hash"` // members the user confirmed
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.Days <= 0 || req.Days > 3650 {
		req.Days = 30
	}
	cs, err := s.e.Campaigns(req.Days, req.Kind, 0)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	var c *Campaign
	for _, x := range cs {
		if x.Kind == req.Kind && x.Key == req.Key {
			c = x
		}
	}
	if c == nil {
		writeErr(w, 404, "Gruppe nicht (mehr) vorhanden")
		return
	}
	// taking back needs no confirmed member list: it only removes markings
	if req.Action != "unfirewall" && (req.Hash == "" || req.Hash != c.Hash) {
		writeErr(w, 409, fmt.Sprintf("Die Gruppe hat sich seit der Anzeige geändert (jetzt %d Adressen) – bitte neu laden und erneut prüfen", c.IPs))
		return
	}
	u := userFrom(r)
	by := u.Username
	label := campaignLabel(c)
	w.Header().Set(auditOutcomeHeader, req.Action+": "+label+fmt.Sprintf(" (%d Adressen, Stand %s)", c.IPs, c.Hash))
	switch req.Action {
	case "ban":
		ips := c.all
		if len(ips) > 2000 {
			writeErr(w, 400, "Gruppe zu groß (über 2000 Adressen) – lieber Netz oder AS sperren")
			return
		}
		res, err := s.e.BanMany(ips, "Kampagne "+label, "campaign", by, u.Role, clientIP(r), req.Seconds)
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "count": res.Count, "skipped": res.Skipped})
	case "ban_net":
		if c.Kind != "net" {
			writeErr(w, 400, "nur für Netz-Gruppen")
			return
		}
		if err := s.e.checkBanTarget(c.Key, u.Role, clientIP(r)); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		res, err := s.e.BanMany([]string{c.Key}, "Kampagne "+label, "campaign", by, u.Role, clientIP(r), req.Seconds)
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "count": res.Count})
	case "firewall":
		res := BulkResult{Skipped: map[string]int{}}
		var ips []string
		for _, ip := range c.all {
			if err := s.e.checkBanTarget(ip, u.Role, clientIP(r)); err != nil {
				res.Skipped[banErrCode(err)]++
				continue
			}
			ips = append(ips, ip)
		}
		if err := s.e.Store.SetThreatManualMany(ips, "block", campaignNote(c), by, time.Now().Unix()); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		res.Count = len(ips)
		s.e.bumpExport()
		writeJSON(w, 200, map[string]any{"ok": true, "count": res.Count, "skipped": res.Skipped})
	case "unfirewall":
		n, err := s.e.Store.ClearThreatBlockByNote(campaignNote(c), by, time.Now().Unix())
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		s.e.bumpExport()
		writeJSON(w, 200, map[string]any{"ok": true, "count": n})
	default:
		writeErr(w, 400, "Aktion: ban, ban_net, firewall oder unfirewall")
	}
}

func campaignLabel(c *Campaign) string {
	return map[string]string{"attack": "Angriff", "paths": "Pfadmuster", "ua": "User-Agent", "net": "Netz", "asn": "AS"}[c.Kind] + " " + truncateStr(c.Label, 80)
}

// campaignNote: the note "always block" gets from a group – it finds them
// again for taking back.
func campaignNote(c *Campaign) string { return "Kampagne " + campaignLabel(c) }

func init() {
	patternCap["POST /api/threats/campaigns/act"] = "firewall"
	auditLabels["POST /api/threats/campaigns/act"] = "Kampagne"
}
