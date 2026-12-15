package core

// Firewall block lists: Sentinel publishes the addresses of its threat
// history (and current bans) as feeds that firewalls fetch – plain lists
// for enterprise firewalls (Palo Alto EDL, FortiGate threat feeds, Check
// Point, Cisco, Sophos, Juniper …), scripts and sets for Linux (nftables,
// ipset/iptables, firewalld), MikroTik, Windows, nginx, CrowdSec, CSV and
// JSON. Each list has its own filters and its own secret token; the token is
// part of the URL (most firewalls cannot send headers) or is sent as Bearer
// token or Basic-auth password.
//
// Protected addresses never appear: the built-in public DNS resolvers,
// "never ban" and trusted networks, addresses of Caddy instances and of
// approved devices, private and reserved ranges (unless a list asks for
// them) and verified research scanners (unless a list asks for them).

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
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
	"github.com/b1tk1ll3r/caddy-sentinel/sentinel/protocol"
)

const (
	blocklistTokenPrefix = "sbl_"
	blocklistHardMax     = 500000
)

// BlocklistConfig are the filters of one list.
type BlocklistConfig struct {
	// MinScore: highest score an address reached (peak).
	MinScore float64 `json:"min_score"`
	// Days: last seen within this many days.
	Days int `json:"days"`
	// IncludeBans: addresses banned right now (also manual bans).
	IncludeBans bool `json:"include_bans"`
	// IncludeResearch: verified research scanners (Censys, Shadowserver …)
	// – they only scan; left out by default unless they attacked.
	IncludeResearch bool `json:"include_research"`
	// IncludePrivate: private and reserved ranges (only for internal
	// firewalls; an edge firewall must not drop LAN addresses).
	IncludePrivate bool `json:"include_private"`
	IPv4           bool `json:"ipv4"`
	IPv6           bool `json:"ipv6"`
	// V6Prefix: IPv6 addresses are listed as networks of this length.
	V6Prefix int `json:"v6_prefix"`
	// Max: at most this many entries, highest scores first.
	Max int `json:"max"`
	// Insts: Caddy instances whose evidence counts. Empty: evidence of the
	// panel's own instance and evidence several instances agree on.
	// Evidence of a single remote instance (and bans limited to it) only
	// counts if that instance is selected (audit H-07). With instances
	// selected, other evidence must also have been seen on one of them.
	Insts []string `json:"insts"`
	// HoldUnchecked: addresses wait for the research scanner check before
	// they are listed (unless they attacked).
	HoldUnchecked bool `json:"hold_unchecked"`
	// AllowFrom: networks allowed to fetch the list (empty = any).
	AllowFrom []string `json:"allow_from"`
	// Duration: decision duration for CrowdSec ("24h").
	Duration string `json:"duration"`
}

func defaultBlocklistConfig() BlocklistConfig {
	return BlocklistConfig{MinScore: 100, Days: 14, IncludeBans: true, HoldUnchecked: true, IPv4: true, IPv6: true, V6Prefix: 64, Max: 50000, Duration: "24h"}
}

var durationRe = regexp.MustCompile(`^[0-9]{1,4}[smhd]$`)

func (c *BlocklistConfig) validate() error {
	switch {
	case c.MinScore < 0 || c.MinScore > 100000:
		return errors.New("Mindest-Score: 0 bis 100000")
	case c.Days < 1 || c.Days > 3650:
		return errors.New("Zeitraum: 1 bis 3650 Tage")
	case !c.IPv4 && !c.IPv6:
		return errors.New("IPv4 und/oder IPv6 auswählen")
	case c.V6Prefix < 32 || c.V6Prefix > 128:
		return errors.New("IPv6-Präfix: 32 bis 128")
	case c.Max < 1 || c.Max > blocklistHardMax:
		return fmt.Errorf("Höchstzahl: 1 bis %d", blocklistHardMax)
	}
	if c.Duration == "" {
		c.Duration = "24h"
	}
	if !durationRe.MatchString(c.Duration) {
		return errors.New("CrowdSec-Dauer: z. B. 24h, 7d")
	}
	c.Insts = cleanList(c.Insts)
	c.AllowFrom = cleanList(c.AllowFrom)
	for _, n := range c.AllowFrom {
		if !validIPOrCIDR(n) {
			return errors.New("Abruf erlaubt von: ungültige IP/CIDR " + n)
		}
	}
	return nil
}

// blEntry is one listed network.
type blEntry struct {
	net    netip.Prefix
	score  float64
	last   int64
	cc     string
	asn    int
	reason string // ban, manual, score
}

func (b blEntry) single() bool { return b.net.Bits() == b.net.Addr().BitLen() }

// text: address or network in the usual notation (no /32 for one IPv4
// address, no /128 for one IPv6 address).
func (b blEntry) text() string {
	if b.single() {
		return b.net.Addr().String()
	}
	return b.net.String()
}

// protector says whether an address must never be listed.
type protector struct {
	nets    []netip.Prefix
	singles []netip.Addr // sorted: infrastructure, manual "never block", resolvers
	set     map[netip.Addr]bool
}

func newProtector() *protector { return &protector{set: map[netip.Addr]bool{}} }

func (p *protector) addAddr(a netip.Addr) {
	a = a.Unmap()
	if a.IsValid() && !p.set[a] {
		p.set[a] = true
		p.singles = append(p.singles, a)
	}
}

func (p *protector) done() *protector {
	for _, e := range BuiltinNeverBlock {
		if a, err := netip.ParseAddr(e.Net); err == nil {
			p.addAddr(a)
		}
	}
	p.sortSingles()
	return p
}

func (p *protector) sortSingles() {
	sort.Slice(p.singles, func(i, j int) bool { return p.singles[i].Less(p.singles[j]) })
}

// addInfra adds the addresses of the Caddy instances – the address they
// connect from and every interface address their agents report (audit
// M-03), also those remembered from before a restart of the panel – and
// of the panel's own host.
func (e *Engine) addInfra(p *protector) error {
	for _, a := range e.agents.list() {
		for _, x := range append([]string{a.Addr}, a.Addrs...) {
			host := x
			if h, _, err := net.SplitHostPort(x); err == nil {
				host = h
			}
			if ad, err := netip.ParseAddr(host); err == nil {
				p.addAddr(ad)
			} else if pr, ok := parseNet(x); ok {
				p.addAddr(pr.Addr())
			}
		}
	}
	infra, err := e.Store.InfraAddrs(time.Now().Unix() - infraRetention)
	if err != nil {
		return fmt.Errorf("Instanz-Adressen: %w", err)
	}
	for _, x := range infra {
		if ad, err := netip.ParseAddr(x); err == nil {
			p.addAddr(ad)
		}
	}
	if as, err := net.InterfaceAddrs(); err == nil {
		for _, a := range as {
			if ipn, ok := a.(*net.IPNet); ok && !ipn.IP.IsLoopback() {
				if ad, ok := netip.AddrFromSlice(ipn.IP); ok {
					p.addAddr(ad)
				}
			}
		}
	}
	return nil
}

func (p *protector) protects(n netip.Prefix) bool {
	if n.Bits() == n.Addr().BitLen() && p.set[n.Addr()] {
		return true
	}
	for _, q := range p.nets {
		if q.Overlaps(n) {
			return true
		}
	}
	// a protected single address inside the network
	first := n.Masked().Addr()
	i := sort.Search(len(p.singles), func(i int) bool { return !p.singles[i].Less(first) })
	return i < len(p.singles) && n.Contains(p.singles[i])
}

func parseNet(s string) (netip.Prefix, bool) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, false
		}
		if p.Addr().Is4In6() {
			p = netip.PrefixFrom(p.Addr().Unmap(), max(p.Bits()-96, 0))
		}
		return p.Masked(), true
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, false
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), true
}

// infraRetention: addresses of Caddy instances stay protected this long
// after they were last seen.
const infraRetention = 30 * 86400

// blocklistProtector collects everything that must never be listed. Any
// read error fails the list (audit H-06): a list built without its
// protections must not reach a firewall – the firewall keeps its last one.
func (e *Engine) blocklistProtector() (*protector, error) {
	p := newProtector()
	st := e.Settings()
	temp, err := e.Store.TempEntries("global")
	if err != nil {
		return nil, fmt.Errorf("temporäre Einträge: %w", err)
	}
	extra := []string{}
	for _, t := range temp {
		extra = append(extra, t.Value)
	}
	for _, n := range append(append(append([]string{}, st.IDS.NeverBan...), st.Trusted...), extra...) {
		if pr, ok := parseNet(n); ok {
			p.nets = append(p.nets, pr)
		}
	}
	if err := e.addInfra(p); err != nil {
		return nil, err
	}
	if dc := e.deviceConfig(); dc.Enabled {
		addrs, _, err := e.Store.ActiveDeviceAddrs(time.Now().Unix() - int64(dc.Valid))
		if err != nil {
			return nil, fmt.Errorf("Geräte: %w", err)
		}
		for _, d := range addrs {
			if ad, err := netip.ParseAddr(d.IP); err == nil {
				p.nets = append(p.nets, protocol.DeviceNet(ad, dc.IPv6Prefix))
			} else if pr, ok := parseNet(d.Net); ok {
				p.nets = append(p.nets, pr)
			}
		}
	}
	allow, err := e.Store.ManualAllowIPs()
	if err != nil {
		return nil, fmt.Errorf("„nie sperren“: %w", err)
	}
	for _, ip := range allow {
		if pr, ok := parseNet(ip); ok {
			if pr.Bits() == pr.Addr().BitLen() {
				p.addAddr(pr.Addr())
			} else {
				p.nets = append(p.nets, pr)
			}
		}
	}
	return p.done(), nil
}

// reservedPrefix: the network overlaps a private or reserved range (audit
// M-04: not only its first address).
func reservedPrefix(n netip.Prefix) bool {
	for _, q := range reservedNets {
		if q.Overlaps(n) {
			return true
		}
	}
	return false
}

// tooBroad: networks no list carries (a ban of half the Internet must not
// travel to every firewall).
func tooBroad(n netip.Prefix) bool {
	return n.Addr().Is4() && n.Bits() < 16 || n.Addr().Is6() && n.Bits() < 32
}

// blStats explains a list: how many candidates were left out and why.
type blStats struct {
	Candidates int            `json:"candidates"`
	Skipped    map[string]int `json:"skipped"`
}

// blocklistEntries builds the content of a list.
func (e *Engine) blocklistEntries(c BlocklistConfig) ([]blEntry, blStats, error) {
	stats := blStats{Skipped: map[string]int{}}
	now := time.Now()
	since := now.AddDate(0, 0, -c.Days).Unix()
	q := store.FeedQuery{SinceDay: since / 86400, MinPeak: c.MinScore, CountBans: c.IncludeBans, Scopes: c.Insts,
		Limit: min(c.Max*2+5000, blocklistHardMax*2)}
	rows, err := e.Store.FeedThreats(q)
	if err != nil {
		return nil, stats, err
	}
	prot, err := e.blocklistProtector()
	if err != nil {
		return nil, stats, err
	}
	insts := map[string]bool{}
	for _, i := range c.Insts {
		insts[i] = true
	}
	hold := c.HoldUnchecked && e.threatConfig().Research
	byNet := map[netip.Prefix]*blEntry{}
	skip := func(why string) { stats.Skipped[why]++ }
	add := func(n netip.Prefix, en blEntry) {
		stats.Candidates++
		if n.Addr().Is4() && !c.IPv4 || n.Addr().Is6() && !c.IPv6 {
			skip("family")
			return
		}
		if tooBroad(n) {
			skip("broad")
			return
		}
		if !c.IncludePrivate && reservedPrefix(n) {
			skip("reserved")
			return
		}
		if prot.protects(n) {
			skip("protected")
			return
		}
		// aggregate IPv6 addresses into networks – unless that network
		// holds a protected address; then the single address is listed
		if n.Addr().Is6() && n.Bits() > c.V6Prefix {
			if agg := netip.PrefixFrom(n.Addr(), c.V6Prefix).Masked(); !prot.protects(agg) && (c.IncludePrivate || !reservedPrefix(agg)) {
				n = agg
			}
		}
		en.net = n
		if cur := byNet[n]; cur != nil {
			cur.score = max(cur.score, en.score)
			cur.last = max(cur.last, en.last)
			if en.reason == "manual" || (en.reason == "ban" && cur.reason == "score") {
				cur.reason = en.reason
			}
			return
		}
		byNet[n] = &en
	}
	// research scanners: only scan; left out unless they attacked or the
	// list asks for them (verified and heuristic alike). Unchecked
	// addresses wait for their check if the list says so (audit M-05).
	research := func(t store.FeedThreat) string {
		switch {
		case t.Manual == "block" || t.Serious:
			return ""
		case t.Research != "" && !c.IncludeResearch:
			return "research"
		case hold && t.Checked == 0:
			return "unchecked"
		}
		return ""
	}
	for _, t := range rows {
		if t.Manual == "allow" {
			continue
		}
		manual := t.Manual == "block"
		if !manual {
			if why := research(t); why != "" {
				skip(why)
				continue
			}
			// evidence of the local or several instances: the list's
			// instance filter (if any) still applies
			if len(insts) > 0 && !t.Scoped {
				ok := false
				for _, i := range t.Insts {
					ok = ok || insts[i]
				}
				if !ok {
					skip("instance")
					continue
				}
			}
		}
		n, ok := parseNet(t.IP)
		if !ok {
			continue
		}
		reason := "score"
		if manual {
			reason = "manual"
		}
		add(n, blEntry{score: t.Peak, last: t.LastSeen, cc: t.Country, asn: t.ASN, reason: reason})
	}
	if c.IncludeBans {
		bans, err := e.Store.ActiveBans()
		if err != nil {
			return nil, stats, err
		}
		ips := make([]string, 0, len(bans))
		for _, b := range bans {
			ips = append(ips, b.IP)
		}
		brief, err := e.Store.ThreatsBrief(ips)
		if err != nil {
			return nil, stats, err
		}
		for _, b := range bans {
			// a ban limited to one instance only travels to lists that
			// selected that instance (audit H-07)
			if b.Inst != "" && !insts[b.Inst] {
				skip("instance")
				continue
			}
			if t, ok := brief[b.IP]; ok {
				if t.Manual == "allow" {
					skip("protected")
					continue
				}
				if t.Research != "" && !c.IncludeResearch && !t.Serious && t.Manual != "block" {
					skip("research")
					continue
				}
			}
			if n, ok := parseNet(b.IP); ok {
				add(n, blEntry{score: max(b.Score, c.MinScore), last: b.Created, reason: "ban"})
			}
		}
	}
	out := make([]blEntry, 0, len(byNet))
	for _, en := range byNet {
		out = append(out, *en)
	}
	rank := func(r string) int { return map[string]int{"manual": 0, "ban": 1, "score": 2}[r] }
	sort.Slice(out, func(i, j int) bool {
		if rank(out[i].reason) != rank(out[j].reason) {
			return rank(out[i].reason) < rank(out[j].reason)
		}
		if out[i].score != out[j].score {
			return out[i].score > out[j].score
		}
		return out[i].net.Addr().Less(out[j].net.Addr())
	})
	if len(out) > c.Max {
		stats.Skipped["max"] += len(out) - c.Max
		out = out[:c.Max]
	}
	// stable output for diffs: sorted by address
	sort.Slice(out, func(i, j int) bool {
		if out[i].net.Addr().Is4() != out[j].net.Addr().Is4() {
			return out[i].net.Addr().Is4()
		}
		return out[i].net.Addr().Less(out[j].net.Addr())
	})
	return out, stats, nil
}

// ---------------------------------------------------------------- formats

// BlocklistFormat describes an output format.
type BlocklistFormat struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Ext   string `json:"ext"`
	Mime  string `json:"mime"`
	Notes string `json:"notes"`
}

var BlocklistFormats = []BlocklistFormat{
	{"txt", "Liste (eine Adresse pro Zeile)", "txt", "text/plain", "Einzeladressen ohne /32, Netze mit Präfix. Für Palo Alto EDL, FortiGate, Sophos, Cisco, Juniper, Check Point (Network Feed), OPNsense/pfSense, pf, HAProxy, CrowdSec."},
	{"cidr", "Liste in CIDR-Schreibweise", "txt", "text/plain", "Jede Zeile mit Präfix (1.2.3.4/32, 2001:db8::/64)."},
	{"csv", "CSV", "csv", "text/csv", "ip,score,last_seen,country,asn,reason"},
	{"json", "JSON", "json", "application/json", "Mit Score, zuletzt gesehen, Land und AS."},
	{"crowdsec", "CrowdSec (cscli decisions import)", "json", "application/json", "Entscheidungen mit Dauer und Grund."},
	{"nft", "nftables – vollständige Tabelle", "nft", "text/plain", "Eigene Tabelle inet caddy_sentinel mit Sets und Drop-Regeln (input und forward); nft -f ersetzt sie atomar."},
	{"nftset", "nftables – nur Set-Inhalt", "nft", "text/plain", "Leert und füllt vorhandene Sets (Parameter table, set4, set6)."},
	{"ipset", "ipset (für iptables)", "ipset", "text/plain", "ipset restore; tauscht die Sets atomar (swap)."},
	{"firewalld", "firewalld-IP-Set (XML)", "xml", "application/xml", "Ein Set je Familie (Parameter family=inet oder inet6)."},
	{"mikrotik", "MikroTik RouterOS (Skript)", "rsc", "text/plain", "Address-Lists für IPv4 und IPv6 (/import); erst in eine Liste „…-new“, die alte Liste wird nur nach vollständigem Import ersetzt."},
	{"windows", "Windows-Firewall (PowerShell)", "ps1", "text/plain", "Eigene Regelgruppe je Liste (je 1000 Adressen); alte Regeln werden erst entfernt, wenn alle neuen angelegt sind."},
	{"checkpoint", "Check Point IoC-Feed (CSV)", "csv", "text/csv", "Custom Intelligence Feed für Threat Prevention."},
	{"nginx", "nginx (deny)", "conf", "text/plain", "deny-Zeilen zum Einbinden (include)."},
}

func blocklistFormat(id string) *BlocklistFormat {
	for i := range BlocklistFormats {
		if BlocklistFormats[i].ID == id {
			return &BlocklistFormats[i]
		}
	}
	return nil
}

var identRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,31}$`)

type renderOpts struct {
	id       string // list ID (Windows rule group)
	name     string // list name for comments
	table    string // nftset: "inet filter"
	set4     string
	set6     string
	family   string // firewalld: inet | inet6
	listName string // ipset / mikrotik
	duration string
}

func renderBlocklist(format string, es []blEntry, o renderOpts, now time.Time) ([]byte, error) {
	var b bytes.Buffer
	v4 := func() []blEntry {
		var out []blEntry
		for _, x := range es {
			if x.net.Addr().Is4() {
				out = append(out, x)
			}
		}
		return out
	}()
	v6 := func() []blEntry {
		var out []blEntry
		for _, x := range es {
			if x.net.Addr().Is6() {
				out = append(out, x)
			}
		}
		return out
	}()
	stamp := now.UTC().Format(time.RFC3339)
	header := func(prefix string) {
		fmt.Fprintf(&b, "%s Caddy Sentinel – Sperrliste „%s“, %d Einträge, erstellt %s\n", prefix, o.name, len(es), stamp)
	}
	switch format {
	case "txt":
		for _, x := range es {
			b.WriteString(x.text())
			b.WriteByte('\n')
		}
	case "cidr":
		for _, x := range es {
			b.WriteString(x.net.String())
			b.WriteByte('\n')
		}
	case "csv":
		w := csv.NewWriter(&b)
		_ = w.Write([]string{"ip", "score", "last_seen", "country", "asn", "reason"})
		for _, x := range es {
			asn := ""
			if x.asn != 0 {
				asn = strconv.Itoa(x.asn)
			}
			_ = w.Write([]string{x.text(), strconv.FormatFloat(x.score, 'f', 0, 64), time.Unix(x.last, 0).UTC().Format(time.RFC3339), x.cc, asn, x.reason})
		}
		w.Flush()
	case "json":
		type item struct {
			IP       string  `json:"ip"`
			Score    float64 `json:"score"`
			LastSeen string  `json:"last_seen"`
			Country  string  `json:"country,omitempty"`
			ASN      int     `json:"asn,omitempty"`
			Reason   string  `json:"reason"`
		}
		items := make([]item, 0, len(es))
		for _, x := range es {
			items = append(items, item{x.text(), x.score, time.Unix(x.last, 0).UTC().Format(time.RFC3339), x.cc, x.asn, x.reason})
		}
		enc := json.NewEncoder(&b)
		enc.SetIndent("", " ")
		_ = enc.Encode(map[string]any{"source": "Caddy Sentinel", "list": o.name, "generated": stamp, "count": len(items), "entries": items})
	case "crowdsec":
		type dec struct {
			Value    string `json:"value"`
			Scope    string `json:"scope"`
			Type     string `json:"type"`
			Duration string `json:"duration"`
			Reason   string `json:"reason"`
			Origin   string `json:"origin"`
		}
		ds := make([]dec, 0, len(es))
		for _, x := range es {
			scope := "ip"
			if !x.single() {
				scope = "range"
			}
			ds = append(ds, dec{x.text(), scope, "ban", o.duration, "caddy-sentinel " + x.reason + " score " + strconv.FormatFloat(x.score, 'f', 0, 64), "cscli-import"})
		}
		_ = json.NewEncoder(&b).Encode(ds)
	case "nft":
		header("#")
		b.WriteString("# Laden: nft -f <datei> (ersetzt die Tabelle atomar)\n")
		b.WriteString("table inet caddy_sentinel\ndelete table inet caddy_sentinel\n\ntable inet caddy_sentinel {\n")
		nftSet(&b, "blocklist4", "ipv4_addr", v4)
		nftSet(&b, "blocklist6", "ipv6_addr", v6)
		for _, ch := range []string{"input", "forward"} {
			fmt.Fprintf(&b, "\tchain %s {\n\t\ttype filter hook %s priority filter - 5; policy accept;\n\t\tip saddr @blocklist4 counter drop\n\t\tip6 saddr @blocklist6 counter drop\n\t}\n", ch, ch)
		}
		b.WriteString("}\n")
	case "nftset":
		header("#")
		for _, fs := range []struct {
			set string
			es  []blEntry
		}{{o.set4, v4}, {o.set6, v6}} {
			if fs.set == "" {
				continue
			}
			fmt.Fprintf(&b, "flush set %s %s\n", o.table, fs.set)
			for i := 0; i < len(fs.es); i += 500 {
				part := fs.es[i:min(i+500, len(fs.es))]
				fmt.Fprintf(&b, "add element %s %s { ", o.table, fs.set)
				for j, x := range part {
					if j > 0 {
						b.WriteString(", ")
					}
					b.WriteString(x.text())
				}
				b.WriteString(" }\n")
			}
		}
	case "ipset":
		header("#")
		for _, fs := range []struct {
			name, family string
			es           []blEntry
		}{{o.listName + "4", "inet", v4}, {o.listName + "6", "inet6", v6}} {
			size := 1 << 20
			fmt.Fprintf(&b, "create %s hash:net family %s hashsize 4096 maxelem %d -exist\n", fs.name, fs.family, size)
			fmt.Fprintf(&b, "create %s-tmp hash:net family %s hashsize 4096 maxelem %d -exist\n", fs.name, fs.family, size)
			fmt.Fprintf(&b, "flush %s-tmp\n", fs.name)
			for _, x := range fs.es {
				fmt.Fprintf(&b, "add %s-tmp %s -exist\n", fs.name, x.text())
			}
			fmt.Fprintf(&b, "swap %s-tmp %s\ndestroy %s-tmp\n", fs.name, fs.name, fs.name)
		}
	case "firewalld":
		sel := v4
		if o.family == "inet6" {
			sel = v6
		}
		fmt.Fprintf(&b, "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<!-- Caddy Sentinel – Sperrliste %s, %d Einträge, erstellt %s -->\n<ipset type=\"hash:net\">\n", xmlComment(o.name), len(sel), stamp)
		fmt.Fprintf(&b, "  <short>Caddy Sentinel</short>\n  <description>%s</description>\n  <option name=\"family\" value=\"%s\"/>\n  <option name=\"maxelem\" value=\"1048576\"/>\n", xmlEsc(o.name), o.family)
		for _, x := range sel {
			fmt.Fprintf(&b, "  <entry>%s</entry>\n", x.text())
		}
		b.WriteString("</ipset>\n")
	case "mikrotik":
		// New entries go to "<list>-new" first; only a complete import
		// replaces the list (an aborted import leaves the old list in
		// place). The switch itself is two commands, not one transaction.
		header("#")
		b.WriteString("# Import: /import file-name=<datei>; bricht bei einem Fehler ab, die alte Liste bleibt dann erhalten.\n")
		tmp := o.listName + "-new"
		for _, fs := range []struct {
			path string
			es   []blEntry
		}{{"/ip firewall address-list", v4}, {"/ipv6 firewall address-list", v6}} {
			fmt.Fprintf(&b, "%s remove [find list=%s]\n%s\n", fs.path, tmp, fs.path)
			for _, x := range fs.es {
				fmt.Fprintf(&b, "add list=%s address=%s comment=\"caddy-sentinel\"\n", tmp, x.text())
			}
		}
		for _, path := range []string{"/ip firewall address-list", "/ipv6 firewall address-list"} {
			fmt.Fprintf(&b, "%s remove [find list=%s]\n%s set [find list=%s] list=%s\n", path, o.listName, path, tmp, o.listName)
		}
	case "windows":
		// Rules of this list only (group per list); new rules are created
		// first, old ones removed afterwards – an error keeps the old ones.
		group := "Caddy Sentinel " + o.id
		gen := now.UTC().Format("20060102T150405")
		b.WriteString("# Caddy Sentinel – Sperrliste für die Windows-Firewall\n")
		header("#")
		fmt.Fprintf(&b, "# Ausführen als Administrator; ersetzt die Regeln der Gruppe \"%s\" erst, wenn alle neuen Regeln angelegt sind.\n", group)
		fmt.Fprintf(&b, "$ErrorActionPreference = 'Stop'\n$group = '%s'\n$gen = '%s'\n$addrs = @(\n", psQuote(group), gen)
		for i, x := range es {
			if i > 0 {
				b.WriteString(",\n")
			}
			fmt.Fprintf(&b, "'%s'", x.text())
		}
		b.WriteString("\n)\n")
		b.WriteString("try {\n")
		b.WriteString("  for ($i = 0; $i -lt $addrs.Count; $i += 1000) {\n")
		b.WriteString("    $part = $addrs[$i..([Math]::Min($i + 1000, $addrs.Count) - 1)]\n")
		b.WriteString("    $n = [int]($i / 1000) + 1\n")
		b.WriteString("    New-NetFirewallRule -DisplayName ('{0} {1} {2:D3}' -f $group, $gen, $n) -Group $group -Direction Inbound -Action Block -RemoteAddress $part -Profile Any | Out-Null\n")
		b.WriteString("  }\n")
		b.WriteString("} catch {\n")
		b.WriteString("  Get-NetFirewallRule -Group $group -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -like \"* $gen *\" } | Remove-NetFirewallRule\n")
		b.WriteString("  throw\n")
		b.WriteString("}\n")
		b.WriteString("Get-NetFirewallRule -Group $group -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -notlike \"* $gen *\" } | Remove-NetFirewallRule\n")
		b.WriteString("# Regeln von Versionen vor 1.5.1 (gemeinsame Gruppe aller Listen)\n")
		b.WriteString("Get-NetFirewallRule -Group 'Caddy Sentinel' -ErrorAction SilentlyContinue | Remove-NetFirewallRule\n")
		b.WriteString("Write-Output (\"Caddy Sentinel: {0} Adressen gesperrt\" -f $addrs.Count)\n")
	case "checkpoint":
		b.WriteString("#! DESCRIPTION = Caddy Sentinel " + strings.ReplaceAll(o.name, ",", " ") + "\n")
		b.WriteString("#! REFERENCE = generated " + stamp + "\n")
		w := csv.NewWriter(&b)
		_ = w.Write([]string{"#!UNIQ-NAME", "VALUE", "TYPE", "CONFIDENCE", "SEVERITY", "PRODUCT", "COMMENT"})
		for _, x := range es {
			typ, val := "IP", x.text()
			if !x.single() {
				first, last := prefixRange(x.net)
				typ, val = "IP Range", first.String()+"-"+last.String()
			}
			sev := "medium"
			switch {
			case x.reason == "manual" || x.score >= 300:
				sev = "critical"
			case x.reason == "ban" || x.score >= 150:
				sev = "high"
			}
			_ = w.Write([]string{"cs-" + strings.NewReplacer(":", "-", "/", "-", ".", "-").Replace(x.text()), val, typ, "high", sev, "AB",
				"Caddy Sentinel " + x.reason + " score " + strconv.FormatFloat(x.score, 'f', 0, 64)})
		}
		w.Flush()
	case "nginx":
		header("#")
		for _, x := range es {
			fmt.Fprintf(&b, "deny %s;\n", x.text())
		}
	default:
		return nil, errors.New("unbekanntes Format")
	}
	return b.Bytes(), nil
}

func nftSet(b *bytes.Buffer, name, typ string, es []blEntry) {
	fmt.Fprintf(b, "\tset %s {\n\t\ttype %s\n\t\tflags interval\n\t\tauto-merge\n", name, typ)
	if len(es) > 0 {
		b.WriteString("\t\telements = {\n")
		for i, x := range es {
			b.WriteString("\t\t\t")
			b.WriteString(x.text())
			if i < len(es)-1 {
				b.WriteByte(',')
			}
			b.WriteByte('\n')
		}
		b.WriteString("\t\t}\n")
	}
	b.WriteString("\t}\n")
}

func prefixRange(p netip.Prefix) (netip.Addr, netip.Addr) {
	first := p.Masked().Addr()
	b := first.AsSlice()
	bits := p.Bits()
	for i := range b {
		for j := 0; j < 8; j++ {
			if i*8+j >= bits {
				b[i] |= 0x80 >> j
			}
		}
	}
	last, _ := netip.AddrFromSlice(b)
	return first, last
}

// xmlComment makes text safe inside an XML comment ("--" ends it; a
// trailing "-" too) – audit L-01.
func xmlComment(s string) string {
	s = strings.ReplaceAll(xmlEsc(s), "-", "‐")
	return strings.Map(func(r rune) rune {
		if r < 0x20 && r != '\t' {
			return ' '
		}
		return r
	}, s)
}

func psQuote(s string) string { return strings.ReplaceAll(s, "'", "''") }

func xmlEsc(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;").Replace(s)
}

// ---------------------------------------------------------------- serving

type blCacheEntry struct {
	at   time.Time
	body []byte
	n    int
	etag string
}

// blCache holds rendered lists. The key is the effective configuration
// (not the raw query), the list's stored configuration and the export
// generation – every state rebuild, "always/never block" change and list
// change starts a new generation (audit M-01/M-02). One build per key at
// a time (singleflight); the cache is bounded by bytes.
type blCacheT struct {
	sync.Mutex
	m      map[string]blCacheEntry
	bytes  int
	flight map[string]*blCall
}

type blCall struct {
	done chan struct{}
	ce   blCacheEntry
	err  error
}

var blCache = &blCacheT{m: map[string]blCacheEntry{}, flight: map[string]*blCall{}}

const (
	blCacheTTL   = time.Minute
	blCacheBytes = 64 << 20
)

// get returns the cached entry or builds it (once for concurrent callers).
func (c *blCacheT) get(key string, build func() (blCacheEntry, error)) (blCacheEntry, error) {
	c.Lock()
	if ce, ok := c.m[key]; ok && time.Since(ce.at) <= blCacheTTL {
		c.Unlock()
		return ce, nil
	}
	if f := c.flight[key]; f != nil {
		c.Unlock()
		<-f.done
		return f.ce, f.err
	}
	f := &blCall{done: make(chan struct{})}
	c.flight[key] = f
	c.Unlock()
	f.ce, f.err = build()
	c.Lock()
	delete(c.flight, key)
	if f.err == nil {
		if old, ok := c.m[key]; ok {
			c.bytes -= len(old.body)
		}
		// drop expired and then oldest entries until the new one fits
		for k, ce := range c.m {
			if time.Since(ce.at) > blCacheTTL {
				c.bytes -= len(ce.body)
				delete(c.m, k)
			}
		}
		for c.bytes+len(f.ce.body) > blCacheBytes && len(c.m) > 0 {
			oldest, ok := "", false
			for k, ce := range c.m {
				if !ok || ce.at.Before(c.m[oldest].at) {
					oldest, ok = k, true
				}
			}
			c.bytes -= len(c.m[oldest].body)
			delete(c.m, oldest)
		}
		c.m[key] = f.ce
		c.bytes += len(f.ce.body)
	}
	c.Unlock()
	close(f.done)
	return f.ce, f.err
}

// bumpExport starts a new export generation (cached lists are rebuilt).
func (e *Engine) bumpExport() { e.exportGen.Add(1) }

var blFail = &loginLimiter{m: map[string][]time.Time{}}

func hashBlToken(t string) string {
	h := sha256.Sum256([]byte(t))
	return hex.EncodeToString(h[:])
}

func blToken(r *http.Request) string {
	if t := r.PathValue("token"); t != "" {
		return t
	}
	if v := r.Header.Get("Authorization"); len(v) > 7 && strings.EqualFold(v[:7], "bearer ") {
		return strings.TrimSpace(v[7:])
	}
	if _, pw, ok := r.BasicAuth(); ok {
		return pw
	}
	return ""
}

// handleBlocklistFeed serves GET /feed/{token}/{format} and /feed/{format}
// (token as Bearer or Basic-auth password). Query parameters can only
// narrow a list: min_score (higher), days (fewer), max (fewer), v4=0, v6=0.
func (s *Server) handleBlocklistFeed(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	key := "bl:" + limitIP(ip)
	if !blFail.allowN(key, 20) {
		w.Header().Set("Retry-After", "900")
		http.Error(w, "too many failed requests", http.StatusTooManyRequests)
		return
	}
	tok := blToken(r)
	if !strings.HasPrefix(tok, blocklistTokenPrefix) || len(tok) > 100 {
		blFail.fail(key)
		if r.PathValue("token") == "" {
			w.Header().Set("WWW-Authenticate", `Basic realm="Caddy Sentinel block list"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		http.NotFound(w, r)
		return
	}
	bl, err := s.e.Store.BlocklistByToken(hashBlToken(tok))
	if err != nil {
		blFail.fail(key)
		http.NotFound(w, r)
		return
	}
	cfg := defaultBlocklistConfig()
	_ = json.Unmarshal(bl.Config, &cfg)
	if len(cfg.AllowFrom) > 0 && !ipInNets(ip, cfg.AllowFrom) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	fmtID := strings.TrimSuffix(r.PathValue("format"), "."+strings.TrimPrefix(fileExt(r.PathValue("format")), "."))
	f := blocklistFormat(fmtID)
	if f == nil {
		http.Error(w, "unknown format", http.StatusNotFound)
		return
	}
	q := r.URL.Query()
	if v, err := strconv.ParseFloat(q.Get("min_score"), 64); err == nil && v > cfg.MinScore && v <= 100000 {
		cfg.MinScore = v
	}
	if v, err := strconv.Atoi(q.Get("days")); err == nil && v > 0 && v < cfg.Days {
		cfg.Days = v
	}
	if v, err := strconv.Atoi(q.Get("max")); err == nil && v > 0 && v < cfg.Max {
		cfg.Max = v
	}
	if q.Get("v4") == "0" {
		cfg.IPv4 = false
	}
	if q.Get("v6") == "0" {
		cfg.IPv6 = false
	}
	o := renderOpts{id: bl.ID, name: bl.Name, table: "inet filter", set4: "caddy_sentinel4", set6: "caddy_sentinel6", family: "inet", listName: "caddy-sentinel", duration: cfg.Duration}
	if t := q.Get("table"); t != "" {
		parts := strings.Fields(t)
		if len(parts) != 2 || !identRe.MatchString(parts[0]) || !identRe.MatchString(parts[1]) {
			http.Error(w, "table: z. B. \"inet filter\"", http.StatusBadRequest)
			return
		}
		o.table = parts[0] + " " + parts[1]
	}
	for _, p := range []struct {
		k string
		v *string
	}{{"set4", &o.set4}, {"set6", &o.set6}, {"name", &o.listName}} {
		if v, ok := q[p.k]; ok {
			if v[0] != "" && !identRe.MatchString(v[0]) {
				http.Error(w, p.k+": Buchstaben, Ziffern, _ und -", http.StatusBadRequest)
				return
			}
			*p.v = v[0]
		}
	}
	if q.Get("family") == "inet6" {
		o.family = "inet6"
	}
	// canonical key: what the list will contain and how it is written
	kb, _ := json.Marshal(cfg)
	kb = fmt.Appendf(kb, "|%#v|", o)
	cfgHash := sha256.Sum256(append(kb, bl.Config...))
	cacheKey := fmt.Sprintf("%s|%s|%d|%x", bl.ID, fmtID, s.e.exportGen.Load(), cfgHash[:12])
	ce, err := blCache.get(cacheKey, func() (blCacheEntry, error) {
		es, _, err := s.e.blocklistEntries(cfg)
		if err != nil {
			return blCacheEntry{}, err
		}
		now := time.Now()
		body, err := renderBlocklist(fmtID, es, o, now)
		if err != nil {
			return blCacheEntry{}, err
		}
		h := sha256.Sum256(body)
		return blCacheEntry{at: now, body: body, n: len(es), etag: `"` + hex.EncodeToString(h[:16]) + `"`}, nil
	})
	if err != nil {
		// never a list without its protections: the firewall keeps its
		// last list (audit H-06)
		s.e.log.Error("firewall list not built", "list", bl.ID, "err", err)
		w.Header().Set("Retry-After", "60")
		http.Error(w, "list temporarily unavailable", http.StatusServiceUnavailable)
		return
	}
	s.e.Store.BlocklistFetched(bl.ID, ip, fmtID, time.Now().Unix())
	w.Header().Set("Content-Type", f.Mime+"; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("ETag", ce.etag)
	w.Header().Set("X-Entries", strconv.Itoa(ce.n))
	w.Header().Set("Content-Disposition", fmt.Sprintf(`inline; filename="caddy-sentinel-%s.%s"`, bl.ID, f.Ext))
	if inm := r.Header.Get("If-None-Match"); inm != "" && inm == ce.etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(ce.body)
}

func fileExt(s string) string {
	if i := strings.LastIndexByte(s, '.'); i >= 0 {
		return s[i:]
	}
	return ""
}

// ---------------------------------------------------------------- admin API

func (s *Server) blocklistRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /feed/{token}/{format}", s.handleBlocklistFeed)
	m.HandleFunc("GET /feed/{format}", s.handleBlocklistFeed)
	m.HandleFunc("GET /api/blocklists", s.admin(s.handleBlocklists))
	m.HandleFunc("POST /api/blocklists", s.admin(s.handleBlocklistCreate))
	m.HandleFunc("PUT /api/blocklists/{id}", s.admin(s.handleBlocklistUpdate))
	m.HandleFunc("POST /api/blocklists/{id}/token", s.admin(s.handleBlocklistToken))
	m.HandleFunc("DELETE /api/blocklists/{id}", s.admin(s.handleBlocklistDelete))
	m.HandleFunc("GET /api/blocklists/{id}/preview", s.admin(s.handleBlocklistPreview))
}

func newBlocklistToken() string {
	return blocklistTokenPrefix + base64.RawURLEncoding.EncodeToString(randomBytes(24))
}

func (s *Server) handleBlocklists(w http.ResponseWriter, r *http.Request) {
	ls, err := s.e.Store.Blocklists()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	type view struct {
		*store.Blocklist
		Cfg BlocklistConfig `json:"cfg"`
	}
	out := []view{}
	for _, b := range ls {
		c := defaultBlocklistConfig()
		_ = json.Unmarshal(b.Config, &c)
		out = append(out, view{b, c})
	}
	writeJSON(w, 200, map[string]any{"lists": out, "formats": BlocklistFormats, "defaults": defaultBlocklistConfig(),
		"never_block": BuiltinNeverBlock, "panel_url": strings.TrimRight(s.e.Settings().PanelURL, "/")})
}

type blocklistReq struct {
	Name   string          `json:"name"`
	Config BlocklistConfig `json:"cfg"`
}

func (q *blocklistReq) clean() error {
	q.Name = cleanDeviceText(q.Name, 80)
	if q.Name == "" {
		return errors.New("Name fehlt (z. B. „Firewall Rechenzentrum“)")
	}
	return q.Config.validate()
}

func (s *Server) handleBlocklistCreate(w http.ResponseWriter, r *http.Request) {
	req := blocklistReq{Config: defaultBlocklistConfig()}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := req.clean(); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	tok := newBlocklistToken()
	cfg, _ := json.Marshal(req.Config)
	b := &store.Blocklist{ID: "bl-" + RandomToken(5), Name: req.Name, TokenHash: hashBlToken(tok), TokenHint: tok[:len(blocklistTokenPrefix)+4],
		Config: cfg, Created: time.Now().Unix(), CreatedBy: userFrom(r).Username}
	if err := s.e.Store.CreateBlocklist(b); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	w.Header().Set(auditOutcomeHeader, b.Name)
	writeJSON(w, 200, map[string]any{"ok": true, "id": b.ID, "token": tok})
}

func (s *Server) handleBlocklistUpdate(w http.ResponseWriter, r *http.Request) {
	b, err := s.e.Store.Blocklist(r.PathValue("id"))
	if err != nil {
		writeErr(w, 404, "Liste nicht gefunden")
		return
	}
	req := blocklistReq{Config: defaultBlocklistConfig()}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := req.clean(); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	cfg, _ := json.Marshal(req.Config)
	if err := s.e.Store.UpdateBlocklist(b.ID, req.Name, cfg); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.e.bumpExport()
	w.Header().Set(auditOutcomeHeader, req.Name)
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) handleBlocklistToken(w http.ResponseWriter, r *http.Request) {
	b, err := s.e.Store.Blocklist(r.PathValue("id"))
	if err != nil {
		writeErr(w, 404, "Liste nicht gefunden")
		return
	}
	tok := newBlocklistToken()
	if err := s.e.Store.SetBlocklistToken(b.ID, hashBlToken(tok), tok[:len(blocklistTokenPrefix)+4]); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	w.Header().Set(auditOutcomeHeader, b.Name)
	writeJSON(w, 200, map[string]any{"ok": true, "token": tok})
}

func (s *Server) handleBlocklistDelete(w http.ResponseWriter, r *http.Request) {
	b, err := s.e.Store.Blocklist(r.PathValue("id"))
	if err != nil {
		writeErr(w, 404, "Liste nicht gefunden")
		return
	}
	if err := s.e.Store.DeleteBlocklist(b.ID); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	w.Header().Set(auditOutcomeHeader, b.Name)
	writeJSON(w, 200, map[string]any{"ok": true})
}

// handleBlocklistPreview shows counts and the first entries with reasons.
func (s *Server) handleBlocklistPreview(w http.ResponseWriter, r *http.Request) {
	b, err := s.e.Store.Blocklist(r.PathValue("id"))
	if err != nil {
		writeErr(w, 404, "Liste nicht gefunden")
		return
	}
	cfg := defaultBlocklistConfig()
	_ = json.Unmarshal(b.Config, &cfg)
	es, stats, err := s.e.blocklistEntries(cfg)
	if err != nil {
		writeErr(w, 503, "Liste kann nicht erstellt werden: "+err.Error())
		return
	}
	counts := map[string]int{}
	type item struct {
		Net    string  `json:"net"`
		Score  float64 `json:"score"`
		Last   int64   `json:"last"`
		CC     string  `json:"cc"`
		Reason string  `json:"reason"`
	}
	sorted := append([]blEntry{}, es...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].score > sorted[j].score })
	var top []item
	for i, x := range sorted {
		counts[x.reason]++
		if x.net.Addr().Is4() {
			counts["v4"]++
		} else {
			counts["v6"]++
		}
		if i < 50 {
			top = append(top, item{x.text(), x.score, x.last, x.cc, x.reason})
		}
	}
	writeJSON(w, 200, map[string]any{"total": len(es), "counts": counts, "top": top, "stats": stats})
}

func init() {
	auditLabels["POST /api/blocklists"] = "Firewall-Sperrliste angelegt"
	auditLabels["PUT /api/blocklists/{id}"] = "Firewall-Sperrliste geändert"
	auditLabels["POST /api/blocklists/{id}/token"] = "Firewall-Sperrliste: Token erneuert"
	auditLabels["DELETE /api/blocklists/{id}"] = "Firewall-Sperrliste gelöscht"
}
