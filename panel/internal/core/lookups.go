package core

// DNS based lookups for the IP page: network block and AS (Team Cymru),
// abuse contact (Abusix), DroneBL and Spamhaus ZEN. All of them are plain
// DNS queries through the resolver chosen in the settings (an own resolver
// keeps the questions private and is required by Spamhaus). Results are
// cached for a day. Private and reserved addresses are never looked up.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/b1tk1ll3r/caddy-sentinel/panel/internal/store"
)

// IPLookupResult is what the IP page shows.
type IPLookupResult struct {
	IP      string `json:"ip"`
	Fetched int64  `json:"fetched"`
	// Team Cymru
	ASN      int    `json:"asn,omitempty"`
	ASName   string `json:"as_name,omitempty"`
	Prefix   string `json:"prefix,omitempty"`
	Country  string `json:"country,omitempty"`
	Registry string `json:"registry,omitempty"`
	Alloc    string `json:"allocated,omitempty"`
	// Abusix
	Abuse []string `json:"abuse,omitempty"`
	// DroneBL / Spamhaus: listed categories (empty = not listed)
	DroneBL  []string `json:"dronebl,omitempty"`
	Spamhaus []string `json:"spamhaus,omitempty"`
	// per source: ok | off | error text | "refused" (Spamhaus via public resolver)
	Status map[string]string `json:"status"`
	// Neighbours: other addresses of the same network block in the history
	Neighbours int `json:"neighbours"`
}

// reverseName returns the reversed label form of a for DNS lists
// (4.3.2.1 or the nibbles of an IPv6 address).
func reverseName(a netip.Addr) string {
	a = a.Unmap()
	if a.Is4() {
		b := a.As4()
		return fmt.Sprintf("%d.%d.%d.%d", b[3], b[2], b[1], b[0])
	}
	b := a.As16()
	var parts []string
	for i := len(b) - 1; i >= 0; i-- {
		parts = append(parts, strconv.FormatUint(uint64(b[i]&0x0f), 16), strconv.FormatUint(uint64(b[i]>>4), 16))
	}
	return strings.Join(parts, ".")
}

var droneBLCodes = map[int]string{
	3: "IRC-Drohne", 5: "Bottler", 6: "Spam-Bot oder Drohne", 7: "DDoS-Drohne", 8: "SOCKS-Proxy", 9: "HTTP-Proxy", 10: "Proxy-Kette",
	11: "Web-Proxy", 12: "Offener DNS-Resolver", 13: "Brute-Force-Angreifer", 14: "Offener WinGate-Proxy", 15: "Kompromittierter Router",
	16: "Autorooting-Wurm", 17: "Botnetz (automatisch erkannt)", 18: "DNS/MX auf IRC", 19: "Missbrauchtes VPN", 255: "Sonstiges",
}

func spamhausCode(last byte) string {
	switch {
	case last == 2:
		return "SBL (Spam-Quelle)"
	case last == 3:
		return "SBL CSS (Spam-Versand)"
	case last >= 4 && last <= 7:
		return "XBL (infiziert/ausgenutzt)"
	case last == 9:
		return "DROP (gekapertes Netz)"
	case last == 10 || last == 11:
		return "PBL (Endkunden-Adressbereich)"
	}
	return fmt.Sprintf("Code 127.0.0.%d", last)
}

var lookupMu sync.Mutex // one refresh at a time per panel (DNS politeness)

// LookupIP runs (or returns cached) lookups for an address.
func (e *Engine) LookupIP(ctx context.Context, a netip.Addr, refresh bool) (*IPLookupResult, error) {
	a = a.Unmap()
	if reservedAddr(a) {
		return nil, errors.New("private oder reservierte Adresse – keine Abfragen")
	}
	cfg := e.threatConfig().Lookups
	if !cfg.Cymru && !cfg.Abusix && !cfg.DroneBL && !cfg.Spamhaus {
		return nil, errors.New("alle Abfragen sind ausgeschaltet")
	}
	now := time.Now()
	if !refresh {
		if raw, _, ok := e.Store.IPLookup(a.String(), now.Add(-24*time.Hour).Unix()); ok {
			var r IPLookupResult
			if err := jsonUnmarshal(raw, &r); err == nil {
				e.lookupNeighbours(&r)
				return &r, nil
			}
		}
	}
	lookupMu.Lock()
	defer lookupMu.Unlock()
	res := e.resolver()
	out := &IPLookupResult{IP: a.String(), Fetched: now.Unix(), Status: map[string]string{}}
	rev := reverseName(a)
	var wg sync.WaitGroup
	var mu sync.Mutex
	set := func(k, v string) { mu.Lock(); out.Status[k] = v; mu.Unlock() }
	run := func(on bool, name string, fn func(context.Context) error) {
		if !on {
			set(name, "off")
			return
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, cancel := context.WithTimeout(ctx, 4*time.Second)
			defer cancel()
			if err := fn(c); err != nil {
				set(name, err.Error())
			} else {
				set(name, "ok")
			}
		}()
	}
	run(cfg.Cymru, "cymru", func(c context.Context) error {
		zone := "origin.asn.cymru.com"
		if a.Is6() {
			zone = "origin6.asn.cymru.com"
		}
		txt, err := res.LookupTXT(c, rev+"."+zone)
		if err != nil {
			return dnsErr(err)
		}
		if len(txt) == 0 {
			return nil
		}
		f := strings.Split(txt[0], "|")
		for i := range f {
			f[i] = strings.TrimSpace(f[i])
		}
		mu.Lock()
		if len(f) >= 5 {
			out.ASN, _ = strconv.Atoi(strings.Fields(f[0] + " 0")[0])
			out.Prefix, out.Country, out.Registry, out.Alloc = f[1], f[2], f[3], f[4]
		}
		asn := out.ASN
		mu.Unlock()
		if asn > 0 {
			if t2, err := res.LookupTXT(c, "AS"+strconv.Itoa(asn)+".asn.cymru.com"); err == nil && len(t2) > 0 {
				g := strings.Split(t2[0], "|")
				mu.Lock()
				out.ASName = strings.TrimSpace(g[len(g)-1])
				mu.Unlock()
			}
		}
		return nil
	})
	run(cfg.Abusix, "abusix", func(c context.Context) error {
		txt, err := res.LookupTXT(c, rev+".abuse-contacts.abusix.zone")
		if err != nil {
			return dnsErr(err)
		}
		var mails []string
		for _, t := range txt {
			for _, m := range strings.FieldsFunc(t, func(r rune) bool { return r == ',' || r == ' ' || r == ';' }) {
				if strings.Contains(m, "@") && len(m) < 200 {
					mails = append(mails, strings.ToLower(m))
				}
			}
		}
		mu.Lock()
		out.Abuse = mails
		mu.Unlock()
		return nil
	})
	run(cfg.DroneBL, "dronebl", func(c context.Context) error {
		ips, err := res.LookupIPAddr(c, rev+".dnsbl.dronebl.org")
		if err != nil {
			return dnsErr(err)
		}
		var cats []string
		for _, ip := range ips {
			if v4 := ip.IP.To4(); v4 != nil && v4[0] == 127 {
				if n, ok := droneBLCodes[int(v4[3])]; ok {
					cats = append(cats, n)
				} else {
					cats = append(cats, fmt.Sprintf("Code %d", v4[3]))
				}
			}
		}
		mu.Lock()
		out.DroneBL = cats
		mu.Unlock()
		return nil
	})
	run(cfg.Spamhaus, "spamhaus", func(c context.Context) error {
		ips, err := res.LookupIPAddr(c, rev+".zen.spamhaus.org")
		if err != nil {
			return dnsErr(err)
		}
		var cats []string
		for _, ip := range ips {
			v4 := ip.IP.To4()
			if v4 == nil || v4[0] != 127 {
				continue
			}
			if v4[1] == 255 && v4[2] == 255 {
				return errors.New("refused") // public/open resolver or quota
			}
			cats = append(cats, spamhausCode(v4[3]))
		}
		mu.Lock()
		out.Spamhaus = cats
		mu.Unlock()
		return nil
	})
	wg.Wait()
	_ = e.Store.PutIPLookup(a.String(), out, now.Unix())
	e.lookupNeighbours(out)
	return out, nil
}

// dnsErr: "not found" is an answer (not listed), other errors are shown.
func dnsErr(err error) error {
	var de *net.DNSError
	if errors.As(err, &de) {
		if de.IsNotFound {
			return nil
		}
		if de.IsTimeout {
			return errors.New("Zeitüberschreitung")
		}
		return errors.New("DNS-Fehler")
	}
	return err
}

func (e *Engine) lookupNeighbours(r *IPLookupResult) {
	p, err := netip.ParsePrefix(r.Prefix)
	if err != nil {
		return
	}
	rows, _, err := e.Store.Threats(store.ThreatFilter{Since: time.Now().AddDate(0, 0, -e.threatConfig().RetentionDays).Unix(), Limit: 20000})
	if err != nil {
		return
	}
	n := 0
	for _, t := range rows {
		if a, err := netip.ParseAddr(t.IP); err == nil && p.Contains(a.Unmap()) && t.IP != r.IP {
			n++
		}
	}
	r.Neighbours = n
}

func (s *Server) handleIPLookup(w http.ResponseWriter, r *http.Request) {
	a, err := netip.ParseAddr(r.PathValue("ip"))
	if err != nil {
		writeErr(w, 400, "ungültige IP")
		return
	}
	res, err := s.e.LookupIP(r.Context(), a, r.URL.Query().Get("refresh") == "1")
	if err != nil {
		writeJSON(w, 200, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, 200, res)
}

// handleIPReport prepares an abuse report (the browser opens it as e-mail;
// Sentinel itself sends nothing).
func (s *Server) handleIPReport(w http.ResponseWriter, r *http.Request) {
	a, err := netip.ParseAddr(r.PathValue("ip"))
	if err != nil {
		writeErr(w, 400, "ungültige IP")
		return
	}
	ip := a.Unmap().String()
	var to []string
	if raw, _, ok := s.e.Store.IPLookup(ip, 0); ok {
		var lr IPLookupResult
		if jsonUnmarshal(raw, &lr) == nil {
			to = lr.Abuse
		}
	}
	reqs, _ := s.e.Store.Requests(store.RequestFilter{IP: ip, Limit: 200})
	var lines []string
	n := 0
	for _, q := range reqs {
		if q.Action == "" && q.Status < 400 && q.Attack == "" {
			continue
		}
		what := q.Action
		if rl := webRule(q.Attack); rl != nil {
			what = rl.Type
			if rl.CVE != "" {
				what += " (" + rl.CVE + ")"
			}
		}
		if what == "" {
			what = "HTTP " + strconv.Itoa(q.Status)
		}
		path := q.Path
		if len(path) > 120 {
			path = path[:120] + "…"
		}
		lines = append(lines, fmt.Sprintf("%s  %s %s %s  -> %s", time.UnixMilli(q.T).UTC().Format("2006-01-02 15:04:05 UTC"), q.Method, q.Host, path, what))
		if n++; n >= 25 {
			break
		}
	}
	t, _ := s.e.Store.GetThreat(ip)
	var b strings.Builder
	fmt.Fprintf(&b, "Hello,\n\nwe observed malicious HTTP requests from %s against our web servers.\n", ip)
	if t != nil {
		fmt.Fprintf(&b, "First seen: %s, last seen: %s, requests: %d.\n", time.Unix(t.FirstSeen, 0).UTC().Format(time.RFC3339), time.Unix(t.LastSeen, 0).UTC().Format(time.RFC3339), t.Requests)
	}
	if len(lines) > 0 {
		b.WriteString("\nExcerpt (times in UTC):\n\n")
		b.WriteString(strings.Join(lines, "\n"))
		b.WriteString("\n")
	}
	b.WriteString("\nPlease investigate this host; it may be compromised.\n\nThis report was prepared with Caddy Sentinel.\n")
	writeJSON(w, 200, map[string]any{"to": to, "subject": "Abuse report: malicious requests from " + ip, "body": b.String()})
}

func (s *Server) lookupRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /api/threats/lookup/{ip}", s.auth(s.handleIPLookup))
	m.HandleFunc("GET /api/threats/report/{ip}", s.auth(s.handleIPReport))
}

func jsonUnmarshal(raw []byte, v any) error { return json.Unmarshal(raw, v) }
