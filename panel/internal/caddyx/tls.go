package caddyx

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
)

// ---------------------------------------------------------------- TLS audit

// TLS modes of a site.
const (
	TLSModeHybrid  = "hybrid"  // post-quantum hybrid (X25519MLKEM768) plus classical fallback – Caddy's default
	TLSModePQOnly  = "pq_only" // TLS 1.3 with ML-KEM only: classical clients are refused at the handshake
	TLSModeClassic = "classic" // key exchanges set explicitly, none of them post-quantum
	TLSModeHTTP    = "http"    // no TLS at all
)

// PQCurve is the post-quantum hybrid key exchange Caddy offers.
const PQCurve = "x25519mlkem768"

// SiteTLS describes the TLS settings Caddy uses for a site.
type SiteTLS struct {
	Server      string   `json:"server"`
	Hosts       []string `json:"hosts"`
	Mode        string   `json:"mode"`
	Curves      []string `json:"curves,omitempty"`       // explicit key exchanges ("" = Caddy's default)
	ProtocolMin string   `json:"protocol_min,omitempty"` // explicit minimum TLS version
	KeyType     string   `json:"key_type,omitempty"`     // explicit certificate key type (ACME)
	// the site itself sends Strict-Transport-Security (header directive)
	HSTSHeader bool `json:"hsts_header,omitempty"`
}

// UpstreamTLS describes the TLS of a reverse proxy to an https backend.
type UpstreamTLS struct {
	Hosts      []string `json:"hosts"`
	Upstreams  []string `json:"upstreams"`
	Curves     []string `json:"curves,omitempty"`
	PQ         bool     `json:"pq"` // ML-KEM possible (default or listed)
	SkipVerify bool     `json:"skip_verify"`
}

// TLSReport is the TLS view of a running configuration.
type TLSReport struct {
	Sites     []SiteTLS     `json:"sites"`
	Upstreams []UpstreamTLS `json:"upstreams"`
}

type connPolicy struct {
	Match *struct {
		SNI []string `json:"sni"`
	} `json:"match"`
	Curves      []string `json:"curves"`
	ProtocolMin string   `json:"protocol_min"`
}

// TLSAudit reads the TLS settings of every site and every https upstream
// from an adapted or running JSON configuration.
func TLSAudit(cfg json.RawMessage) TLSReport {
	var c struct {
		Apps struct {
			HTTP struct {
				HTTPPort int `json:"http_port"`
				Servers  map[string]struct {
					Listen    []string          `json:"listen"`
					Routes    []json.RawMessage `json:"routes"`
					Policies  []connPolicy      `json:"tls_connection_policies"`
					AutoHTTPS *struct {
						Disable bool     `json:"disable"`
						Skip    []string `json:"skip"`
					} `json:"automatic_https"`
				} `json:"servers"`
			} `json:"http"`
			TLS struct {
				Automation struct {
					Policies []struct {
						Subjects []string `json:"subjects"`
						KeyType  string   `json:"key_type"`
					} `json:"policies"`
				} `json:"automation"`
			} `json:"tls"`
		} `json:"apps"`
	}
	rep := TLSReport{Sites: []SiteTLS{}, Upstreams: []UpstreamTLS{}}
	if json.Unmarshal(cfg, &c) != nil {
		return rep
	}
	keyType := func(host string) string {
		for _, p := range c.Apps.TLS.Automation.Policies {
			if len(p.Subjects) == 0 || hostMatches(p.Subjects, host) {
				return p.KeyType
			}
		}
		return ""
	}
	httpPort := c.Apps.HTTP.HTTPPort
	if httpPort == 0 {
		httpPort = 80
	}
	// HSTS set by the sites themselves ("header" directive)
	hsts := map[string]bool{}
	for _, srv := range c.Apps.HTTP.Servers {
		for _, raw := range srv.Routes {
			var r route
			if json.Unmarshal(raw, &r) != nil || !handlesHSTS(r.Handle, 0) {
				continue
			}
			for _, m := range r.Match {
				for _, h := range m.Host {
					hsts[h] = true
				}
			}
		}
	}
	for _, s := range SitesFromJSON(cfg) {
		srv := c.Apps.HTTP.Servers[s.Server]
		st := SiteTLS{Server: s.Server, Hosts: s.Hosts, Mode: TLSModeHTTP, HSTSHeader: hsts[s.Hosts[0]]}
		// TLS: explicit connection policies, or Caddy's automatic HTTPS
		// (host names, not on the HTTP port, not switched off or skipped)
		auto := s.Hosts[0] != "*" && !listensOn(srv.Listen, httpPort) &&
			(srv.AutoHTTPS == nil || !srv.AutoHTTPS.Disable && !hostMatches(srv.AutoHTTPS.Skip, s.Hosts[0]))
		if len(srv.Policies) > 0 || auto {
			p := connPolicy{}
			if len(srv.Policies) > 0 {
				p = pickPolicy(srv.Policies, s.Hosts[0])
			}
			st.Curves, st.ProtocolMin = p.Curves, p.ProtocolMin
			st.Mode = tlsMode(p.Curves, p.ProtocolMin)
			if s.Hosts[0] != "*" {
				st.KeyType = keyType(s.Hosts[0])
			}
		}
		rep.Sites = append(rep.Sites, st)
	}
	names := make([]string, 0, len(c.Apps.HTTP.Servers))
	for n := range c.Apps.HTTP.Servers {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		for _, raw := range c.Apps.HTTP.Servers[n].Routes {
			var r route
			if json.Unmarshal(raw, &r) != nil {
				continue
			}
			var hosts []string
			for _, m := range r.Match {
				hosts = append(hosts, m.Host...)
			}
			if len(hosts) == 0 {
				hosts = []string{"*"}
			}
			walkUpstreamTLS(r.Handle, hosts, &rep, 0)
		}
	}
	return rep
}

// listensOn: one of the listen addresses uses the port.
func listensOn(listen []string, port int) bool {
	for _, l := range listen {
		if i := strings.LastIndexByte(l, ':'); i >= 0 && l[i+1:] == fmt.Sprint(port) {
			return true
		}
	}
	return false
}

// tlsMode classifies the key exchanges and minimum version of a policy.
func tlsMode(curves []string, protoMin string) string {
	if len(curves) == 0 {
		return TLSModeHybrid
	}
	pq, classic := false, false
	for _, c := range curves {
		if strings.Contains(strings.ToLower(c), "mlkem") {
			pq = true
		} else {
			classic = true
		}
	}
	switch {
	case pq && !classic:
		// TLS 1.2 has no ML-KEM: such a site only speaks TLS 1.3
		return TLSModePQOnly
	case pq:
		return TLSModeHybrid
	}
	return TLSModeClassic
}

func pickPolicy(ps []connPolicy, host string) connPolicy {
	var fallback *connPolicy
	for i := range ps {
		p := &ps[i]
		if p.Match == nil || len(p.Match.SNI) == 0 {
			if fallback == nil {
				fallback = p
			}
			continue
		}
		if host != "*" && hostMatches(p.Match.SNI, host) {
			return *p
		}
	}
	if fallback != nil {
		return *fallback
	}
	return ps[0]
}

// hostMatches: host equals a name or matches a "*.domain" wildcard.
func hostMatches(names []string, host string) bool {
	host = strings.ToLower(host)
	for _, n := range names {
		n = strings.ToLower(n)
		if n == host {
			return true
		}
		if strings.HasPrefix(n, "*.") {
			rest := strings.TrimPrefix(n, "*")
			if strings.HasSuffix(host, rest) && !strings.Contains(strings.TrimSuffix(host, rest), ".") {
				return true
			}
		}
	}
	return false
}

// handlesHSTS: a headers handler in these handlers (or their subroutes)
// sets or adds Strict-Transport-Security on responses.
func handlesHSTS(hs []json.RawMessage, depth int) bool {
	if depth > 12 {
		return false
	}
	for _, raw := range hs {
		var h struct {
			Handler  string  `json:"handler"`
			Routes   []route `json:"routes"`
			Response *struct {
				Set map[string][]string `json:"set"`
				Add map[string][]string `json:"add"`
			} `json:"response"`
		}
		if json.Unmarshal(raw, &h) != nil {
			continue
		}
		if h.Handler == "headers" && h.Response != nil {
			for _, m := range []map[string][]string{h.Response.Set, h.Response.Add} {
				for k, v := range m {
					if strings.EqualFold(k, "Strict-Transport-Security") && len(v) > 0 && strings.Contains(strings.ToLower(v[0]), "max-age=") && !strings.Contains(strings.ReplaceAll(strings.ToLower(v[0]), " ", ""), "max-age=0") {
						return true
					}
				}
			}
		}
		for _, r := range h.Routes {
			if handlesHSTS(r.Handle, depth+1) {
				return true
			}
		}
	}
	return false
}

func walkUpstreamTLS(hs []json.RawMessage, hosts []string, rep *TLSReport, depth int) {
	if depth > 12 {
		return
	}
	for _, raw := range hs {
		var h struct {
			Handler   string  `json:"handler"`
			Routes    []route `json:"routes"`
			Transport *struct {
				TLS *struct {
					Curves     []string `json:"curves"`
					SkipVerify bool     `json:"insecure_skip_verify"`
				} `json:"tls"`
			} `json:"transport"`
			Upstreams []struct {
				Dial string `json:"dial"`
			} `json:"upstreams"`
		}
		if json.Unmarshal(raw, &h) != nil {
			continue
		}
		if h.Handler == "reverse_proxy" && h.Transport != nil && h.Transport.TLS != nil {
			u := UpstreamTLS{Hosts: hosts, Curves: h.Transport.TLS.Curves, SkipVerify: h.Transport.TLS.SkipVerify,
				PQ: tlsMode(h.Transport.TLS.Curves, "") != TLSModeClassic}
			for _, x := range h.Upstreams {
				u.Upstreams = append(u.Upstreams, x.Dial)
			}
			rep.Upstreams = append(rep.Upstreams, u)
		}
		for _, r := range h.Routes {
			walkUpstreamTLS(r.Handle, hosts, rep, depth+1)
		}
	}
}

// ---------------------------------------------------------------- TLS edit

// ErrSiteNotFound: no site block in the source carries the host.
var ErrSiteNotFound = errors.New("site not found")

// siteKeyHost normalises a site address to its host ("https://a.b:443," → "a.b").
func siteKeyHost(k string) string {
	k = strings.TrimSuffix(strings.TrimSpace(k), ",")
	if i := strings.Index(k, "://"); i >= 0 {
		k = k[i+3:]
	}
	if i := strings.IndexByte(k, '/'); i >= 0 {
		k = k[:i]
	}
	if strings.HasPrefix(k, "[") {
		if i := strings.Index(k, "]"); i >= 0 {
			return strings.ToLower(k[1:i])
		}
	}
	if i := strings.LastIndexByte(k, ':'); i >= 0 && strings.Count(k, ":") == 1 {
		k = k[:i]
	}
	return strings.ToLower(k)
}

// SiteHasHost: the outline block serves host (one of its addresses).
func SiteHasHost(b Block, host string) bool {
	host = strings.ToLower(host)
	for _, k := range b.Keys {
		for _, part := range strings.Split(k, ",") {
			if h := siteKeyHost(part); h != "" && h == host {
				return true
			}
		}
	}
	return false
}

// SetSiteTLS changes the TLS settings of the site block serving host:
//
//   - TLSModePQOnly: `protocols tls1.3` and `curves x25519mlkem768` in the
//     block's tls directive (created or extended as needed)
//   - TLSModeHybrid: removes `curves` and `protocols` from it, so Caddy's
//     default applies again (post-quantum hybrid with classical fallback)
//
// It returns the new source and whether anything changed. Other settings
// of the tls directive (issuer, certificates, client auth …) stay.
func SetSiteTLS(src, host, mode string) (string, bool, error) {
	if mode != TLSModePQOnly && mode != TLSModeHybrid {
		return src, false, fmt.Errorf("unbekannter TLS-Modus %q", mode)
	}
	blocks, err := Outline(src)
	if err != nil {
		return src, false, err
	}
	var blk *Block
	for i := range blocks {
		if blocks[i].Kind == "site" && SiteHasHost(blocks[i], host) {
			blk = &blocks[i]
			break
		}
	}
	if blk == nil {
		return src, false, ErrSiteNotFound
	}
	if blk.OpenLine == blk.End {
		return src, false, errors.New("Site-Block in einer Zeile – bitte im Editor anpassen")
	}
	toks, err := caddyfile.Tokenize([]byte(src), "Caddyfile")
	if err != nil {
		return src, false, err
	}
	// locate the tls directive of the block and its sub-directives
	type sub struct {
		name string
		line int
	}
	var (
		tlsLine, tlsOpen, tlsClose int
		tlsArgs                    int
		subs                       []sub
		depth                      int
		prevLine                   = -1
		inTLS                      bool
		tlsCount                   int
	)
	for i, t := range toks {
		lineStart := t.Line != prevLine
		prevLine = t.Line + t.NumLineBreaks()
		if t.Line < blk.OpenLine || t.Line > blk.End {
			if !t.Quoted() && t.Text == "{" {
				depth++
			} else if !t.Quoted() && t.Text == "}" {
				depth--
			}
			continue
		}
		if !t.Quoted() && t.Text == "{" {
			depth++
			if inTLS && depth == 2 && tlsOpen == 0 {
				tlsOpen = t.Line
			}
			continue
		}
		if !t.Quoted() && t.Text == "}" {
			depth--
			if inTLS && depth == 1 && tlsOpen != 0 && tlsClose == 0 {
				tlsClose = t.Line
				inTLS = false
			}
			continue
		}
		if depth == 1 && lineStart {
			inTLS = false
			if t.Text == "tls" {
				tlsCount++
				tlsLine, inTLS = t.Line, true
				for j := i + 1; j < len(toks) && toks[j].Line == t.Line && toks[j].Text != "{"; j++ {
					tlsArgs++
				}
			}
			continue
		}
		if inTLS && depth == 2 && lineStart {
			subs = append(subs, sub{t.Text, t.Line})
		}
	}
	if tlsCount > 1 {
		return src, false, errors.New("mehrere tls-Direktiven im Site-Block – bitte im Editor anpassen")
	}
	if tlsOpen != 0 && (tlsOpen != tlsLine || tlsClose == 0 || tlsClose == tlsOpen) {
		return src, false, errors.New("tls-Block ungewöhnlich formatiert – bitte im Editor anpassen")
	}
	lines := strings.Split(src, "\n")
	indentOf := func(l string) string { return l[:len(l)-len(strings.TrimLeft(l, " \t"))] }
	blockIndent := "\t"
	if blk.OpenLine < len(lines) {
		if n := lines[blk.OpenLine]; strings.TrimSpace(n) != "" && strings.TrimSpace(n) != "}" {
			blockIndent = indentOf(n)
		}
	}
	// remove existing curves/protocols (single-line sub-directives)
	drop := map[int]bool{}
	for _, s := range subs {
		if s.name == "curves" || s.name == "protocols" {
			drop[s.line] = true
		}
	}
	changed := len(drop) > 0
	var want []string
	if mode == TLSModePQOnly {
		want = []string{"protocols tls1.3", "curves " + PQCurve}
	}
	// rebuild from bottom to top (1-based line numbers)
	out := append([]string(nil), lines...)
	del := func(line int) { out = append(out[:line-1], out[line:]...) }
	ins := func(after int, add []string) {
		out = append(out[:after], append(add, out[after:]...)...)
	}
	switch {
	case tlsLine == 0:
		if mode == TLSModeHybrid {
			return src, false, nil
		}
		add := []string{blockIndent + "tls {"}
		for _, w := range want {
			add = append(add, blockIndent+"\t"+w)
		}
		add = append(add, blockIndent+"}")
		ins(blk.OpenLine, add)
		changed = true
	case tlsOpen == 0:
		// "tls internal" / "tls cert key" without block
		if mode == TLSModeHybrid {
			return src, false, nil
		}
		l := out[tlsLine-1]
		if i := strings.Index(l, "#"); i >= 0 {
			l = strings.TrimRight(l[:i], " \t")
		}
		ind := indentOf(l)
		add := []string{}
		for _, w := range want {
			add = append(add, ind+"\t"+w)
		}
		add = append(add, ind+"}")
		out[tlsLine-1] = strings.TrimRight(l, " \t") + " {"
		ins(tlsLine, add)
		changed = true
	default:
		ind := indentOf(out[tlsLine-1])
		remaining := len(subs) - len(drop)
		for l := tlsClose - 1; l > tlsOpen; l-- {
			if drop[l] {
				del(l)
			}
		}
		if mode == TLSModeHybrid && remaining == 0 {
			// the block only held what we removed: "tls {}" goes, "tls
			// internal {}" becomes "tls internal" again
			close := tlsClose - len(drop)
			tl := strings.TrimRight(out[tlsLine-1], " \t")
			if strings.TrimSpace(out[close-1]) == "}" && strings.HasSuffix(tl, "{") {
				del(close)
				if tlsArgs == 0 {
					del(tlsLine)
				} else {
					out[tlsLine-1] = strings.TrimRight(strings.TrimSuffix(tl, "{"), " \t")
				}
			}
		}
		if len(want) > 0 {
			add := []string{}
			for _, w := range want {
				add = append(add, ind+"\t"+w)
			}
			ins(tlsLine, add)
			changed = true
		}
	}
	if !changed {
		return src, false, nil
	}
	res := strings.Join(out, "\n")
	return res, res != src, nil
}
