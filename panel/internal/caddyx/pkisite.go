package caddyx

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
)

// Revocation modes of a site certificate from the internal CA.
const (
	RevModeStandard   = "standard"   // tls internal: no revocation information at all
	RevModeNoRevAvail = "norevavail" // RFC 9608: "no revocation information available"
	RevModeCRL        = "crl"        // CRL distribution point
	RevModeOCSP       = "ocsp"       // OCSP responder
	RevModeCRLOCSP    = "crl+ocsp"   // both
)

// ValidRevMode reports whether m is one of the modes above.
func ValidRevMode(m string) bool {
	switch m {
	case RevModeStandard, RevModeNoRevAvail, RevModeCRL, RevModeOCSP, RevModeCRLOCSP:
		return true
	}
	return false
}

// IssuerSpec is the issuer of a site that uses Caddy's internal CA.
type IssuerSpec struct {
	Mode         string `json:"mode"`
	PKIURL       string `json:"pki_url,omitempty"`
	CAIssuers    bool   `json:"ca_issuers,omitempty"`
	CA           string `json:"ca,omitempty"`
	Lifetime     string `json:"lifetime,omitempty"`
	SignWithRoot bool   `json:"sign_with_root,omitempty"`
	Custom       bool   `json:"custom,omitempty"` // own CRL/OCSP addresses – edit in the editor
}

// ---------------------------------------------------------------- running config

// PKISite: a site whose certificate comes from the internal CA.
type PKISite struct {
	Hosts  []string   `json:"hosts"`
	Issuer string     `json:"issuer"` // internal | internal_extended
	Spec   IssuerSpec `json:"spec"`
}

// PKIDistribution: a route with the sentinel_pki handler.
type PKIDistribution struct {
	Server       string   `json:"server"`
	Hosts        []string `json:"hosts"`
	Listen       []string `json:"listen"`
	HTTPS        bool     `json:"https"`
	CRLValidity  string   `json:"crl_validity,omitempty"`
	OCSPValidity string   `json:"ocsp_validity,omitempty"`
}

// PKIConfig is what the running configuration says about the internal CA.
type PKIConfig struct {
	Sites        []PKISite         `json:"sites"`
	Distribution []PKIDistribution `json:"distribution"`
	// the catch-all policy uses the internal CA (global local_certs)
	DefaultInternal bool `json:"default_internal,omitempty"`
}

func durString(v any) string {
	switch t := v.(type) {
	case float64:
		return time.Duration(int64(t)).String()
	case string:
		return t
	}
	return ""
}

func specFromJSON(m map[string]any) (string, IssuerSpec) {
	mod, _ := m["module"].(string)
	sp := IssuerSpec{Mode: RevModeStandard}
	sp.CA, _ = m["ca"].(string)
	sp.SignWithRoot, _ = m["sign_with_root"].(bool)
	if v, ok := m["lifetime"]; ok {
		sp.Lifetime = durString(v)
	}
	if mod != "internal_extended" {
		return mod, sp
	}
	b := func(k string) bool { v, _ := m[k].(bool); return v }
	l := func(k string) bool { v, _ := m[k].([]any); return len(v) > 0 }
	sp.PKIURL, _ = m["pki_url"].(string)
	sp.CAIssuers = b("ca_issuers")
	sp.Custom = l("crl_distribution_points") || l("ocsp_servers") || l("issuing_certificate_urls")
	crl, oc := b("crl") || l("crl_distribution_points"), b("ocsp") || l("ocsp_servers")
	switch {
	case b("no_rev_avail"):
		sp.Mode = RevModeNoRevAvail
	case crl && oc:
		sp.Mode = RevModeCRLOCSP
	case crl:
		sp.Mode = RevModeCRL
	case oc:
		sp.Mode = RevModeOCSP
	}
	return mod, sp
}

// PKIAudit reads the sites of the internal CA and the distribution points
// from Caddy's JSON configuration.
func PKIAudit(cfg json.RawMessage) PKIConfig {
	out := PKIConfig{Sites: []PKISite{}, Distribution: []PKIDistribution{}}
	var root struct {
		Apps struct {
			TLS struct {
				Automation struct {
					Policies []struct {
						Subjects []string         `json:"subjects"`
						Issuers  []map[string]any `json:"issuers"`
					} `json:"policies"`
				} `json:"automation"`
			} `json:"tls"`
			HTTP struct {
				HTTPSPort int                        `json:"https_port"`
				Servers   map[string]json.RawMessage `json:"servers"`
			} `json:"http"`
		} `json:"apps"`
	}
	if json.Unmarshal(cfg, &root) != nil {
		return out
	}
	for _, p := range root.Apps.TLS.Automation.Policies {
		if len(p.Issuers) == 0 {
			continue
		}
		mod, sp := specFromJSON(p.Issuers[0])
		if mod != "internal" && mod != "internal_extended" {
			continue
		}
		if len(p.Subjects) == 0 {
			out.DefaultInternal = true
			continue
		}
		out.Sites = append(out.Sites, PKISite{Hosts: append([]string(nil), p.Subjects...), Issuer: mod, Spec: sp})
	}
	names := make([]string, 0, len(root.Apps.HTTP.Servers))
	for n := range root.Apps.HTTP.Servers {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		var srv struct {
			Listen         []string `json:"listen"`
			Routes         []any    `json:"routes"`
			AutomaticHTTPS *struct {
				Disable bool `json:"disable"`
			} `json:"automatic_https"`
			TLSConnectionPolicies []any `json:"tls_connection_policies"`
		}
		if json.Unmarshal(root.Apps.HTTP.Servers[n], &srv) != nil {
			continue
		}
		var walk func(v any, hosts []string)
		walk = func(v any, hosts []string) {
			switch t := v.(type) {
			case []any:
				for _, x := range t {
					walk(x, hosts)
				}
			case map[string]any:
				if ms, ok := t["match"].([]any); ok {
					var hs []string
					for _, m := range ms {
						if mm, ok := m.(map[string]any); ok {
							if h, ok := mm["host"].([]any); ok {
								for _, x := range h {
									if s, ok := x.(string); ok {
										hs = append(hs, s)
									}
								}
							}
						}
					}
					if len(hs) > 0 {
						hosts = hs
					}
				}
				if h, _ := t["handler"].(string); h == "sentinel_pki" {
					d := PKIDistribution{Server: n, Hosts: hosts, Listen: srv.Listen, HTTPS: len(srv.TLSConnectionPolicies) > 0}
					if v, ok := t["crl_validity"]; ok {
						d.CRLValidity = durString(v)
					}
					if v, ok := t["ocsp_validity"]; ok {
						d.OCSPValidity = durString(v)
					}
					if d.Hosts == nil {
						d.Hosts = []string{}
					}
					out.Distribution = append(out.Distribution, d)
					return
				}
				for k, x := range t {
					if k != "match" {
						walk(x, hosts)
					}
				}
			}
		}
		walk(srv.Routes, nil)
	}
	return out
}

// ---------------------------------------------------------------- Caddyfile

// ErrNotInternal: the site does not get its certificate from the internal CA.
var ErrNotInternal = errors.New("die Site bezieht ihr Zertifikat nicht von der internen CA (tls internal)")

type issuerScan struct {
	line, open, close int
	args              []string
	opts              [][]string
}

type tlsScan struct {
	count             int
	line, open, close int
	args              []string
	issuers           []issuerScan
	otherSubs         int
	badFmt            bool
}

// scanTLS finds the tls directive of a site block with its sub-directives
// and the issuer sub-block.
func scanTLS(src string, blk *Block) (*tlsScan, error) {
	toks, err := caddyfile.Tokenize([]byte(src), "Caddyfile")
	if err != nil {
		return nil, err
	}
	sc := &tlsScan{}
	depth := 0
	prevLine := -1
	inTLS := false
	var cur *issuerScan
	for i := 0; i < len(toks); i++ {
		t := toks[i]
		lineStart := t.Line != prevLine
		prevLine = t.Line + t.NumLineBreaks()
		open, close := !t.Quoted() && t.Text == "{", !t.Quoted() && t.Text == "}"
		if t.Line < blk.OpenLine || t.Line > blk.End {
			if open {
				depth++
			} else if close {
				depth--
			}
			continue
		}
		switch {
		case open:
			depth++
			if inTLS && depth == 2 {
				sc.open = t.Line
			}
			if inTLS && depth == 3 && cur != nil && cur.open == 0 {
				cur.open = t.Line
			}
			continue
		case close:
			depth--
			if inTLS && depth == 2 && cur != nil && cur.close == 0 && cur.open != 0 {
				cur.close = t.Line
				cur = nil
			}
			if inTLS && depth == 1 && sc.open != 0 && sc.close == 0 {
				sc.close = t.Line
				inTLS = false
			}
			continue
		}
		if depth == 1 && lineStart {
			inTLS = false
			if t.Text == "tls" {
				sc.count++
				sc.line, inTLS = t.Line, true
				for j := i + 1; j < len(toks) && toks[j].Line == t.Line && toks[j].Text != "{"; j++ {
					sc.args = append(sc.args, toks[j].Text)
				}
			}
			continue
		}
		if inTLS && depth == 2 && lineStart {
			if t.Text == "issuer" {
				is := issuerScan{line: t.Line}
				for j := i + 1; j < len(toks) && toks[j].Line == t.Line && toks[j].Text != "{"; j++ {
					is.args = append(is.args, toks[j].Text)
				}
				sc.issuers = append(sc.issuers, is)
				cur = &sc.issuers[len(sc.issuers)-1]
			} else {
				sc.otherSubs++
				cur = nil
			}
			continue
		}
		if inTLS && depth == 3 && lineStart && cur != nil {
			opt := []string{t.Text}
			for j := i + 1; j < len(toks) && toks[j].Line == t.Line; j++ {
				opt = append(opt, toks[j].Text)
			}
			cur.opts = append(cur.opts, opt)
			continue
		}
	}
	if sc.open != 0 && (sc.open != sc.line || sc.close == 0 || sc.close == sc.open) {
		sc.badFmt = true
	}
	for _, is := range sc.issuers {
		if is.open != 0 && (is.open != is.line || is.close == 0 || is.close == is.open) {
			sc.badFmt = true
		}
	}
	return sc, nil
}

// currentSpec reads the internal issuer of a scanned tls directive.
func (sc *tlsScan) currentSpec(implicit bool) (IssuerSpec, *issuerScan, error) {
	sp := IssuerSpec{Mode: RevModeStandard}
	if sc.count == 0 {
		if implicit {
			return sp, nil, nil
		}
		return sp, nil, ErrNotInternal
	}
	if len(sc.args) > 1 || (len(sc.args) == 1 && sc.args[0] != "internal") {
		return sp, nil, ErrNotInternal
	}
	if len(sc.issuers) > 1 {
		return sp, nil, errors.New("mehrere issuer im tls-Block – bitte im Editor anpassen")
	}
	if len(sc.issuers) == 0 {
		if len(sc.args) == 1 || implicit {
			return sp, nil, nil
		}
		return sp, nil, ErrNotInternal
	}
	is := &sc.issuers[0]
	if len(sc.args) == 1 || len(is.args) != 1 || (is.args[0] != "internal" && is.args[0] != "internal_extended") {
		return sp, nil, ErrNotInternal
	}
	ext := is.args[0] == "internal_extended"
	crl, oc := false, false
	for _, o := range is.opts {
		switch o[0] {
		case "ca":
			if len(o) == 2 {
				sp.CA = o[1]
			}
		case "lifetime":
			if len(o) == 2 {
				sp.Lifetime = o[1]
			}
		case "sign_with_root":
			sp.SignWithRoot = true
		case "no_rev_avail":
			sp.Mode = RevModeNoRevAvail
		case "pki_url":
			if len(o) == 2 {
				sp.PKIURL = o[1]
			}
		case "crl":
			crl = true
		case "ocsp":
			oc = true
		case "ca_issuers":
			sp.CAIssuers = true
		case "crl_distribution_point", "ocsp_server", "issuing_certificate_url":
			sp.Custom = true
		default:
			return sp, nil, fmt.Errorf("unbekannte issuer-Option %q – bitte im Editor anpassen", o[0])
		}
	}
	if ext && sp.Mode != RevModeNoRevAvail {
		switch {
		case crl && oc:
			sp.Mode = RevModeCRLOCSP
		case crl:
			sp.Mode = RevModeCRL
		case oc:
			sp.Mode = RevModeOCSP
		}
	}
	return sp, is, nil
}

// SiteIssuer returns the internal issuer settings of the site serving host.
func SiteIssuer(src, host string, implicit bool) (IssuerSpec, error) {
	blk, err := findSite(src, host)
	if err != nil {
		return IssuerSpec{}, err
	}
	sc, err := scanTLS(src, blk)
	if err != nil {
		return IssuerSpec{}, err
	}
	sp, _, err := sc.currentSpec(implicit)
	return sp, err
}

func findSite(src, host string) (*Block, error) {
	blocks, err := Outline(src)
	if err != nil {
		return nil, err
	}
	for i := range blocks {
		if blocks[i].Kind == "site" && SiteHasHost(blocks[i], host) {
			return &blocks[i], nil
		}
	}
	return nil, ErrSiteNotFound
}

// CheckPKIURL validates the base address of a distribution point.
func CheckPKIURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimRight(strings.TrimSpace(raw), "/"))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return nil, fmt.Errorf("ungültige Adresse %q – erwartet z. B. http://pki.firma.lan", raw)
	}
	if strings.ContainsAny(u.Host+u.Path, " \t\"{}") {
		return nil, fmt.Errorf("ungültige Adresse %q", raw)
	}
	return u, nil
}

func issuerLines(sp IssuerSpec, ind string) []string {
	mod := "internal_extended"
	if sp.Mode == RevModeStandard {
		mod = "internal"
	}
	var opts []string
	if sp.CA != "" && sp.CA != "local" {
		opts = append(opts, "ca "+sp.CA)
	}
	if sp.Lifetime != "" {
		opts = append(opts, "lifetime "+sp.Lifetime)
	}
	if sp.SignWithRoot {
		opts = append(opts, "sign_with_root")
	}
	switch sp.Mode {
	case RevModeNoRevAvail:
		opts = append(opts, "no_rev_avail")
		if sp.CAIssuers && sp.PKIURL != "" {
			opts = append(opts, "pki_url "+sp.PKIURL, "ca_issuers")
		}
	case RevModeCRL, RevModeOCSP, RevModeCRLOCSP:
		opts = append(opts, "pki_url "+sp.PKIURL)
		if sp.Mode != RevModeOCSP {
			opts = append(opts, "crl")
		}
		if sp.Mode != RevModeCRL {
			opts = append(opts, "ocsp")
		}
		if sp.CAIssuers {
			opts = append(opts, "ca_issuers")
		}
	}
	if len(opts) == 0 {
		return []string{ind + "issuer " + mod}
	}
	out := []string{ind + "issuer " + mod + " {"}
	for _, o := range opts {
		out = append(out, ind+"\t"+o)
	}
	return append(out, ind+"}")
}

// SetSiteIssuer switches the site serving host between "tls internal" and
// the internal_extended issuer with the given revocation mode. CA, lifetime
// and sign_with_root of the current issuer stay; other tls settings stay.
// implicit: the site gets its certificate from the internal CA without a
// tls directive (global local_certs).
func SetSiteIssuer(src, host string, want IssuerSpec, implicit bool) (string, bool, error) {
	if !ValidRevMode(want.Mode) {
		return src, false, fmt.Errorf("unbekannter Modus %q", want.Mode)
	}
	needURL := want.Mode == RevModeCRL || want.Mode == RevModeOCSP || want.Mode == RevModeCRLOCSP || (want.Mode == RevModeNoRevAvail && want.CAIssuers)
	if needURL {
		u, err := CheckPKIURL(want.PKIURL)
		if err != nil {
			return src, false, err
		}
		want.PKIURL = u.String()
	}
	if want.Mode == RevModeStandard {
		want.PKIURL, want.CAIssuers = "", false
	}
	blk, err := findSite(src, host)
	if err != nil {
		return src, false, err
	}
	if blk.OpenLine == blk.End {
		return src, false, errors.New("Site-Block in einer Zeile – bitte im Editor anpassen")
	}
	sc, err := scanTLS(src, blk)
	if err != nil {
		return src, false, err
	}
	if sc.count > 1 {
		return src, false, errors.New("mehrere tls-Direktiven im Site-Block – bitte im Editor anpassen")
	}
	if sc.badFmt {
		return src, false, errors.New("tls-Block ungewöhnlich formatiert – bitte im Editor anpassen")
	}
	cur, is, err := sc.currentSpec(implicit)
	if err != nil {
		return src, false, err
	}
	if cur.Custom {
		return src, false, errors.New("die Site nutzt eigene CRL-/OCSP-Adressen – bitte im Editor anpassen")
	}
	// keep CA, lifetime and signing certificate
	want.CA, want.Lifetime, want.SignWithRoot = cur.CA, cur.Lifetime, cur.SignWithRoot
	plain := want.Mode == RevModeStandard && want.CA == "" && want.Lifetime == "" && !want.SignWithRoot

	lines := strings.Split(src, "\n")
	indentOf := func(l string) string { return l[:len(l)-len(strings.TrimLeft(l, " \t"))] }
	blockIndent := "\t"
	if blk.OpenLine < len(lines) {
		if n := lines[blk.OpenLine]; strings.TrimSpace(n) != "" && strings.TrimSpace(n) != "}" {
			blockIndent = indentOf(n)
		}
	}
	out := append([]string(nil), lines...)
	replace := func(from, to int, add []string) { // 1-based, inclusive
		out = append(out[:from-1], append(add, out[to:]...)...)
	}
	switch {
	case sc.count == 0:
		if plain {
			return src, false, nil
		}
		add := []string{blockIndent + "tls {"}
		add = append(add, issuerLines(want, blockIndent+"\t")...)
		add = append(add, blockIndent+"}")
		out = append(out[:blk.OpenLine], append(add, out[blk.OpenLine:]...)...)

	case sc.open == 0:
		// "tls internal" in one line
		if plain {
			return src, false, nil
		}
		ind := indentOf(out[sc.line-1])
		add := []string{ind + "tls {"}
		add = append(add, issuerLines(want, ind+"\t")...)
		add = append(add, ind+"}")
		replace(sc.line, sc.line, add)

	default:
		ind := indentOf(out[sc.line-1])
		header := ind + "tls {"
		if plain {
			header = ind + "tls internal {"
		}
		// replace the issuer (bottom-up so line numbers stay valid)
		if is != nil {
			end := is.line
			if is.close != 0 {
				end = is.close
			}
			if plain {
				replace(is.line, end, nil)
			} else {
				replace(is.line, end, issuerLines(want, ind+"\t"))
			}
		} else if !plain {
			out = append(out[:sc.line], append(issuerLines(want, ind+"\t"), out[sc.line:]...)...)
		}
		out[sc.line-1] = header
		if plain {
			// "tls internal {}" with nothing left becomes "tls internal"
			closeLine := sc.line + 1
			for closeLine <= len(out) && strings.TrimSpace(out[closeLine-1]) != "}" {
				if t := strings.TrimSpace(out[closeLine-1]); t != "" && !strings.HasPrefix(t, "#") {
					closeLine = -1
					break
				}
				closeLine++
			}
			if closeLine > 0 && closeLine <= len(out) {
				replace(sc.line, closeLine, []string{ind + "tls internal"})
			}
		}
	}
	res := strings.Join(out, "\n")
	return res, res != src, nil
}

// AddPKISite adds a plain-HTTP site that serves the CRLs and the OCSP
// responder at the base address, unless a site for that address exists.
// It returns the new source and whether it changed; an existing site
// without the sentinel_pki handler is an error.
func AddPKISite(src, pkiURL string) (string, bool, error) {
	u, err := CheckPKIURL(pkiURL)
	if err != nil {
		return src, false, err
	}
	if u.Path != "" && u.Path != "/" {
		return src, false, errors.New("Verteilpunkt mit Pfad – bitte die Site im Editor anlegen (handle_path " + u.Path + "/* { sentinel_pki })")
	}
	blocks, err := Outline(src)
	if err != nil {
		return src, false, err
	}
	for _, b := range blocks {
		if b.Kind != "site" {
			continue
		}
		for _, k := range b.Keys {
			for _, part := range strings.Split(k, ",") {
				part = strings.TrimSpace(part)
				if siteKeyHost(part) != strings.ToLower(u.Hostname()) {
					continue
				}
				// same host: only a site on the same scheme and port counts
				if strings.HasPrefix(part, "https://") && u.Scheme == "http" {
					continue
				}
				for _, d := range b.Directives {
					if d == "sentinel_pki" {
						return src, false, nil
					}
				}
				return src, false, fmt.Errorf("es gibt schon eine Site für %s – dort „sentinel_pki“ ergänzen", u.Host)
			}
		}
	}
	addr := u.Scheme + "://" + u.Host
	block := fmt.Sprintf("\n# Sperrinformationen der internen CA (CRL, OCSP, CA-Zertifikate) – von Caddy Sentinel angelegt\n%s {\n\tsentinel_pki\n}\n", addr)
	res := strings.TrimRight(src, "\n") + "\n" + block
	return res, true, nil
}
