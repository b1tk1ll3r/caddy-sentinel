package caddyx

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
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
	OCSPURL      string `json:"ocsp_url,omitempty"` // own address for OCSP (e.g. http://ocsp.firma.lan), else PKIURL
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
	ACME         []PKIACME         `json:"acme"`
	Distribution []PKIDistribution `json:"distribution"`
	// the catch-all policy uses the internal CA (global local_certs)
	DefaultInternal bool `json:"default_internal,omitempty"`
	// global option sentinel_pki: intermediates with revocation information, by CA
	Intermediates map[string]IssuerSpec `json:"intermediates"`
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

// revCollect gathers the revocation options of an issuer or ACME server.
type revCollect struct {
	noRev, crl, ocsp, caIss bool
	pkiURL                  string
	cdps, ocsps, ais        []string
}

var (
	reCDP  = regexp.MustCompile(`^(https?://[^/{}]+(?:/[^{}]*)?)/crl/\{ca\}/\{ski\}\.crl$`)
	reOCSP = regexp.MustCompile(`^(https?://[^/{}]+(?:/[^{}]*)?)/ocsp/\{ca\}$`)
	reAIA  = regexp.MustCompile(`^(https?://[^/{}]+(?:/[^{}]*)?)/ca/\{ca\}/\{ski\}\.crt$`)
)

// apply fills the revocation part of sp. Own addresses in the form the
// panel writes them (base/crl/{ca}/{ski}.crl, base/ocsp/{ca},
// base/ca/{ca}/{ski}.crt) are understood; anything else is "custom".
func (rc revCollect) apply(sp *IssuerSpec) {
	sp.PKIURL = strings.TrimRight(rc.pkiURL, "/")
	crl, oc, ai := rc.crl, rc.ocsp, rc.caIss
	base := func(re *regexp.Regexp, l []string) (string, bool) {
		if len(l) != 1 {
			return "", len(l) == 0
		}
		m := re.FindStringSubmatch(l[0])
		if m == nil {
			return "", false
		}
		return m[1], true
	}
	if b, ok := base(reCDP, rc.cdps); !ok {
		sp.Custom = true
	} else if b != "" {
		if sp.PKIURL == "" {
			sp.PKIURL = b
		}
		if b == sp.PKIURL {
			crl = true
		} else {
			sp.Custom = true
		}
	}
	if b, ok := base(reAIA, rc.ais); !ok {
		sp.Custom = true
	} else if b != "" {
		if sp.PKIURL == "" {
			sp.PKIURL = b
		}
		if b == sp.PKIURL {
			ai = true
		} else {
			sp.Custom = true
		}
	}
	if b, ok := base(reOCSP, rc.ocsps); !ok {
		sp.Custom = true
	} else if b != "" {
		oc = true
		if b != sp.PKIURL {
			sp.OCSPURL = b
		}
	}
	sp.CAIssuers = ai
	switch {
	case rc.noRev:
		sp.Mode = RevModeNoRevAvail
	case crl && oc:
		sp.Mode = RevModeCRLOCSP
	case crl:
		sp.Mode = RevModeCRL
	case oc:
		sp.Mode = RevModeOCSP
	default:
		sp.Mode = RevModeStandard
	}
}

func revFromJSON(m map[string]any) revCollect {
	b := func(k string) bool { v, _ := m[k].(bool); return v }
	l := func(k string) []string {
		var out []string
		if v, ok := m[k].([]any); ok {
			for _, x := range v {
				if s, ok := x.(string); ok {
					out = append(out, s)
				}
			}
		}
		return out
	}
	rc := revCollect{noRev: b("no_rev_avail"), crl: b("crl"), ocsp: b("ocsp"), caIss: b("ca_issuers"),
		cdps: l("crl_distribution_points"), ocsps: l("ocsp_servers"), ais: l("issuing_certificate_urls")}
	rc.pkiURL, _ = m["pki_url"].(string)
	return rc
}

// option reads one revocation line of a Caddyfile block; false for other
// options.
func (rc *revCollect) option(o []string) bool {
	switch o[0] {
	case "no_rev_avail":
		rc.noRev = true
	case "crl":
		rc.crl = true
	case "ocsp":
		rc.ocsp = true
	case "ca_issuers":
		rc.caIss = true
	case "pki_url":
		if len(o) == 2 {
			rc.pkiURL = o[1]
		}
	case "crl_distribution_point":
		rc.cdps = append(rc.cdps, o[1:]...)
	case "ocsp_server":
		rc.ocsps = append(rc.ocsps, o[1:]...)
	case "issuing_certificate_url":
		rc.ais = append(rc.ais, o[1:]...)
	default:
		return false
	}
	return true
}

var revOptionNames = map[string]bool{"no_rev_avail": true, "crl": true, "ocsp": true, "ca_issuers": true, "pki_url": true,
	"crl_distribution_point": true, "ocsp_server": true, "issuing_certificate_url": true}

// revLines: the revocation options for sp (without CA, lifetime …).
func revLines(sp IssuerSpec) []string {
	var opts []string
	ocspOwn := sp.OCSPURL != "" && sp.OCSPURL != sp.PKIURL
	crl := sp.Mode == RevModeCRL || sp.Mode == RevModeCRLOCSP
	oc := sp.Mode == RevModeOCSP || sp.Mode == RevModeCRLOCSP
	if sp.Mode == RevModeNoRevAvail {
		opts = append(opts, "no_rev_avail")
		oc, crl = false, false
	}
	if sp.Mode == RevModeStandard {
		return nil
	}
	if sp.PKIURL != "" && (crl || sp.CAIssuers || (oc && !ocspOwn)) {
		opts = append(opts, "pki_url "+sp.PKIURL)
	}
	if crl {
		opts = append(opts, "crl")
	}
	if oc {
		if ocspOwn {
			opts = append(opts, "ocsp_server "+sp.OCSPURL+"/ocsp/{ca}")
		} else {
			opts = append(opts, "ocsp")
		}
	}
	if sp.CAIssuers && sp.PKIURL != "" {
		opts = append(opts, "ca_issuers")
	}
	return opts
}

// normRevSpec checks and normalizes the addresses of a wanted spec.
func normRevSpec(want *IssuerSpec) error {
	if !ValidRevMode(want.Mode) {
		return fmt.Errorf("unbekannter Modus %q", want.Mode)
	}
	if want.Mode == RevModeStandard {
		want.PKIURL, want.OCSPURL, want.CAIssuers = "", "", false
		return nil
	}
	crl := want.Mode == RevModeCRL || want.Mode == RevModeCRLOCSP
	oc := want.Mode == RevModeOCSP || want.Mode == RevModeCRLOCSP
	if want.Mode == RevModeNoRevAvail {
		want.OCSPURL = ""
		if !want.CAIssuers {
			want.PKIURL = ""
		}
	}
	if !oc {
		want.OCSPURL = ""
	}
	if want.OCSPURL != "" {
		u, err := CheckPKIURL(want.OCSPURL)
		if err != nil {
			return fmt.Errorf("OCSP: %v", err)
		}
		want.OCSPURL = u.String()
	}
	if crl || want.CAIssuers || (oc && want.OCSPURL == "") || want.PKIURL != "" {
		u, err := CheckPKIURL(want.PKIURL)
		if err != nil {
			return err
		}
		want.PKIURL = u.String()
	}
	if want.OCSPURL == want.PKIURL {
		want.OCSPURL = ""
	}
	return nil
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
	revFromJSON(m).apply(&sp)
	return mod, sp
}

// PKIAudit reads the sites of the internal CA and the distribution points
// from Caddy's JSON configuration.
func PKIAudit(cfg json.RawMessage) PKIConfig {
	out := PKIConfig{Sites: []PKISite{}, ACME: []PKIACME{}, Distribution: []PKIDistribution{}, Intermediates: map[string]IssuerSpec{}}
	var sp struct {
		Apps struct {
			SentinelPKI struct {
				Intermediates map[string]map[string]any `json:"intermediates"`
			} `json:"sentinel_pki"`
		} `json:"apps"`
	}
	if json.Unmarshal(cfg, &sp) == nil {
		for id, m := range sp.Apps.SentinelPKI.Intermediates {
			is := IssuerSpec{Mode: RevModeStandard, CA: id}
			if m != nil {
				revFromJSON(m).apply(&is)
				if v, ok := m["lifetime"]; ok {
					is.Lifetime = durString(v)
				}
			}
			out.Intermediates[id] = is
		}
	}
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
				if h, _ := t["handler"].(string); h == "acme_server" || h == "acme_server_extended" {
					a := PKIACME{Hosts: hosts, Extended: h == "acme_server_extended", Spec: IssuerSpec{Mode: RevModeStandard}}
					if hs, _ := t["host"].(string); hs != "" {
						a.Hosts = []string{hs}
					}
					if a.Hosts == nil {
						a.Hosts = []string{}
					}
					a.Spec.CA, _ = t["ca"].(string)
					a.Spec.SignWithRoot, _ = t["sign_with_root"].(bool)
					if v, ok := t["lifetime"]; ok {
						a.Spec.Lifetime = durString(v)
					}
					if a.Extended {
						revFromJSON(t).apply(&a.Spec)
					}
					out.ACME = append(out.ACME, a)
					return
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
	var rc revCollect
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
		default:
			if is.args[0] != "internal_extended" || !rc.option(o) {
				return sp, nil, fmt.Errorf("unbekannte issuer-Option %q – bitte im Editor anpassen", o[0])
			}
		}
	}
	rc.apply(&sp)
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
	opts = append(opts, revLines(sp)...)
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
	if err := normRevSpec(&want); err != nil {
		return src, false, err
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

// ---------------------------------------------------------------- ACME server

// ErrNoACME: the site block has no acme_server.
var ErrNoACME = errors.New("kein acme_server in diesem Site-Block")

// PKIACME: an ACME server in the running configuration.
type PKIACME struct {
	Hosts    []string   `json:"hosts"`
	Extended bool       `json:"extended"` // acme_server_extended
	Spec     IssuerSpec `json:"spec"`
}

type acmeScan struct {
	count       int
	line        int
	name        string
	open, close int
	opts        []acmeOpt
	badFmt      bool
}

type acmeOpt struct {
	line   int
	toks   []string
	nested bool
}

func scanACME(src string, blk *Block) (*acmeScan, error) {
	toks, err := caddyfile.Tokenize([]byte(src), "Caddyfile")
	if err != nil {
		return nil, err
	}
	sc := &acmeScan{}
	depth, prevLine := 0, -1
	in := false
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
			if in && depth == 2 && sc.open == 0 {
				sc.open = t.Line
			}
			if in && depth == 3 && len(sc.opts) > 0 {
				sc.opts[len(sc.opts)-1].nested = true
			}
			continue
		case close:
			depth--
			if in && depth == 1 && sc.open != 0 && sc.close == 0 {
				sc.close = t.Line
				in = false
			}
			continue
		}
		if depth == 1 && lineStart {
			in = false
			if t.Text == "acme_server" || t.Text == "acme_server_extended" {
				sc.count++
				sc.line, sc.name, in = t.Line, t.Text, true
			}
			continue
		}
		if in && depth == 2 && lineStart {
			o := acmeOpt{line: t.Line, toks: []string{t.Text}}
			for j := i + 1; j < len(toks) && toks[j].Line == t.Line && toks[j].Text != "{"; j++ {
				o.toks = append(o.toks, toks[j].Text)
			}
			sc.opts = append(sc.opts, o)
		}
	}
	if sc.open != 0 && (sc.open != sc.line || sc.close == 0 || sc.close == sc.open) {
		sc.badFmt = true
	}
	return sc, nil
}

func (sc *acmeScan) spec() IssuerSpec {
	sp := IssuerSpec{Mode: RevModeStandard}
	var rc revCollect
	for _, o := range sc.opts {
		switch o.toks[0] {
		case "ca":
			if len(o.toks) == 2 {
				sp.CA = o.toks[1]
			}
		case "lifetime":
			if len(o.toks) == 2 {
				sp.Lifetime = o.toks[1]
			}
		case "sign_with_root":
			sp.SignWithRoot = true
		default:
			if sc.name == "acme_server_extended" {
				rc.option(o.toks)
			}
		}
	}
	rc.apply(&sp)
	return sp
}

// ACMEServerSpec returns the revocation settings of the ACME server in the
// site serving host.
func ACMEServerSpec(src, host string) (IssuerSpec, error) {
	blk, err := findSite(src, host)
	if err != nil {
		return IssuerSpec{}, err
	}
	sc, err := scanACME(src, blk)
	if err != nil {
		return IssuerSpec{}, err
	}
	if sc.count == 0 {
		return IssuerSpec{}, ErrNoACME
	}
	return sc.spec(), nil
}

// SetACMEServer gives the ACME server in the site serving host the wanted
// revocation settings. It switches "acme_server" to
// "acme_server_extended" (same options, same database); the way back is
// left to the editor (both share the database, a reload works either
// way). All other options stay.
func SetACMEServer(src, host string, want IssuerSpec) (string, bool, error) {
	if err := normRevSpec(&want); err != nil {
		return src, false, err
	}
	blk, err := findSite(src, host)
	if err != nil {
		return src, false, err
	}
	sc, err := scanACME(src, blk)
	if err != nil {
		return src, false, err
	}
	switch {
	case sc.count == 0:
		return src, false, ErrNoACME
	case sc.count > 1:
		return src, false, errors.New("mehrere acme_server im Site-Block – bitte im Editor anpassen")
	case sc.badFmt:
		return src, false, errors.New("acme_server-Block ungewöhnlich formatiert – bitte im Editor anpassen")
	}
	cur := sc.spec()
	if cur.Custom {
		return src, false, errors.New("der ACME-Server nutzt eigene CRL-/OCSP-Adressen – bitte im Editor anpassen")
	}
	for _, o := range sc.opts {
		if revOptionNames[o.toks[0]] && o.nested {
			return src, false, errors.New("acme_server-Block ungewöhnlich formatiert – bitte im Editor anpassen")
		}
	}
	want.CA, want.Lifetime, want.SignWithRoot = cur.CA, cur.Lifetime, cur.SignWithRoot
	lines := strings.Split(src, "\n")
	ind := lines[sc.line-1][:len(lines[sc.line-1])-len(strings.TrimLeft(lines[sc.line-1], " \t"))]
	add := revLines(want)
	if sc.name == "acme_server" && len(add) == 0 {
		return src, false, nil
	}
	out := append([]string(nil), lines...)
	header := strings.Replace(out[sc.line-1], sc.name, "acme_server_extended", 1)
	if sc.open == 0 {
		// one line: "acme_server [matcher]"
		h := strings.TrimRight(header, " \t")
		if len(add) == 0 {
			out[sc.line-1] = h
		} else {
			repl := []string{h + " {"}
			for _, l := range add {
				repl = append(repl, ind+"\t"+l)
			}
			repl = append(repl, ind+"}")
			out = append(out[:sc.line-1], append(repl, out[sc.line:]...)...)
		}
	} else {
		// drop the old revocation lines, add the new ones before "}"
		drop := map[int]bool{}
		for _, o := range sc.opts {
			if revOptionNames[o.toks[0]] {
				drop[o.line] = true
			}
		}
		var res []string
		for i, l := range out {
			n := i + 1
			switch {
			case n == sc.line:
				res = append(res, header)
			case drop[n]:
			case n == sc.close:
				for _, a := range add {
					res = append(res, ind+"\t"+a)
				}
				res = append(res, l)
			default:
				res = append(res, l)
			}
		}
		out = res
		// "acme_server_extended {}" with nothing left becomes one line
		if len(add) == 0 {
			start := sc.line - 1
			end := start + 1
			empty := true
			for ; end < len(out) && strings.TrimSpace(out[end]) != "}"; end++ {
				if t := strings.TrimSpace(out[end]); t != "" && !strings.HasPrefix(t, "#") {
					empty = false
					break
				}
			}
			if empty && end < len(out) {
				h := strings.TrimSpace(strings.TrimSuffix(strings.TrimRight(out[start], " \t"), "{"))
				out = append(append(out[:start:start], ind+h), out[end+1:]...)
			}
		}
	}
	res := strings.Join(out, "\n")
	return res, res != src, nil
}
