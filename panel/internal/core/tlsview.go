package core

// TLS & encryption: which key exchange each site negotiates (post-quantum
// ML-KEM or classical), how Caddy is configured for it, and switching a
// site to "post-quantum only".

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/b1tk1ll3r/caddy-sentinel/panel/internal/caddyx"
	"github.com/b1tk1ll3r/caddy-sentinel/sentinel/protocol"
)

// tlsSiteView: a site with its TLS settings and what clients negotiated.
type tlsSiteView struct {
	caddyx.SiteTLS
	Policy  string           `json:"policy"`
	HSTS    bool             `json:"hsts"`    // Strict-Transport-Security is sent (policy or site)
	HSTSBy  string           `json:"hsts_by"` // policy | site | ""
	Total   int64            `json:"total"`   // connections (requests) in the period
	PQ      int64            `json:"pq"`      // with ML-KEM
	Classic int64            `json:"classic"` // TLS without ML-KEM
	Plain   int64            `json:"plain"`   // plain HTTP
	ByTLS   map[string]int64 `json:"by_tls"`  // label -> count
	Advice  []string         `json:"advice"`
}

type tlsOverview struct {
	Days      int                  `json:"days"`
	Sites     []tlsSiteView        `json:"sites"`
	Upstreams []caddyx.UpstreamTLS `json:"upstreams"`
	Total     int64                `json:"total"`
	PQ        int64                `json:"pq"`
	Classic   int64                `json:"classic"`
	Plain     int64                `json:"plain"`
	ByTLS     map[string]int64     `json:"by_tls"`
	Error     string               `json:"error,omitempty"`
}

func (e *Engine) tlsOverview(ctx context.Context, inst string, days int) (*tlsOverview, error) {
	ov := &tlsOverview{Days: days, Sites: []tlsSiteView{}, Upstreams: []caddyx.UpstreamTLS{}, ByTLS: map[string]int64{}}
	stats, err := e.Store.TLSStats(time.Now().AddDate(0, 0, -days).Unix()/86400, inst)
	if err != nil {
		return nil, err
	}
	byHost := map[string]map[string]int64{}
	for _, s := range stats {
		if byHost[s.Host] == nil {
			byHost[s.Host] = map[string]int64{}
		}
		byHost[s.Host][s.TLS] += s.Count
		ov.ByTLS[s.TLS] += s.Count
		ov.add(s.TLS, s.Count)
	}
	t, err := e.target(inst)
	if err != nil {
		return nil, err
	}
	cfg, err := t.Admin().Config(ctx)
	if err != nil {
		// statistics still help without the configuration
		ov.Error = "Caddy-Konfiguration nicht abrufbar: " + caddyx.Describe(err)
		return ov, nil
	}
	rep := caddyx.TLSAudit(cfg)
	ov.Upstreams = rep.Upstreams
	// a catch-all site ("*") gets the hosts no named site serves
	named := map[string]bool{}
	for _, s := range rep.Sites {
		for _, h := range s.Hosts {
			named[h] = true
		}
	}
	for _, s := range rep.Sites {
		v := tlsSiteView{SiteTLS: s, ByTLS: map[string]int64{}}
		host := s.Hosts[0]
		if host != "*" {
			v.Policy = e.PolicyForHost(host)
			if p := e.Policy(v.Policy); p != nil && p.SecurityHeaders.Enabled && p.SecurityHeaders.HSTS {
				v.HSTS, v.HSTSBy = true, "policy"
			}
		}
		if !v.HSTS && s.HSTSHeader {
			v.HSTS, v.HSTSBy = true, "site"
		}
		hosts := s.Hosts
		if host == "*" {
			hosts = nil
			for h := range byHost {
				if !named[h] {
					hosts = append(hosts, h)
				}
			}
		}
		for _, h := range hosts {
			for label, n := range byHost[h] {
				v.ByTLS[label] += n
				v.Total += n
				switch {
				case label == "":
					v.Plain += n
				case protocol.TLSPostQuantum(label):
					v.PQ += n
				default:
					v.Classic += n
				}
			}
		}
		v.Advice = tlsAdvice(v)
		ov.Sites = append(ov.Sites, v)
	}
	return ov, nil
}

func (o *tlsOverview) add(label string, n int64) {
	o.Total += n
	switch {
	case label == "":
		o.Plain += n
	case protocol.TLSPostQuantum(label):
		o.PQ += n
	default:
		o.Classic += n
	}
}

// tlsAdvice lists what would make a site's transport safer.
func tlsAdvice(v tlsSiteView) []string {
	var a []string
	switch v.Mode {
	case caddyx.TLSModeHTTP:
		a = append(a, "Site ohne HTTPS – Daten gehen unverschlüsselt über das Netz. Nur für Weiterleitungen oder interne Prüf-Endpunkte vertretbar.")
		return a
	case caddyx.TLSModeClassic:
		a = append(a, "Post-Quanten-Schlüsselaustausch abgeschaltet (curves ohne x25519mlkem768): Aufgezeichneter Verkehr ließe sich mit einem künftigen Quantencomputer entschlüsseln. „Standard“ oder „Nur Post-Quanten“ wählen.")
	case caddyx.TLSModeHybrid:
		if v.Total > 0 && v.Classic == 0 && v.Plain == 0 {
			a = append(a, "Alle Verbindungen im Zeitraum nutzten ML-KEM – „Nur Post-Quanten“ würde niemanden aussperren.")
		}
	}
	if !v.HSTS && v.Policy != "" {
		a = append(a, "HSTS fehlt: Browser könnten die erste Verbindung unverschlüsselt aufbauen. In der Policy unter „Header“ einschalten oder im Site-Formular unter „Optionen“ – gilt ein Jahr und für alle Subdomains, die dann ebenfalls HTTPS brauchen.")
	}
	if strings.HasPrefix(v.KeyType, "rsa") {
		a = append(a, "Zertifikat mit "+strings.ToUpper(v.KeyType)+": ECDSA P-256 (Caddy-Standard) ist schneller und bietet dieselbe Sicherheit; key_type entfernen.")
	}
	return a
}

func (s *Server) handleTLSOverview(w http.ResponseWriter, r *http.Request) {
	days := atoiDef(r.URL.Query().Get("days"), 7)
	if days < 1 || days > 90 {
		days = 7
	}
	inst := instFrom(r)
	ov, err := s.e.tlsOverview(r.Context(), inst, days)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, ov)
}

// handleTLSClients lists the clients of a host without ML-KEM – those a
// "post-quantum only" setting would lock out.
func (s *Server) handleTLSClients(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
	if host == "" {
		writeErr(w, 400, "host fehlt")
		return
	}
	days := atoiDef(r.URL.Query().Get("days"), 7)
	if days < 1 || days > 90 {
		days = 7
	}
	cs, err := s.e.Store.TLSClassicClients(host, time.Now().AddDate(0, 0, -days).UnixMilli(), 50)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"clients": cs})
}

// handleTLSSite switches a site's TLS mode in the Caddyfile: dry run
// (validation and the changed file) or apply.
func (s *Server) handleTLSSite(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Host  string `json:"host"`
		Mode  string `json:"mode"` // pq_only | hybrid
		Apply bool   `json:"apply"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.Host == "" || req.Host == "*" {
		writeErr(w, 400, "Site mit Hostnamen wählen")
		return
	}
	inst := instFrom(r)
	t, err := s.e.target(inst)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	info, err := t.Info(r.Context())
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	if !info.Editable() {
		writeErr(w, 400, ErrNotEditable.Error())
		return
	}
	snap, err := t.Snapshot(r.Context())
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	files := make([]string, 0, len(snap))
	for f := range snap {
		files = append(files, f)
	}
	sort.Strings(files)
	var file, content string
	var changed bool
	for _, f := range files {
		out, ch, err := caddyx.SetSiteTLS(snap[f], req.Host, req.Mode)
		if errors.Is(err, caddyx.ErrSiteNotFound) {
			continue
		}
		if err != nil {
			writeErr(w, 400, f+": "+err.Error())
			return
		}
		file, content, changed = f, out, ch
		break
	}
	if file == "" {
		writeErr(w, 404, "Kein Site-Block für "+req.Host+" gefunden (Site über ein Snippet oder JSON definiert?) – bitte im Editor anpassen")
		return
	}
	out := map[string]any{"file": file, "changed": changed, "content": content}
	if !changed {
		out["validation"] = &ValidateResult{OK: true}
		writeJSON(w, 200, out)
		return
	}
	if !req.Apply {
		s.e.cfgMu.Lock()
		res, err := s.e.Validate(r.Context(), inst, map[string]string{file: content}, false)
		s.e.cfgMu.Unlock()
		if err != nil {
			writeErr(w, 502, err.Error())
			return
		}
		out["validation"] = res
		writeJSON(w, 200, out)
		return
	}
	orig := snap[file]
	label := map[string]string{caddyx.TLSModePQOnly: "nur Post-Quanten (TLS 1.3, ML-KEM)", caddyx.TLSModeHybrid: "Standard (ML-KEM-Hybrid mit klassischem Rückfall)"}[req.Mode]
	w.Header().Set(auditOutcomeHeader, fmt.Sprintf("TLS %s: %s", req.Host, label))
	res, err := s.e.Apply(r.Context(), inst, ApplyRequest{Files: map[string]string{file: content}, Base: map[string]*string{file: &orig},
		Note: "TLS " + req.Host + ": " + label}, userFrom(r).Username)
	var ce *ConflictError
	if errors.As(err, &ce) {
		writeJSON(w, http.StatusConflict, map[string]any{"error": ce.Error(), "conflict": ce.Files})
		return
	}
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	out["validation"] = res
	writeJSON(w, 200, out)
}

// tlsWarnings: configuration that switches post-quantum protection off or
// does not check backend certificates.
func (e *Engine) tlsWarnings(cfg []byte, inst, label string) []Warning {
	rep := caddyx.TLSAudit(cfg)
	var out []Warning
	var classic []string
	for _, s := range rep.Sites {
		if s.Mode == caddyx.TLSModeClassic {
			classic = append(classic, strings.Join(s.Hosts, ", "))
		}
	}
	if len(classic) > 0 {
		out = append(out, Warning{Severity: 2, Kind: "tls", Inst: inst, Title: label + "Post-Quanten-Schlüsselaustausch abgeschaltet: " + strings.Join(classic, "; "),
			Detail: "Die Caddyfile legt „curves“ ohne x25519mlkem768 fest. Aufgezeichneter Verkehr ließe sich später mit einem Quantencomputer entschlüsseln.", Href: "#/tls"})
	}
	for _, u := range rep.Upstreams {
		if !u.PQ {
			out = append(out, Warning{Severity: 1, Kind: "tls", Inst: inst, Title: label + "Backend-Verbindung ohne Post-Quanten-Schlüsselaustausch: " + strings.Join(u.Upstreams, ", "),
				Detail: "reverse_proxy mit „tls_curves“ ohne x25519mlkem768 (Site " + strings.Join(u.Hosts, ", ") + ").", Href: "#/tls"})
		}
		if u.SkipVerify {
			out = append(out, Warning{Severity: 2, Kind: "tls", Inst: inst, Title: label + "Zertifikat des Backends wird nicht geprüft: " + strings.Join(u.Upstreams, ", "),
				Detail: "tls_insecure_skip_verify (Site " + strings.Join(u.Hosts, ", ") + ") – wer im Netz dazwischen sitzt, liest und ändert den Verkehr. Besser: tls_trust_pool mit der CA des Backends.", Href: "#/tls"})
		}
	}
	return out
}

func init() {
	patternCap["POST /api/tls/site"] = "config"
	auditLabels["POST /api/tls/site"] = "TLS-Einstellung einer Site (Vorschau oder übernommen)"
}
