package core

// Revocation for Caddy's internal CA: the Caddy module sentinel/pkirev
// (issuer internal_extended, handler sentinel_pki, admin API
// /sentinel/pki/) keeps the revocation list next to the CA in Caddy's
// storage. The panel reads and changes it through Caddy's admin API, so it
// works the same for local and remote instances.

import (
	"context"
	"crypto/x509"
	"encoding/asn1"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/b1tk1ll3r/caddy-sentinel/panel/internal/caddyx"
)

var oidNoRevAvail = asn1.ObjectIdentifier{2, 5, 29, 56}

// Revocation mirrors pkirev.Revocation.
type Revocation struct {
	Serial    string   `json:"serial"`
	Reason    int      `json:"reason"`
	RevokedAt int64    `json:"revoked_at"`
	Issuer    string   `json:"issuer"`
	NotAfter  int64    `json:"not_after,omitempty"`
	Names     []string `json:"names,omitempty"`
	By        string   `json:"by,omitempty"`
	Note      string   `json:"note,omitempty"`
}

// RevIssuer mirrors pkirev.IssuerInfo.
type RevIssuer struct {
	SKI      string `json:"ski"`
	Subject  string `json:"subject"`
	NotAfter int64  `json:"not_after"`
	Current  bool   `json:"current,omitempty"`
	Root     bool   `json:"root,omitempty"`
	Archived bool   `json:"archived,omitempty"`
	CRL      *struct {
		Number     string `json:"number"`
		ThisUpdate int64  `json:"this_update"`
		NextUpdate int64  `json:"next_update"`
		Entries    int    `json:"entries"`
		Size       int    `json:"size"`
	} `json:"crl,omitempty"`
	CRLError string `json:"crl_error,omitempty"`
}

// RevocationInfo is what the Caddy module reports about one CA.
type RevocationInfo struct {
	Module       bool             `json:"module"` // Caddy has the module
	Error        string           `json:"error,omitempty"`
	Revocations  []Revocation     `json:"revocations"`
	Issuers      []RevIssuer      `json:"issuers"`
	Issued       int              `json:"issued"`
	IssuedByExt  map[string]int   `json:"issued_by_ext"`
	Stats        map[string]int64 `json:"stats"`
	CRLValidity  string           `json:"crl_validity,omitempty"`
	OCSPValidity string           `json:"ocsp_validity,omitempty"`
	Handler      bool             `json:"handler"`
}

func (ri *RevocationInfo) bySerial() map[string]Revocation {
	m := map[string]Revocation{}
	if ri == nil {
		return m
	}
	for _, r := range ri.Revocations {
		m[normSerial(r.Serial)] = r
	}
	return m
}

// revModuleCheck: nil if the running Caddy has the revocation module.
func revModuleCheck(ctx context.Context, admin *caddyx.Admin) error {
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_, err := admin.Get(cctx, "/sentinel/pki/")
	var ae *caddyx.AdminError
	if errors.As(err, &ae) && ae.Status == http.StatusNotFound {
		return errors.New("Diese Caddy-Version enthält das Sperr-Modul von Caddy Sentinel noch nicht – Caddy (und bei entfernten Instanzen den Agenten) mit Sentinel 1.8 oder neuer bauen")
	}
	if err != nil && strings.Contains(err.Error(), "Fernverwaltung nicht erlaubt") {
		return errors.New("Der Agent dieser Instanz ist zu alt für die Sperrverwaltung – Agent/Caddy aktualisieren")
	}
	return err
}

func revStatus(ctx context.Context, admin *caddyx.Admin, ca string, modErr error) *RevocationInfo {
	ri := &RevocationInfo{Revocations: []Revocation{}, Issuers: []RevIssuer{}, IssuedByExt: map[string]int{}}
	if modErr != nil {
		ri.Error = modErr.Error()
		return ri
	}
	ri.Module = true
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	b, err := admin.Get(cctx, "/sentinel/pki/"+url.PathEscape(ca))
	if err != nil {
		var ae *caddyx.AdminError
		if errors.As(err, &ae) && ae.Status == http.StatusNotFound {
			// the CA exists in storage but not in the running configuration
			ri.Error = "Die CA ist in der laufenden Konfiguration nicht aktiv."
		} else {
			ri.Error = caddyx.Describe(err)
		}
		return ri
	}
	if err := json.Unmarshal(b, ri); err != nil {
		ri.Error = "Antwort des Sperr-Moduls unlesbar: " + err.Error()
	}
	if ri.Revocations == nil {
		ri.Revocations = []Revocation{}
	}
	if ri.Issuers == nil {
		ri.Issuers = []RevIssuer{}
	}
	return ri
}

// revInfoOf describes the revocation information in a certificate.
func revInfoOf(c *x509.Certificate) string {
	for _, x := range c.Extensions {
		if x.Id.Equal(oidNoRevAvail) {
			return "norevavail"
		}
	}
	crl, oc := len(c.CRLDistributionPoints) > 0, len(c.OCSPServer) > 0
	switch {
	case crl && oc:
		return "crl+ocsp"
	case crl:
		return "crl"
	case oc:
		return "ocsp"
	}
	return ""
}

func pkiInvalidate() {
	pkiC.mu.Lock()
	pkiC.data, pkiC.key = nil, ""
	pkiC.mu.Unlock()
}

// ---------------------------------------------------------------- API

type pkiRevView struct {
	CA           string                   `json:"ca"`
	Revocation   *RevocationInfo          `json:"revocation"`
	Sites        []caddyx.PKISite         `json:"sites"`
	Distribution []caddyx.PKIDistribution `json:"distribution"`
	Default      bool                     `json:"default_internal,omitempty"`
	Editable     bool                     `json:"editable"`
	Suggest      []string                 `json:"suggest"`
	Hints        []string                 `json:"hints"`
}

func (s *Server) handlePKIRevocation(w http.ResponseWriter, r *http.Request) {
	a := s.findCA(w, r)
	if a == nil {
		return
	}
	inst := instFrom(r)
	t, err := s.e.target(inst)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	v := pkiRevView{CA: a.ID, Revocation: a.Revocation, Sites: []caddyx.PKISite{}, Distribution: []caddyx.PKIDistribution{}, Suggest: []string{}, Hints: []string{}}
	if info, err := t.Info(r.Context()); err == nil {
		v.Editable = info.Editable()
	}
	cctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	if raw, err := t.Admin().Config(cctx); err == nil {
		pc := caddyx.PKIAudit(raw)
		for _, st := range pc.Sites {
			ca := st.Spec.CA
			if ca == "" {
				ca = "local"
			}
			if ca == a.ID {
				v.Sites = append(v.Sites, st)
			}
		}
		v.Distribution, v.Default = pc.Distribution, pc.DefaultInternal
		v.Hints = pkiHints(pc, a.ID)
		seen := map[string]bool{}
		for _, st := range pc.Sites {
			if st.Spec.PKIURL != "" && !seen[st.Spec.PKIURL] {
				seen[st.Spec.PKIURL] = true
				v.Suggest = append(v.Suggest, st.Spec.PKIURL)
			}
		}
		for _, d := range pc.Distribution {
			for _, h := range d.Hosts {
				u := "http://" + h
				if d.HTTPS {
					u = "https://" + h
				}
				if !seen[u] && !strings.Contains(h, "*") {
					seen[u] = true
					v.Suggest = append(v.Suggest, u)
				}
			}
		}
	}
	sort.Slice(v.Sites, func(i, j int) bool { return strings.Join(v.Sites[i].Hosts, ",") < strings.Join(v.Sites[j].Hosts, ",") })
	writeJSON(w, 200, v)
}

// pkiHints: configuration problems of the revocation setup.
func pkiHints(pc caddyx.PKIConfig, ca string) []string {
	var out []string
	served := map[string]bool{}
	for _, d := range pc.Distribution {
		for _, h := range d.Hosts {
			served[strings.ToLower(h)] = true
		}
		if len(d.Hosts) == 0 {
			served["*"] = true
		}
	}
	for _, st := range pc.Sites {
		c := st.Spec.CA
		if c == "" {
			c = "local"
		}
		if c != ca || st.Spec.PKIURL == "" || st.Spec.Custom {
			continue
		}
		u, err := url.Parse(st.Spec.PKIURL)
		if err != nil {
			continue
		}
		if !served[strings.ToLower(u.Hostname())] && !served["*"] {
			out = append(out, fmt.Sprintf("%s: Die Zertifikate verweisen auf %s, aber keine Site dieser Instanz liefert dort die Sperrinformationen aus (sentinel_pki fehlt).", strings.Join(st.Hosts, ", "), st.Spec.PKIURL))
		}
		if u.Scheme == "https" {
			out = append(out, fmt.Sprintf("%s: Der Verteilpunkt %s nutzt HTTPS. Üblich ist HTTP – Clients rufen Sperrlisten ab, bevor sie einer TLS-Verbindung vertrauen.", strings.Join(st.Hosts, ", "), st.Spec.PKIURL))
		}
	}
	return out
}

func reasonName(code int) string {
	return map[int]string{0: "ohne Angabe", 1: "Schlüssel kompromittiert", 3: "Zugehörigkeit geändert", 4: "ersetzt", 5: "Betrieb eingestellt", 6: "vorläufig gesperrt", 9: "Berechtigung entzogen"}[code]
}

func (s *Server) handlePKIRevoke(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Serial string `json:"serial"`
		Reason int    `json:"reason"`
		Note   string `json:"note"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	a := s.findCA(w, r)
	if a == nil {
		return
	}
	if a.Revocation == nil || !a.Revocation.Module {
		msg := "Sperr-Modul nicht verfügbar"
		if a.Revocation != nil && a.Revocation.Error != "" {
			msg = a.Revocation.Error
		}
		writeErr(w, 409, msg)
		return
	}
	if reasonName(req.Reason) == "" {
		writeErr(w, 400, "ungültiger Sperrgrund")
		return
	}
	want := normSerial(req.Serial)
	var ic *IssuedCert
	for i := range a.issued {
		if normSerial(a.issued[i].Serial) == want {
			ic = &a.issued[i]
			break
		}
	}
	if ic == nil {
		writeErr(w, 404, "Zertifikat nicht gefunden")
		return
	}
	if ic.Status == "revoked" && !(ic.RevokedVia == "sentinel" && ic.RevokeCode == 6 && req.Reason != 6) {
		writeErr(w, 409, "Zertifikat ist bereits gesperrt")
		return
	}
	body, _ := json.Marshal(map[string]any{
		"serial": want, "reason": req.Reason, "issuer": ic.AKI, "not_after": ic.NotAfter, "names": ic.Names,
		"by": userFrom(r).Username, "note": strings.TrimSpace(req.Note),
	})
	t, err := s.e.target(instFrom(r))
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	name := want
	if len(ic.Names) > 0 {
		name = ic.Names[0]
	}
	w.Header().Set(auditOutcomeHeader, fmt.Sprintf("Zertifikat %s (%s) gesperrt: %s", name, colonSerial(want), reasonName(req.Reason)))
	out, err := t.Admin().PostJSON(r.Context(), "/sentinel/pki/"+url.PathEscape(a.ID)+"/revoke", body)
	pkiInvalidate()
	if err != nil {
		var ae *caddyx.AdminError
		if errors.As(err, &ae) {
			writeErr(w, ae.Status, ae.Message)
			return
		}
		writeErr(w, 502, caddyx.Describe(err))
		return
	}
	var rv Revocation
	_ = json.Unmarshal(out, &rv)
	writeJSON(w, 200, map[string]any{"ok": true, "revocation": rv, "rev_info": ic.RevInfo})
}

func (s *Server) handlePKIUnrevoke(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Serial string `json:"serial"`
		Issuer string `json:"issuer"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	a := s.findCA(w, r)
	if a == nil {
		return
	}
	t, err := s.e.target(instFrom(r))
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	body, _ := json.Marshal(map[string]string{"serial": normSerial(req.Serial), "issuer": strings.ToLower(req.Issuer)})
	w.Header().Set(auditOutcomeHeader, "Vorläufige Sperre aufgehoben: "+colonSerial(normSerial(req.Serial)))
	_, err = t.Admin().PostJSON(r.Context(), "/sentinel/pki/"+url.PathEscape(a.ID)+"/unrevoke", body)
	pkiInvalidate()
	if err != nil {
		var ae *caddyx.AdminError
		if errors.As(err, &ae) {
			writeErr(w, ae.Status, ae.Message)
			return
		}
		writeErr(w, 502, caddyx.Describe(err))
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) handlePKICRL(w http.ResponseWriter, r *http.Request) {
	a := s.findCA(w, r)
	if a == nil {
		return
	}
	ski := strings.ToLower(r.PathValue("ski"))
	t, err := s.e.target(instFrom(r))
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	b, err := t.Admin().Get(r.Context(), "/sentinel/pki/"+url.PathEscape(a.ID)+"/crl/"+url.PathEscape(ski))
	if err != nil {
		writeErr(w, 502, caddyx.Describe(err))
		return
	}
	w.Header().Set("Content-Type", "application/pkix-crl")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-%s.crl"`, a.ID, ski[:min(len(ski), 16)]))
	_, _ = w.Write(b)
}

func colonSerial(hexs string) string {
	if len(hexs)%2 == 1 {
		hexs = "0" + hexs
	}
	var sb strings.Builder
	for i := 0; i < len(hexs); i += 2 {
		if i > 0 {
			sb.WriteByte(':')
		}
		sb.WriteString(strings.ToUpper(hexs[i : i+2]))
	}
	return sb.String()
}

// handlePKISite changes the revocation mode of a site (Caddyfile) and
// optionally adds the distribution site.
func (s *Server) handlePKISite(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Host      string `json:"host"`
		Mode      string `json:"mode"`
		PKIURL    string `json:"pki_url"`
		CAIssuers bool   `json:"ca_issuers"`
		AddSite   bool   `json:"add_site"`
		Implicit  bool   `json:"implicit"`
		Apply     bool   `json:"apply"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.Host == "" || strings.ContainsAny(req.Host, " \t\n") {
		writeErr(w, 400, "Site wählen")
		return
	}
	if !caddyx.ValidRevMode(req.Mode) {
		writeErr(w, 400, "unbekannter Modus")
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
	if req.Mode != caddyx.RevModeStandard {
		// the issuer internal_extended belongs to the module as well
		if err := revModuleCheck(r.Context(), t.Admin()); err != nil {
			writeErr(w, 409, err.Error())
			return
		}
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
	spec := caddyx.IssuerSpec{Mode: req.Mode, PKIURL: req.PKIURL, CAIssuers: req.CAIssuers}
	changes := map[string]string{}
	var file string
	for _, f := range files {
		out, ch, err := caddyx.SetSiteIssuer(snap[f], req.Host, spec, req.Implicit)
		if errors.Is(err, caddyx.ErrSiteNotFound) {
			continue
		}
		if err != nil {
			writeErr(w, 400, f+": "+err.Error())
			return
		}
		file = f
		if ch {
			changes[f] = out
		}
		break
	}
	if file == "" {
		writeErr(w, 404, "Kein Site-Block für "+req.Host+" gefunden (Site über ein Snippet oder JSON definiert?) – bitte im Editor anpassen")
		return
	}
	needsSite := req.AddSite && req.PKIURL != "" && req.Mode != caddyx.RevModeStandard
	if needsSite {
		// the running configuration may serve the address already (site in
		// an imported file); otherwise look at the files we change
		exists := false
		if u, err := caddyx.CheckPKIURL(req.PKIURL); err == nil {
			cctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
			if raw, err := t.Admin().Config(cctx); err == nil {
				for _, d := range caddyx.PKIAudit(raw).Distribution {
					for _, h := range d.Hosts {
						if strings.EqualFold(h, u.Hostname()) && d.HTTPS == (u.Scheme == "https") {
							exists = true
						}
					}
				}
			}
			cancel()
		}
		cand := []string{file}
		if info.MainRel != "" && info.MainRel != file {
			cand = append(cand, info.MainRel)
		}
		for _, f := range cand {
			if exists {
				break
			}
			src, ok := snap[f]
			if c, ok2 := changes[f]; ok2 {
				src, ok = c, true
			}
			if !ok {
				continue
			}
			_, ch, err := caddyx.AddPKISite(src, req.PKIURL)
			if err != nil {
				writeErr(w, 400, f+": "+err.Error())
				return
			}
			exists = !ch
		}
		if !exists {
			main := info.MainRel
			if main == "" {
				main = file
			}
			src := snap[main]
			if c, ok := changes[main]; ok {
				src = c
			}
			out, _, err := caddyx.AddPKISite(src, req.PKIURL)
			if err != nil {
				writeErr(w, 400, err.Error())
				return
			}
			changes[main] = out
		}
	}
	old := map[string]string{}
	for f := range changes {
		old[f] = snap[f]
	}
	resp := map[string]any{"file": file, "changed": len(changes) > 0, "files": changes, "old": old}
	if len(changes) == 0 {
		resp["validation"] = &ValidateResult{OK: true}
		writeJSON(w, 200, resp)
		return
	}
	if !req.Apply {
		s.e.cfgMu.Lock()
		res, err := s.e.Validate(r.Context(), inst, changes, false)
		s.e.cfgMu.Unlock()
		if err != nil {
			writeErr(w, 502, err.Error())
			return
		}
		resp["validation"] = res
		writeJSON(w, 200, resp)
		return
	}
	base := map[string]*string{}
	for f := range changes {
		orig, ok := snap[f]
		if ok {
			o := orig
			base[f] = &o
		} else {
			base[f] = nil
		}
	}
	label := map[string]string{caddyx.RevModeStandard: "Standard (tls internal)", caddyx.RevModeNoRevAvail: "keine Sperrinformation (RFC 9608)",
		caddyx.RevModeCRL: "Sperrliste (CRL)", caddyx.RevModeOCSP: "OCSP", caddyx.RevModeCRLOCSP: "Sperrliste und OCSP"}[req.Mode]
	note := "Sperrinformation " + req.Host + ": " + label
	w.Header().Set(auditOutcomeHeader, note)
	res, err := s.e.Apply(r.Context(), inst, ApplyRequest{Files: changes, Base: base, Note: note}, userFrom(r).Username)
	var ce *ConflictError
	if errors.As(err, &ce) {
		writeJSON(w, http.StatusConflict, map[string]any{"error": ce.Error(), "conflict": ce.Files})
		return
	}
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	pkiInvalidate()
	resp["validation"] = res
	writeJSON(w, 200, resp)
}

// pkiRevWarnings: sites that point to a distribution point nobody serves.
func (e *Engine) pkiRevWarnings(cfg []byte, inst, label string) []Warning {
	pc := caddyx.PKIAudit(cfg)
	var out []Warning
	cas := map[string]bool{}
	for _, st := range pc.Sites {
		c := st.Spec.CA
		if c == "" {
			c = "local"
		}
		cas[c] = true
	}
	ids := make([]string, 0, len(cas))
	for c := range cas {
		ids = append(ids, c)
	}
	sort.Strings(ids)
	for _, c := range ids {
		for _, h := range pkiHints(pc, c) {
			if strings.Contains(h, "sentinel_pki fehlt") {
				out = append(out, Warning{Severity: 2, Kind: "pki", Inst: inst, Title: label + "Sperrinformationen nicht erreichbar", Detail: h, Href: "#/pki?ca=" + url.QueryEscape(c)})
			}
		}
	}
	return out
}

func init() {
	patternCap["POST /api/pki/{ca}/revoke"] = "config"
	patternCap["POST /api/pki/{ca}/unrevoke"] = "config"
	patternCap["POST /api/pki/site"] = "config"
	auditLabels["POST /api/pki/{ca}/revoke"] = "Zertifikat der internen CA gesperrt"
	auditLabels["POST /api/pki/{ca}/unrevoke"] = "Vorläufige Sperre eines Zertifikats aufgehoben"
	auditLabels["POST /api/pki/site"] = "Sperrinformation einer Site (Vorschau oder übernommen)"
}
