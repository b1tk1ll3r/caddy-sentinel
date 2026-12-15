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
	Source    string   `json:"source,omitempty"` // "acme": revoked by an ACME client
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
	Intermediate *InterStatus     `json:"intermediate,omitempty"`
}

// InterStatus mirrors pkirev.InterStatus: the active intermediate and its
// renewal by the app sentinel_pki.
type InterStatus struct {
	Managed      bool     `json:"managed"`
	FromConfig   bool     `json:"from_config,omitempty"`
	WantMode     string   `json:"want_mode"`
	Serial       string   `json:"serial"`
	SKI          string   `json:"ski"`
	NotBefore    int64    `json:"not_before"`
	NotAfter     int64    `json:"not_after"`
	Mode         string   `json:"mode"`
	CRL          []string `json:"crl"`
	OCSP         []string `json:"ocsp"`
	CAIssuers    []string `json:"ca_issuers"`
	Matches      bool     `json:"matches"`
	RenewAt      int64    `json:"renew_at,omitempty"`
	CaddyRenewAt int64    `json:"caddy_renew_at"`
	LastRotation int64    `json:"last_rotation,omitempty"`
	LastError    string   `json:"last_error,omitempty"`
	RootSKI      string   `json:"root_ski"`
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
	ACME         []caddyx.PKIACME         `json:"acme"`
	Distribution []caddyx.PKIDistribution `json:"distribution"`
	Default      bool                     `json:"default_internal,omitempty"`
	Editable     bool                     `json:"editable"`
	Suggest      []string                 `json:"suggest"`
	Hints        []string                 `json:"hints"`
	// global option sentinel_pki › intermediate <ca> (nil: Caddy renews alone)
	InterSpec *caddyx.IssuerSpec `json:"inter_spec,omitempty"`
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
	v := pkiRevView{CA: a.ID, Revocation: a.Revocation, Sites: []caddyx.PKISite{}, ACME: []caddyx.PKIACME{}, Distribution: []caddyx.PKIDistribution{}, Suggest: []string{}, Hints: []string{}}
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
		for _, ac := range pc.ACME {
			ca := ac.Spec.CA
			if ca == "" {
				ca = "local"
			}
			if ca == a.ID {
				v.ACME = append(v.ACME, ac)
			}
		}
		v.Distribution, v.Default = pc.Distribution, pc.DefaultInternal
		if sp, ok := pc.Intermediates[a.ID]; ok {
			v.InterSpec = &sp
		}
		if h := pkiHints(pc, a.ID); h != nil {
			v.Hints = h
		}
		seen := map[string]bool{}
		specs := make([]caddyx.IssuerSpec, 0, len(pc.Sites)+len(pc.ACME))
		for _, st := range pc.Sites {
			specs = append(specs, st.Spec)
		}
		for _, ac := range pc.ACME {
			specs = append(specs, ac.Spec)
		}
		for _, sp := range pc.Intermediates {
			specs = append(specs, sp)
		}
		for _, sp := range specs {
			for _, u := range []string{sp.PKIURL, sp.OCSPURL} {
				if u != "" && !seen[u] {
					seen[u] = true
					v.Suggest = append(v.Suggest, u)
				}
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
	type user struct {
		label string
		spec  caddyx.IssuerSpec
	}
	var users []user
	for _, st := range pc.Sites {
		users = append(users, user{strings.Join(st.Hosts, ", "), st.Spec})
	}
	for _, ac := range pc.ACME {
		l := "ACME-Server"
		if len(ac.Hosts) > 0 {
			l += " " + strings.Join(ac.Hosts, ", ")
		}
		users = append(users, user{l, ac.Spec})
	}
	for id, sp := range pc.Intermediates {
		sp.CA = id
		users = append(users, user{"Intermediate", sp})
	}
	for _, us := range users {
		c := us.spec.CA
		if c == "" {
			c = "local"
		}
		if c != ca || us.spec.Custom {
			continue
		}
		for _, raw := range []string{us.spec.PKIURL, us.spec.OCSPURL} {
			if raw == "" {
				continue
			}
			u, err := url.Parse(raw)
			if err != nil {
				continue
			}
			if !served[strings.ToLower(u.Hostname())] && !served["*"] {
				out = append(out, fmt.Sprintf("%s: Die Zertifikate verweisen auf %s, aber keine Site dieser Instanz liefert dort die Sperrinformationen aus (sentinel_pki fehlt).", us.label, raw))
			}
			if u.Scheme == "https" {
				out = append(out, fmt.Sprintf("%s: Der Verteilpunkt %s nutzt HTTPS. Üblich ist HTTP – Clients rufen Sperrlisten ab, bevor sie einer TLS-Verbindung vertrauen.", us.label, raw))
			}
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
		Kind      string `json:"kind"` // site (tls internal) | acme (acme_server) | intermediate (global sentinel_pki)
		Host      string `json:"host"` // for intermediate: the CA id
		Mode      string `json:"mode"`
		PKIURL    string `json:"pki_url"`
		OCSPURL   string `json:"ocsp_url"`
		CAIssuers bool   `json:"ca_issuers"`
		AddSite   bool   `json:"add_site"`
		Implicit  bool   `json:"implicit"`
		Apply     bool   `json:"apply"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.Host == "" || strings.ContainsAny(req.Host, " \t\n{}") {
		writeErr(w, 400, "Site wählen")
		return
	}
	if req.Kind == "intermediate" && !validCAID(req.Host) {
		writeErr(w, 400, "ungültige CA-ID")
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
	if req.Mode != caddyx.RevModeStandard || req.Kind == "intermediate" {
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
	spec := caddyx.IssuerSpec{Mode: req.Mode, PKIURL: strings.TrimSpace(req.PKIURL), OCSPURL: strings.TrimSpace(req.OCSPURL), CAIssuers: req.CAIssuers}
	changes := map[string]string{}
	var file string
	if req.Kind == "intermediate" {
		// global options live in the main Caddyfile
		file = info.MainRel
		if _, ok := snap[file]; !ok && len(files) > 0 {
			file = files[0]
		}
		out, ch, err := caddyx.SetIntermediate(snap[file], req.Host, spec)
		if err != nil {
			writeErr(w, 400, file+": "+err.Error())
			return
		}
		if ch {
			changes[file] = out
		}
		files = nil
	}
	for _, f := range files {
		var out string
		var ch bool
		var err error
		if req.Kind == "acme" {
			out, ch, err = caddyx.SetACMEServer(snap[f], req.Host, spec)
		} else {
			out, ch, err = caddyx.SetSiteIssuer(snap[f], req.Host, spec, req.Implicit)
		}
		if errors.Is(err, caddyx.ErrSiteNotFound) || (req.Kind == "acme" && errors.Is(err, caddyx.ErrNoACME)) {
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
	if req.AddSite && req.Mode != caddyx.RevModeStandard {
		// the addresses that actually end up in the certificates
		var urls []string
		if sp, err := readBackSpec(req.Kind, changes[file], snap[file], req.Host, req.Implicit); err == nil {
			for _, u := range []string{sp.PKIURL, sp.OCSPURL} {
				if u != "" {
					urls = append(urls, u)
				}
			}
		}
		for _, pu := range urls {
			if err := s.ensurePKISite(r.Context(), t, info, snap, changes, file, pu); err != nil {
				writeErr(w, 400, err.Error())
				return
			}
		}
	}
	resp := map[string]any{"file": file}
	label := map[string]string{caddyx.RevModeStandard: "keine Sperrangaben", caddyx.RevModeNoRevAvail: "keine Sperrinformation (RFC 9608)",
		caddyx.RevModeCRL: "Sperrliste (CRL)", caddyx.RevModeOCSP: "OCSP", caddyx.RevModeCRLOCSP: "Sperrliste und OCSP"}[req.Mode]
	note := "Sperrinformation " + req.Host + ": " + label
	switch req.Kind {
	case "acme":
		note = "Sperrinformation ACME-Server " + req.Host + ": " + label
	case "intermediate":
		note = "Sperrinformation Intermediates der CA " + req.Host + ": " + label
	}
	s.pkiFinish(w, r, inst, snap, changes, req.Apply, note, resp)
}

// pkiFinish answers a PKI configuration change: preview with validation,
// or apply (with conflict detection). resp gets files, old, changed and
// validation.
func (s *Server) pkiFinish(w http.ResponseWriter, r *http.Request, inst string, snap, changes map[string]string, apply bool, note string, resp map[string]any) {
	old := map[string]string{}
	for f := range changes {
		old[f] = snap[f]
	}
	resp["changed"], resp["files"], resp["old"] = len(changes) > 0, changes, old
	if len(changes) == 0 {
		resp["validation"] = &ValidateResult{OK: true}
		writeJSON(w, 200, resp)
		return
	}
	if !apply {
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
	for _, ac := range pc.ACME {
		c := ac.Spec.CA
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
	// two ACME servers in one site: the first one answers everything below
	// /acme/ – typically acme_server_extended added next to acme_server
	// instead of replacing it (and without "ca" it even uses CA "local")
	bySite := map[string][]caddyx.PKIACME{}
	var siteKeys []string
	for _, ac := range pc.ACME {
		k := strings.Join(ac.Hosts, ", ")
		if _, ok := bySite[k]; !ok {
			siteKeys = append(siteKeys, k)
		}
		bySite[k] = append(bySite[k], ac)
	}
	for _, k := range siteKeys {
		list := bySite[k]
		if len(list) < 2 {
			continue
		}
		var parts []string
		for _, ac := range list {
			c := ac.Spec.CA
			if c == "" {
				c = "local"
			}
			h := "acme_server"
			if ac.Extended {
				h = "acme_server_extended"
			}
			parts = append(parts, h+" (CA "+c+")")
		}
		site := k
		if site == "" {
			site = "(alle Hosts)"
		}
		out = append(out, Warning{Severity: 2, Kind: "pki", Inst: inst, Title: label + "Mehrere ACME-Server in einer Site: " + site,
			Detail: strings.Join(parts, ", ") + ". Nur der erste beantwortet die Anfragen unter /acme/. acme_server_extended ersetzt den acme_server-Block – Optionen übernehmen, alten Block löschen (Handbuch 8.8.2).",
			Href:   "#/editor"})
	}
	return out
}

// readBackSpec reads the revocation settings from the changed (or
// unchanged) file.
func readBackSpec(kind, changed, orig, host string, implicit bool) (caddyx.IssuerSpec, error) {
	src := changed
	if src == "" {
		src = orig
	}
	if kind == "acme" {
		return caddyx.ACMEServerSpec(src, host)
	}
	if kind == "intermediate" {
		return caddyx.IntermediateSpec(src, host)
	}
	return caddyx.SiteIssuer(src, host, implicit)
}

// ensurePKISite adds a site with sentinel_pki for the address, unless the
// running configuration or one of the files serves it already.
func (s *Server) ensurePKISite(ctx context.Context, t CaddyTarget, info *TargetInfo, snap, changes map[string]string, file, pkiURL string) error {
	u, err := caddyx.CheckPKIURL(pkiURL)
	if err != nil {
		return err
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if raw, err := t.Admin().Config(cctx); err == nil {
		for _, d := range caddyx.PKIAudit(raw).Distribution {
			for _, h := range d.Hosts {
				if strings.EqualFold(h, u.Hostname()) && d.HTTPS == (u.Scheme == "https") {
					return nil
				}
			}
		}
	}
	cand := []string{file}
	if info.MainRel != "" && info.MainRel != file {
		cand = append(cand, info.MainRel)
	}
	for _, f := range cand {
		src, ok := snap[f]
		if c, ok2 := changes[f]; ok2 {
			src, ok = c, true
		}
		if !ok {
			continue
		}
		_, ch, err := caddyx.AddPKISite(src, pkiURL)
		if err != nil {
			return fmt.Errorf("%s: %v", f, err)
		}
		if !ch {
			return nil
		}
	}
	main := info.MainRel
	if main == "" {
		main = file
	}
	src := snap[main]
	if c, ok := changes[main]; ok {
		src = c
	}
	out, _, err := caddyx.AddPKISite(src, pkiURL)
	if err != nil {
		return err
	}
	changes[main] = out
	return nil
}

// validCAID: Caddy CA ids as they appear in URLs and the Caddyfile.
func validCAID(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.') {
			return false
		}
	}
	return true
}

func init() {
	patternCap["POST /api/pki/{ca}/revoke"] = "config"
	patternCap["POST /api/pki/{ca}/unrevoke"] = "config"
	patternCap["POST /api/pki/site"] = "config"
	auditLabels["POST /api/pki/{ca}/revoke"] = "Zertifikat der internen CA gesperrt"
	auditLabels["POST /api/pki/{ca}/unrevoke"] = "Vorläufige Sperre eines Zertifikats aufgehoben"
	auditLabels["POST /api/pki/site"] = "Sperrinformation einer Site (Vorschau oder übernommen)"
}
