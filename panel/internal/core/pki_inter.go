package core

// Intermediates with revocation information (app sentinel_pki of the
// Caddy module): renew now, revoke a previous one.

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/b1tk1ll3r/caddy-sentinel/panel/internal/caddyx"
)

func (s *Server) adminErr(w http.ResponseWriter, err error) {
	var ae *caddyx.AdminError
	if errors.As(err, &ae) {
		writeErr(w, ae.Status, ae.Message)
		return
	}
	writeErr(w, 502, caddyx.Describe(err))
}

// handlePKIInterRenew: POST /api/pki/{ca}/intermediate/renew
func (s *Server) handlePKIInterRenew(w http.ResponseWriter, r *http.Request) {
	a := s.findCA(w, r)
	if a == nil {
		return
	}
	if a.Revocation == nil || !a.Revocation.Module {
		writeErr(w, 409, "Sperr-Modul nicht verfügbar")
		return
	}
	t, err := s.e.target(instFrom(r))
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	out, err := t.Admin().PostJSON(r.Context(), "/sentinel/pki/"+url.PathEscape(a.ID)+"/intermediate/renew", []byte("{}"))
	pkiInvalidate()
	if err != nil {
		s.adminErr(w, err)
		return
	}
	var res struct {
		Serial   string   `json:"serial"`
		NotAfter int64    `json:"not_after"`
		CRL      []string `json:"crl"`
	}
	_ = json.Unmarshal(out, &res)
	w.Header().Set(auditOutcomeHeader, fmt.Sprintf("Neues Intermediate für CA %s (%s)", a.ID, colonSerial(res.Serial)))
	writeJSON(w, 200, map[string]any{"ok": true, "serial": res.Serial, "not_after": res.NotAfter, "crl": res.CRL})
}

// handlePKIInterRevoke: POST /api/pki/{ca}/intermediate/revoke – a
// previous intermediate goes on the root's CRL.
func (s *Server) handlePKIInterRevoke(w http.ResponseWriter, r *http.Request) {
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
		writeErr(w, 409, "Sperr-Modul nicht verfügbar")
		return
	}
	if reasonName(req.Reason) == "" || req.Reason == 6 {
		writeErr(w, 400, "ungültiger Sperrgrund (Intermediates werden endgültig gesperrt)")
		return
	}
	if a.Root == nil || a.Root.SKI == "" {
		writeErr(w, 409, "Root ohne Schlüsselkennung")
		return
	}
	want := normSerial(req.Serial)
	var pi *PKIIntermediate
	for i := range a.Intermediates {
		if normSerial(a.Intermediates[i].Serial) == want {
			pi = &a.Intermediates[i]
		}
	}
	if pi == nil {
		writeErr(w, 404, "Intermediate nicht gefunden")
		return
	}
	if pi.Active {
		writeErr(w, 409, "Das ist das aktive Intermediate – erst „Jetzt erneuern“, dann das alte sperren")
		return
	}
	if pi.Revoked {
		writeErr(w, 409, "Intermediate ist bereits gesperrt")
		return
	}
	body, _ := json.Marshal(map[string]any{
		"serial": want, "reason": req.Reason, "issuer": strings.ToLower(a.Root.SKI), "not_after": pi.NotAfter, "names": []string{pi.Subject},
		"by": userFrom(r).Username, "note": strings.TrimSpace(req.Note),
	})
	t, err := s.e.target(instFrom(r))
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	w.Header().Set(auditOutcomeHeader, fmt.Sprintf("Intermediate %s (%s) gesperrt: %s", pi.Subject, colonSerial(want), reasonName(req.Reason)))
	_, err = t.Admin().PostJSON(r.Context(), "/sentinel/pki/"+url.PathEscape(a.ID)+"/revoke", body)
	pkiInvalidate()
	if err != nil {
		s.adminErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func init() {
	patternCap["POST /api/pki/{ca}/intermediate/renew"] = "config"
	patternCap["POST /api/pki/{ca}/intermediate/revoke"] = "config"
	auditLabels["POST /api/pki/{ca}/intermediate/renew"] = "Neues Intermediate der internen CA erzeugt"
	auditLabels["POST /api/pki/{ca}/intermediate/revoke"] = "Früheres Intermediate der internen CA gesperrt"
}
