package pkirev

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"sort"
	"strings"
	"time"

	"go.uber.org/zap"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddypki"
)

func init() {
	caddy.RegisterModule(adminAPI{})
}

// APIVersion of the admin endpoints (the panel checks it).
const APIVersion = 1

// adminAPI: /sentinel/pki/ on Caddy's admin endpoint.
//
//	GET  /sentinel/pki/                  module present, known CAs
//	GET  /sentinel/pki/<ca>              revocations, issuers with CRL state, statistics
//	POST /sentinel/pki/<ca>/revoke       {serial, reason, issuer?, not_after?, names?, by?, note?}
//	POST /sentinel/pki/<ca>/unrevoke     {serial, issuer?}  (only certificateHold)
//	GET  /sentinel/pki/<ca>/crl/<ski>    current CRL (DER)
//
// The admin endpoint is Caddy's own authority (localhost, a Unix socket or
// remote admin with client certificates) – whoever may load a configuration
// may revoke certificates as well.
type adminAPI struct {
	ctx    caddy.Context
	logger *zap.Logger
}

func (adminAPI) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "admin.api.sentinel_pki",
		New: func() caddy.Module { return new(adminAPI) },
	}
}

func (a *adminAPI) Provision(ctx caddy.Context) error {
	a.ctx, a.logger = ctx, ctx.Logger(a)
	return nil
}

func (a *adminAPI) Routes() []caddy.AdminRoute {
	return []caddy.AdminRoute{{Pattern: "/sentinel/pki/", Handler: caddy.AdminHandlerFunc(a.serve)}}
}

func apiErr(code int, err error) error { return caddy.APIError{HTTPStatus: code, Err: err} }

// stateOf finds the CA: registered by an issuer or handler, otherwise from
// the PKI app of the running configuration.
func (a *adminAPI) stateOf(id string) (*caState, error) {
	if !ValidCAID(id) {
		return nil, apiErr(http.StatusNotFound, errors.New("CA nicht gefunden"))
	}
	if s := existingState(id); s != nil {
		s.mu.Lock()
		ok := s.ca != nil && s.storage != nil
		s.mu.Unlock()
		if ok {
			return s, nil
		}
	}
	app, err := a.ctx.AppIfConfigured("pki")
	if err != nil || app == nil {
		return nil, apiErr(http.StatusNotFound, fmt.Errorf("CA %q nicht konfiguriert", id))
	}
	pki, ok := app.(*caddypki.PKI)
	if !ok {
		return nil, apiErr(http.StatusNotFound, errors.New("PKI-App fehlt"))
	}
	ca, ok := pki.CAs[id]
	if !ok {
		return nil, apiErr(http.StatusNotFound, fmt.Errorf("CA %q nicht konfiguriert", id))
	}
	return stateFor(id, a.ctx.Storage(), ca), nil
}

// Status is the answer of GET /sentinel/pki/<ca>.
type Status struct {
	Version      int            `json:"version"`
	CA           string         `json:"ca"`
	Revocations  []Revocation   `json:"revocations"`
	Issuers      []*IssuerInfo  `json:"issuers"`
	Issued       int            `json:"issued"`
	IssuedByExt  map[string]int `json:"issued_by_ext"`
	Stats        Stats          `json:"stats"`
	CRLValidity  string         `json:"crl_validity"`
	OCSPValidity string         `json:"ocsp_validity"`
	Handler      bool           `json:"handler"` // a sentinel_pki handler has served this CA
}

func (a *adminAPI) serve(w http.ResponseWriter, r *http.Request) error {
	rest := strings.Trim(strings.TrimPrefix(r.URL.Path, "/sentinel/pki"), "/")
	parts := strings.Split(rest, "/")
	if rest == "" {
		if r.Method != http.MethodGet {
			return apiErr(http.StatusMethodNotAllowed, errors.New("nur GET"))
		}
		regMu.Lock()
		ids := make([]string, 0, len(reg))
		for id := range reg {
			ids = append(ids, id)
		}
		regMu.Unlock()
		sort.Strings(ids)
		return writeJSON(w, map[string]any{"version": APIVersion, "cas": ids})
	}
	s, err := a.stateOf(parts[0])
	if err != nil {
		return err
	}
	ctx := r.Context()
	switch {
	case len(parts) == 1 && r.Method == http.MethodGet:
		s.mu.Lock()
		defer s.mu.Unlock()
		if err := s.loadRevs(ctx, false); err != nil {
			return apiErr(http.StatusInternalServerError, err)
		}
		_ = s.loadIssued(ctx, false)
		st := Status{Version: APIVersion, CA: s.id, Revocations: append([]Revocation{}, s.allRevs()...), Issuers: []*IssuerInfo{},
			Issued: len(s.issued), IssuedByExt: map[string]int{}, Stats: s.stats,
			Handler: s.crlValidity != 0 || s.ocspValidity != 0 || s.stats.CRLRequests > 0 || s.stats.OCSPRequests > 0}
		now := time.Now().Unix()
		for _, x := range s.issued {
			if x.NotAfter > now {
				st.IssuedByExt[x.Ext]++
			}
		}
		cv, ov := s.crlValidity, s.ocspValidity
		if cv == 0 {
			cv = DefaultCRLValidity
		}
		if ov == 0 {
			ov = DefaultOCSPValidity
		}
		st.CRLValidity, st.OCSPValidity = cv.String(), ov.String()
		for _, sg := range s.issuers(ctx) {
			ii := &IssuerInfo{SKI: skiOf(sg.cert), Subject: sg.cert.Subject.CommonName, NotAfter: sg.cert.NotAfter.Unix(), Current: sg.current, Root: sg.root, Archived: s.archived[skiOf(sg.cert)]}
			if e, err := s.crlFor(ctx, ii.SKI, s.crlValidity); err == nil {
				ii.CRL = e.state()
			} else {
				ii.CRLError = err.Error()
			}
			st.Issuers = append(st.Issuers, ii)
		}
		return writeJSON(w, st)

	case len(parts) == 2 && parts[1] == "revoke" && r.Method == http.MethodPost:
		var rv Revocation
		if err := readJSON(r, &rv); err != nil {
			return apiErr(http.StatusBadRequest, err)
		}
		rv.RevokedAt = 0
		out, err := s.Revoke(ctx, rv)
		if errors.Is(err, ErrAlreadyRevoked) {
			return apiErr(http.StatusConflict, err)
		}
		if err != nil {
			return apiErr(http.StatusBadRequest, err)
		}
		a.logger.Info("certificate revoked", zap.String("ca", s.id), zap.String("serial", out.Serial), zap.Int("reason", out.Reason), zap.String("by", out.By))
		return writeJSON(w, out)

	case len(parts) == 2 && parts[1] == "unrevoke" && r.Method == http.MethodPost:
		var rv struct {
			Serial string `json:"serial"`
			Issuer string `json:"issuer"`
		}
		if err := readJSON(r, &rv); err != nil {
			return apiErr(http.StatusBadRequest, err)
		}
		if err := s.Unrevoke(ctx, rv.Serial, rv.Issuer); err != nil {
			return apiErr(http.StatusBadRequest, err)
		}
		a.logger.Info("certificate hold released", zap.String("ca", s.id), zap.String("serial", NormSerial(rv.Serial)))
		return writeJSON(w, map[string]bool{"ok": true})

	case len(parts) == 3 && parts[1] == "crl" && r.Method == http.MethodGet:
		if !ValidSKI(parts[2]) {
			return apiErr(http.StatusNotFound, errors.New("unbekannter Aussteller"))
		}
		s.mu.Lock()
		e, err := s.crlFor(ctx, parts[2], s.crlValidity)
		s.mu.Unlock()
		if errors.Is(err, fs.ErrNotExist) {
			return apiErr(http.StatusNotFound, errors.New("unbekannter Aussteller"))
		}
		if err != nil {
			return apiErr(http.StatusInternalServerError, err)
		}
		w.Header().Set("Content-Type", "application/pkix-crl")
		_, _ = w.Write(e.der)
		return nil
	}
	return apiErr(http.StatusNotFound, fmt.Errorf("unbekannter Pfad %s", r.URL.Path))
}

func readJSON(r *http.Request, v any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, 64<<10))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

func writeJSON(w http.ResponseWriter, v any) error {
	w.Header().Set("Content-Type", "application/json")
	return json.NewEncoder(w).Encode(v)
}

var (
	_ caddy.AdminRouter = (*adminAPI)(nil)
	_ caddy.Provisioner = (*adminAPI)(nil)
)
