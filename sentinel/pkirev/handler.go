package pkirev

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"strconv"
	"strings"
	"time"

	"go.uber.org/zap"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/caddyserver/caddy/v2/modules/caddypki"
)

func init() {
	caddy.RegisterModule(Handler{})
	httpcaddyfile.RegisterHandlerDirective("sentinel_pki", parseHandler)
	httpcaddyfile.RegisterDirectiveOrder("sentinel_pki", httpcaddyfile.Before, "respond")
}

// Handler serves the revocation information of Caddy's internal CAs:
//
//	GET  /crl/<ca>/<ski>.crl     CRL of one issuer (DER)
//	POST /ocsp/<ca>              OCSP responder (RFC 6960)
//	GET  /ocsp/<ca>/<request>    OCSP request base64 in the path
//	GET  /ca/<ca>/root.crt       root certificate (DER)
//	GET  /ca/<ca>/<ski>.crt      issuing certificate (DER, for AIA)
//
// Everything else goes to the next handler. Serve it over plain HTTP:
// clients fetch revocation information before they trust any TLS
// connection (RFC 5280 4.2.1.13, RFC 6960 A.1).
type Handler struct {
	// How long a CRL is valid (nextUpdate). Default 4h; a fresh one is
	// signed after half of it and at once after every revocation.
	CRLValidity caddy.Duration `json:"crl_validity,omitempty"`
	// How long an OCSP answer is valid. Default 1h.
	OCSPValidity caddy.Duration `json:"ocsp_validity,omitempty"`

	ctx    caddy.Context
	pki    *caddypki.PKI
	logger *zap.Logger
}

// CaddyModule returns the Caddy module information.
func (Handler) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.sentinel_pki",
		New: func() caddy.Module { return new(Handler) },
	}
}

// Provision sets up the handler.
func (h *Handler) Provision(ctx caddy.Context) error {
	h.ctx, h.logger = ctx, ctx.Logger()
	app, err := ctx.App("pki")
	if err != nil {
		return err
	}
	h.pki = app.(*caddypki.PKI)
	if h.CRLValidity < 0 || h.OCSPValidity < 0 {
		return errors.New("Gültigkeit darf nicht negativ sein")
	}
	if h.CRLValidity != 0 && time.Duration(h.CRLValidity) < 10*time.Minute {
		return errors.New("crl_validity: mindestens 10m")
	}
	if h.OCSPValidity != 0 && time.Duration(h.OCSPValidity) < 5*time.Minute {
		return errors.New("ocsp_validity: mindestens 5m")
	}
	return nil
}

func (h *Handler) state(id string) (*caState, error) {
	if !ValidCAID(id) {
		return nil, fs.ErrNotExist
	}
	ca, err := h.pki.GetCA(h.ctx, id)
	if err != nil {
		return nil, fs.ErrNotExist
	}
	s := stateFor(ca.ID, h.ctx.Storage(), ca)
	s.mu.Lock()
	s.crlValidity, s.ocspValidity = time.Duration(h.CRLValidity), time.Duration(h.OCSPValidity)
	s.mu.Unlock()
	return s, nil
}

func cacheFor(w http.ResponseWriter, until time.Time, maxAge time.Duration) {
	left := time.Until(until)
	if left > maxAge {
		left = maxAge
	}
	if left < 0 {
		left = 0
	}
	w.Header().Set("Cache-Control", "public, max-age="+strconv.Itoa(int(left.Seconds()))+", no-transform")
	w.Header().Set("Expires", until.UTC().Format(http.TimeFormat))
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	p := r.URL.Path
	parts := strings.SplitN(strings.TrimPrefix(p, "/"), "/", 3)
	if len(parts) < 2 || (parts[0] != "crl" && parts[0] != "ocsp" && parts[0] != "ca") {
		return next.ServeHTTP(w, r)
	}
	kind, caID := parts[0], parts[1]
	rest := ""
	if len(parts) == 3 {
		rest = parts[2]
	}
	notFound := func() error {
		return caddyhttp.Error(http.StatusNotFound, fmt.Errorf("pki: %s nicht gefunden", p))
	}
	s, err := h.state(caID)
	if err != nil {
		return notFound()
	}
	switch kind {
	case "crl":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			return caddyhttp.Error(http.StatusMethodNotAllowed, nil)
		}
		ski := strings.TrimSuffix(rest, ".crl")
		if !strings.HasSuffix(rest, ".crl") || !ValidSKI(ski) {
			return notFound()
		}
		s.mu.Lock()
		s.stats.CRLRequests++
		s.stats.LastCRL = time.Now().Unix()
		e, err := s.crlFor(r.Context(), ski, time.Duration(h.CRLValidity))
		s.mu.Unlock()
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) || errors.Is(err, ErrIssuerExpired) {
				return notFound()
			}
			h.logger.Error("signing CRL", zap.String("ca", caID), zap.String("issuer", ski), zap.Error(err))
			return caddyhttp.Error(http.StatusInternalServerError, err)
		}
		w.Header().Set("Content-Type", "application/pkix-crl")
		w.Header().Set("Last-Modified", e.this.UTC().Format(http.TimeFormat))
		w.Header().Set("ETag", `"`+e.number.String()+`"`)
		cacheFor(w, e.next, e.validity/2)
		if inm := r.Header.Get("If-None-Match"); inm != "" && inm == `"`+e.number.String()+`"` {
			w.WriteHeader(http.StatusNotModified)
			return nil
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(e.der)))
		if r.Method == http.MethodHead {
			return nil
		}
		_, _ = w.Write(e.der)
		return nil

	case "ocsp":
		var der []byte
		switch {
		case r.Method == http.MethodPost && rest == "":
			if ct := r.Header.Get("Content-Type"); ct != "" && !strings.HasPrefix(ct, "application/ocsp-request") {
				return caddyhttp.Error(http.StatusUnsupportedMediaType, nil)
			}
			der, err = io.ReadAll(http.MaxBytesReader(w, r.Body, 16<<10))
			if err != nil {
				return caddyhttp.Error(http.StatusRequestEntityTooLarge, err)
			}
		case (r.Method == http.MethodGet || r.Method == http.MethodHead) && rest != "" && len(rest) < 4096:
			// r.URL.Path is unescaped already; the base64 may still have
			// lost its "+" to a space somewhere on the way
			enc := strings.ReplaceAll(rest, " ", "+")
			der, err = base64.StdEncoding.DecodeString(enc)
			if err != nil {
				der, err = base64.RawURLEncoding.DecodeString(strings.TrimRight(enc, "="))
			}
			if err != nil {
				return caddyhttp.Error(http.StatusBadRequest, err)
			}
		default:
			return caddyhttp.Error(http.StatusMethodNotAllowed, nil)
		}
		out, next, err := s.OCSPRespond(r.Context(), der, time.Duration(h.OCSPValidity))
		if err != nil {
			h.logger.Debug("OCSP request", zap.String("ca", caID), zap.Error(err))
		}
		w.Header().Set("Content-Type", "application/ocsp-response")
		if r.Method != http.MethodPost && !next.IsZero() {
			cacheFor(w, next, time.Hour)
		} else {
			w.Header().Set("Cache-Control", "no-store")
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(out)))
		if r.Method == http.MethodHead {
			return nil
		}
		_, _ = w.Write(out)
		return nil

	case "ca":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			return caddyhttp.Error(http.StatusMethodNotAllowed, nil)
		}
		if !strings.HasSuffix(rest, ".crt") {
			return notFound()
		}
		name := strings.TrimSuffix(rest, ".crt")
		var der []byte
		s.mu.Lock()
		if name == "root" {
			if s.ca != nil && s.ca.RootCertificate() != nil {
				der = s.ca.RootCertificate().Raw
			}
		} else if ValidSKI(name) {
			if sg, err := s.signerFor(r.Context(), name); err == nil {
				der = sg.cert.Raw
			}
		}
		s.mu.Unlock()
		if der == nil {
			return notFound()
		}
		w.Header().Set("Content-Type", "application/pkix-cert")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		w.Header().Set("Content-Length", strconv.Itoa(len(der)))
		if r.Method == http.MethodHead {
			return nil
		}
		_, _ = w.Write(der)
		return nil
	}
	return notFound()
}

// UnmarshalCaddyfile:
//
//	sentinel_pki {
//	    crl_validity  4h
//	    ocsp_validity 1h
//	}
func (h *Handler) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	d.Next()
	if d.NextArg() {
		return d.ArgErr()
	}
	for d.NextBlock(0) {
		switch d.Val() {
		case "crl_validity", "ocsp_validity":
			name := d.Val()
			if !d.NextArg() {
				return d.ArgErr()
			}
			v, err := caddy.ParseDuration(d.Val())
			if err != nil {
				return d.Errf("%s: %v", name, err)
			}
			if name == "crl_validity" {
				h.CRLValidity = caddy.Duration(v)
			} else {
				h.OCSPValidity = caddy.Duration(v)
			}
			if d.NextArg() {
				return d.ArgErr()
			}
		default:
			return d.Errf("unrecognized subdirective '%s'", d.Val())
		}
	}
	return nil
}

func parseHandler(h httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
	var m Handler
	err := m.UnmarshalCaddyfile(h.Dispenser)
	return &m, err
}

// Interface guards
var (
	_ caddy.Provisioner           = (*Handler)(nil)
	_ caddyhttp.MiddlewareHandler = (*Handler)(nil)
	_ caddyfile.Unmarshaler       = (*Handler)(nil)
)
