package pkirev

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/caddyserver/certmagic"
	"github.com/smallstep/certificates/authority/provisioner"
	"go.uber.org/zap"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddypki"
)

func init() {
	caddy.RegisterModule(ExtendedIssuer{})
}

// OIDNoRevAvail is the noRevAvail extension of RFC 9608.
var OIDNoRevAvail = asn1.ObjectIdentifier{2, 5, 29, 56}

// noRevAvailValue: the extension's value is an ASN.1 NULL.
var noRevAvailValue = []byte{0x05, 0x00}

const defaultLifetime = 12 * time.Hour

// ExtendedIssuer issues certificates from Caddy's internal CA, like the
// "internal" issuer, and adds revocation information:
//
//	tls {
//	    issuer internal_extended {
//	        ca       local
//	        lifetime 12h
//	        sign_with_root
//	        no_rev_avail                      # RFC 9608: no revocation information
//	        pki_url  http://pki.example.lan   # served by the sentinel_pki handler
//	        crl                               # CRL distribution point
//	        ocsp                              # OCSP responder
//	        ca_issuers                        # address of the issuing certificate (AIA)
//	        crl_distribution_point <url>      # own addresses; {ca} and {ski} are replaced
//	        ocsp_server <url>
//	        issuing_certificate_url <url>
//	    }
//	}
type ExtendedIssuer struct {
	CA           string         `json:"ca,omitempty"`
	Lifetime     caddy.Duration `json:"lifetime,omitempty"`
	SignWithRoot bool           `json:"sign_with_root,omitempty"`

	// RFC 9608: the certificate says that no revocation information is
	// available (for short-lived certificates). Excludes CRL and OCSP.
	NoRevAvail bool `json:"no_rev_avail,omitempty"`

	// Base address of a site with the sentinel_pki handler. The CRL,
	// OCSP and CA certificate addresses are derived from it.
	PKIURL    string `json:"pki_url,omitempty"`
	CRL       bool   `json:"crl,omitempty"`
	OCSP      bool   `json:"ocsp,omitempty"`
	CAIssuers bool   `json:"ca_issuers,omitempty"`

	// Additional addresses ({ca} and {ski} are replaced by the CA ID and
	// the key identifier of the issuing certificate).
	CRLDistributionPoints  []string `json:"crl_distribution_points,omitempty"`
	OCSPServers            []string `json:"ocsp_servers,omitempty"`
	IssuingCertificateURLs []string `json:"issuing_certificate_urls,omitempty"`

	ca     *caddypki.CA
	st     *caState
	logger *zap.Logger
	ikey   string
}

// CaddyModule returns the Caddy module information.
func (ExtendedIssuer) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "tls.issuance.internal_extended",
		New: func() caddy.Module { return new(ExtendedIssuer) },
	}
}

func checkURL(raw string, placeholders bool) error {
	t := raw
	if placeholders {
		t = strings.NewReplacer("{ca}", "ca", "{ski}", "00").Replace(t)
	}
	u, err := url.Parse(t)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return fmt.Errorf("ungültige Adresse %q (erwartet http://host/pfad)", raw)
	}
	return nil
}

// Validate checks the combination of options (RFC 9608 2: a certificate
// with noRevAvail must not point to a CRL or an OCSP responder).
func (iss *ExtendedIssuer) Validate() error {
	hasRev := iss.CRL || iss.OCSP || len(iss.CRLDistributionPoints) > 0 || len(iss.OCSPServers) > 0
	if iss.NoRevAvail && hasRev {
		return errors.New("no_rev_avail (RFC 9608) schließt CRL und OCSP aus")
	}
	if (iss.CRL || iss.OCSP || iss.CAIssuers) && iss.PKIURL == "" {
		return errors.New("crl, ocsp und ca_issuers brauchen pki_url")
	}
	if iss.PKIURL != "" {
		if err := checkURL(iss.PKIURL, false); err != nil {
			return fmt.Errorf("pki_url: %v", err)
		}
	}
	for _, l := range [][]string{iss.CRLDistributionPoints, iss.OCSPServers, iss.IssuingCertificateURLs} {
		for _, u := range l {
			if err := checkURL(u, true); err != nil {
				return err
			}
		}
	}
	if iss.CA != "" && !ValidCAID(iss.CA) {
		return fmt.Errorf("ungültige CA-ID %q", iss.CA)
	}
	return nil
}

// Provision sets up the issuer.
func (iss *ExtendedIssuer) Provision(ctx caddy.Context) error {
	iss.logger = ctx.Logger()
	if iss.CA == "" {
		iss.CA = caddypki.DefaultCAID
	}
	if iss.Lifetime == 0 {
		iss.Lifetime = caddy.Duration(defaultLifetime)
	}
	iss.PKIURL = strings.TrimRight(iss.PKIURL, "/")
	if err := iss.Validate(); err != nil {
		return err
	}
	appModule, err := ctx.App("pki")
	if err != nil {
		return err
	}
	ca, err := appModule.(*caddypki.PKI).GetCA(ctx, iss.CA)
	if err != nil {
		return err
	}
	iss.ca = ca
	iss.st = stateFor(ca.ID, ctx.Storage(), ca)
	if iss.NoRevAvail && time.Duration(iss.Lifetime) > 7*24*time.Hour {
		iss.logger.Warn("no_rev_avail is meant for short-lived certificates (RFC 9608)", zap.Duration("lifetime", time.Duration(iss.Lifetime)))
	}
	if strings.HasPrefix(iss.PKIURL, "https://") {
		iss.logger.Warn("pki_url uses https: clients that check revocation of the distribution point's own certificate may loop; http is customary for CRLs and OCSP (RFC 5280, RFC 6960)")
	}
	// own storage area per extension set: switching the mode issues fresh
	// certificates instead of serving the old ones until renewal
	b, _ := json.Marshal([]any{iss.SignWithRoot, iss.NoRevAvail, iss.PKIURL, iss.CRL, iss.OCSP, iss.CAIssuers, iss.CRLDistributionPoints, iss.OCSPServers, iss.IssuingCertificateURLs})
	h := sha256.Sum256(b)
	iss.ikey = ca.ID + "-sentinel-" + hex.EncodeToString(h[:4])
	return nil
}

// IssuerKey returns the unique issuer key (storage area of the certificates).
func (iss ExtendedIssuer) IssuerKey() string { return iss.ikey }

// Mode: short description of the extensions (also used by the panel).
func (iss ExtendedIssuer) Mode() string {
	switch {
	case iss.NoRevAvail:
		return "norevavail"
	case (iss.CRL || len(iss.CRLDistributionPoints) > 0) && (iss.OCSP || len(iss.OCSPServers) > 0):
		return "crl+ocsp"
	case iss.CRL || len(iss.CRLDistributionPoints) > 0:
		return "crl"
	case iss.OCSP || len(iss.OCSPServers) > 0:
		return "ocsp"
	}
	return ""
}

// URLs returns the addresses that go into a certificate signed by the
// certificate with the given SKI.
func (iss ExtendedIssuer) URLs(ski string) (crl, ocspURLs, caIssuers []string) {
	rep := strings.NewReplacer("{ca}", iss.CA, "{ski}", ski)
	if iss.CRL {
		crl = append(crl, iss.PKIURL+"/crl/"+iss.CA+"/"+ski+".crl")
	}
	for _, u := range iss.CRLDistributionPoints {
		crl = append(crl, rep.Replace(u))
	}
	if iss.OCSP {
		ocspURLs = append(ocspURLs, iss.PKIURL+"/ocsp/"+iss.CA)
	}
	for _, u := range iss.OCSPServers {
		ocspURLs = append(ocspURLs, rep.Replace(u))
	}
	if iss.CAIssuers {
		caIssuers = append(caIssuers, iss.PKIURL+"/ca/"+iss.CA+"/"+ski+".crt")
	}
	for _, u := range iss.IssuingCertificateURLs {
		caIssuers = append(caIssuers, rep.Replace(u))
	}
	return
}

// extModifier sets lifetime and extensions before smallstep signs.
type extModifier struct {
	iss      *ExtendedIssuer
	signer   *x509.Certificate
	lifetime time.Duration
}

func (m extModifier) Modify(cert *x509.Certificate, _ provisioner.SignOptions) error {
	cert.NotBefore = time.Now()
	cert.NotAfter = cert.NotBefore.Add(m.lifetime)
	ski := hex.EncodeToString(m.signer.SubjectKeyId)
	crl, ocspURLs, caIssuers := m.iss.URLs(ski)
	cert.CRLDistributionPoints = crl
	cert.OCSPServer = ocspURLs
	cert.IssuingCertificateURL = caIssuers
	ext := cert.ExtraExtensions[:0]
	for _, e := range cert.ExtraExtensions {
		if !e.Id.Equal(OIDNoRevAvail) {
			ext = append(ext, e)
		}
	}
	if m.iss.NoRevAvail {
		ext = append(ext, pkix.Extension{Id: OIDNoRevAvail, Critical: false, Value: noRevAvailValue})
	}
	cert.ExtraExtensions = ext
	return nil
}

// Issue issues a certificate to satisfy the CSR.
func (iss ExtendedIssuer) Issue(ctx context.Context, csr *x509.CertificateRequest) (*certmagic.IssuedCertificate, error) {
	auth, err := iss.ca.NewAuthority(caddypki.AuthorityConfig{SignWithRoot: iss.SignWithRoot})
	if err != nil {
		return nil, err
	}
	var chain []*x509.Certificate
	var issuerCert *x509.Certificate
	// the intermediate may rotate between choosing the addresses and
	// signing; then the addresses name the wrong issuer – try once more
	for attempt := 0; attempt < 3; attempt++ {
		if iss.SignWithRoot {
			issuerCert = iss.ca.RootCertificate()
		} else {
			issuerCert = iss.ca.IntermediateCertificateChain()[0]
		}
		lifetime := time.Duration(iss.Lifetime)
		if time.Now().Add(lifetime).After(issuerCert.NotAfter) {
			lifetime = time.Until(issuerCert.NotAfter)
			iss.logger.Warn("cert lifetime would exceed issuer NotAfter, clamping lifetime", zap.Duration("lifetime", lifetime))
		}
		chain, err = auth.SignWithContext(ctx, csr, provisioner.SignOptions{}, extModifier{iss: &iss, signer: issuerCert, lifetime: lifetime})
		if err != nil {
			return nil, err
		}
		if bytes.Equal(chain[0].AuthorityKeyId, issuerCert.SubjectKeyId) {
			break
		}
		if attempt == 2 {
			return nil, errors.New("Intermediate wurde während der Ausstellung gewechselt")
		}
	}
	leaf := chain[0]
	// keep a copy of the intermediate for later CRLs and OCSP answers
	if !iss.SignWithRoot {
		if key := iss.ca.IntermediateKey(); key != nil && sameKey(key.Public(), issuerCert.PublicKey) {
			if err := iss.st.archive(ctx, issuerCert, key); err != nil {
				iss.logger.Error("archiving intermediate for revocation", zap.Error(err))
			}
		}
	}
	if err := iss.st.recordIssued(ctx, Issued{
		Serial: serialString(leaf.SerialNumber), Issuer: skiOf(issuerCert),
		NotBefore: leaf.NotBefore.Unix(), NotAfter: leaf.NotAfter.Unix(), Names: leafNames(leaf), Ext: iss.Mode(),
	}); err != nil {
		iss.logger.Error("recording issued certificate", zap.Error(err))
	}
	var buf bytes.Buffer
	for _, c := range chain {
		if err := pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}); err != nil {
			return nil, err
		}
	}
	return &certmagic.IssuedCertificate{Certificate: buf.Bytes()}, nil
}

func leafNames(c *x509.Certificate) []string {
	out := append([]string(nil), c.DNSNames...)
	for _, ip := range c.IPAddresses {
		out = append(out, ip.String())
	}
	for _, e := range c.EmailAddresses {
		out = append(out, e)
	}
	for _, u := range c.URIs {
		out = append(out, u.String())
	}
	if len(out) == 0 && c.Subject.CommonName != "" {
		out = append(out, c.Subject.CommonName)
	}
	return out
}

// UnmarshalCaddyfile deserializes Caddyfile tokens into iss.
func (iss *ExtendedIssuer) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	d.Next() // issuer name
	if d.NextArg() {
		return d.ArgErr()
	}
	flag := func(p *bool) error {
		if d.NextArg() {
			return d.ArgErr()
		}
		*p = true
		return nil
	}
	for d.NextBlock(0) {
		var err error
		switch d.Val() {
		case "ca":
			if !d.AllArgs(&iss.CA) {
				return d.ArgErr()
			}
		case "lifetime":
			if !d.NextArg() {
				return d.ArgErr()
			}
			dur, perr := caddy.ParseDuration(d.Val())
			if perr != nil {
				return perr
			}
			iss.Lifetime = caddy.Duration(dur)
			if d.NextArg() {
				return d.ArgErr()
			}
		case "sign_with_root":
			err = flag(&iss.SignWithRoot)
		case "no_rev_avail":
			err = flag(&iss.NoRevAvail)
		case "pki_url":
			if !d.AllArgs(&iss.PKIURL) {
				return d.ArgErr()
			}
		case "crl":
			err = flag(&iss.CRL)
		case "ocsp":
			err = flag(&iss.OCSP)
		case "ca_issuers":
			err = flag(&iss.CAIssuers)
		case "crl_distribution_point":
			args := d.RemainingArgs()
			if len(args) == 0 {
				return d.ArgErr()
			}
			iss.CRLDistributionPoints = append(iss.CRLDistributionPoints, args...)
		case "ocsp_server":
			args := d.RemainingArgs()
			if len(args) == 0 {
				return d.ArgErr()
			}
			iss.OCSPServers = append(iss.OCSPServers, args...)
		case "issuing_certificate_url":
			args := d.RemainingArgs()
			if len(args) == 0 {
				return d.ArgErr()
			}
			iss.IssuingCertificateURLs = append(iss.IssuingCertificateURLs, args...)
		default:
			return d.Errf("unrecognized subdirective '%s'", d.Val())
		}
		if err != nil {
			return err
		}
	}
	return iss.Validate()
}

// Interface guards
var (
	_ certmagic.Issuer      = (*ExtendedIssuer)(nil)
	_ caddy.Provisioner     = (*ExtendedIssuer)(nil)
	_ caddy.Validator       = (*ExtendedIssuer)(nil)
	_ caddyfile.Unmarshaler = (*ExtendedIssuer)(nil)
)
