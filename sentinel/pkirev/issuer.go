package pkirev

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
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

	// Revocation information (RFC 9608, CRL, OCSP, AIA).
	RevExt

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

// Validate checks the combination of options (RFC 9608 2: a certificate
// with noRevAvail must not point to a CRL or an OCSP responder).
func (iss *ExtendedIssuer) Validate() error {
	if err := iss.RevExt.validate(); err != nil {
		return err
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

// URLs returns the addresses that go into a certificate signed by the
// certificate with the given SKI.
func (iss ExtendedIssuer) URLs(ski string) (crl, ocspURLs, caIssuers []string) {
	return iss.RevExt.urls(iss.CA, ski)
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
	m.iss.RevExt.apply(cert, m.iss.CA, m.signer)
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

func leafNames(c *x509.Certificate) []string { return leafNamesOf(c) }

func leafNamesOf(c *x509.Certificate) []string {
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
		default:
			handled, perr := iss.RevExt.parseOption(d)
			if !handled {
				return d.Errf("unrecognized subdirective '%s'", d.Val())
			}
			err = perr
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
