package pkirev

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
)

// RevExt are the revocation options shared by the issuer internal_extended
// and the ACME server acme_server_extended.
type RevExt struct {
	// RFC 9608: the certificate says that no revocation information is
	// available (for short-lived certificates). Excludes CRL and OCSP.
	NoRevAvail bool `json:"no_rev_avail,omitempty"`

	// Base address of a site with the sentinel_pki handler. The CRL,
	// OCSP and CA certificate addresses are derived from it.
	PKIURL    string `json:"pki_url,omitempty"`
	CRL       bool   `json:"crl,omitempty"`
	OCSP      bool   `json:"ocsp,omitempty"`
	CAIssuers bool   `json:"ca_issuers,omitempty"`

	// Own addresses ({ca} and {ski} are replaced by the CA ID and the key
	// identifier of the issuing certificate), e.g. on separate host names.
	CRLDistributionPoints  []string `json:"crl_distribution_points,omitempty"`
	OCSPServers            []string `json:"ocsp_servers,omitempty"`
	IssuingCertificateURLs []string `json:"issuing_certificate_urls,omitempty"`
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

// validate checks the combination of options (RFC 9608 2: a certificate
// with noRevAvail must not point to a CRL or an OCSP responder).
func (x *RevExt) validate() error {
	x.PKIURL = strings.TrimRight(x.PKIURL, "/")
	hasRev := x.CRL || x.OCSP || len(x.CRLDistributionPoints) > 0 || len(x.OCSPServers) > 0
	if x.NoRevAvail && hasRev {
		return errors.New("no_rev_avail (RFC 9608) schließt CRL und OCSP aus")
	}
	if (x.CRL || x.OCSP || x.CAIssuers) && x.PKIURL == "" {
		return errors.New("crl, ocsp und ca_issuers brauchen pki_url")
	}
	if x.PKIURL != "" {
		if err := checkURL(x.PKIURL, false); err != nil {
			return fmt.Errorf("pki_url: %v", err)
		}
	}
	for _, l := range [][]string{x.CRLDistributionPoints, x.OCSPServers, x.IssuingCertificateURLs} {
		for _, u := range l {
			if err := checkURL(u, true); err != nil {
				return err
			}
		}
	}
	return nil
}

// Mode: short description of the extensions (also used by the panel).
func (x RevExt) Mode() string {
	crl := x.CRL || len(x.CRLDistributionPoints) > 0
	oc := x.OCSP || len(x.OCSPServers) > 0
	switch {
	case x.NoRevAvail:
		return "norevavail"
	case crl && oc:
		return "crl+ocsp"
	case crl:
		return "crl"
	case oc:
		return "ocsp"
	}
	return ""
}

func (x RevExt) empty() bool {
	return x.Mode() == "" && !x.CAIssuers && len(x.IssuingCertificateURLs) == 0
}

// urls returns the addresses that go into a certificate of CA ca signed
// by the certificate with the given SKI.
func (x RevExt) urls(ca, ski string) (crl, ocspURLs, caIssuers []string) {
	rep := strings.NewReplacer("{ca}", ca, "{ski}", ski)
	if x.CRL {
		crl = append(crl, x.PKIURL+"/crl/"+ca+"/"+ski+".crl")
	}
	for _, u := range x.CRLDistributionPoints {
		crl = append(crl, rep.Replace(u))
	}
	if x.OCSP {
		ocspURLs = append(ocspURLs, x.PKIURL+"/ocsp/"+ca)
	}
	for _, u := range x.OCSPServers {
		ocspURLs = append(ocspURLs, rep.Replace(u))
	}
	if x.CAIssuers {
		caIssuers = append(caIssuers, x.PKIURL+"/ca/"+ca+"/"+ski+".crt")
	}
	for _, u := range x.IssuingCertificateURLs {
		caIssuers = append(caIssuers, rep.Replace(u))
	}
	return
}

// apply writes the extensions into a certificate before it is signed by
// signer.
func (x RevExt) apply(cert *x509.Certificate, ca string, signer *x509.Certificate) {
	crl, ocspURLs, caIssuers := x.urls(ca, hex.EncodeToString(signer.SubjectKeyId))
	cert.CRLDistributionPoints = crl
	cert.OCSPServer = ocspURLs
	cert.IssuingCertificateURL = caIssuers
	ext := cert.ExtraExtensions[:0]
	for _, e := range cert.ExtraExtensions {
		if !e.Id.Equal(OIDNoRevAvail) {
			ext = append(ext, e)
		}
	}
	if x.NoRevAvail {
		ext = append(ext, pkix.Extension{Id: OIDNoRevAvail, Critical: false, Value: noRevAvailValue})
	}
	cert.ExtraExtensions = ext
}

// parseOption reads one revocation subdirective; handled is false for
// other subdirectives.
func (x *RevExt) parseOption(d *caddyfile.Dispenser) (handled bool, err error) {
	flag := func(p *bool) error {
		if d.NextArg() {
			return d.ArgErr()
		}
		*p = true
		return nil
	}
	list := func(p *[]string) error {
		args := d.RemainingArgs()
		if len(args) == 0 {
			return d.ArgErr()
		}
		*p = append(*p, args...)
		return nil
	}
	switch d.Val() {
	case "no_rev_avail":
		return true, flag(&x.NoRevAvail)
	case "pki_url":
		if !d.AllArgs(&x.PKIURL) {
			return true, d.ArgErr()
		}
		return true, nil
	case "crl":
		return true, flag(&x.CRL)
	case "ocsp":
		return true, flag(&x.OCSP)
	case "ca_issuers":
		return true, flag(&x.CAIssuers)
	case "crl_distribution_point":
		return true, list(&x.CRLDistributionPoints)
	case "ocsp_server":
		return true, list(&x.OCSPServers)
	case "issuing_certificate_url":
		return true, list(&x.IssuingCertificateURLs)
	}
	return false, nil
}
