package caddyx

import (
	"strings"
	"testing"
)

func TestSetSiteIssuer(t *testing.T) {
	ext := IssuerSpec{Mode: RevModeCRLOCSP, PKIURL: "http://pki.lan/", CAIssuers: true}
	cases := []struct {
		name, src string
		spec      IssuerSpec
		implicit  bool
		want      string
		changed   bool
		err       string
	}{
		{"one line internal → crl+ocsp", "wiki.lan {\n\ttls internal\n\trespond ok\n}\n", ext, false,
			"wiki.lan {\n\ttls {\n\t\tissuer internal_extended {\n\t\t\tpki_url http://pki.lan\n\t\t\tcrl\n\t\t\tocsp\n\t\t\tca_issuers\n\t\t}\n\t}\n\trespond ok\n}\n", true, ""},
		{"block with curves keeps curves", "wiki.lan {\n\ttls internal {\n\t\tcurves x25519mlkem768\n\t}\n}\n", IssuerSpec{Mode: RevModeNoRevAvail}, false,
			"wiki.lan {\n\ttls {\n\t\tissuer internal_extended {\n\t\t\tno_rev_avail\n\t\t}\n\t\tcurves x25519mlkem768\n\t}\n}\n", true, ""},
		{"issuer internal with lifetime is kept", "wiki.lan {\n\ttls {\n\t\tissuer internal {\n\t\t\tlifetime 24h\n\t\t\tca intern\n\t\t}\n\t}\n}\n", IssuerSpec{Mode: RevModeCRL, PKIURL: "http://pki.lan"}, false,
			"wiki.lan {\n\ttls {\n\t\tissuer internal_extended {\n\t\t\tca intern\n\t\t\tlifetime 24h\n\t\t\tpki_url http://pki.lan\n\t\t\tcrl\n\t\t}\n\t}\n}\n", true, ""},
		{"back to standard collapses", "wiki.lan {\n\ttls {\n\t\tissuer internal_extended {\n\t\t\tno_rev_avail\n\t\t}\n\t}\n}\n", IssuerSpec{Mode: RevModeStandard}, false,
			"wiki.lan {\n\ttls internal\n}\n", true, ""},
		{"back to standard keeps curves", "wiki.lan {\n\ttls {\n\t\tissuer internal_extended {\n\t\t\tno_rev_avail\n\t\t}\n\t\tcurves x25519mlkem768\n\t}\n}\n", IssuerSpec{Mode: RevModeStandard}, false,
			"wiki.lan {\n\ttls internal {\n\t\tcurves x25519mlkem768\n\t}\n}\n", true, ""},
		{"back to standard keeps lifetime", "wiki.lan {\n\ttls {\n\t\tissuer internal_extended {\n\t\t\tlifetime 2h\n\t\t\tno_rev_avail\n\t\t}\n\t}\n}\n", IssuerSpec{Mode: RevModeStandard}, false,
			"wiki.lan {\n\ttls {\n\t\tissuer internal {\n\t\t\tlifetime 2h\n\t\t}\n\t}\n}\n", true, ""},
		{"standard stays", "wiki.lan {\n\ttls internal\n}\n", IssuerSpec{Mode: RevModeStandard}, false, "wiki.lan {\n\ttls internal\n}\n", false, ""},
		{"public ACME site refused", "wiki.lan {\n\trespond ok\n}\n", ext, false, "", false, "nicht von der internen CA"},
		{"own certificate refused", "wiki.lan {\n\ttls cert.pem key.pem\n}\n", ext, false, "", false, "nicht von der internen CA"},
		{"implicit local_certs", "{\n\tlocal_certs\n}\nwiki.lan {\n\trespond ok\n}\n", IssuerSpec{Mode: RevModeNoRevAvail}, true,
			"{\n\tlocal_certs\n}\nwiki.lan {\n\ttls {\n\t\tissuer internal_extended {\n\t\t\tno_rev_avail\n\t\t}\n\t}\n\trespond ok\n}\n", true, ""},
		{"crl needs url", "wiki.lan {\n\ttls internal\n}\n", IssuerSpec{Mode: RevModeCRL}, false, "", false, "ungültige Adresse"},
		{"custom urls refused", "wiki.lan {\n\ttls {\n\t\tissuer internal_extended {\n\t\t\tcrl_distribution_point http://x/y.crl\n\t\t}\n\t}\n}\n", ext, false, "", false, "eigene CRL"},
		{"not found", "other.lan {\n\ttls internal\n}\n", ext, false, "", false, "site not found"},
	}
	for _, c := range cases {
		got, changed, err := SetSiteIssuer(c.src, "wiki.lan", c.spec, c.implicit)
		if c.err != "" {
			if err == nil || !strings.Contains(err.Error(), c.err) {
				t.Errorf("%s: err=%v, want %q", c.name, err, c.err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if changed != c.changed || got != c.want {
			t.Errorf("%s: changed=%v\n--- got\n%s--- want\n%s", c.name, changed, got, c.want)
		}
		// result reads back as the requested mode
		if sp, err := SiteIssuer(got, "wiki.lan", c.implicit); err != nil || sp.Mode != c.spec.Mode {
			t.Errorf("%s: read back %+v %v", c.name, sp, err)
		}
	}
}

func TestAddPKISite(t *testing.T) {
	src := "wiki.lan {\n\ttls internal\n}\n"
	out, ch, err := AddPKISite(src, "http://pki.lan")
	if err != nil || !ch || !strings.Contains(out, "http://pki.lan {\n\tsentinel_pki\n}") {
		t.Fatalf("%v %v\n%s", ch, err, out)
	}
	if _, ch, err := AddPKISite(out, "http://pki.lan/"); err != nil || ch {
		t.Fatalf("second add: %v %v", ch, err)
	}
	if _, _, err := AddPKISite("http://pki.lan {\n\trespond ok\n}\n", "http://pki.lan"); err == nil {
		t.Fatal("existing site without handler accepted")
	}
	if _, ch, err := AddPKISite("https://pki.lan {\n\trespond ok\n}\n", "http://pki.lan"); err != nil || !ch {
		t.Fatalf("https site of the same host blocks: %v", err)
	}
	if _, _, err := AddPKISite(src, "http://pki.lan/sub"); err == nil {
		t.Fatal("path accepted")
	}
}

func TestPKIAudit(t *testing.T) {
	cfg := `{"apps":{"tls":{"automation":{"policies":[
	 {"subjects":["a.lan"],"issuers":[{"module":"internal_extended","pki_url":"http://pki.lan","crl":true,"ocsp":true,"ca_issuers":true,"lifetime":86400000000000}]},
	 {"subjects":["b.lan"],"issuers":[{"module":"internal"}]},
	 {"subjects":["c.lan"],"issuers":[{"module":"acme"}]},
	 {"issuers":[{"module":"internal"}]}]}},
	 "http":{"servers":{"srv1":{"listen":[":80"],"routes":[{"match":[{"host":["pki.lan"]}],"handle":[{"handler":"subroute","routes":[{"handle":[{"handler":"sentinel_pki","crl_validity":7200000000000}]}]}]}]}}}}}`
	a := PKIAudit([]byte(cfg))
	if len(a.Sites) != 2 || a.Sites[0].Spec.Mode != RevModeCRLOCSP || !a.Sites[0].Spec.CAIssuers || a.Sites[0].Spec.Lifetime != "24h0m0s" || a.Sites[1].Spec.Mode != RevModeStandard || !a.DefaultInternal {
		t.Fatalf("%+v", a)
	}
	if len(a.Distribution) != 1 || a.Distribution[0].Hosts[0] != "pki.lan" || a.Distribution[0].CRLValidity != "2h0m0s" || a.Distribution[0].HTTPS {
		t.Fatalf("%+v", a.Distribution)
	}
}

func TestSetACMEServer(t *testing.T) {
	two := IssuerSpec{Mode: RevModeCRLOCSP, PKIURL: "http://cdp.firma.lan", OCSPURL: "http://ocsp.firma.lan", CAIssuers: true}
	cases := []struct {
		name, src string
		spec      IssuerSpec
		want      string
		changed   bool
		err       string
	}{
		{"block, two hosts", "ca.lan {\n\ttls internal\n\tacme_server {\n\t\tlifetime 7d\n\t\tallow {\n\t\t\tdomains *.lan\n\t\t}\n\t}\n}\n", two,
			"ca.lan {\n\ttls internal\n\tacme_server_extended {\n\t\tlifetime 7d\n\t\tallow {\n\t\t\tdomains *.lan\n\t\t}\n\t\tpki_url http://cdp.firma.lan\n\t\tcrl\n\t\tocsp_server http://ocsp.firma.lan/ocsp/{ca}\n\t\tca_issuers\n\t}\n}\n", true, ""},
		{"one line", "ca.lan {\n\tacme_server\n}\n", IssuerSpec{Mode: RevModeCRL, PKIURL: "http://pki.lan"},
			"ca.lan {\n\tacme_server_extended {\n\t\tpki_url http://pki.lan\n\t\tcrl\n\t}\n}\n", true, ""},
		{"standard stays acme_server", "ca.lan {\n\tacme_server\n}\n", IssuerSpec{Mode: RevModeStandard}, "ca.lan {\n\tacme_server\n}\n", false, ""},
		{"extended back to no options", "ca.lan {\n\tacme_server_extended {\n\t\tpki_url http://pki.lan\n\t\tcrl\n\t}\n}\n", IssuerSpec{Mode: RevModeStandard},
			"ca.lan {\n\tacme_server_extended\n}\n", true, ""},
		{"change mode keeps options", "ca.lan {\n\tacme_server_extended {\n\t\tca intern\n\t\tpki_url http://pki.lan\n\t\tcrl\n\t\tocsp\n\t}\n}\n", IssuerSpec{Mode: RevModeNoRevAvail},
			"ca.lan {\n\tacme_server_extended {\n\t\tca intern\n\t\tno_rev_avail\n\t}\n}\n", true, ""},
		{"no acme", "ca.lan {\n\trespond ok\n}\n", two, "", false, "kein acme_server"},
	}
	for _, c := range cases {
		got, ch, err := SetACMEServer(c.src, "ca.lan", c.spec)
		if c.err != "" {
			if err == nil || !strings.Contains(err.Error(), c.err) {
				t.Errorf("%s: err=%v", c.name, err)
			}
			continue
		}
		if err != nil || ch != c.changed || got != c.want {
			t.Errorf("%s: err=%v changed=%v\n--- got\n%s--- want\n%s", c.name, err, ch, got, c.want)
			continue
		}
		sp, err := ACMEServerSpec(got, "ca.lan")
		if err != nil || sp.Mode != c.spec.Mode || sp.OCSPURL != c.spec.OCSPURL || sp.Custom {
			t.Errorf("%s: read back %+v %v", c.name, sp, err)
		}
	}
}

func TestSeparateOCSPHost(t *testing.T) {
	src := "wiki.lan {\n\ttls internal\n}\n"
	out, _, err := SetSiteIssuer(src, "wiki.lan", IssuerSpec{Mode: RevModeOCSP, OCSPURL: "http://ocsp.lan"}, false)
	if err != nil || !strings.Contains(out, "ocsp_server http://ocsp.lan/ocsp/{ca}") || strings.Contains(out, "pki_url") {
		t.Fatalf("%v\n%s", err, out)
	}
	sp, _ := SiteIssuer(out, "wiki.lan", false)
	if sp.Mode != RevModeOCSP || sp.OCSPURL != "http://ocsp.lan" || sp.Custom {
		t.Fatalf("%+v", sp)
	}
	// same host for both: plain flags
	out, _, _ = SetSiteIssuer(src, "wiki.lan", IssuerSpec{Mode: RevModeCRLOCSP, PKIURL: "http://pki.lan", OCSPURL: "http://pki.lan/"}, false)
	if strings.Contains(out, "ocsp_server") || !strings.Contains(out, "\t\t\tocsp\n") {
		t.Fatalf("%s", out)
	}
	// hand-written addresses in the panel's form are understood
	cfg := `{"apps":{"http":{"servers":{"s":{"routes":[{"match":[{"host":["ca.lan"]}],"handle":[{"handler":"acme_server_extended","crl_distribution_points":["http://cdp.lan/crl/{ca}/{ski}.crl"],"ocsp_servers":["http://ocsp.lan/ocsp/{ca}"]}]}]}}}}}`
	a := PKIAudit([]byte(cfg))
	if len(a.ACME) != 1 || a.ACME[0].Spec.Mode != RevModeCRLOCSP || a.ACME[0].Spec.PKIURL != "http://cdp.lan" || a.ACME[0].Spec.OCSPURL != "http://ocsp.lan" || a.ACME[0].Spec.Custom || a.ACME[0].Hosts[0] != "ca.lan" {
		t.Fatalf("%+v", a.ACME)
	}
}
