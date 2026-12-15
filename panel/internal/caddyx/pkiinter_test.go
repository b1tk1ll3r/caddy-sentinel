package caddyx

import (
	"strings"
	"testing"
)

const userGlobal = `{
	#admin acme2.example.lan:2019

	pki {
		ca windows_ca {
			name "Stadt ACME"
			intermediate_lifetime 365d
		}
	}
}

acme2.example.lan {
	respond ok
}
`

func TestSetIntermediate(t *testing.T) {
	want := IssuerSpec{Mode: RevModeCRL, PKIURL: "http://cdp.example.lan", CAIssuers: true}
	out, changed, err := SetIntermediate(userGlobal, "windows_ca", want)
	if err != nil || !changed {
		t.Fatalf("%v %v", err, changed)
	}
	exp := `	}

	sentinel_pki {
		intermediate windows_ca {
			pki_url http://cdp.example.lan
			crl
			ca_issuers
		}
	}
}

acme2.example.lan {`
	if !strings.Contains(out, exp) {
		t.Fatalf("unexpected:\n%s", out)
	}
	sp, err := IntermediateSpec(out, "windows_ca")
	if err != nil || sp.Mode != RevModeCRL || sp.PKIURL != "http://cdp.example.lan" || !sp.CAIssuers || sp.Custom {
		t.Fatalf("read back %+v %v", sp, err)
	}
	// same again: nothing changes
	if again, ch, err := SetIntermediate(out, "windows_ca", want); err != nil || ch || again != out {
		t.Fatalf("idempotent: %v %v", ch, err)
	}
	// CRL + OCSP under an own address, lifetime kept
	withLife := strings.Replace(out, "\t\t\tca_issuers\n", "\t\t\tca_issuers\n\t\t\tlifetime 180d\n", 1)
	out2, _, err := SetIntermediate(withLife, "windows_ca", IssuerSpec{Mode: RevModeCRLOCSP, PKIURL: "http://cdp.example.lan", OCSPURL: "http://ocsp.example.lan", CAIssuers: true})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out2, "\t\t\tocsp_server http://ocsp.example.lan/ocsp/{ca}\n\t\t\tca_issuers\n\t\t\tlifetime 180d\n\t\t}") {
		t.Fatalf("update:\n%s", out2)
	}
	sp, _ = IntermediateSpec(out2, "windows_ca")
	if sp.Mode != RevModeCRLOCSP || sp.OCSPURL != "http://ocsp.example.lan" || sp.Lifetime != "180d" {
		t.Fatalf("%+v", sp)
	}
	// a second CA, then removing the first keeps the option
	out3, _, err := SetIntermediate(out2, "other_ca", IssuerSpec{Mode: RevModeOCSP, PKIURL: "http://cdp.example.lan"})
	if err != nil || strings.Count(out3, "sentinel_pki {") != 1 || !strings.Contains(out3, "\t\tintermediate other_ca {\n\t\t\tpki_url http://cdp.example.lan\n\t\t\tocsp\n\t\t}\n\t}") {
		t.Fatalf("second CA %v:\n%s", err, out3)
	}
	out4, ch, err := SetIntermediate(out3, "windows_ca", IssuerSpec{Mode: RevModeStandard})
	if err != nil || !ch || strings.Contains(out4, "windows_ca {\n\t\t\tpki_url") || !strings.Contains(out4, "other_ca") {
		t.Fatalf("remove one %v:\n%s", err, out4)
	}
	out5, _, err := SetIntermediate(out4, "other_ca", IssuerSpec{Mode: RevModeStandard})
	if err != nil || strings.Contains(out5, "sentinel_pki") {
		t.Fatalf("remove all %v:\n%s", err, out5)
	}
	if strings.TrimSpace(out5) != strings.TrimSpace(strings.Replace(out, "\n\tsentinel_pki {\n\t\tintermediate windows_ca {\n\t\t\tpki_url http://cdp.example.lan\n\t\t\tcrl\n\t\t\tca_issuers\n\t\t}\n\t}", "", 1)) {
		t.Fatalf("not back to the original:\n%q", out5)
	}
}

func TestSetIntermediateNoGlobal(t *testing.T) {
	src := "example.lan {\n\trespond ok\n}\n"
	out, _, err := SetIntermediate(src, "local", IssuerSpec{Mode: RevModeCRL, PKIURL: "http://pki.lan"})
	if err != nil || !strings.HasPrefix(out, "{\n\tsentinel_pki {\n\t\tintermediate local {\n\t\t\tpki_url http://pki.lan\n\t\t\tcrl\n\t\t}\n\t}\n}\n\nexample.lan {") {
		t.Fatalf("%v:\n%s", err, out)
	}
	empty := "{\n}\n" + src
	out, _, err = SetIntermediate(empty, "local", IssuerSpec{Mode: RevModeCRL, PKIURL: "http://pki.lan"})
	if err != nil || !strings.HasPrefix(out, "{\n\tsentinel_pki {\n\t\tintermediate local {") {
		t.Fatalf("%v:\n%s", err, out)
	}
	for _, bad := range []IssuerSpec{{Mode: RevModeNoRevAvail}, {Mode: RevModeCRL}, {Mode: RevModeCRL, PKIURL: "http://pki.lan", Lifetime: "bogus"}} {
		if _, _, err := SetIntermediate(src, "local", bad); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	custom := "{\n\tsentinel_pki {\n\t\tintermediate local {\n\t\t\tcrl_distribution_point http://x.lan/a.crl\n\t\t}\n\t}\n}\n"
	if sp, _ := IntermediateSpec(custom, "local"); !sp.Custom {
		t.Fatalf("custom not detected: %+v", sp)
	}
	if _, _, err := SetIntermediate(custom, "local", IssuerSpec{Mode: RevModeCRL, PKIURL: "http://pki.lan"}); err == nil {
		t.Fatal("custom overwritten")
	}
	oneLine := "{\n\tsentinel_pki {\n\t\tintermediate local { crl }\n\t}\n}\n"
	if _, _, err := SetIntermediate(oneLine, "local", IssuerSpec{Mode: RevModeCRL, PKIURL: "http://pki.lan"}); err == nil {
		t.Fatal("odd format accepted")
	}
}

func TestPKIAuditIntermediates(t *testing.T) {
	pc := PKIAudit([]byte(`{"apps":{"sentinel_pki":{"intermediates":{"windows_ca":{"pki_url":"http://cdp.lan","crl":true,"ocsp_servers":["http://ocsp.lan/ocsp/{ca}"],"ca_issuers":true,"lifetime":31536000000000000}}}}}`))
	sp := pc.Intermediates["windows_ca"]
	if sp.Mode != RevModeCRLOCSP || sp.PKIURL != "http://cdp.lan" || sp.OCSPURL != "http://ocsp.lan" || !sp.CAIssuers || sp.Lifetime != "8760h0m0s" {
		t.Fatalf("%+v", sp)
	}
}

func TestDistributionSiteNeedsNoSentinel(t *testing.T) {
	src := "a.lan {\n\trespond ok\n}\n\nhttp://cdp.lan {\n\tsentinel_pki\n}\n\nhttp://ocsp.lan {\n\tsentinel_pki {\n\t\tocsp_validity 30m\n\t}\n}\n\nmixed.lan {\n\tsentinel_pki\n\trespond ok\n}\n"
	bl, err := Outline(src)
	if err != nil {
		t.Fatal(err)
	}
	var dist []string
	for _, b := range bl {
		if b.Distribution {
			dist = append(dist, b.Keys[0])
		}
	}
	if strings.Join(dist, ",") != "http://cdp.lan,http://ocsp.lan" {
		t.Fatalf("%v", dist)
	}
	out, n, err := InsertSentinel(src)
	if err != nil || n != 2 || strings.Contains(out, "http://cdp.lan {\n\tsentinel\n") || !strings.Contains(out, "mixed.lan {\n\tsentinel\n") {
		t.Fatalf("%d %v\n%s", n, err, out)
	}
}
