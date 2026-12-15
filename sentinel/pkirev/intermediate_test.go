package pkirev

import (
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"crypto/x509"

	"golang.org/x/crypto/ocsp"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	"github.com/caddyserver/caddy/v2/modules/caddypki"
)

// caddyChain reads the CA's chain through Caddy's own admin API.
func (e *env) caddyChain() (root, inter *x509.Certificate) {
	e.t.Helper()
	code, b := e.adminCall(http.MethodGet, "/pki/ca/local", nil)
	if code != 200 {
		e.t.Fatalf("pki/ca: %d %s", code, b)
	}
	var info struct {
		Root  string `json:"root_certificate"`
		Inter string `json:"intermediate_certificate"`
	}
	_ = json.Unmarshal(b, &info)
	parse := func(p string) *x509.Certificate {
		blk, _ := pem.Decode([]byte(p))
		if blk == nil {
			e.t.Fatalf("no PEM in %s", b)
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			e.t.Fatal(err)
		}
		return c
	}
	return parse(info.Root), parse(info.Inter)
}

func (e *env) status() Status {
	e.t.Helper()
	code, b := e.adminCall(http.MethodGet, "/sentinel/pki/local", nil)
	if code != 200 {
		e.t.Fatalf("status %d %s", code, b)
	}
	var st Status
	if err := json.Unmarshal(b, &st); err != nil {
		e.t.Fatal(err)
	}
	return st
}

func intermediateConfig(e *env, pol map[string]any, extra string) []byte {
	cfg := map[string]any{
		"admin":   map[string]any{"listen": fmt.Sprintf("127.0.0.1:%d", e.admin), "config": map[string]any{"persist": false}},
		"storage": map[string]any{"module": "file_system", "root": e.storage},
		"apps": map[string]any{
			"pki": map[string]any{"certificate_authorities": map[string]any{"local": map[string]any{"install_trust": false, "intermediate_lifetime": "240h", "name": "Test " + extra}}},
			"http": map[string]any{"http_port": freePort(e.t), "servers": map[string]any{
				"pki": map[string]any{"listen": []string{fmt.Sprintf("127.0.0.1:%d", e.pki)}, "automatic_https": map[string]any{"disable": true},
					"routes": []any{map[string]any{"handle": []any{map[string]any{"handler": "sentinel_pki"}}}}},
			}},
		},
	}
	if pol != nil {
		cfg["apps"].(map[string]any)["sentinel_pki"] = map[string]any{"intermediates": map[string]any{"local": pol}}
	}
	b, _ := json.Marshal(cfg)
	return b
}

func TestIntermediateRenewal(t *testing.T) {
	old := interCheckEvery
	interCheckEvery = 100 * time.Millisecond
	t.Cleanup(func() { interCheckEvery = old })

	e := &env{t: t, admin: freePort(t), pki: freePort(t), storage: t.TempDir()}
	e.pkiURL = fmt.Sprintf("http://127.0.0.1:%d", e.pki)
	// first Caddy alone: its intermediate has no revocation information
	if err := caddy.Load(intermediateConfig(e, nil, "a"), true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = caddy.Stop() })
	root, first := e.caddyChain()
	if len(first.CRLDistributionPoints) != 0 {
		t.Fatal("Caddy's intermediate has a CDP?")
	}
	rootSKI := skiOf(root)

	// with the policy Sentinel replaces it at once
	pol := map[string]any{"pki_url": e.pkiURL, "crl": true, "ocsp": true, "ca_issuers": true}
	if err := caddy.Load(intermediateConfig(e, pol, "b"), true); err != nil {
		t.Fatal(err)
	}
	var inter *x509.Certificate
	deadline := time.Now().Add(15 * time.Second)
	for {
		_, inter = e.caddyChain()
		if len(inter.CRLDistributionPoints) > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("intermediate not renewed: %+v", e.status().Intermediate)
		}
		time.Sleep(100 * time.Millisecond)
	}
	wantCRL := e.pkiURL + "/crl/local/" + rootSKI + ".crl"
	if !slices.Equal(inter.CRLDistributionPoints, []string{wantCRL}) || !slices.Equal(inter.OCSPServer, []string{e.pkiURL + "/ocsp/local"}) ||
		!slices.Equal(inter.IssuingCertificateURL, []string{e.pkiURL + "/ca/local/" + rootSKI + ".crt"}) {
		t.Fatalf("extensions %v %v %v", inter.CRLDistributionPoints, inter.OCSPServer, inter.IssuingCertificateURL)
	}
	if err := inter.CheckSignatureFrom(root); err != nil || !inter.IsCA || inter.MaxPathLen != 0 || !inter.MaxPathLenZero ||
		inter.KeyUsage != x509.KeyUsageCertSign|x509.KeyUsageCRLSign || inter.Subject.CommonName != "Test b - ECC Intermediate" {
		t.Fatalf("template: %v ca=%v pl=%d ku=%v cn=%q", err, inter.IsCA, inter.MaxPathLen, inter.KeyUsage, inter.Subject.CommonName)
	}
	if lt := inter.NotAfter.Sub(inter.NotBefore); lt != 240*time.Hour {
		t.Fatalf("lifetime %v", lt)
	}
	// AIA: the root is downloadable
	if code, b, _ := get(t, inter.IssuingCertificateURL[0]); code != 200 || string(b) != string(root.Raw) {
		t.Fatalf("AIA %d", code)
	}
	// the root's CRL exists, is signed by the root and empty
	fetchRootCRL := func() *x509.RevocationList {
		t.Helper()
		code, b, _ := get(t, wantCRL)
		if code != 200 {
			t.Fatalf("root CRL %d %s", code, b)
		}
		l, err := x509.ParseRevocationList(b)
		if err != nil {
			t.Fatal(err)
		}
		if err := l.CheckSignatureFrom(root); err != nil {
			t.Fatal(err)
		}
		return l
	}
	if l := fetchRootCRL(); len(l.RevokedCertificateEntries) != 0 {
		t.Fatal("root CRL not empty")
	}
	// OCSP by the root: both intermediates are known
	if r := ocspAsk(t, e.pkiURL+"/ocsp/local", inter, root, false); r.Status != ocsp.Good {
		t.Fatalf("OCSP intermediate %d", r.Status)
	}
	if r := ocspAsk(t, e.pkiURL+"/ocsp/local", first, root, true); r.Status != ocsp.Good {
		t.Fatalf("OCSP previous intermediate %d", r.Status)
	}
	st := e.status()
	if st.Intermediate == nil || !st.Intermediate.Managed || !st.Intermediate.Matches || st.Intermediate.Mode != "crl+ocsp" ||
		st.Intermediate.RenewAt >= st.Intermediate.CaddyRenewAt || st.Issued != 0 {
		t.Fatalf("status %+v issued=%d", st.Intermediate, st.Issued)
	}
	var haveRoot, haveFirst bool
	for _, i := range st.Issuers {
		haveRoot = haveRoot || (i.Root && i.SKI == rootSKI && i.CRL != nil)
		haveFirst = haveFirst || (i.SKI == skiOf(first) && i.Archived && !i.Current)
	}
	if !haveRoot || !haveFirst {
		t.Fatalf("issuers %+v", st.Issuers)
	}

	// the active intermediate cannot be revoked
	if code, b := e.adminCall(http.MethodPost, "/sentinel/pki/local/revoke", map[string]any{"serial": serialString(inter.SerialNumber), "reason": 4}); code != http.StatusConflict {
		t.Fatalf("revoking the active intermediate: %d %s", code, b)
	}
	// manual renewal, then the previous one can be revoked by the root
	code, b := e.adminCall(http.MethodPost, "/sentinel/pki/local/intermediate/renew", map[string]any{})
	if code != 200 {
		t.Fatalf("renew %d %s", code, b)
	}
	_, second := e.caddyChain()
	if second.SerialNumber.Cmp(inter.SerialNumber) == 0 || !slices.Equal(second.CRLDistributionPoints, inter.CRLDistributionPoints) {
		t.Fatal("manual renewal did not switch")
	}
	if code, b := e.adminCall(http.MethodPost, "/sentinel/pki/local/revoke", map[string]any{"serial": serialString(inter.SerialNumber), "reason": 4}); code != 200 {
		t.Fatalf("revoking the previous intermediate: %d %s", code, b)
	}
	if l := fetchRootCRL(); len(l.RevokedCertificateEntries) != 1 || l.RevokedCertificateEntries[0].SerialNumber.Cmp(inter.SerialNumber) != 0 {
		t.Fatalf("root CRL %+v", l.RevokedCertificateEntries)
	}
	if r := ocspAsk(t, e.pkiURL+"/ocsp/local", inter, root, false); r.Status != ocsp.Revoked {
		t.Fatalf("OCSP revoked intermediate %d", r.Status)
	}

	// a reload keeps the renewed intermediate (Caddy loads it from storage)
	if err := caddy.Load(intermediateConfig(e, pol, "b"), true); err != nil {
		t.Fatal(err)
	}
	time.Sleep(500 * time.Millisecond)
	if _, again := e.caddyChain(); again.SerialNumber.Cmp(second.SerialNumber) != 0 {
		t.Fatal("reload replaced the intermediate")
	}

	// renewal is due a little before Caddy's own maintenance would act
	ca := existingState("local").ca
	sentinelAt, caddyAt := interRenewAt(ca, second)
	p := &IntermediatePolicy{RevExt: RevExt{PKIURL: e.pkiURL, CRL: true, OCSP: true, CAIssuers: true}}
	if why := interDue(ca, p, sentinelAt.Add(-time.Second)); why != "" {
		t.Fatalf("due too early: %s", why)
	}
	if why := interDue(ca, p, sentinelAt); why != "Erneuerung fällig" || !sentinelAt.Before(caddyAt) {
		t.Fatalf("due %q %v %v", why, sentinelAt, caddyAt)
	}
	if why := interDue(ca, &IntermediatePolicy{RevExt: RevExt{PKIURL: e.pkiURL, CRL: true}}, time.Now()); why == "" {
		t.Fatal("changed policy not detected")
	}
}

func TestIntermediateFromConfigRefused(t *testing.T) {
	ca := &caddypki.CA{Intermediate: &caddypki.KeyPair{Certificate: "x", PrivateKey: "y"}}
	if _, err := rotateIntermediate(t.Context(), &caState{}, ca, nil, "manual", nil); err == nil || !strings.Contains(err.Error(), "Konfiguration") {
		t.Fatalf("%v", err)
	}
	if err := caddyCACompatible(); err != nil {
		t.Fatal(err)
	}
}

func TestIntermediateCaddyfile(t *testing.T) {
	src := `{
	admin off
	sentinel_pki {
		intermediate windows_ca {
			pki_url http://cdp.example.lan
			crl
			ocsp_server http://ocsp.example.lan/ocsp/{ca}
			ca_issuers
			lifetime 365d
		}
	}
	pki {
		ca windows_ca {
			name "Example"
		}
	}
}
http://cdp.example.lan {
	sentinel_pki
}
`
	adapter := caddyconfig.GetAdapter("caddyfile")
	out, warn, err := adapter.Adapt([]byte(src), nil)
	if err != nil {
		t.Fatalf("adapt: %v %v", err, warn)
	}
	var cfg struct {
		Apps map[string]json.RawMessage `json:"apps"`
	}
	_ = json.Unmarshal(out, &cfg)
	var app App
	if err := json.Unmarshal(cfg.Apps["sentinel_pki"], &app); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	p := app.Intermediates["windows_ca"]
	if p == nil || p.PKIURL != "http://cdp.example.lan" || !p.CRL || !p.CAIssuers || p.OCSP ||
		!slices.Equal(p.OCSPServers, []string{"http://ocsp.example.lan/ocsp/{ca}"}) || time.Duration(p.Lifetime) != 365*24*time.Hour {
		t.Fatalf("%+v", p)
	}
	for bad, want := range map[string]string{
		strings.Replace(src, "ca_issuers", "no_rev_avail", 1):                                                       "End-Zertifikate",
		strings.Replace(src, "pki_url http://cdp.example.lan", "", 1):                                               "pki_url",
		strings.Replace(src, "lifetime 365d", "lifetime 365d\n\t\t\tfoo", 1):                                        "unbekannte Option",
		strings.Replace(src, "intermediate windows_ca {", "intermediate {", 1):                                      "",
		strings.Replace(src, "\t\tintermediate windows_ca", "\t\tbogus x {\n\t\t}\n\t\tintermediate windows_ca", 1): "unbekannte sentinel_pki-Option",
	} {
		if _, _, err := adapter.Adapt([]byte(bad), nil); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("accepted or wrong error (%q): %v", want, err)
		}
	}
}
