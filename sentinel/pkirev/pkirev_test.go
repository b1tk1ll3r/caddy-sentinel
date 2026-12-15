package pkirev

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ocsp"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	_ "github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	_ "github.com/caddyserver/caddy/v2/modules/caddyhttp"
	_ "github.com/caddyserver/caddy/v2/modules/caddypki"
	_ "github.com/caddyserver/caddy/v2/modules/caddytls"
	_ "github.com/caddyserver/caddy/v2/modules/filestorage"
)

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

type env struct {
	t                   *testing.T
	admin, pki, tlsPort int
	storage             string
	pkiURL              string
}

func startCaddy(t *testing.T) *env {
	t.Helper()
	e := &env{t: t, admin: freePort(t), pki: freePort(t), tlsPort: freePort(t), storage: t.TempDir()}
	e.pkiURL = fmt.Sprintf("http://127.0.0.1:%d", e.pki)
	cfg := map[string]any{
		"admin":   map[string]any{"listen": fmt.Sprintf("127.0.0.1:%d", e.admin), "config": map[string]any{"persist": false}},
		"storage": map[string]any{"module": "file_system", "root": e.storage},
		"apps": map[string]any{
			"pki": map[string]any{"certificate_authorities": map[string]any{"local": map[string]any{"install_trust": false}}},
			"tls": map[string]any{"automation": map[string]any{"policies": []any{
				map[string]any{"subjects": []string{"crl.test"}, "issuers": []any{map[string]any{"module": "internal_extended", "pki_url": e.pkiURL, "crl": true, "ocsp": true, "ca_issuers": true}}},
				map[string]any{"subjects": []string{"norev.test"}, "issuers": []any{map[string]any{"module": "internal_extended", "no_rev_avail": true, "lifetime": "6h"}}},
			}}},
			"http": map[string]any{"http_port": freePort(t), "servers": map[string]any{
				"tls": map[string]any{"listen": []string{fmt.Sprintf("127.0.0.1:%d", e.tlsPort)}, "automatic_https": map[string]any{"disable_redirects": true},
					"routes": []any{map[string]any{"match": []any{map[string]any{"host": []string{"crl.test", "norev.test"}}}, "handle": []any{map[string]any{"handler": "static_response", "body": "ok"}}}}},
				"pki": map[string]any{"listen": []string{fmt.Sprintf("127.0.0.1:%d", e.pki)}, "automatic_https": map[string]any{"disable": true},
					"routes": []any{map[string]any{"handle": []any{map[string]any{"handler": "sentinel_pki", "crl_validity": "2h", "ocsp_validity": "30m"}}}}},
			}},
		},
	}
	b, _ := json.Marshal(cfg)
	if err := caddy.Load(b, true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = caddy.Stop() })
	return e
}

func (e *env) chain(name string) []*x509.Certificate {
	e.t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for {
		c, err := tls.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", e.tlsPort), &tls.Config{ServerName: name, InsecureSkipVerify: true})
		if err == nil {
			st := c.ConnectionState()
			c.Close()
			return st.PeerCertificates
		}
		if time.Now().After(deadline) {
			e.t.Fatalf("no certificate for %s: %v", name, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func (e *env) adminCall(method, path string, body any) (int, []byte) {
	e.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, fmt.Sprintf("http://127.0.0.1:%d%s", e.admin, path), rd)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, out
}

func get(t *testing.T, u string) (int, []byte, http.Header) {
	t.Helper()
	resp, err := http.Get(u)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b, resp.Header
}

func ocspAsk(t *testing.T, u string, leaf, issuer *x509.Certificate, viaGET bool) *ocsp.Response {
	t.Helper()
	req, err := ocsp.CreateRequest(leaf, issuer, &ocsp.RequestOptions{Hash: 0})
	if err != nil {
		t.Fatal(err)
	}
	var resp *http.Response
	if viaGET {
		resp, err = http.Get(u + "/" + base64.StdEncoding.EncodeToString(req))
	} else {
		resp, err = http.Post(u, "application/ocsp-request", bytes.NewReader(req))
	}
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if ct := resp.Header.Get("Content-Type"); ct != "application/ocsp-response" {
		t.Fatalf("OCSP content type %q (%d): %s", ct, resp.StatusCode, b)
	}
	r, err := ocsp.ParseResponseForCert(b, leaf, issuer)
	if err != nil {
		t.Fatalf("OCSP response: %v", err)
	}
	return r
}

func TestRevocationEndToEnd(t *testing.T) {
	e := startCaddy(t)
	ch := e.chain("crl.test")
	leaf, inter := ch[0], ch[1]
	ski := hex.EncodeToString(inter.SubjectKeyId)

	// extensions point to the issuer of this very certificate
	wantCRL := e.pkiURL + "/crl/local/" + ski + ".crl"
	if len(leaf.CRLDistributionPoints) != 1 || leaf.CRLDistributionPoints[0] != wantCRL {
		t.Fatalf("CDP %v, want %s", leaf.CRLDistributionPoints, wantCRL)
	}
	if len(leaf.OCSPServer) != 1 || leaf.OCSPServer[0] != e.pkiURL+"/ocsp/local" {
		t.Fatalf("OCSP %v", leaf.OCSPServer)
	}
	if len(leaf.IssuingCertificateURL) != 1 || leaf.IssuingCertificateURL[0] != e.pkiURL+"/ca/local/"+ski+".crt" {
		t.Fatalf("AIA %v", leaf.IssuingCertificateURL)
	}
	for _, x := range leaf.Extensions {
		if x.Id.Equal(OIDNoRevAvail) {
			t.Fatal("noRevAvail in a certificate with CRL")
		}
	}
	if lt := leaf.NotAfter.Sub(leaf.NotBefore); lt < 11*time.Hour || lt > 13*time.Hour {
		t.Fatalf("lifetime %v", lt)
	}

	// RFC 9608 certificate
	nr := e.chain("norev.test")[0]
	found := false
	for _, x := range nr.Extensions {
		if x.Id.Equal(OIDNoRevAvail) {
			found = true
			if x.Critical || !bytes.Equal(x.Value, []byte{0x05, 0x00}) {
				t.Fatalf("noRevAvail encoding: critical=%v value=%x", x.Critical, x.Value)
			}
		}
	}
	if !found || len(nr.CRLDistributionPoints) != 0 || len(nr.OCSPServer) != 0 {
		t.Fatalf("norev cert: ext=%v cdp=%v ocsp=%v", found, nr.CRLDistributionPoints, nr.OCSPServer)
	}
	if lt := nr.NotAfter.Sub(nr.NotBefore); lt > 6*time.Hour+time.Minute {
		t.Fatalf("norev lifetime %v", lt)
	}

	// the issuer was archived for later CRLs
	if _, err := os.Stat(filepath.Join(e.storage, "sentinel_pki", "local", "issuers", ski+".key")); err != nil {
		t.Fatalf("intermediate not archived: %v", err)
	}
	// certificates of other extension sets live in their own storage area
	dirs, _ := filepath.Glob(filepath.Join(e.storage, "certificates", "local-sentinel-*"))
	if len(dirs) != 2 {
		t.Fatalf("storage areas %v", dirs)
	}

	// CRL: valid, signed by the intermediate, empty
	code, der, hdr := get(t, wantCRL)
	if code != 200 || hdr.Get("Content-Type") != "application/pkix-crl" {
		t.Fatalf("CRL %d %v", code, hdr)
	}
	crl, err := x509.ParseRevocationList(der)
	if err != nil {
		t.Fatal(err)
	}
	if err := crl.CheckSignatureFrom(inter); err != nil {
		t.Fatalf("CRL signature: %v", err)
	}
	if len(crl.RevokedCertificateEntries) != 0 || crl.NextUpdate.Sub(crl.ThisUpdate) < 115*time.Minute || crl.NextUpdate.Sub(crl.ThisUpdate) > 125*time.Minute {
		t.Fatalf("CRL entries %d, validity %v", len(crl.RevokedCertificateEntries), crl.NextUpdate.Sub(crl.ThisUpdate))
	}
	firstNumber := crl.Number

	// OCSP good (POST and GET)
	if r := ocspAsk(t, leaf.OCSPServer[0], leaf, inter, false); r.Status != ocsp.Good {
		t.Fatalf("OCSP status %d", r.Status)
	}
	if r := ocspAsk(t, leaf.OCSPServer[0], leaf, inter, true); r.Status != ocsp.Good || r.NextUpdate.Sub(r.ThisUpdate) > 32*time.Minute {
		t.Fatalf("OCSP GET status %d validity %v", r.Status, r.NextUpdate.Sub(r.ThisUpdate))
	}
	// unknown serial: "unknown"
	fake := *leaf
	fake.SerialNumber = new(big.Int).Add(leaf.SerialNumber, big.NewInt(1))
	if r := ocspAsk(t, leaf.OCSPServer[0], &fake, inter, false); r.Status != ocsp.Unknown {
		t.Fatalf("unknown serial status %d", r.Status)
	}

	// AIA
	if code, b, _ := get(t, leaf.IssuingCertificateURL[0]); code != 200 || !bytes.Equal(b, inter.Raw) {
		t.Fatalf("AIA %d", code)
	}
	if code, b, _ := get(t, e.pkiURL+"/ca/local/root.crt"); code == 200 {
		root, _ := x509.ParseCertificate(b)
		if root == nil || inter.CheckSignatureFrom(root) != nil {
			t.Fatal("root does not sign the intermediate")
		}
	} else {
		t.Fatalf("root %d", code)
	}
	if code, _, _ := get(t, e.pkiURL+"/crl/local/00112233.crl"); code != 404 {
		t.Fatalf("unknown issuer CRL: %d", code)
	}
	if code, _, _ := get(t, e.pkiURL+"/crl/nope/"+ski+".crl"); code != 404 {
		t.Fatalf("unknown CA CRL: %d", code)
	}

	// a stored OCSP staple of the name goes with the revocation
	_ = os.MkdirAll(filepath.Join(e.storage, "ocsp"), 0o700)
	staple := filepath.Join(e.storage, "ocsp", "crl.test-deadbeef")
	other := filepath.Join(e.storage, "ocsp", "norev.test-deadbeef")
	_ = os.WriteFile(staple, []byte("x"), 0o600)
	_ = os.WriteFile(other, []byte("x"), 0o600)

	// revoke through the admin API (issuer looked up from the index)
	code, out := e.adminCall("POST", "/sentinel/pki/local/revoke", map[string]any{"serial": leaf.SerialNumber.Text(16), "reason": 1, "by": "test"})
	if code != 200 {
		ib, _ := os.ReadFile(filepath.Join(e.storage, "sentinel_pki", "local", "issued.json"))
		t.Fatalf("revoke: %d %s\nserial %s\nindex %s", code, out, leaf.SerialNumber.Text(16), ib)
	}
	if _, err := os.Stat(staple); err == nil {
		t.Fatal("OCSP staple of the revoked name kept")
	}
	if _, err := os.Stat(other); err != nil {
		t.Fatal("OCSP staple of another name deleted")
	}
	if code, _ := e.adminCall("POST", "/sentinel/pki/local/revoke", map[string]any{"serial": leaf.SerialNumber.Text(16), "reason": 1}); code != 409 {
		t.Fatalf("second revoke: %d", code)
	}
	code, der, _ = get(t, wantCRL)
	crl, _ = x509.ParseRevocationList(der)
	if code != 200 || len(crl.RevokedCertificateEntries) != 1 || crl.RevokedCertificateEntries[0].SerialNumber.Cmp(leaf.SerialNumber) != 0 || crl.RevokedCertificateEntries[0].ReasonCode != 1 {
		t.Fatalf("CRL after revoke: %+v", crl.RevokedCertificateEntries)
	}
	if crl.Number.Cmp(firstNumber) <= 0 {
		t.Fatal("CRL number did not grow")
	}
	if r := ocspAsk(t, leaf.OCSPServer[0], leaf, inter, false); r.Status != ocsp.Revoked || r.RevocationReason != 1 {
		t.Fatalf("OCSP after revoke: %d", r.Status)
	}
	// a final revocation cannot be taken back
	if code, _ := e.adminCall("POST", "/sentinel/pki/local/unrevoke", map[string]any{"serial": leaf.SerialNumber.Text(16)}); code != 400 {
		t.Fatalf("unrevoke of keyCompromise: %d", code)
	}
	// a hold can
	nrSerial := nr.SerialNumber.Text(16)
	if code, out := e.adminCall("POST", "/sentinel/pki/local/revoke", map[string]any{"serial": nrSerial, "reason": 6}); code != 200 {
		t.Fatalf("hold: %d %s", code, out)
	}
	if code, out := e.adminCall("POST", "/sentinel/pki/local/unrevoke", map[string]any{"serial": nrSerial}); code != 200 {
		t.Fatalf("release hold: %d %s", code, out)
	}
	// an unknown serial without issuer is refused
	if code, _ := e.adminCall("POST", "/sentinel/pki/local/revoke", map[string]any{"serial": "abcdef1234", "reason": 0}); code != 400 {
		t.Fatalf("unknown serial: %d", code)
	}
	if code, _ := e.adminCall("POST", "/sentinel/pki/local/revoke", map[string]any{"serial": "abcdef1234", "reason": 7, "issuer": ski}); code != 400 {
		t.Fatalf("invalid reason: %d", code)
	}

	// status for the panel
	code, out = e.adminCall("GET", "/sentinel/pki/local", nil)
	var st Status
	if code != 200 || json.Unmarshal(out, &st) != nil {
		t.Fatalf("status %d %s", code, out)
	}
	if len(st.Revocations) != 1 || st.Revocations[0].Issuer != ski || st.Revocations[0].By != "test" || len(st.Revocations[0].Names) == 0 {
		t.Fatalf("status revocations %+v", st.Revocations)
	}
	if len(st.Issuers) == 0 || !st.Issuers[0].Current || st.Issuers[0].CRL == nil || st.Issuers[0].CRL.Entries != 1 || st.CRLValidity != "2h0m0s" || !st.Handler {
		t.Fatalf("status issuers %+v crl=%s", st.Issuers, st.CRLValidity)
	}
	if st.IssuedByExt["crl+ocsp"] != 1 || st.IssuedByExt["norevavail"] != 1 || st.Stats.OCSPRevoked == 0 {
		t.Fatalf("status counts %+v %+v", st.IssuedByExt, st.Stats)
	}
	if code, b := e.adminCall("GET", "/sentinel/pki/local/crl/"+ski, nil); code != 200 || len(b) == 0 {
		t.Fatalf("admin CRL %d", code)
	}
	if code, b := e.adminCall("GET", "/sentinel/pki/", nil); code != 200 || !strings.Contains(string(b), `"local"`) {
		t.Fatalf("admin root %d %s", code, b)
	}

	// archived issuer: a fresh state without the CA still signs its CRL
	s := existingState("local")
	s.mu.Lock()
	s.ca, s.signers = nil, map[string]*signer{}
	e2, err := s.crlFor(t.Context(), ski, time.Hour)
	s.mu.Unlock()
	if err != nil || e2.count != 1 {
		t.Fatalf("CRL from archive: %v", err)
	}
}

func TestIssuerValidation(t *testing.T) {
	cases := []struct {
		iss ExtendedIssuer
		ok  bool
	}{
		{ExtendedIssuer{NoRevAvail: true}, true},
		{ExtendedIssuer{NoRevAvail: true, CRL: true, PKIURL: "http://pki.lan"}, false},
		{ExtendedIssuer{NoRevAvail: true, OCSPServers: []string{"http://ocsp.lan"}}, false},
		{ExtendedIssuer{NoRevAvail: true, CAIssuers: true, PKIURL: "http://pki.lan"}, true},
		{ExtendedIssuer{CRL: true}, false},
		{ExtendedIssuer{CRL: true, PKIURL: "ftp://pki.lan"}, false},
		{ExtendedIssuer{CRL: true, PKIURL: "http://pki.lan/sub"}, true},
		{ExtendedIssuer{CRLDistributionPoints: []string{"http://pki.lan/{ca}/{ski}.crl"}}, true},
		{ExtendedIssuer{CRLDistributionPoints: []string{"pki.lan/x.crl"}}, false},
		{ExtendedIssuer{CA: "../x"}, false},
	}
	for i, c := range cases {
		if err := c.iss.Validate(); (err == nil) != c.ok {
			t.Errorf("case %d: err=%v", i, err)
		}
	}
	iss := ExtendedIssuer{CA: "local", PKIURL: "http://pki.lan", CRL: true, CRLDistributionPoints: []string{"http://x/{ca}/{ski}.crl"}, OCSP: true}
	crl, oc, ai := iss.URLs("abcd1234")
	if strings.Join(crl, " ") != "http://pki.lan/crl/local/abcd1234.crl http://x/local/abcd1234.crl" || oc[0] != "http://pki.lan/ocsp/local" || ai != nil {
		t.Fatalf("urls %v %v %v", crl, oc, ai)
	}
	if iss.Mode() != "crl+ocsp" {
		t.Fatal(iss.Mode())
	}
}

func TestCaddyfile(t *testing.T) {
	src := `{
	admin off
}
https://wiki.lan {
	tls {
		issuer internal_extended {
			ca local
			lifetime 24h
			pki_url http://pki.lan
			crl
			ocsp
			ca_issuers
		}
	}
	respond ok
}
http://pki.lan {
	sentinel_pki {
		crl_validity 6h
	}
}
`
	adapter := caddyconfig.GetAdapter("caddyfile")
	out, warn, err := adapter.Adapt([]byte(src), nil)
	if err != nil {
		t.Fatalf("adapt: %v %v", err, warn)
	}
	js := string(out)
	for _, want := range []string{`"module":"internal_extended"`, `"pki_url":"http://pki.lan"`, `"crl":true`, `"ocsp":true`, `"ca_issuers":true`, `"lifetime":86400000000000`, `"handler":"sentinel_pki"`, `"crl_validity":21600000000000`} {
		if !strings.Contains(js, want) {
			t.Errorf("missing %s in %s", want, js)
		}
	}
	// conflicting options are refused while parsing
	bad := strings.Replace(src, "ca_issuers", "no_rev_avail", 1)
	if _, _, err := adapter.Adapt([]byte(bad), nil); err == nil || !strings.Contains(err.Error(), "RFC 9608") {
		t.Fatalf("no_rev_avail with crl accepted: %v", err)
	}
	d := caddyfile.NewTestDispenser(`internal_extended {
		unknown
	}`)
	var iss ExtendedIssuer
	if err := iss.UnmarshalCaddyfile(d); err == nil {
		t.Fatal("unknown subdirective accepted")
	}
}
