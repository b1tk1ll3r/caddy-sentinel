package core

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"
)

type fakePKI struct {
	mu      sync.Mutex
	revs    []Revocation
	posts   []map[string]any
	noMod   bool
	adapted []string
}

func mkCert(t *testing.T, tmpl, parent *x509.Certificate, pub any, priv any) *x509.Certificate {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c
}

func writePEM(t *testing.T, p string, certs ...*x509.Certificate) {
	t.Helper()
	_ = os.MkdirAll(filepath.Dir(p), 0o755)
	var b []byte
	for _, c := range certs {
		b = append(b, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

const pkiRevCaddyfile = "wiki.lan {\n\ttls internal\n\trespond ok\n}\nca.lan {\n\ttls internal\n\tacme_server {\n\t\tlifetime 7d\n\t}\n}\n"

func newPKIRevPanel(t *testing.T, f *fakePKI) (*testPanel, *x509.Certificate, *x509.Certificate) {
	t.Helper()
	storage := t.TempDir()
	rk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ik, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	lk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	now := time.Now()
	rootT := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test Root"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * 365 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, SubjectKeyId: []byte{1, 2, 3, 4, 5, 6, 7, 8}}
	root := mkCert(t, rootT, rootT, &rk.PublicKey, rk)
	inter := mkCert(t, &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "Test Intermediate"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(7 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, SubjectKeyId: []byte{9, 9, 9, 9, 1, 1, 1, 1}}, root, &ik.PublicKey, rk)
	ski := hex.EncodeToString(inter.SubjectKeyId)
	leaf := mkCert(t, &x509.Certificate{SerialNumber: big.NewInt(0x1234abcd), Subject: pkix.Name{CommonName: "wiki.lan"}, DNSNames: []string{"wiki.lan"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(12 * time.Hour),
		CRLDistributionPoints: []string{"http://pki.lan/crl/local/" + ski + ".crl"}, OCSPServer: []string{"http://pki.lan/ocsp/local"}}, inter, &lk.PublicKey, ik)
	writePEM(t, filepath.Join(storage, "pki", "authorities", "local", "root.crt"), root)
	writePEM(t, filepath.Join(storage, "pki", "authorities", "local", "intermediate.crt"), inter)
	writePEM(t, filepath.Join(storage, "certificates", "local-sentinel-abcd1234", "wiki.lan", "wiki.lan.crt"), leaf, inter)

	cfg := `{"apps":{"tls":{"automation":{"policies":[{"subjects":["wiki.lan"],"issuers":[{"module":"internal_extended","pki_url":"http://pki.lan","crl":true,"ocsp":true}]}]}},
	"http":{"servers":{"srv0":{"listen":[":443"],"routes":[{"match":[{"host":["wiki.lan"]}],"handle":[{"handler":"static_response"}]}]}}}}}`
	adm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasPrefix(r.URL.Path, "/config"):
			_, _ = io.WriteString(w, cfg)
		case r.URL.Path == "/adapt":
			b, _ := io.ReadAll(r.Body)
			f.adapted = append(f.adapted, string(b))
			_, _ = io.WriteString(w, `{"result":{}}`)
		case strings.HasPrefix(r.URL.Path, "/sentinel/pki/") && f.noMod:
			http.NotFound(w, r)
		case r.URL.Path == "/sentinel/pki/":
			_, _ = io.WriteString(w, `{"version":1,"cas":["local"]}`)
		case r.URL.Path == "/sentinel/pki/local":
			_ = json.NewEncoder(w).Encode(map[string]any{"version": 1, "ca": "local", "revocations": f.revs, "issuers": []any{map[string]any{"ski": ski, "subject": "Test Intermediate", "current": true, "crl": map[string]any{"number": "7", "entries": len(f.revs)}}}, "handler": true})
		case r.URL.Path == "/sentinel/pki/local/revoke" && r.Method == http.MethodPost:
			var m map[string]any
			_ = json.NewDecoder(r.Body).Decode(&m)
			f.posts = append(f.posts, m)
			rv := Revocation{Serial: m["serial"].(string), Reason: int(m["reason"].(float64)), Issuer: m["issuer"].(string), By: m["by"].(string), RevokedAt: time.Now().Unix()}
			f.revs = append(f.revs, rv)
			_ = json.NewEncoder(w).Encode(rv)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(adm.Close)
	dir := t.TempDir()
	cf := filepath.Join(dir, "Caddyfile")
	_ = os.WriteFile(cf, []byte(pkiRevCaddyfile), 0o644)
	e, err := NewEngine(Config{DataDir: dir, Caddyfile: cf, CaddyAdmin: adm.URL, Listen: "127.0.0.1:0"}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.Store.Close() })
	s := e.Settings()
	s.Certs.StoragePath = storage
	if err := e.SaveSettings(s); err != nil {
		t.Fatal(err)
	}
	pkiInvalidate()
	t.Cleanup(pkiInvalidate)
	return &testPanel{t: t, dir: dir, e: e, s: NewServer(e, fstest.MapFS{"index.html": {Data: []byte("x")}})}, leaf, inter
}

func TestPKIRevocationPanel(t *testing.T) {
	f := &fakePKI{}
	p, leaf, inter := newPKIRevPanel(t, f)
	admin := p.session("admin", "admin")
	viewer := p.session("v", "viewer")

	// issued certificate shows its revocation information
	c, body := p.do(viewer, "GET", "/api/pki/local/issued", "")
	var list struct {
		Items []IssuedCert `json:"items"`
	}
	if c != 200 || json.Unmarshal([]byte(body), &list) != nil || len(list.Items) != 1 {
		t.Fatalf("issued: %d %s", c, body)
	}
	it := list.Items[0]
	if it.RevInfo != "crl+ocsp" || it.AKI != hex.EncodeToString(inter.SubjectKeyId) || it.Status != "valid" {
		t.Fatalf("issued item %+v", it)
	}

	// overview of the revocation setup
	c, body = p.do(viewer, "GET", "/api/pki/local/revocation", "")
	var v pkiRevView
	if c != 200 || json.Unmarshal([]byte(body), &v) != nil {
		t.Fatalf("revocation view %d %s", c, body)
	}
	if !v.Revocation.Module || len(v.Sites) != 1 || v.Sites[0].Spec.Mode != "crl+ocsp" || len(v.Hints) != 1 || !strings.Contains(v.Hints[0], "sentinel_pki fehlt") {
		t.Fatalf("view %+v", v)
	}
	ws := p.e.pkiRevWarnings([]byte(`{"apps":{"tls":{"automation":{"policies":[{"subjects":["wiki.lan"],"issuers":[{"module":"internal_extended","pki_url":"http://pki.lan","crl":true}]}]}}}}`), LocalInstance, "")
	if len(ws) != 1 || ws[0].Kind != "pki" {
		t.Fatalf("warnings %+v", ws)
	}

	// viewers may not revoke
	serial := leaf.SerialNumber.Text(16)
	if c, _ := p.do(viewer, "POST", "/api/pki/local/revoke", `{"serial":"`+serial+`","reason":1}`); c != 403 {
		t.Fatalf("viewer revokes: %d", c)
	}
	if c, _ := p.do(admin, "POST", "/api/pki/local/revoke", `{"serial":"`+serial+`","reason":7}`); c != 400 {
		t.Fatalf("invalid reason: %d", c)
	}
	c, body = p.do(admin, "POST", "/api/pki/local/revoke", `{"serial":"12:34:AB:CD","reason":1,"note":"Laptop verloren"}`)
	if c != 200 {
		t.Fatalf("revoke %d %s", c, body)
	}
	if len(f.posts) != 1 || f.posts[0]["issuer"] != hex.EncodeToString(inter.SubjectKeyId) || f.posts[0]["by"] != "admin" || f.posts[0]["note"] != "Laptop verloren" || f.posts[0]["serial"] != "1234abcd" {
		t.Fatalf("posted %+v", f.posts)
	}
	// the list now shows the certificate as revoked
	_, body = p.do(viewer, "GET", "/api/pki/local/issued", "")
	_ = json.Unmarshal([]byte(body), &list)
	if list.Items[0].Status != "revoked" || list.Items[0].RevokedVia != "sentinel" || list.Items[0].RevokeReason != "keyCompromise" || list.Items[0].RevokedBy != "admin" {
		t.Fatalf("after revoke %+v", list.Items[0])
	}
	if c, _ := p.do(admin, "POST", "/api/pki/local/revoke", `{"serial":"`+serial+`","reason":1}`); c != 409 {
		t.Fatalf("second revoke: %d", c)
	}
	// switching a site to CRL + OCSP with a distribution site (preview)
	c, body = p.do(admin, "POST", "/api/pki/site", `{"host":"wiki.lan","mode":"crl+ocsp","pki_url":"http://pki.lan","ca_issuers":true,"add_site":true}`)
	if c != 200 {
		t.Fatalf("site preview %d %s", c, body)
	}
	var sr struct {
		Changed bool              `json:"changed"`
		Files   map[string]string `json:"files"`
	}
	_ = json.Unmarshal([]byte(body), &sr)
	var all string
	for _, v := range sr.Files {
		all += v
	}
	if !sr.Changed || !strings.Contains(all, "issuer internal_extended") || !strings.Contains(all, "http://pki.lan {\n\tsentinel_pki\n}") {
		t.Fatalf("site preview files %s", all)
	}
	if b, _ := os.ReadFile(filepath.Join(p.dir, "Caddyfile")); string(b) != pkiRevCaddyfile {
		t.Fatal("preview changed the file")
	}
	// the ACME server with CDP and OCSP on their own host names
	c, body = p.do(admin, "POST", "/api/pki/site", `{"kind":"acme","host":"ca.lan","mode":"crl+ocsp","pki_url":"http://cdp.firma.lan","ocsp_url":"http://ocsp.firma.lan","ca_issuers":true,"add_site":true}`)
	if c != 200 {
		t.Fatalf("acme preview %d %s", c, body)
	}
	sr.Files = nil
	_ = json.Unmarshal([]byte(body), &sr)
	all = ""
	for _, v := range sr.Files {
		all += v
	}
	for _, want := range []string{"acme_server_extended {\n\t\tlifetime 7d\n\t\tpki_url http://cdp.firma.lan\n\t\tcrl\n\t\tocsp_server http://ocsp.firma.lan/ocsp/{ca}\n\t\tca_issuers\n\t}",
		"http://cdp.firma.lan {\n\tsentinel_pki\n}", "http://ocsp.firma.lan {\n\tsentinel_pki\n}"} {
		if !strings.Contains(all, want) {
			t.Fatalf("acme preview lacks %q:\n%s", want, all)
		}
	}
	// intermediates: global option sentinel_pki in the main Caddyfile
	c, body = p.do(admin, "POST", "/api/pki/site", `{"kind":"intermediate","host":"local","mode":"crl","pki_url":"http://cdp.firma.lan","ca_issuers":true,"add_site":true}`)
	if c != 200 {
		t.Fatalf("intermediate preview %d %s", c, body)
	}
	sr.Files = nil
	_ = json.Unmarshal([]byte(body), &sr)
	all = ""
	for _, v := range sr.Files {
		all += v
	}
	for _, want := range []string{"\tsentinel_pki {\n\t\tintermediate local {\n\t\t\tpki_url http://cdp.firma.lan\n\t\t\tcrl\n\t\t\tca_issuers\n\t\t}\n\t}", "http://cdp.firma.lan {\n\tsentinel_pki\n}"} {
		if !strings.Contains(all, want) {
			t.Fatalf("intermediate preview lacks %q:\n%s", want, all)
		}
	}
	for _, bad := range []string{`{"kind":"intermediate","host":"lo cal","mode":"crl","pki_url":"http://cdp.firma.lan"}`, `{"kind":"intermediate","host":"local","mode":"norevavail"}`} {
		if c, body := p.do(admin, "POST", "/api/pki/site", bad); c != 400 {
			t.Fatalf("accepted %s: %d %s", bad, c, body)
		}
	}
	if c, _ := p.do(viewer, "POST", "/api/pki/local/intermediate/renew", `{}`); c != 403 {
		t.Fatalf("viewer renews: %d", c)
	}
	if c, _ := p.do(viewer, "POST", "/api/pki/site", `{"host":"wiki.lan","mode":"norevavail"}`); c != 403 {
		t.Fatalf("viewer changes site: %d", c)
	}
	if c, _ := p.do(admin, "POST", "/api/pki/site", `{"host":"wiki.lan","mode":"crl"}`); c != 400 {
		t.Fatalf("crl without url: %d", c)
	}
}

func TestPKIRevocationWithoutModule(t *testing.T) {
	f := &fakePKI{noMod: true}
	p, leaf, _ := newPKIRevPanel(t, f)
	admin := p.session("admin", "admin")
	c, body := p.do(admin, "GET", "/api/pki/local/revocation", "")
	if c != 200 || !strings.Contains(body, `"module":false`) || !strings.Contains(body, "Sperr-Modul") {
		t.Fatalf("%d %s", c, body)
	}
	if c, _ := p.do(admin, "POST", "/api/pki/local/revoke", `{"serial":"`+leaf.SerialNumber.Text(16)+`","reason":1}`); c != 409 {
		t.Fatalf("revoke without module: %d", c)
	}
	// the extended issuer is part of the module as well
	if c, body := p.do(admin, "POST", "/api/pki/site", `{"host":"wiki.lan","mode":"crl","pki_url":"http://pki.lan"}`); c != 409 {
		t.Fatalf("crl without module: %d %s", c, body)
	}
	if c, body := p.do(admin, "POST", "/api/pki/site", `{"host":"wiki.lan","mode":"norevavail"}`); c != 409 {
		t.Fatalf("norevavail without module: %d %s", c, body)
	}
}

func TestPKIRevWarningsTwoACMEServers(t *testing.T) {
	// adapted by Caddy from: acme_server_extended added next to acme_server (no "ca")
	raw := []byte(`{"admin":{"disabled":true},"apps":{"http":{"servers":{"srv0":{"listen":[":443"],"routes":[{"match":[{"host":["infoma-acme2.example.lan"]}],"handle":[{"handler":"subroute","routes":[{"handle":[{"ca_issuers":true,"crl":true,"handler":"acme_server_extended","ocsp_servers":["http://ocsp.example.lan/ocsp/{ca}"],"pki_url":"http://cdp.example.lan"},{"ca":"windows_ca","handler":"acme_server","lifetime":3974400000000000,"policy":{"allow_wildcard_names":true}}]}]}],"terminal":true},{"match":[{"host":["acme2.example.lan"]}],"handle":[{"handler":"subroute","routes":[{"handle":[{"ca":"windows_ca","handler":"acme_server","lifetime":3974400000000000}]}]}],"terminal":true}]},"srv1":{"listen":[":80"],"routes":[{"match":[{"host":["cdp.example.lan"]}],"handle":[{"handler":"subroute","routes":[{"handle":[{"handler":"sentinel_pki"}]}]}],"terminal":true}]}}},"pki":{"certificate_authorities":{"windows_ca":{"name":"Stadt Hilden ACME"}}},"tls":{"automation":{"policies":[{"subjects":["infoma-acme2.example.lan","acme2.example.lan"],"issuers":[{"ca":"windows_ca","module":"internal"}]}]}}}}`)
	e := &Engine{}
	var hit []Warning
	for _, w := range e.pkiRevWarnings(raw, LocalInstance, "") {
		if strings.HasPrefix(w.Title, "Mehrere ACME-Server") {
			hit = append(hit, w)
		}
	}
	if len(hit) != 1 || !strings.Contains(hit[0].Title, "infoma-acme2.example.lan") ||
		!strings.Contains(hit[0].Detail, "acme_server_extended (CA local)") || !strings.Contains(hit[0].Detail, "acme_server (CA windows_ca)") {
		t.Fatalf("%+v", hit)
	}
}
