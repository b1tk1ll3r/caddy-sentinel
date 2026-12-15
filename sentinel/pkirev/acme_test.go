package pkirev

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mholt/acmez/v3"
	acmeapi "github.com/mholt/acmez/v3/acme"
	"github.com/miekg/dns"
	"golang.org/x/crypto/ocsp"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
)

// fakeDNS answers TXT queries for dns-01.
type fakeDNS struct {
	mu  sync.Mutex
	txt map[string]string
}

func (f *fakeDNS) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	m := new(dns.Msg)
	m.SetReply(r)
	f.mu.Lock()
	for _, q := range r.Question {
		if v, ok := f.txt[strings.ToLower(q.Name)]; ok && q.Qtype == dns.TypeTXT {
			m.Answer = append(m.Answer, &dns.TXT{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 1}, Txt: []string{v}})
		}
	}
	f.mu.Unlock()
	_ = w.WriteMsg(m)
}

func (f *fakeDNS) Present(_ context.Context, c acmeapi.Challenge) error {
	f.mu.Lock()
	f.txt["_acme-challenge."+c.Identifier.Value+"."] = c.DNS01KeyAuthorization()
	f.mu.Unlock()
	return nil
}

func (f *fakeDNS) CleanUp(context.Context, acmeapi.Challenge) error { return nil }

// hostClient sends every request for a test host name to 127.0.0.1.
func hostClient(ports map[string]int) *http.Client {
	d := &net.Dialer{Timeout: 5 * time.Second}
	return &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // test CA
		Proxy:           nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, _ := net.SplitHostPort(addr)
			if _, ok := ports[host]; ok {
				addr = net.JoinHostPort("127.0.0.1", port)
			}
			return d.DialContext(ctx, network, addr)
		},
	}}
}

func TestACMEServerExtended(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	dnsPort := freePort(t)
	fd := &fakeDNS{txt: map[string]string{}}
	srv := &dns.Server{Addr: fmt.Sprintf("127.0.0.1:%d", dnsPort), Net: "udp", Handler: fd}
	go func() { _ = srv.ListenAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })

	admin, acmePort, pkiPort := freePort(t), freePort(t), freePort(t)
	storage := t.TempDir()
	cdp := fmt.Sprintf("http://cdp.test:%d", pkiPort)
	ocspURL := fmt.Sprintf("http://ocsp.test:%d/ocsp/{ca}", pkiPort)
	route := func(host string, h map[string]any) any {
		return map[string]any{"match": []any{map[string]any{"host": []string{host}}}, "handle": []any{h}}
	}
	load := func(routes ...any) {
		t.Helper()
		cfg := map[string]any{
			"admin":   map[string]any{"listen": fmt.Sprintf("127.0.0.1:%d", admin), "config": map[string]any{"persist": false}},
			"storage": map[string]any{"module": "file_system", "root": storage},
			"apps": map[string]any{
				"pki": map[string]any{"certificate_authorities": map[string]any{"local": map[string]any{"install_trust": false}}},
				"tls": map[string]any{"automation": map[string]any{"policies": []any{
					map[string]any{"subjects": []string{"ca.test", "ca2.test"}, "issuers": []any{map[string]any{"module": "internal"}}},
				}}},
				"http": map[string]any{"http_port": freePort(t), "servers": map[string]any{
					"acme": map[string]any{"listen": []string{fmt.Sprintf("127.0.0.1:%d", acmePort)}, "automatic_https": map[string]any{"disable_redirects": true},
						"routes": routes},
					"pki": map[string]any{"listen": []string{fmt.Sprintf("127.0.0.1:%d", pkiPort)}, "automatic_https": map[string]any{"disable": true},
						"routes": []any{map[string]any{"handle": []any{map[string]any{"handler": "sentinel_pki"}}}}},
				}},
			},
		}
		b, _ := json.Marshal(cfg)
		if err := caddy.Load(b, true); err != nil {
			t.Fatal(err)
		}
	}
	// first Caddy's own acme_server, then the switch to the extended one
	// (same database, opened only after the old handler let go of it)
	plain := map[string]any{"handler": "acme_server", "challenges": []string{"dns-01"}, "resolvers": []string{fmt.Sprintf("127.0.0.1:%d", dnsPort)}}
	load(route("ca.test", plain))
	t.Cleanup(func() { _ = caddy.Stop() })
	hc := hostClient(map[string]int{"ca.test": acmePort, "ca2.test": acmePort, "cdp.test": pkiPort, "ocsp.test": pkiPort})
	dir := fmt.Sprintf("https://ca.test:%d/acme/local/directory", acmePort)
	dir2 := fmt.Sprintf("https://ca2.test:%d/acme/local/directory", acmePort)
	waitDir := func(dirs ...string) {
		if len(dirs) == 0 {
			dirs = []string{dir}
		}
		for _, d := range dirs {
			waitURL(t, hc, d)
		}
	}
	waitDir()
	// switch to the extended handler while another site keeps Caddy's own
	// acme_server for the same CA: both share one database handle
	ext := map[string]any{"handler": "acme_server_extended", "challenges": []string{"dns-01"}, "resolvers": []string{fmt.Sprintf("127.0.0.1:%d", dnsPort)},
		"lifetime": "48h", "pki_url": cdp, "ca_issuers": true,
		"crl_distribution_points": []string{cdp + "/crl/{ca}/{ski}.crl"}, "ocsp_servers": []string{ocspURL}}
	load(route("ca.test", ext), route("ca2.test", plain))
	waitDir(dir, dir2)
	defer func() {
		if t.Failed() {
			return
		}
		// and back to Caddy's own handler only
		load(route("ca.test", plain))
		waitDir()
		c := acmez.Client{Client: &acmeapi.Client{Directory: dir, HTTPClient: hc}}
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		cctx, ccancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer ccancel()
		if _, err := c.NewAccount(cctx, acmeapi.Account{PrivateKey: k, TermsOfServiceAgreed: true}); err != nil {
			t.Errorf("acme_server after switching back: %v", err)
		}
	}()
	client := acmez.Client{Client: &acmeapi.Client{Directory: dir, HTTPClient: hc}, ChallengeSolvers: map[string]acmez.Solver{acmeapi.ChallengeTypeDNS01: fd}}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	akey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	acct, err := client.NewAccount(ctx, acmeapi.Account{PrivateKey: akey, TermsOfServiceAgreed: true})
	if err != nil {
		t.Fatalf("account: %v", err)
	}
	ckey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	certs, err := client.ObtainCertificateForSANs(ctx, acct, ckey, []string{"client.test"})
	if err != nil {
		t.Fatalf("obtain: %v", err)
	}
	// the plain acme_server on the other site works on the same database
	client2 := acmez.Client{Client: &acmeapi.Client{Directory: dir2, HTTPClient: hc}, ChallengeSolvers: map[string]acmez.Solver{acmeapi.ChallengeTypeDNS01: fd}}
	akey2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	acct2, err := client2.NewAccount(ctx, acmeapi.Account{PrivateKey: akey2, TermsOfServiceAgreed: true})
	if err != nil {
		t.Fatalf("account via acme_server on the shared database: %v", err)
	}
	if _, err := client2.ObtainCertificateForSANs(ctx, acct2, ckey, []string{"client2.test"}); err != nil {
		t.Fatalf("obtain via acme_server on the shared database: %v", err)
	}
	var chain []*x509.Certificate
	rest := certs[0].ChainPEM
	for {
		var blk []byte
		blk, rest = pemBlock(rest)
		if blk == nil {
			break
		}
		c, err := x509.ParseCertificate(blk)
		if err != nil {
			t.Fatal(err)
		}
		chain = append(chain, c)
	}
	leaf, inter := chain[0], chain[1]
	ski := hex.EncodeToString(inter.SubjectKeyId)
	wantCRL := cdp + "/crl/local/" + ski + ".crl"
	if len(leaf.CRLDistributionPoints) != 1 || leaf.CRLDistributionPoints[0] != wantCRL {
		t.Fatalf("CDP %v want %s", leaf.CRLDistributionPoints, wantCRL)
	}
	if len(leaf.OCSPServer) != 1 || leaf.OCSPServer[0] != fmt.Sprintf("http://ocsp.test:%d/ocsp/local", pkiPort) {
		t.Fatalf("OCSP %v", leaf.OCSPServer)
	}
	if len(leaf.IssuingCertificateURL) != 1 || leaf.IssuingCertificateURL[0] != cdp+"/ca/local/"+ski+".crt" {
		t.Fatalf("AIA %v", leaf.IssuingCertificateURL)
	}
	if lt := leaf.NotAfter.Sub(leaf.NotBefore); lt < 47*time.Hour || lt > 49*time.Hour {
		t.Fatalf("lifetime %v", lt)
	}

	askOCSP := func() *ocsp.Response {
		t.Helper()
		req, _ := ocsp.CreateRequest(leaf, inter, nil)
		resp, err := hc.Post(leaf.OCSPServer[0], "application/ocsp-request", bytes.NewReader(req))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		r, err := ocsp.ParseResponseForCert(b, leaf, inter)
		if err != nil {
			t.Fatalf("OCSP: %v", err)
		}
		return r
	}
	fetchCRL := func() *x509.RevocationList {
		t.Helper()
		resp, err := hc.Get(wantCRL)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		l, err := x509.ParseRevocationList(b)
		if err != nil {
			t.Fatalf("CRL %d: %v", resp.StatusCode, err)
		}
		if err := l.CheckSignatureFrom(inter); err != nil {
			t.Fatal(err)
		}
		return l
	}
	// issued through ACME: OCSP knows it
	if r := askOCSP(); r.Status != ocsp.Good {
		t.Fatalf("OCSP status %d", r.Status)
	}
	if l := fetchCRL(); len(l.RevokedCertificateEntries) != 0 {
		t.Fatal("CRL not empty")
	}

	// the ACME client revokes: CRL and OCSP follow at once
	if err := client.RevokeCertificate(ctx, acct, leaf, ckey, 4); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if r := askOCSP(); r.Status != ocsp.Revoked || r.RevocationReason != 4 {
		t.Fatalf("OCSP after ACME revoke: %d/%d", r.Status, r.RevocationReason)
	}
	l := fetchCRL()
	if len(l.RevokedCertificateEntries) != 1 || l.RevokedCertificateEntries[0].SerialNumber.Cmp(leaf.SerialNumber) != 0 {
		t.Fatalf("CRL after ACME revoke: %+v", l.RevokedCertificateEntries)
	}
	// the panel sees it, marked as made through ACME
	resp, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/sentinel/pki/local", admin))
	if err != nil {
		t.Fatal(err)
	}
	var st Status
	_ = json.NewDecoder(resp.Body).Decode(&st)
	resp.Body.Close()
	if len(st.Revocations) != 1 || st.Revocations[0].Source != "acme" || st.Revocations[0].Names[0] != "client.test" || st.IssuedByExt["crl+ocsp"] != 1 {
		t.Fatalf("status %+v", st)
	}
}

func waitURL(t *testing.T, hc *http.Client, u string) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for {
		resp, err := hc.Get(u)
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == 200 {
				return
			}
			err = fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s not reachable: %v", u, err)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func pemBlock(b []byte) ([]byte, []byte) {
	i := bytes.Index(b, []byte("-----BEGIN CERTIFICATE-----"))
	if i < 0 {
		return nil, nil
	}
	j := bytes.Index(b[i:], []byte("-----END CERTIFICATE-----"))
	if j < 0 {
		return nil, nil
	}
	block := b[i : i+j+len("-----END CERTIFICATE-----")]
	p, _ := pem.Decode(block)
	if p == nil {
		return nil, nil
	}
	return p.Bytes, b[i+j+len("-----END CERTIFICATE-----"):]
}

func TestACMECaddyfile(t *testing.T) {
	src := `{
	admin off
}
ca.lan {
	tls internal
	acme_server_extended {
		lifetime 7d
		challenges http-01
		allow {
			domains *.lan
		}
		crl_distribution_point http://cdp.lan/crl/{ca}/{ski}.crl
		ocsp_server http://ocsp.lan/ocsp/{ca}
	}
}
`
	out, _, err := caddyconfig.GetAdapter("caddyfile").Adapt([]byte(src), nil)
	if err != nil {
		t.Fatal(err)
	}
	js := string(out)
	for _, want := range []string{`"handler":"acme_server_extended"`, `"crl_distribution_points":["http://cdp.lan/crl/{ca}/{ski}.crl"]`, `"ocsp_servers":["http://ocsp.lan/ocsp/{ca}"]`, `"domains":["*.lan"]`, `"challenges":["http-01"]`} {
		if !strings.Contains(js, want) {
			t.Errorf("missing %s in %s", want, js)
		}
	}
	bad := strings.Replace(src, "lifetime 7d", "lifetime 7d\n\t\tno_rev_avail", 1)
	if _, _, err := caddyconfig.GetAdapter("caddyfile").Adapt([]byte(bad), nil); err == nil || !strings.Contains(err.Error(), "RFC 9608") {
		t.Fatalf("no_rev_avail with crl accepted: %v", err)
	}
}
