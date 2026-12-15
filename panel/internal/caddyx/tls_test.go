package caddyx

import (
	"strings"
	"testing"
)

func TestSetSiteTLS(t *testing.T) {
	src := `{
	email admin@example.com
}

a.example.com, www.a.example.com {
	sentinel
	reverse_proxy 10.0.0.5:8080
}

b.example.com {
	tls internal # interne CA
	respond "b"
}

c.example.com {
	tls {
		protocols tls1.2
		curves x25519 secp256r1
		client_auth {
			mode request
		}
	}
	respond "c"
}

https://d.example.com:443 {
	tls {
		curves x25519
	}
	respond "d"
}
`
	cases := []struct {
		host, mode string
		has        []string
		hasNot     []string
		changed    bool
	}{
		{"www.a.example.com", TLSModePQOnly, []string{"a.example.com, www.a.example.com {\n\ttls {\n\t\tprotocols tls1.3\n\t\tcurves x25519mlkem768\n\t}\n\tsentinel"}, nil, true},
		{"a.example.com", TLSModeHybrid, nil, nil, false},
		{"b.example.com", TLSModePQOnly, []string{"\ttls internal {\n\t\tprotocols tls1.3\n\t\tcurves x25519mlkem768\n\t}\n\trespond \"b\""}, []string{"# interne CA"}, true},
		{"c.example.com", TLSModePQOnly, []string{"\ttls {\n\t\tprotocols tls1.3\n\t\tcurves x25519mlkem768\n\t\tclient_auth {\n\t\t\tmode request\n\t\t}\n\t}"}, []string{"tls1.2", "secp256r1"}, true},
		{"c.example.com", TLSModeHybrid, []string{"\ttls {\n\t\tclient_auth {"}, []string{"curves", "protocols"}, true},
		{"d.example.com", TLSModeHybrid, []string{"https://d.example.com:443 {\n\trespond \"d\""}, []string{"tls {"}, true},
	}
	for _, c := range cases {
		out, ch, err := SetSiteTLS(src, c.host, c.mode)
		if err != nil {
			t.Fatalf("%s %s: %v", c.host, c.mode, err)
		}
		if ch != c.changed {
			t.Errorf("%s %s: changed=%v", c.host, c.mode, ch)
		}
		for _, h := range c.has {
			if !strings.Contains(out, h) {
				t.Errorf("%s %s: missing %q in\n%s", c.host, c.mode, h, out)
			}
		}
		for _, h := range c.hasNot {
			if strings.Contains(siteBlock(out, c.host), h) {
				t.Errorf("%s %s: still has %q in\n%s", c.host, c.mode, h, out)
			}
		}
		if _, err := Outline(out); err != nil {
			t.Errorf("%s %s: broken result: %v", c.host, c.mode, err)
		}
		// idempotent
		if out2, ch2, _ := SetSiteTLS(out, c.host, c.mode); ch2 || out2 != out {
			t.Errorf("%s %s: second run changed again", c.host, c.mode)
		}
	}
	// round trip: pq_only and back restores "tls internal"
	pq, _, _ := SetSiteTLS(src, "b.example.com", TLSModePQOnly)
	back, _, _ := SetSiteTLS(pq, "b.example.com", TLSModeHybrid)
	if !strings.Contains(back, "\ttls internal\n\trespond \"b\"") {
		t.Errorf("round trip:\n%s", siteBlock(back, "b.example.com"))
	}
	if _, _, err := SetSiteTLS(src, "x.example.com", TLSModePQOnly); err != ErrSiteNotFound {
		t.Errorf("unknown host: %v", err)
	}
}

func siteBlock(src, host string) string {
	bs, _ := Outline(src)
	lines := strings.Split(src, "\n")
	for _, b := range bs {
		if SiteHasHost(b, host) {
			return strings.Join(lines[b.Start-1:b.End], "\n")
		}
	}
	return ""
}

func TestTLSAudit(t *testing.T) {
	cfg := []byte(`{"apps":{"http":{"servers":{
	"srv0":{"listen":[":443"],"tls_connection_policies":[
		{"match":{"sni":["a.example.com"]},"curves":["x25519mlkem768"],"protocol_min":"tls1.3"},
		{"match":{"sni":["b.example.com"]},"curves":["x25519","secp256r1"]},
		{"match":{"sni":["*.w.example.com"]},"curves":["x25519mlkem768","x25519"]},
		{}],
		"routes":[
		{"match":[{"host":["a.example.com"]}],"handle":[{"handler":"static_response"}]},
		{"match":[{"host":["b.example.com"]}],"handle":[{"handler":"subroute","routes":[{"handle":[{"handler":"reverse_proxy","transport":{"protocol":"http","tls":{"curves":["x25519"],"insecure_skip_verify":true}},"upstreams":[{"dial":"10.0.0.5:443"}]}]}]}]},
		{"match":[{"host":["c.example.com"]}],"handle":[{"handler":"reverse_proxy","transport":{"protocol":"http","tls":{}},"upstreams":[{"dial":"backend:443"}]}]},
		{"match":[{"host":["x.w.example.com"]}],"handle":[{"handler":"static_response"}]}]},
	"srv1":{"listen":[":80"],"routes":[{"match":[{"host":["d.example.com"]}],"handle":[{"handler":"static_response"}]}]},
	"srv2":{"listen":[":18443"],"routes":[{"match":[{"host":["auto.example.com"]}],"handle":[{"handler":"static_response"}]}]},
	"srv3":{"listen":[":8082"],"automatic_https":{"skip":["skip.example.com"]},"routes":[{"match":[{"host":["skip.example.com"]}],"handle":[{"handler":"static_response"}]}]},
	"srv4":{"listen":[":8083"],"routes":[{"handle":[{"handler":"static_response"}]}]}}},
	"tls":{"automation":{"policies":[{"subjects":["c.example.com"],"key_type":"rsa2048"}]}}}}`)
	rep := TLSAudit(cfg)
	want := map[string]string{"a.example.com": TLSModePQOnly, "b.example.com": TLSModeClassic, "c.example.com": TLSModeHybrid, "x.w.example.com": TLSModeHybrid, "d.example.com": TLSModeHTTP,
		"auto.example.com": TLSModeHybrid, "skip.example.com": TLSModeHTTP, "*": TLSModeHTTP}
	for _, s := range rep.Sites {
		if want[s.Hosts[0]] != s.Mode {
			t.Errorf("%s: %s, want %s", s.Hosts[0], s.Mode, want[s.Hosts[0]])
		}
		if s.Hosts[0] == "c.example.com" && s.KeyType != "rsa2048" {
			t.Errorf("key type: %q", s.KeyType)
		}
	}
	if len(rep.Sites) != 8 || len(rep.Upstreams) != 2 {
		t.Fatalf("report: %+v", rep)
	}
	for _, u := range rep.Upstreams {
		switch u.Hosts[0] {
		case "b.example.com":
			if u.PQ || !u.SkipVerify {
				t.Errorf("upstream b: %+v", u)
			}
		case "c.example.com":
			if !u.PQ || u.SkipVerify {
				t.Errorf("upstream c: %+v", u)
			}
		}
	}
}

func TestTLSAuditHSTSHeader(t *testing.T) {
	// adapted by Caddy from a site with header { Strict-Transport-Security … }
	// in a subroute, one without, one with max-age=0
	cfg := []byte(`{"admin":{"disabled":true},"logging":{"logs":{"default":{"exclude":["http.log.access.log0"]},"log0":{"encoder":{"format":"json"},"include":["http.log.access.log0"]}}},"apps":{"http":{"servers":{"srv0":{"listen":[":443"],"routes":[{"match":[{"host":["password.send.nrw"]}],"handle":[{"handler":"subroute","routes":[{"handle":[{"handler":"sentinel"},{"handler":"headers","response":{"deferred":true,"delete":["Server"],"set":{"Referrer-Policy":["strict-origin-when-cross-origin"],"Strict-Transport-Security":["max-age=31536000; includeSubDomains"],"X-Content-Type-Options":["nosniff"],"X-Frame-Options":["SAMEORIGIN"]}}},{"encodings":{"gzip":{},"zstd":{}},"handler":"encode","prefer":["zstd","gzip"]},{"handler":"reverse_proxy","upstreams":[{"dial":"localhost:9900"}]}]}]}],"terminal":true},{"match":[{"host":["ohne.send.nrw"]}],"handle":[{"handler":"subroute","routes":[{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"localhost:9901"}]}]}]}],"terminal":true},{"match":[{"host":["aus.send.nrw"]}],"handle":[{"handler":"subroute","routes":[{"handle":[{"handler":"subroute","routes":[{"handle":[{"handler":"headers","response":{"set":{"Strict-Transport-Security":["max-age=0"]}}}]}]}],"match":[{"path":["/x*"]}]},{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"localhost:9902"}]}]}]}],"terminal":true}],"tls_connection_policies":[{"match":{"sni":["password.send.nrw"]},"curves":["x25519mlkem768"],"protocol_min":"tls1.3"},{}],"logs":{"logger_names":{"password.send.nrw":["log0"]},"skip_hosts":["aus.send.nrw","ohne.send.nrw"]}}}}}}`)
	got := map[string]bool{}
	for _, s := range TLSAudit(cfg).Sites {
		got[s.Hosts[0]] = s.HSTSHeader
	}
	if !got["password.send.nrw"] || got["ohne.send.nrw"] || got["aus.send.nrw"] || len(got) != 3 {
		t.Fatalf("%v", got)
	}
}
