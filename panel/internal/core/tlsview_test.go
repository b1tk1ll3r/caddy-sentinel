package core

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/b1tk1ll3r/caddy-sentinel/panel/internal/store"
	"github.com/b1tk1ll3r/caddy-sentinel/sentinel/protocol"
)

const tlsTestConfig = `{"apps":{"http":{"servers":{
	"srv0":{"listen":[":443"],"tls_connection_policies":[
		{"match":{"sni":["pq.example.com"]},"curves":["x25519mlkem768"],"protocol_min":"tls1.3"},
		{"match":{"sni":["old.example.com"]},"curves":["x25519","secp256r1"]},
		{}],
		"routes":[
		{"match":[{"host":["pq.example.com"]}],"handle":[{"handler":"static_response"}]},
		{"match":[{"host":["old.example.com"]}],"handle":[{"handler":"reverse_proxy","transport":{"protocol":"http","tls":{"insecure_skip_verify":true}},"upstreams":[{"dial":"10.0.0.5:443"}]}]},
		{"match":[{"host":["app.example.com"]}],"handle":[{"handler":"static_response"}]}]}}}}}`

func newTLSTestPanel(t *testing.T) *testPanel {
	t.Helper()
	adm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/config") {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, tlsTestConfig)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(adm.Close)
	dir := t.TempDir()
	cf := filepath.Join(dir, "Caddyfile")
	_ = os.WriteFile(cf, []byte(":80 {\n\trespond hi\n}\n"), 0o644)
	e, err := NewEngine(Config{DataDir: dir, Caddyfile: cf, CaddyAdmin: adm.URL, Listen: "127.0.0.1:0"}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.Store.Close() })
	return &testPanel{t: t, dir: dir, e: e, s: NewServer(e, fstest.MapFS{"index.html": {Data: []byte("x")}})}
}

// The TLS view combines Caddy's settings with the key exchanges the
// agents counted; ingest stores the counters exactly once.
func TestTLSOverview(t *testing.T) {
	p := newTLSTestPanel(t)
	b := &protocol.Ingest{Batch: "b1", TLS: []protocol.TLSCount{
		{Host: "app.example.com", TLS: "1.3/X25519MLKEM768", Count: 90},
		{Host: "app.example.com", TLS: "1.2/X25519", Count: 10},
		{Host: "pq.example.com", TLS: "1.3/X25519MLKEM768", Count: 5},
		{Host: "old.example.com", TLS: "1.3/X25519", Count: 7},
		{Host: "app.example.com", TLS: "<script>", Count: 1},
	}}
	if err := p.e.Ingest(b, "127.0.0.1", LocalInstance); err != nil {
		t.Fatal(err)
	}
	_ = p.e.Ingest(b, "127.0.0.1", LocalInstance) // retry of the same batch
	viewer := p.session("v", "viewer")
	c, body := p.do(viewer, "GET", "/api/tls?days=7", "")
	if c != 200 {
		t.Fatalf("tls: %d %s", c, body)
	}
	var ov tlsOverview
	if err := json.Unmarshal([]byte(body), &ov); err != nil {
		t.Fatal(err)
	}
	if ov.PQ != 95 || ov.Classic != 18 || ov.ByTLS["?"] != 1 {
		t.Errorf("totals: pq=%d classic=%d by=%v", ov.PQ, ov.Classic, ov.ByTLS)
	}
	modes := map[string]tlsSiteView{}
	for _, s := range ov.Sites {
		modes[s.Hosts[0]] = s
	}
	if modes["pq.example.com"].Mode != "pq_only" || modes["old.example.com"].Mode != "classic" || modes["app.example.com"].Mode != "hybrid" {
		t.Errorf("modes: %+v", modes)
	}
	if a := modes["app.example.com"]; a.PQ != 90 || a.Classic != 11 {
		t.Errorf("app counts: %+v", a)
	}
	if len(modes["old.example.com"].Advice) == 0 || len(ov.Upstreams) != 1 || !ov.Upstreams[0].SkipVerify {
		t.Errorf("advice/upstreams: %+v %+v", modes["old.example.com"].Advice, ov.Upstreams)
	}
	// warnings for the configuration
	ws := p.e.tlsWarnings([]byte(tlsTestConfig), LocalInstance, "")
	var kinds []string
	for _, w := range ws {
		kinds = append(kinds, w.Title)
	}
	joined := strings.Join(kinds, "|")
	if !strings.Contains(joined, "Post-Quanten-Schlüsselaustausch abgeschaltet: old.example.com") || !strings.Contains(joined, "nicht geprüft") {
		t.Errorf("warnings: %v", kinds)
	}
	// changing a site needs the config capability
	if c, _ := p.do(viewer, "POST", "/api/tls/site", `{"host":"app.example.com","mode":"pq_only"}`); c != 403 {
		t.Errorf("viewer changes TLS: %d", c)
	}
}

// Clients without ML-KEM come from the stored requests.
func TestTLSClassicClients(t *testing.T) {
	p := newTestPanel(t)
	now := time.Now().UnixMilli()
	reqs := []protocol.Request{
		{T: now, Host: "a.example.com", Method: "GET", Path: "/", IP: "45.13.200.1", UA: "curl/7.81", TLS: "1.3/X25519", Status: 200},
		{T: now, Host: "a.example.com", Method: "GET", Path: "/", IP: "45.13.200.2", UA: "curl/7.81", TLS: "1.3/X25519", Status: 200},
		{T: now, Host: "a.example.com", Method: "GET", Path: "/", IP: "45.13.200.3", UA: "Firefox", TLS: "1.3/X25519MLKEM768", Status: 200},
	}
	if err := p.e.Store.InsertRequests(reqs); err != nil {
		t.Fatal(err)
	}
	cs, err := p.e.Store.TLSClassicClients("a.example.com", now-1000, 10)
	if err != nil || len(cs) != 1 || cs[0].UA != "curl/7.81" || cs[0].Count != 2 || cs[0].IPs != 2 {
		t.Errorf("clients: %+v %v", cs, err)
	}
	rows, _ := p.e.Store.Requests(storeFilterAll())
	if len(rows) == 0 || rows[0].TLS == "" {
		t.Errorf("tls not stored with the request: %+v", rows)
	}
}

func storeFilterAll() store.RequestFilter {
	return store.RequestFilter{From: 0, To: time.Now().Add(time.Hour).UnixMilli(), Limit: 10}
}

// The agent's TLS counters survive the HTTP ingest endpoint.
func TestTLSIngestHTTP(t *testing.T) {
	p := newTestPanel(t)
	body := `{"agent":{"id":"a"},"requests":[],"counters":[],"tls":[{"h":"x.example.com","t":"1.3/X25519MLKEM768","c":4}],"batch":"tls1"}`
	r := httptest.NewRequest("POST", "/api/agent/ingest", strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+p.e.agentToken)
	r.Header.Set("Content-Type", "application/json")
	r.RemoteAddr = "127.0.0.1:5000"
	w := httptest.NewRecorder()
	p.s.ServeHTTP(w, r)
	if w.Code/100 != 2 {
		t.Fatalf("ingest: %d %s", w.Code, w.Body.String())
	}
	st, _ := p.e.Store.TLSStats(0, "")
	if len(st) != 1 || st[0].Count != 4 {
		t.Errorf("stats: %+v", st)
	}
}
