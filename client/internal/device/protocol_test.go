package device

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeSentinel imitates the server side of the protocol.
type fakeSentinel struct {
	mu       sync.Mutex
	requests []Request
	remotes  []string
	headers  []http.Header
	handler  func(w http.ResponseWriter, req Request, r *http.Request)
}

func (f *fakeSentinel) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || r.URL.Path != "/.sentinel/device" {
		http.Error(w, "nope", http.StatusNotFound)
		return
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, MaxBody+1))
	if len(body) > MaxBody {
		http.Error(w, "too large", http.StatusRequestEntityTooLarge)
		return
	}
	var req Request
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	f.mu.Lock()
	f.requests = append(f.requests, req)
	f.remotes = append(f.remotes, r.RemoteAddr)
	f.headers = append(f.headers, r.Header.Clone())
	h := f.handler
	f.mu.Unlock()
	if h != nil {
		h(w, req, r)
		return
	}
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	writeJSON(w, 200, map[string]any{"status": "active", "ip": host, "interval": 60, "valid": 300})
}

func (f *fakeSentinel) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.requests)
}

func (f *fakeSentinel) last() (Request, http.Header, string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := len(f.requests) - 1
	return f.requests[n], f.headers[n], f.remotes[n]
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func testToken(t *testing.T) string {
	t.Helper()
	tok, err := NewToken()
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// newTLSSentinel starts an HTTPS fake server and a Reporter that trusts it
// through ca_file.
func newTLSSentinel(t *testing.T, f *fakeSentinel) (*httptest.Server, *Reporter) {
	t.Helper()
	srv := httptest.NewTLSServer(f)
	t.Cleanup(srv.Close)
	ca := filepath.Join(t.TempDir(), "ca.pem")
	pemData := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(ca, pemData, 0o600); err != nil {
		t.Fatal(err)
	}
	rep, err := NewReporter(ReporterOptions{CAFile: ca})
	if err != nil {
		t.Fatal(err)
	}
	return srv, rep
}

func TestReportRequestFormat(t *testing.T) {
	f := &fakeSentinel{}
	srv, rep := newTLSSentinel(t, f)
	tok := testToken(t)
	s := Server{URL: srv.URL, Token: tok, EnrollKey: "key-123"}
	res := rep.Report(context.Background(), IPv4, s, NewRequest("PC-123", []string{"192.168.1.20", "fe80::1"}))
	if res.Status != StatusActive || res.IP != "127.0.0.1" || res.Interval != 60 || res.Valid != 300 || res.HTTP != 200 {
		t.Fatalf("result = %+v", res)
	}
	req, h, _ := f.last()
	if req.V != 1 || req.Token != tok || req.EnrollKey != "key-123" || req.Name != "PC-123" ||
		req.OS != runtime.GOOS || req.Arch != runtime.GOARCH || req.Version != VersionNumber() ||
		strings.Join(req.LocalIPs, ",") != "192.168.1.20,fe80::1" || req.Hostname == "" {
		t.Fatalf("request = %+v", req)
	}
	if got := h.Get("Content-Type"); got != "application/json" {
		t.Errorf("Content-Type = %q", got)
	}
	if got, want := h.Get("User-Agent"), "sentinel-device/"+VersionNumber()+" ("+runtime.GOOS+"; "+runtime.GOARCH+")"; got != want {
		t.Errorf("User-Agent = %q, want %q", got, want)
	}
}

func TestReportStatuses(t *testing.T) {
	cases := []struct {
		name       string
		handler    func(w http.ResponseWriter)
		status     string
		retryAfter time.Duration
		msg        string
	}{
		{"active", func(w http.ResponseWriter) {
			writeJSON(w, 200, map[string]any{"status": "active", "ip": "203.0.113.5", "interval": 30, "valid": 120, "message": "ok"})
		}, StatusActive, 0, "ok"},
		{"pending", func(w http.ResponseWriter) {
			writeJSON(w, 200, map[string]any{"status": "pending", "message": "wartet\x1b[31m"})
		}, StatusPending, 0, "wartet [31m"},
		{"disabled", func(w http.ResponseWriter) { writeJSON(w, 200, map[string]any{"status": "disabled"}) }, StatusDisabled, 0, ""},
		{"unknown", func(w http.ResponseWriter) {
			writeJSON(w, 401, map[string]any{"status": "unknown", "message": "Token unbekannt"})
		}, StatusUnknown, 0, "Token unbekannt"},
		{"unknown-no-json", func(w http.ResponseWriter) { w.WriteHeader(401) }, StatusUnknown, 0, ""},
		{"off", func(w http.ResponseWriter) { writeJSON(w, 403, map[string]any{"status": "off"}) }, StatusOff, 0, ""},
		{"ratelimited", func(w http.ResponseWriter) {
			w.Header().Set("Retry-After", "7")
			w.WriteHeader(429)
		}, StatusRateLimited, 7 * time.Second, ""},
		{"server-error", func(w http.ResponseWriter) { w.WriteHeader(502) }, StatusError, 0, ""},
		{"not-json", func(w http.ResponseWriter) { w.WriteHeader(200); io.WriteString(w, "<html>") }, StatusError, 0, ""},
		{"bad-status", func(w http.ResponseWriter) { writeJSON(w, 200, map[string]any{"status": "weird"}) }, StatusError, 0, ""},
		{"bad-ip", func(w http.ResponseWriter) {
			writeJSON(w, 200, map[string]any{"status": "active", "ip": "not-an-ip", "interval": -5})
		}, StatusActive, 0, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := &fakeSentinel{handler: func(w http.ResponseWriter, _ Request, _ *http.Request) { c.handler(w) }}
			srv, rep := newTLSSentinel(t, f)
			res := rep.Report(context.Background(), IPv4, Server{URL: srv.URL, Token: testToken(t)}, NewRequest("x", nil))
			if res.Status != c.status {
				t.Fatalf("status = %q (%+v), want %q", res.Status, res, c.status)
			}
			if res.RetryAfter != c.retryAfter {
				t.Errorf("RetryAfter = %v, want %v", res.RetryAfter, c.retryAfter)
			}
			if res.Message != c.msg {
				t.Errorf("Message = %q, want %q", res.Message, c.msg)
			}
			if c.name == "bad-ip" && (res.IP != "" || res.Interval != 0) {
				t.Errorf("bad values not dropped: %+v", res)
			}
			if c.status == StatusError && res.Error == "" {
				t.Errorf("error without text: %+v", res)
			}
		})
	}
}

func TestReportNoRedirects(t *testing.T) {
	var hitTarget atomic.Bool
	mux := http.NewServeMux()
	mux.HandleFunc("/.sentinel/device", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
	})
	mux.HandleFunc("/elsewhere", func(w http.ResponseWriter, r *http.Request) {
		hitTarget.Store(true)
		writeJSON(w, 200, map[string]any{"status": "active"})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	rep, err := NewReporter(ReporterOptions{AllowHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	res := rep.Report(context.Background(), IPv4, Server{URL: srv.URL, Token: testToken(t)}, NewRequest("x", nil))
	if res.Status != StatusError || !strings.Contains(res.Error, "/elsewhere") {
		t.Fatalf("result = %+v", res)
	}
	if hitTarget.Load() {
		t.Fatal("redirect was followed")
	}
}

func TestReportHTTPSRequired(t *testing.T) {
	f := &fakeSentinel{}
	srv := httptest.NewServer(f)
	defer srv.Close()
	rep, _ := NewReporter(ReporterOptions{})
	res := rep.Report(context.Background(), IPv4, Server{URL: srv.URL, Token: testToken(t)}, NewRequest("x", nil))
	if res.Status != StatusError || f.count() != 0 {
		t.Fatalf("http allowed without AllowHTTP: %+v, requests %d", res, f.count())
	}
	rep, _ = NewReporter(ReporterOptions{AllowHTTP: true})
	res = rep.Report(context.Background(), IPv4, Server{URL: srv.URL, Token: testToken(t)}, NewRequest("x", nil))
	if res.Status != StatusActive || f.count() != 1 {
		t.Fatalf("AllowHTTP: %+v", res)
	}
}

func TestReportTLSVerification(t *testing.T) {
	srv := httptest.NewTLSServer(&fakeSentinel{})
	defer srv.Close()
	rep, _ := NewReporter(ReporterOptions{}) // system pool only: self-signed cert must fail
	res := rep.Report(context.Background(), IPv4, Server{URL: srv.URL, Token: testToken(t)}, NewRequest("x", nil))
	if res.Status != StatusError || !strings.Contains(res.Error, "certificate") {
		t.Fatalf("untrusted certificate accepted: %+v", res)
	}
	bad := filepath.Join(t.TempDir(), "bad.pem")
	os.WriteFile(bad, []byte("no pem"), 0o600)
	if _, err := NewReporter(ReporterOptions{CAFile: bad}); err == nil {
		t.Fatal("CA file without certificate accepted")
	}
}

func TestReportTimeout(t *testing.T) {
	block := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-block }))
	defer srv.Close()
	defer close(block)
	rep, _ := NewReporter(ReporterOptions{AllowHTTP: true, Timeout: 200 * time.Millisecond})
	start := time.Now()
	res := rep.Report(context.Background(), IPv4, Server{URL: srv.URL, Token: testToken(t)}, NewRequest("x", nil))
	if res.Status != StatusError || time.Since(start) > 5*time.Second {
		t.Fatalf("result = %+v after %v", res, time.Since(start))
	}
}

func TestEncodeRequestLimit(t *testing.T) {
	ips := make([]string, 500)
	for i := range ips {
		ips[i] = fmt.Sprintf("2001:db8::%x", i+1)
	}
	req := NewRequest(strings.Repeat("N", 500), ips)
	req.Token = TokenPrefix + strings.Repeat("A", 43)
	b, err := EncodeRequest(req)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) > MaxBody {
		t.Fatalf("body %d bytes", len(b))
	}
	var got Request
	json.Unmarshal(b, &got)
	if len(got.LocalIPs) == 0 || len(got.LocalIPs) >= 500 || got.LocalIPs[0] != ips[0] {
		t.Fatalf("truncation: %d addresses, first %q", len(got.LocalIPs), got.LocalIPs[0])
	}
	if len([]rune(got.Name)) != maxNameLen {
		t.Errorf("name not truncated: %d", len(got.Name))
	}
	// no addresses: still an array, not null
	b, _ = EncodeRequest(NewRequest("x", nil))
	if !strings.Contains(string(b), `"local_ips":[]`) {
		t.Errorf("body = %s", b)
	}
}

func TestParseRetryAfter(t *testing.T) {
	now := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	for in, want := range map[string]time.Duration{
		"":                              0,
		"30":                            30 * time.Second,
		"-1":                            0,
		"junk":                          0,
		"Fri, 20 Nov 2026 12:02:00 GMT": 2 * time.Minute,
		"Fri, 20 Nov 2026 11:00:00 GMT": 0,
	} {
		if got := parseRetryAfter(in, now); got != want {
			t.Errorf("parseRetryAfter(%q) = %v, want %v", in, got, want)
		}
	}
}

// TestFamiliesSeparate checks that each family uses its own transport: the
// IPv4 report arrives from 127.0.0.1, the IPv6 report from ::1 (if this
// host has IPv6), and an IPv4-only target is "unreachable" over IPv6
// without affecting IPv4.
func TestFamiliesSeparate(t *testing.T) {
	f := &fakeSentinel{}
	l4, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l4.Addr().(*net.TCPAddr).Port
	s4 := &http.Server{Handler: f}
	go s4.Serve(l4)
	defer s4.Close()

	have6 := false
	if l6, err := net.Listen("tcp6", "[::1]:"+strconv.Itoa(port)); err == nil {
		have6 = true
		s6 := &http.Server{Handler: f}
		go s6.Serve(l6)
		defer s6.Close()
	} else {
		t.Logf("no IPv6 on this host (%v) – checking the IPv6 failure path only", err)
	}

	rep, _ := NewReporter(ReporterOptions{AllowHTTP: true})
	tok := testToken(t)

	// literal IPv4 address: tcp6 cannot reach it at all
	lit := Server{URL: "http://127.0.0.1:" + strconv.Itoa(port), Token: tok}
	r4 := rep.Report(context.Background(), IPv4, lit, NewRequest("x", nil))
	if r4.Status != StatusActive || r4.IP != "127.0.0.1" {
		t.Fatalf("IPv4: %+v", r4)
	}
	r6 := rep.Report(context.Background(), IPv6, lit, NewRequest("x", nil))
	if r6.Status != StatusUnreachable {
		t.Fatalf("IPv6 to IPv4 literal: %+v", r6)
	}

	// host name with A and (maybe) AAAA record
	host := Server{URL: "http://localhost:" + strconv.Itoa(port), Token: tok}
	n := f.count()
	r4 = rep.Report(context.Background(), IPv4, host, NewRequest("x", nil))
	if _, _, remote := f.last(); r4.Status != StatusActive || !strings.HasPrefix(remote, "127.0.0.1:") {
		t.Fatalf("IPv4 via localhost: %+v from %s", r4, remote)
	}
	r6 = rep.Report(context.Background(), IPv6, host, NewRequest("x", nil))
	if have6 {
		if _, _, remote := f.last(); r6.Status != StatusActive || !strings.HasPrefix(remote, "[::1]:") || f.count() != n+2 {
			t.Fatalf("IPv6 via localhost: %+v from %s", r6, remote)
		}
	} else if r6.Status != StatusUnreachable || f.count() != n+1 {
		t.Fatalf("IPv6 without IPv6: %+v", r6)
	}

	// Once: both families per server, IPv6 failure is not fatal
	res := Once(context.Background(), rep, &Config{Servers: []Server{lit}}, nil)
	if len(res) != 2 || res[0].Family != IPv4 || res[1].Family != IPv6 || !AnyActive(res) {
		t.Fatalf("Once = %+v", res)
	}
}

func TestOnceMultipleServers(t *testing.T) {
	fa, fb := &fakeSentinel{}, &fakeSentinel{handler: func(w http.ResponseWriter, _ Request, _ *http.Request) {
		writeJSON(w, 401, map[string]any{"status": "unknown"})
	}}
	a := httptest.NewServer(fa)
	defer a.Close()
	b := httptest.NewServer(fb)
	defer b.Close()
	ta, tb := testToken(t), testToken(t)
	cfg := &Config{AllowHTTP: true, Name: "PC-1", Servers: []Server{{URL: a.URL + "/", Token: ta}, {URL: b.URL, Token: tb, EnrollKey: "k"}}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	rep, _ := NewReporter(ReporterOptions{AllowHTTP: true})
	res := Once(context.Background(), rep, cfg, []string{"10.0.0.1"})
	if len(res) != 4 {
		t.Fatalf("%d results", len(res))
	}
	if res[0].Server != a.URL || res[0].Status != StatusActive || res[2].Server != b.URL || res[2].Status != StatusUnknown {
		t.Fatalf("results = %+v", res)
	}
	if req, _, _ := fa.last(); req.Token != ta || req.EnrollKey != "" || req.Name != "PC-1" {
		t.Errorf("server A got %+v", req)
	}
	if req, _, _ := fb.last(); req.Token != tb || req.EnrollKey != "k" {
		t.Errorf("server B got %+v", req)
	}
	if AnyActive(res[2:]) {
		t.Error("AnyActive on unknown results")
	}
}
