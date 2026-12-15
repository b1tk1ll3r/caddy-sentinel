package device

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timeout waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

type ipSource struct {
	mu  sync.Mutex
	ips []string
}

func (s *ipSource) get() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.ips...)
}

func (s *ipSource) set(ips ...string) {
	s.mu.Lock()
	s.ips = ips
	s.mu.Unlock()
}

func TestRunnerAddressChangeAndStatus(t *testing.T) {
	f := &fakeSentinel{handler: func(w http.ResponseWriter, _ Request, _ *http.Request) {
		// long interval: further reports only through address changes
		writeJSON(w, 200, map[string]any{"status": "active", "ip": "127.0.0.1", "interval": 3600, "valid": 7200})
	}}
	srv := httptest.NewServer(f)
	defer srv.Close()
	tok := testToken(t)
	cfg := &Config{AllowHTTP: true, Name: "PC-9", Servers: []Server{{URL: srv.URL, Token: tok}}}
	rep, _ := NewReporter(ReporterOptions{AllowHTTP: true})
	ips := &ipSource{ips: []string{"192.168.1.20"}}
	statusPath := filepath.Join(t.TempDir(), "state", "status.json")
	r := &Runner{
		Config: cfg, Reporter: rep, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Status:   NewStatusFile(statusPath, cfg.DeviceName()),
		LocalIPs: ips.get, AddrPoll: 20 * time.Millisecond, TriggerGap: 100 * time.Millisecond,
		Families: []Family{IPv4},
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()

	waitFor(t, "first report", func() bool { return f.count() == 1 })
	waitFor(t, "status file", func() bool {
		d, err := ReadStatus(statusPath)
		return err == nil && len(d.Entries) == 1 && d.Entries[0].Status == StatusActive
	})
	d, _ := ReadStatus(statusPath)
	if e := d.Entries[0]; e.Server != srv.URL || e.Family != IPv4 || e.IP != "127.0.0.1" || e.Next.Sub(e.Time) < 59*time.Minute || d.Name != "PC-9" || d.PID == 0 {
		t.Fatalf("status = %+v", d)
	}
	if strings.Contains(mustRead(t, statusPath), tok) {
		t.Fatal("status file contains the token")
	}

	// address change → report soon, with the new addresses
	ips.set("10.1.2.3")
	waitFor(t, "report after address change", func() bool { return f.count() == 2 })
	if req, _, _ := f.last(); strings.Join(req.LocalIPs, ",") != "10.1.2.3" {
		t.Fatalf("local_ips = %v", req.LocalIPs)
	}
	// two quick changes: debounced to one report per TriggerGap
	ips.set("10.1.2.4")
	time.Sleep(30 * time.Millisecond)
	ips.set("10.1.2.5")
	waitFor(t, "debounced report", func() bool { return f.count() >= 3 })
	time.Sleep(250 * time.Millisecond)
	if n := f.count(); n > 4 {
		t.Fatalf("%d reports – not debounced", n)
	}

	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not stop")
	}
}

func TestRunnerRateLimitBlocksTriggers(t *testing.T) {
	var n atomic.Int32
	f := &fakeSentinel{handler: func(w http.ResponseWriter, _ Request, _ *http.Request) {
		n.Add(1)
		w.Header().Set("Retry-After", "3600")
		w.WriteHeader(http.StatusTooManyRequests)
	}}
	srv := httptest.NewServer(f)
	defer srv.Close()
	cfg := &Config{AllowHTTP: true, Servers: []Server{{URL: srv.URL, Token: testToken(t)}}}
	rep, _ := NewReporter(ReporterOptions{AllowHTTP: true})
	ips := &ipSource{ips: []string{"192.168.1.20"}}
	r := &Runner{
		Config: cfg, Reporter: rep, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		LocalIPs: ips.get, AddrPoll: 10 * time.Millisecond, TriggerGap: 10 * time.Millisecond,
		Families: []Family{IPv4},
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go r.Run(ctx)
	waitFor(t, "first report", func() bool { return n.Load() == 1 })
	ips.set("10.9.9.9")
	time.Sleep(200 * time.Millisecond)
	if n.Load() != 1 {
		t.Fatalf("%d reports despite Retry-After", n.Load())
	}
}

func TestRunnerIndependentServers(t *testing.T) {
	// server A fails (backoff), server B keeps working
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(503) }))
	defer bad.Close()
	good := &fakeSentinel{}
	gs := httptest.NewServer(good)
	defer gs.Close()
	cfg := &Config{AllowHTTP: true, Servers: []Server{{URL: bad.URL, Token: testToken(t)}, {URL: gs.URL, Token: testToken(t)}}}
	rep, _ := NewReporter(ReporterOptions{AllowHTTP: true})
	statusPath := filepath.Join(t.TempDir(), "status.json")
	r := &Runner{
		Config: cfg, Reporter: rep, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Status: NewStatusFile(statusPath, "x"), LocalIPs: func() []string { return nil },
		Families: []Family{IPv4},
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go r.Run(ctx)
	waitFor(t, "both servers in status", func() bool {
		d, err := ReadStatus(statusPath)
		return err == nil && len(d.Entries) == 2
	})
	d, _ := ReadStatus(statusPath)
	byURL := map[string]Result{}
	for _, e := range d.Entries {
		byURL[e.Server] = e
	}
	if byURL[bad.URL].Status != StatusError || byURL[bad.URL].HTTP != 503 || byURL[gs.URL].Status != StatusActive {
		t.Fatalf("status = %+v", d.Entries)
	}
	if next := byURL[bad.URL].Next.Sub(byURL[bad.URL].Time); next < 4*time.Second || next > 6*time.Second {
		t.Errorf("backoff after 503: %v", next)
	}
}

func mustRead(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
