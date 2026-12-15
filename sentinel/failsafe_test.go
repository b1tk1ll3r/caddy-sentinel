package sentinel

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"go.uber.org/zap"

	"github.com/b1tk1ll3r/caddy-sentinel/sentinel/protocol"
)

// Fail-safe behaviour of the agent (audit H-01, H-02, H-04, H-05).

func failsafeHarness(t *testing.T) *devHarness {
	t.Helper()
	pols := map[string]*protocol.Policy{"site": {ID: "site", Enabled: true}}
	return newDevHarness(t, nil, pols)
}

// T01: without any state the agent answers 503 (default), only ACME and
// an explicit fail_open let requests through.
func TestNoStateFailsClosed(t *testing.T) {
	x := failsafeHarness(t)
	x.c.state.Store(nil)
	x.c.failClosed.Store(true)
	if w := x.do("GET", "site.lan", "/", "198.51.100.1", ""); w.Code != http.StatusServiceUnavailable {
		t.Errorf("no state, fail closed: %d", w.Code)
	}
	if w := x.do("GET", "site.lan", "/.well-known/acme-challenge/abc", "198.51.100.1", ""); w.Code != http.StatusOK {
		t.Errorf("ACME without state: %d", w.Code)
	}
	x.c.failClosed.Store(false)
	if w := x.do("GET", "site.lan", "/", "198.51.100.1", ""); w.Code != http.StatusOK {
		t.Errorf("fail_open: %d", w.Code)
	}
}

func TestFailClosedIsDefault(t *testing.T) {
	c := newCore("http://127.0.0.1:1", "x", filepath.Join(t.TempDir(), "state.json"), !(App{}).FailOpen, protocol.GeoIP{}, zap.NewNop())
	defer c.Destruct()
	if !c.failClosed.Load() {
		t.Error("an App without options must fail closed")
	}
}

// T02: a state older than max_state_age is not enforced as if it were
// current – protected sites answer 503.
func TestMaxStateAge(t *testing.T) {
	x := failsafeHarness(t)
	x.c.lastSync.Store(time.Now().Add(-2 * time.Hour).Unix())
	if w := x.do("GET", "site.lan", "/", "198.51.100.1", ""); w.Code != http.StatusOK {
		t.Errorf("no limit set: %d", w.Code)
	}
	x.c.maxStateAge.Store(int64(time.Hour))
	if w := x.do("GET", "site.lan", "/", "198.51.100.1", ""); w.Code != http.StatusServiceUnavailable {
		t.Errorf("stale state served: %d", w.Code)
	}
	if w := x.do("GET", "site.lan", "/.well-known/acme-challenge/abc", "198.51.100.1", ""); w.Code != http.StatusOK {
		t.Errorf("ACME with stale state: %d", w.Code)
	}
	// a site with its own, longer limit
	x.h.MaxStateAge = caddy.Duration(3 * time.Hour)
	if w := x.do("GET", "site.lan", "/", "198.51.100.1", ""); w.Code != http.StatusOK {
		t.Errorf("site limit: %d", w.Code)
	}
	x.h.MaxStateAge = 0
	x.c.synced()
	if w := x.do("GET", "site.lan", "/", "198.51.100.1", ""); w.Code != http.StatusOK {
		t.Errorf("fresh again: %d", w.Code)
	}
}

// The age of a cached state survives a restart: the cache file's time.
func TestCachedStateAge(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "state.json")
	if err := os.WriteFile(f, []byte(`{"version":1,"policies":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-5 * time.Hour)
	_ = os.Chtimes(f, old, old)
	c := &core{cacheFile: f, log: zap.NewNop()}
	c.loadCache()
	if c.state.Load() == nil {
		t.Fatal("cache not loaded")
	}
	if age := c.stateAge(time.Now()); age < 4*time.Hour {
		t.Errorf("age of cached state: %s", age)
	}
}

// T04: an explicitly named policy that is missing never falls back to the
// host or default policy.
func TestExplicitPolicyMissing(t *testing.T) {
	x := failsafeHarness(t)
	x.h.Policy = "gone"
	w := x.do("GET", "site.lan", "/", "198.51.100.1", "")
	if w.Code != http.StatusServiceUnavailable {
		t.Errorf("missing explicit policy: %d", w.Code)
	}
	x.h.Policy = "site"
	if w := x.do("GET", "other.lan", "/", "198.51.100.1", ""); w.Code != http.StatusOK {
		t.Errorf("existing explicit policy: %d", w.Code)
	}
	x.h.Policy = ""
	if w := x.do("GET", "unknown.lan", "/", "198.51.100.1", ""); w.Code != http.StatusOK {
		t.Errorf("no explicit policy, default fallback: %d", w.Code)
	}
}

type failingBody struct{ n int }

func (b *failingBody) Read(p []byte) (int, error) {
	if b.n > 0 {
		b.n--
		return copy(p, "a=b&"), nil
	}
	return 0, errors.New("connection reset")
}
func (b *failingBody) Close() error { return nil }

// T05: a request whose body cannot be inspected is never passed on in
// block mode; detect mode lets it through and reports it.
func TestWAFInspectionErrorBlocks(t *testing.T) {
	for _, mode := range []string{"block", "detect"} {
		pols := map[string]*protocol.Policy{"site": {ID: "site", Enabled: true,
			WAF: protocol.WAF{Mode: mode, CRS: false, InspectBody: true, BodyLimit: 1 << 20}}}
		x := newDevHarness(t, nil, pols)
		r := httptest.NewRequest("POST", "https://site.lan/form", nil)
		r.Body = &failingBody{n: 3}
		r.ContentLength = -1
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.RemoteAddr = "198.51.100.9:4000"
		w := httptest.NewRecorder()
		reached := false
		err := x.h.ServeHTTP(w, r, handlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			reached = true
			return nil
		}))
		if err != nil {
			t.Fatal(err)
		}
		if mode == "block" && (reached || w.Code != http.StatusBadRequest) {
			t.Errorf("block mode: reached=%v code=%d", reached, w.Code)
		}
		if mode == "detect" && !reached {
			t.Errorf("detect mode blocked: %d", w.Code)
		}
		if b := w.Body.String(); mode == "block" && !strings.Contains(b, "inspected") && !strings.Contains(b, "nicht prüfbar") {
			t.Errorf("body: %q", b)
		}
	}
}
