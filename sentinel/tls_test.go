package sentinel

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/b1tk1ll3r/caddy-sentinel/sentinel/protocol"
)

// The agent records the negotiated TLS version and key exchange per
// request and counts them exactly per host (independent of sampling).
func TestTLSTelemetry(t *testing.T) {
	x := failsafeHarness(t)
	send := func(cs *tls.ConnectionState) {
		r := httptest.NewRequest("GET", "https://site.lan/", nil)
		r.RemoteAddr = "198.51.100.3:4000"
		r.TLS = cs
		next := handlerFunc(func(w http.ResponseWriter, r *http.Request) error { return nil })
		if err := x.h.ServeHTTP(httptest.NewRecorder(), r, next); err != nil {
			t.Fatal(err)
		}
	}
	send(&tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.X25519MLKEM768})
	send(&tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.X25519MLKEM768})
	send(&tls.ConnectionState{Version: tls.VersionTLS12, CurveID: tls.X25519})
	send(nil)
	got := map[string]int64{}
	for _, c := range x.c.takeTLSCounts() {
		if c.Host == "site.lan" {
			got[c.TLS] += c.Count
		}
	}
	if got["1.3/X25519MLKEM768"] != 2 || got["1.2/X25519"] != 1 || got[""] != 1 {
		t.Errorf("counts: %v", got)
	}
	if !protocol.TLSPostQuantum("1.3/X25519MLKEM768") || protocol.TLSPostQuantum("1.3/X25519") || protocol.TLSPostQuantum("") {
		t.Error("TLSPostQuantum")
	}
	// merged back after a rejected batch
	x.c.mergeTLSCounts([]protocol.TLSCount{{Host: "site.lan", TLS: "1.2/X25519", Count: 3}})
	if cs := x.c.takeTLSCounts(); len(cs) != 1 || cs[0].Count != 3 {
		t.Errorf("merge: %+v", cs)
	}
}
