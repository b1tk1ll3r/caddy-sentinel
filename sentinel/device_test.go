package sentinel

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/b1tk1ll3r/caddy-sentinel/sentinel/protocol"
)

type devHarness struct {
	t     *testing.T
	h     *Handler
	c     *core
	panel *httptest.Server
	last  protocol.DeviceReport
	reply protocol.DeviceReply
}

func newDevHarness(t *testing.T, ds *protocol.DeviceState, pols map[string]*protocol.Policy) *devHarness {
	t.Helper()
	x := &devHarness{t: t}
	x.panel = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/agent/device" || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&x.last)
		_ = json.NewEncoder(w).Encode(x.reply)
	}))
	t.Cleanup(x.panel.Close)
	x.c = &core{panel: x.panel.URL, token: "agent", log: zap.NewNop(), client: x.panel.Client(), started: time.Now(),
		rl: newRateLimiter(), bots: newBotVerifier(), queue: make(chan protocol.Request, 1000), counters: map[counterKey]*protocol.Counter{}}
	x.h = &Handler{core: x.c, log: zap.NewNop()}
	x.setState(ds, pols)
	return x
}

func (x *devHarness) setState(ds *protocol.DeviceState, pols map[string]*protocol.Policy) {
	pub, _, _ := ed25519.GenerateKey(nil)
	hosts := map[string]string{}
	for id := range pols {
		hosts[id+".lan"] = id
	}
	st, err := safeCompile(&protocol.State{Devices: ds, Policies: pols, Hosts: hosts, SessionKey: base64.StdEncoding.EncodeToString(pub),
		ChallengeSecret: "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"}, nil)
	if err != nil {
		x.t.Fatal(err)
	}
	x.c.state.Store(st)
}

func (x *devHarness) do(method, host, path, ip string, body string) *httptest.ResponseRecorder {
	x.t.Helper()
	r := httptest.NewRequest(method, "https://"+host+path, strings.NewReader(body))
	r.RemoteAddr = ip + ":40000"
	if strings.Contains(ip, ":") {
		r.RemoteAddr = "[" + ip + "]:40000"
	}
	w := httptest.NewRecorder()
	next := handlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		_, _ = io.WriteString(w, "upstream")
		return nil
	})
	if err := x.h.ServeHTTP(w, r, next); err != nil {
		x.t.Fatalf("ServeHTTP: %v", err)
	}
	return w
}

type handlerFunc func(http.ResponseWriter, *http.Request) error

func (f handlerFunc) ServeHTTP(w http.ResponseWriter, r *http.Request) error { return f(w, r) }

func devPolicy(id, mode string, auth bool, groups ...string) *protocol.Policy {
	return &protocol.Policy{ID: id, Name: id, Enabled: true, Devices: protocol.DevicePolicy{Mode: mode, Groups: groups},
		Auth: protocol.AuthPolicy{Enabled: auth, SessionHours: 8}}
}

func passed(w *httptest.ResponseRecorder) bool {
	return w.Code == 200 && w.Body.String() == "upstream"
}

func loginAsked(w *httptest.ResponseRecorder) bool {
	return w.Code == http.StatusUnauthorized || w.Code == http.StatusFound || w.Code == http.StatusSeeOther
}

func TestDeviceModes(t *testing.T) {
	now := time.Now().Unix()
	ds := &protocol.DeviceState{Until: now + 300, IPv6Prefix: 64, Addrs: []protocol.DeviceAddr{
		{Net: "192.0.2.5/32", Device: "d1", Name: "PC 1", Groups: []string{"Vertrieb"}, Until: now + 300},
		{Net: "2001:db8:1:2::/64", Device: "d1", Name: "PC 1", Groups: []string{"Vertrieb"}, Until: now + 300},
		{Net: "192.0.2.6/32", Device: "d2", Name: "PC 2", Until: now - 5}, // expired
	}}
	pols := map[string]*protocol.Policy{
		"only":   devPolicy("only", protocol.DeviceModeOnly, false),
		"onlyau": devPolicy("onlyau", protocol.DeviceModeOnly, true),
		"grp":    devPolicy("grp", protocol.DeviceModeOnly, false, "Admins"),
		"and":    devPolicy("and", protocol.DeviceModeAnd, true),
		"or":     devPolicy("or", protocol.DeviceModeOr, true),
		"ornoau": devPolicy("ornoau", protocol.DeviceModeOr, false),
		"off":    devPolicy("off", protocol.DeviceModeOff, false),
	}
	pols["onlyau"].PathRules = []protocol.PathRule{{ID: "r1", Name: "Admin", Enabled: true, Paths: []string{"/admin/"}, Auth: "on"}}
	x := newDevHarness(t, ds, pols)

	cases := []struct {
		host, path, ip string
		want           string // pass | login | block
	}{
		{"only.lan", "/", "192.0.2.5", "pass"},
		{"only.lan", "/", "192.0.2.9", "block"},
		{"only.lan", "/", "192.0.2.6", "block"}, // address approval expired
		{"only.lan", "/", "2001:db8:1:2:ffff::1", "pass"},
		{"only.lan", "/", "2001:db8:1:3::1", "block"},
		{"only.lan", "/.well-known/acme-challenge/abcdefghijklmnopqrstuvwxyz0123456789ABCDEF_", "192.0.2.9", "acme"},
		{"onlyau.lan", "/", "192.0.2.5", "pass"},         // the device replaces the login
		{"onlyau.lan", "/admin/x", "192.0.2.5", "login"}, // a rule with its own login still asks
		{"onlyau.lan", "/admin/x", "192.0.2.9", "block"}, // and still needs the device
		{"grp.lan", "/", "192.0.2.5", "block"},           // device not in the group
		{"and.lan", "/", "192.0.2.5", "login"},           // device and login
		{"and.lan", "/", "192.0.2.9", "block"},
		{"or.lan", "/", "192.0.2.5", "pass"},
		{"or.lan", "/", "192.0.2.9", "login"},     // no device: the login decides
		{"ornoau.lan", "/", "192.0.2.9", "block"}, // "or" without a login must not open up
		{"off.lan", "/", "192.0.2.9", "pass"},
	}
	for _, tc := range cases {
		w := x.do("GET", tc.host, tc.path, tc.ip, "")
		var ok bool
		switch tc.want {
		case "pass":
			ok = passed(w)
		case "login":
			ok = loginAsked(w)
		case "block":
			ok = w.Code == http.StatusForbidden && strings.Contains(w.Body.String(), "Gerät")
		case "acme":
			ok = w.Code != http.StatusForbidden
		}
		if !ok {
			t.Errorf("%s%s from %s: got %d %q, want %s", tc.host, tc.path, tc.ip, w.Code, truncate(w.Body.String(), 80), tc.want)
		}
	}

	// the list ends with its validity (agent cut off from the panel)
	ds2 := *ds
	ds2.Until = now - 1
	x.setState(&ds2, pols)
	if w := x.do("GET", "only.lan", "/", "192.0.2.5", ""); w.Code != http.StatusForbidden {
		t.Errorf("stale device list still trusted: %d", w.Code)
	}
	// no device list at all (feature off in the panel): device policies stay closed
	x.setState(nil, pols)
	if w := x.do("GET", "only.lan", "/", "192.0.2.5", ""); w.Code != http.StatusForbidden {
		t.Errorf("device policy without device list: %d", w.Code)
	}
}

func TestDeviceTestMode(t *testing.T) {
	p := devPolicy("only", protocol.DeviceModeOnly, false)
	p.Test.IP = true
	x := newDevHarness(t, &protocol.DeviceState{Until: time.Now().Unix() + 300}, map[string]*protocol.Policy{"only": p})
	if w := x.do("GET", "only.lan", "/", "192.0.2.9", ""); !passed(w) {
		t.Fatalf("test mode blocked: %d", w.Code)
	}
}

func TestDeviceHeartbeat(t *testing.T) {
	now := time.Now().Unix()
	pols := map[string]*protocol.Policy{"only": devPolicy("only", protocol.DeviceModeOnly, false)}
	x := newDevHarness(t, &protocol.DeviceState{Until: now + 300, IPv6Prefix: 64}, pols)

	if w := x.do("GET", "only.lan", protocol.DevicePath, "192.0.2.5", ""); w.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET heartbeat: %d", w.Code)
	}
	// the heartbeat itself is reachable without an approved device
	x.reply = protocol.DeviceReply{Status: "active", IP: "192.0.2.5", Interval: 60, Valid: 300, Device: "d1", Name: "PC 1", Net: "192.0.2.5/32", Gen: 8}
	w := x.do("POST", "only.lan", protocol.DevicePath, "192.0.2.5", `{"v":1,"token":"sdv1_x","ip":"6.6.6.6","host":"evil"}`)
	if w.Code != 200 {
		t.Fatalf("heartbeat: %d %s", w.Code, w.Body.String())
	}
	var res map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &res)
	if res["status"] != "active" || res["ip"] != "192.0.2.5" || res["net"] != nil || res["device"] != nil {
		t.Errorf("heartbeat answer: %v", res)
	}
	// the agent sets the address and site, not the client
	if x.last.IP != "192.0.2.5" || x.last.Host != "only.lan" || x.last.Token != "sdv1_x" {
		t.Errorf("relayed report: %+v", x.last)
	}
	// immediate access before the next state arrives
	if w := x.do("GET", "only.lan", "/", "192.0.2.5", ""); !passed(w) {
		t.Errorf("approved address not admitted right away: %d", w.Code)
	}
	if w := x.do("GET", "only.lan", "/", "192.0.2.7", ""); w.Code != http.StatusForbidden {
		t.Errorf("other address admitted: %d", w.Code)
	}
	// a state built after the approval decides alone
	cur := *x.c.state.Load().raw
	ds2 := *cur.Devices
	ds2.Gen = 7 // the reply carried gen 8: still older
	cur.Devices = &ds2
	rs2, _ := safeCompile(&cur, nil)
	x.c.state.Store(rs2)
	if w := x.do("GET", "only.lan", "/", "192.0.2.5", ""); !passed(w) {
		t.Errorf("overlay ignored while the state predates the approval: %d", w.Code)
	}
	ds3 := ds2
	ds3.Gen = 8
	cur.Devices = &ds3
	rs3, _ := safeCompile(&cur, nil)
	x.c.state.Store(rs3)
	if w := x.do("GET", "only.lan", "/", "192.0.2.5", ""); w.Code != http.StatusForbidden {
		t.Errorf("overlay still used after a newer state without the address: %d", w.Code)
	}
	// rejected reports
	for status, code := range map[string]int{"unknown": 401, "off": 403, "limited": 429, "pending": 200, "disabled": 200, "weird": 502} {
		x.reply = protocol.DeviceReply{Status: status, Retry: 60}
		if w := x.do("POST", "only.lan", protocol.DevicePath, "192.0.2.8", `{"v":1,"token":"sdv1_y"}`); w.Code != code {
			t.Errorf("status %s: HTTP %d, want %d", status, w.Code, code)
		}
	}
	if _, ok := x.c.devOverlay.Load("192.0.2.8/32"); ok {
		t.Error("non-active reply approved the address")
	}
	// banned addresses cannot report
	st := x.c.state.Load()
	x.setState(st.raw.Devices, pols)
	raw := *x.c.state.Load().raw
	raw.Bans = []protocol.Ban{{IP: "192.0.2.66"}}
	rs, _ := safeCompile(&raw, nil)
	x.c.state.Store(rs)
	x.reply = protocol.DeviceReply{Status: "active", Net: "192.0.2.66/32", Valid: 300}
	if w := x.do("POST", "only.lan", protocol.DevicePath, "192.0.2.66", `{"v":1,"token":"sdv1_z"}`); w.Code == 200 {
		t.Error("banned address reported")
	}
	// feature off: no device list in the state
	x.setState(nil, pols)
	if w := x.do("POST", "only.lan", protocol.DevicePath, "192.0.2.5", `{}`); w.Code != http.StatusForbidden {
		t.Errorf("feature off: %d", w.Code)
	}
	// overlay entries expire
	x.c.devOverlay.Store("192.0.2.70/32", devOverlay{entry: devEntry{members: []devMember{{name: "x"}}}, until: now - 1, at: now})
	x.c.gcDevices(now)
	if _, ok := x.c.devOverlay.Load("192.0.2.70/32"); ok {
		t.Error("expired overlay entry kept")
	}
}

func TestCompileDevicesNormalises(t *testing.T) {
	rs := &runtimeState{}
	compileDevices(rs, &protocol.DeviceState{Until: 1, IPv6Prefix: 64, Addrs: []protocol.DeviceAddr{
		{Net: "2001:db8::1/128", Name: "a"}, // narrower entry is widened to /64
		{Net: "2001:db8::/64", Name: "b"},   // same network: merged
		{Net: "::ffff:192.0.2.1/128", Name: "c"},
		{Net: "garbage", Name: "d"},
	}})
	if len(rs.devices) != 2 {
		t.Fatalf("entries: %v", rs.devices)
	}
	for k, e := range rs.devices {
		switch k.String() {
		case "2001:db8::/64":
			if len(e.members) != 2 || e.name() != "a (+1)" {
				t.Errorf("merged entry: %+v", e)
			}
		case "192.0.2.1/32":
		default:
			t.Errorf("unexpected key %s", k)
		}
	}
}

// Audit H-12: two devices behind one address keep their own groups and
// validity – the expired "admins" approval of one device must not live on
// through the still valid "staff" approval of the other.
func TestDeviceGroupsPerDevice(t *testing.T) {
	now := time.Now().Unix()
	rs := &runtimeState{}
	compileDevices(rs, &protocol.DeviceState{Until: now + 3600, Addrs: []protocol.DeviceAddr{
		{Net: "198.51.100.7/32", Name: "laptop", Groups: []string{"admins"}, Until: now - 10},
		{Net: "198.51.100.7/32", Name: "phone", Groups: []string{"staff"}, Until: now + 600},
	}})
	rs.raw = &protocol.State{Devices: &protocol.DeviceState{Until: now + 3600}}
	rs.devUntil = now + 3600
	c := &core{}
	a := netip.MustParseAddr("198.51.100.7")
	if _, ok := c.deviceFor(rs, a, []string{"admins"}, now); ok {
		t.Error("expired admins approval still accepted")
	}
	e, ok := c.deviceFor(rs, a, []string{"staff"}, now)
	if !ok || e.name() != "phone" {
		t.Errorf("staff device: %v %q", ok, e.name())
	}
	if e, ok := c.deviceFor(rs, a, nil, now); !ok || e.name() != "phone" {
		t.Errorf("any group: %v %q", ok, e.name())
	}
	if _, ok := c.deviceFor(rs, a, []string{"staff"}, now+700); ok {
		t.Error("expired staff approval accepted")
	}
}
