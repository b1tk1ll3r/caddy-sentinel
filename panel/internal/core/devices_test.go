package core

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/b1tk1ll3r/caddy-sentinel/panel/internal/store"
	"github.com/b1tk1ll3r/caddy-sentinel/sentinel/protocol"
)

func devicesOn(t *testing.T, p *testPanel, admin string) {
	t.Helper()
	if c, b := p.do(admin, "PUT", "/api/devices/settings", `{"enabled":true,"interval":60,"valid":300,"ipv6_prefix":64,"keep_addrs":4}`); c != 200 {
		t.Fatalf("settings: %d %s", c, b)
	}
}

func createDevice(t *testing.T, p *testPanel, admin, name string, groups ...string) (id, token string) {
	t.Helper()
	g, _ := json.Marshal(groups)
	c, b := p.do(admin, "POST", "/api/devices", `{"name":"`+name+`","groups":`+string(g)+`}`)
	if c != 200 {
		t.Fatalf("create device: %d %s", c, b)
	}
	var res struct{ ID, Token string }
	_ = json.Unmarshal([]byte(b), &res)
	if !validDeviceToken(res.Token) {
		t.Fatalf("token format: %q", res.Token)
	}
	return res.ID, res.Token
}

func report(p *testPanel, token, ip string) *protocol.DeviceReply {
	return p.e.DeviceReport(protocol.DeviceReport{V: 1, Token: token, Hostname: "pc1", OS: "windows", Version: "1.4.0", IP: ip, Host: "wiki.lan", Inst: LocalInstance})
}

func stateDevices(t *testing.T, p *testPanel) *protocol.DeviceState {
	t.Helper()
	st, _ := p.e.BuildState()
	return st.Devices
}

func TestDeviceOffAndValidation(t *testing.T) {
	p := newTestPanel(t)
	admin := p.session("root", "admin")
	if r := report(p, newDeviceToken(), "192.0.2.10"); r.Status != "off" {
		t.Fatalf("feature off: %+v", r)
	}
	if st := stateDevices(t, p); st != nil {
		t.Fatalf("state without feature: %+v", st)
	}
	for _, bad := range []string{
		`{"enabled":true,"interval":5,"valid":300}`,
		`{"enabled":true,"interval":60,"valid":90}`,
		`{"enabled":true,"interval":60,"valid":300,"ipv6_prefix":32}`,
		`{"enabled":true,"interval":60,"valid":300,"keep_addrs":99}`,
	} {
		if c, _ := p.do(admin, "PUT", "/api/devices/settings", bad); c != 400 {
			t.Errorf("%s accepted: %d", bad, c)
		}
	}
	// policy: unknown mode rejected
	pol := &PolicyDoc{Policy: protocol.Policy{Name: "Geräte"}}
	pol.Devices.Mode = "maybe"
	if err := p.e.SavePolicy(pol, false); err == nil {
		t.Error("unknown device mode accepted")
	}
	// viewers and editors cannot manage devices
	for _, role := range []string{"viewer", "editor"} {
		tok := p.session("u-"+role, role)
		if c, _ := p.do(tok, "POST", "/api/devices", `{"name":"x"}`); c != 403 {
			t.Errorf("%s create device: %d", role, c)
		}
		if c, _ := p.do(tok, "POST", "/api/devices/enroll-key", ``); c != 403 {
			t.Errorf("%s enroll key: %d", role, c)
		}
	}
}

func TestDeviceTokenFlow(t *testing.T) {
	p := newTestPanel(t)
	admin := p.session("root", "admin")
	devicesOn(t, p, admin)
	id, tok := createDevice(t, p, admin, "Laptop Müller", "Vertrieb")

	before := stateDevices(t, p).Gen
	r := report(p, tok, "198.51.100.7")
	if r.Gen <= before {
		t.Errorf("approval generation not ahead of the old state: %d <= %d", r.Gen, before)
	}
	if g := stateDevices(t, p).Gen; g < r.Gen {
		t.Errorf("new state generation %d older than the approval %d", g, r.Gen)
	}
	if r.Status != "active" || r.Net != "198.51.100.7/32" || r.Interval != 60 || r.Valid != 300 || r.Name != "Laptop Müller" || len(r.Groups) != 1 {
		t.Fatalf("active report: %+v", r)
	}
	ds := stateDevices(t, p)
	if ds == nil || len(ds.Addrs) != 1 || ds.Addrs[0].Net != "198.51.100.7/32" || ds.Addrs[0].Device != id || ds.Addrs[0].Groups[0] != "Vertrieb" {
		t.Fatalf("state: %+v", ds)
	}
	now := time.Now().Unix()
	if ds.Until < now+290 || ds.Until > now+310 || ds.Addrs[0].Until < now+290 {
		t.Fatalf("validity: until=%d addr=%d now=%d", ds.Until, ds.Addrs[0].Until, now)
	}
	// IPv6 is approved as /64
	r = report(p, tok, "2001:db8:1:2:aaaa:bbbb:cccc:dddd")
	if r.Status != "active" || r.Net != "2001:db8:1:2::/64" {
		t.Fatalf("v6: %+v", r)
	}
	if ds := stateDevices(t, p); len(ds.Addrs) != 2 {
		t.Fatalf("two families: %+v", ds.Addrs)
	}
	// a new address is logged once, refreshing reports are not
	report(p, tok, "198.51.100.7")
	var n int
	_ = p.e.Store.DB.QueryRow(`SELECT COUNT(*) FROM access_log WHERE result='device'`).Scan(&n)
	if n != 2 {
		t.Errorf("access log entries: %d, want 2", n)
	}
	// keep at most 4 addresses per family
	for i := 1; i <= 6; i++ {
		report(p, tok, fmt.Sprintf("203.0.113.%d", i))
	}
	v4 := 0
	for _, a := range stateDevices(t, p).Addrs {
		if !strings.Contains(a.Net, ":") {
			v4++
		}
	}
	if v4 != 4 {
		t.Errorf("v4 addresses kept: %d, want 4", v4)
	}

	// disabling withdraws every address at once
	if c, b := p.do(admin, "POST", "/api/devices/"+id+"/disable", ``); c != 200 {
		t.Fatalf("disable: %d %s", c, b)
	}
	if ds := stateDevices(t, p); len(ds.Addrs) != 0 {
		t.Fatalf("disabled device still in state: %+v", ds.Addrs)
	}
	if r := report(p, tok, "198.51.100.7"); r.Status != "disabled" || r.Net != "" {
		t.Fatalf("disabled report: %+v", r)
	}
	if ds := stateDevices(t, p); len(ds.Addrs) != 0 {
		t.Fatal("report of a disabled device approved an address")
	}
	// enable + new token: the old token stops working
	p.do(admin, "POST", "/api/devices/"+id+"/enable", ``)
	c, b := p.do(admin, "POST", "/api/devices/"+id+"/token", ``)
	var nt struct{ Token string }
	_ = json.Unmarshal([]byte(b), &nt)
	if c != 200 || !validDeviceToken(nt.Token) {
		t.Fatalf("new token: %d %s", c, b)
	}
	if r := report(p, tok, "198.51.100.7"); r.Status != "unknown" {
		t.Fatalf("old token after renewal: %+v", r)
	}
	if r := report(p, nt.Token, "198.51.100.7"); r.Status != "active" {
		t.Fatalf("new token: %+v", r)
	}
	// list for the panel: no token hash
	c, b = p.do(admin, "GET", "/api/devices", ``)
	if c != 200 || strings.Contains(b, hashHex(nt.Token)) || !strings.Contains(b, "Laptop Müller") {
		t.Fatalf("list: %d %s", c, b)
	}
	// delete
	if c, _ := p.do(admin, "DELETE", "/api/devices/"+id, ``); c != 200 {
		t.Fatal("delete")
	}
	if r := report(p, nt.Token, "198.51.100.7"); r.Status != "unknown" {
		t.Fatalf("deleted device: %+v", r)
	}
}

func TestDeviceEnrollKey(t *testing.T) {
	p := newTestPanel(t)
	admin := p.session("root", "admin")
	devicesOn(t, p, admin)
	tok := newDeviceToken()
	// without a key configured, unknown tokens stay unknown
	if r := p.e.DeviceReport(protocol.DeviceReport{Token: tok, EnrollKey: "whatever", IP: "192.0.2.50"}); r.Status != "unknown" {
		t.Fatalf("no key configured: %+v", r)
	}
	c, b := p.do(admin, "POST", "/api/devices/enroll-key", ``)
	var k struct{ Key string }
	_ = json.Unmarshal([]byte(b), &k)
	if c != 200 || !strings.HasPrefix(k.Key, "sdk_") {
		t.Fatalf("enroll key: %d %s", c, b)
	}
	if _, b := p.do(admin, "GET", "/api/devices", ``); strings.Contains(b, k.Key) || strings.Contains(b, hashHex(k.Key)) {
		t.Fatal("enrolment key or its hash in the list")
	}
	if r := p.e.DeviceReport(protocol.DeviceReport{Token: tok, EnrollKey: "sdk_wrong", IP: "192.0.2.50"}); r.Status != "unknown" {
		t.Fatalf("wrong key: %+v", r)
	}
	r := p.e.DeviceReport(protocol.DeviceReport{Token: tok, EnrollKey: k.Key, Name: "PC-\x1b[31mEvil‮", Hostname: "pc-17", IP: "192.0.2.50", Host: "wiki.lan"})
	if r.Status != "pending" || r.Net != "" {
		t.Fatalf("enrol: %+v", r)
	}
	ds, _ := p.e.Store.Devices()
	if len(ds) != 1 || ds[0].Status != store.DevicePending || ds[0].Enrolled != "key" || strings.ContainsAny(ds[0].Name, "\x1b‮") {
		t.Fatalf("pending device: %+v", ds)
	}
	if st := stateDevices(t, p); len(st.Addrs) != 0 {
		t.Fatal("pending device approved")
	}
	evs, _ := p.e.Store.Events(store.EventFilter{Types: []string{"device"}, Limit: 10})
	if len(evs) != 1 {
		t.Fatalf("pending event: %d", len(evs))
	}
	// second report: still pending, no second device
	if r := p.e.DeviceReport(protocol.DeviceReport{Token: tok, EnrollKey: k.Key, IP: "192.0.2.50"}); r.Status != "pending" {
		t.Fatalf("pending again: %+v", r)
	}
	if n, _ := p.e.Store.CountDevices(store.DevicePending); n != 1 {
		t.Fatalf("pending devices: %d", n)
	}
	if c, _ := p.do(admin, "POST", "/api/devices/"+ds[0].ID+"/approve", ``); c != 200 {
		t.Fatal("approve")
	}
	if r := p.e.DeviceReport(protocol.DeviceReport{Token: tok, IP: "192.0.2.50"}); r.Status != "active" {
		t.Fatalf("approved: %+v", r)
	}
	// deleting the key stops new registrations
	p.do(admin, "DELETE", "/api/devices/enroll-key", ``)
	if r := p.e.DeviceReport(protocol.DeviceReport{Token: newDeviceToken(), EnrollKey: k.Key, IP: "192.0.2.51"}); r.Status != "unknown" {
		t.Fatalf("deleted key: %+v", r)
	}
	// registrations per address are limited
	c, b = p.do(admin, "POST", "/api/devices/enroll-key", ``)
	_ = json.Unmarshal([]byte(b), &k)
	limited := false
	for i := 0; i < deviceEnrollsPerIP+2; i++ {
		if r := p.e.DeviceReport(protocol.DeviceReport{Token: newDeviceToken(), EnrollKey: k.Key, IP: "192.0.2.99"}); r.Status == "limited" {
			limited = true
		}
	}
	if !limited {
		t.Error("registrations from one address not limited")
	}
}

func TestDeviceFailLimit(t *testing.T) {
	p := newTestPanel(t)
	admin := p.session("root", "admin")
	devicesOn(t, p, admin)
	_, tok := createDevice(t, p, admin, "PC")
	for i := 0; i < deviceFailsPerIP; i++ {
		if r := report(p, newDeviceToken(), "2001:db8:5::1"); r.Status != "unknown" {
			t.Fatalf("attempt %d: %+v", i, r)
		}
	}
	// the /64 is locked out, also for a valid token; other networks are not
	if r := report(p, tok, "2001:db8:5::2"); r.Status != "limited" || r.Retry == 0 {
		t.Fatalf("after failures: %+v", r)
	}
	if r := report(p, tok, "2001:db8:6::1"); r.Status != "active" {
		t.Fatalf("other network: %+v", r)
	}
	if r := report(p, "garbage", "192.0.2.1"); r.Status != "unknown" {
		t.Fatalf("garbage token: %+v", r)
	}
}

func TestDeviceWarningsAndTrace(t *testing.T) {
	p := newTestPanel(t)
	admin := p.session("root", "admin")
	pol := &PolicyDoc{Policy: protocol.Policy{Name: "Intern", Enabled: true}, Hosts: []string{"intern.lan"}}
	pol.Devices.Mode = protocol.DeviceModeOnly
	if err := p.e.SavePolicy(pol, true); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, w := range p.e.deviceWarnings("") {
		found = found || (w.Severity == 3 && strings.Contains(w.Title, "Intern"))
	}
	if !found {
		t.Error("no warning for a device policy with the feature off")
	}
	// an agent without device support lets device policies through: critical
	p.e.agents.update(protocol.AgentStatus{ID: "a1", Version: "1.3.1"}, "127.0.0.1", LocalInstance)
	old := false
	for _, w := range p.e.deviceWarnings("") {
		old = old || (w.Severity == 4 && strings.Contains(w.Title, "kennt die Geräte-Freigabe nicht"))
	}
	if !old {
		t.Error("no warning for an old agent")
	}
	devicesOn(t, p, admin)
	_, tok := createDevice(t, p, admin, "PC")
	report(p, tok, "192.0.2.77")
	if name, ok := p.e.deviceApproved("192.0.2.77", nil); !ok || name != "PC" {
		t.Errorf("deviceApproved: %q %v", name, ok)
	}
	if _, ok := p.e.deviceApproved("192.0.2.78", nil); ok {
		t.Error("other address approved")
	}
	if _, ok := p.e.deviceApproved("192.0.2.77", []string{"Admins"}); ok {
		t.Error("group filter ignored")
	}
}
