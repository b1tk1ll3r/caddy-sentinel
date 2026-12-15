package device

import (
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestToken(t *testing.T) {
	a, err := NewToken()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := NewToken()
	if a == b || !strings.HasPrefix(a, "sdv1_") || len(a) != 5+43 || !ValidToken(a) {
		t.Fatalf("tokens %q %q", a, b)
	}
	for _, bad := range []string{"", "sdv1_", "sdv2_" + a[5:], a + "A", a[:len(a)-1], "sdv1_" + strings.Repeat("+", 43), a + "="} {
		if ValidToken(bad) {
			t.Errorf("ValidToken(%q) = true", bad)
		}
	}
}

func TestNormalizeURL(t *testing.T) {
	ok := map[string]string{
		"https://intranet.firma.de":       "https://intranet.firma.de",
		"https://intranet.firma.de/":      "https://intranet.firma.de",
		"HTTPS://Intranet.Firma.DE:8443/": "https://intranet.firma.de:8443",
		"https://host/app//":              "https://host/app",
		" https://[2001:db8::1]/ ":        "https://[2001:db8::1]",
	}
	for in, want := range ok {
		got, err := NormalizeURL(in, false)
		if err != nil || got != want {
			t.Errorf("NormalizeURL(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "intranet.firma.de", "http://host", "ftp://host", "https://", "https://u:p@host", "https://host/?a=1", "https://host/#x", "https:host"} {
		if got, err := NormalizeURL(bad, false); err == nil {
			t.Errorf("NormalizeURL(%q) = %q, want error", bad, got)
		}
	}
	if got, err := NormalizeURL("http://localhost:8084/", true); err != nil || got != "http://localhost:8084" {
		t.Errorf("allowHTTP: %q %v", got, err)
	}
	if got := EndpointURL("https://a.firma.de/"); got != "https://a.firma.de/.sentinel/device" {
		t.Errorf("EndpointURL = %q", got)
	}
}

func TestConfigSaveLoad(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	tok := testToken(t)
	c := &Config{
		Servers: []Server{{URL: "https://a.firma.de/", Token: tok}, {URL: "https://b.firma.de", Token: tok, EnrollKey: "k-1"}},
		Name:    "PC-123", LogLevel: "debug",
	}
	if err := SaveConfig(path, c); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
			t.Errorf("mode %v", fi.Mode().Perm())
		}
	}
	got, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.Servers[0].URL != "https://a.firma.de" || got.Servers[1].EnrollKey != "k-1" || got.Name != "PC-123" || got.DeviceName() != "PC-123" {
		t.Fatalf("loaded %+v", got)
	}
	data, _ := os.ReadFile(path)
	for _, k := range []string{`"servers"`, `"url"`, `"token"`, `"enroll_key"`, `"name"`, `"ca_file"`, `"allow_http"`, `"log_level"`} {
		if !strings.Contains(string(data), k) {
			t.Errorf("config.json lacks %s:\n%s", k, data)
		}
	}
	// no temp files left behind
	if ents, _ := os.ReadDir(dir); len(ents) != 1 {
		t.Errorf("directory has %d entries", len(ents))
	}
	if (&Config{}).DeviceName() == "" {
		t.Error("empty DeviceName without name")
	}
}

func TestConfigValidate(t *testing.T) {
	tok := testToken(t)
	bad := []*Config{
		{},
		{Servers: []Server{{URL: "http://a", Token: tok}}},
		{Servers: []Server{{URL: "https://a", Token: "sdv1_short"}}},
		{Servers: []Server{{URL: "https://a", Token: tok}, {URL: "https://a/", Token: tok}}},
		{Servers: []Server{{URL: "https://a", Token: tok, EnrollKey: "with space"}}},
		{Servers: []Server{{URL: "https://a", Token: tok}}, LogLevel: "loud"},
		{Servers: []Server{{URL: "https://a", Token: tok}}, Name: strings.Repeat("x", 200)},
	}
	for i, c := range bad {
		if err := c.Validate(); err == nil {
			t.Errorf("case %d: accepted %+v", i, c)
		}
	}
	good := &Config{Servers: []Server{{URL: "http://a", Token: tok}}, AllowHTTP: true}
	if err := good.Validate(); err != nil {
		t.Error(err)
	}
	if _, err := LoadConfig(filepath.Join(t.TempDir(), "missing.json")); !os.IsNotExist(err) {
		t.Errorf("missing file: %v", err)
	}
}

func TestSortAddrs(t *testing.T) {
	in := []string{"fe80::1", "192.168.1.20", "2001:db8::5", "203.0.113.7", "fd00::1", "192.168.1.20", "169.254.1.1"}
	var addrs []netip.Addr
	for _, s := range in {
		addrs = append(addrs, netip.MustParseAddr(s))
	}
	got := strings.Join(sortAddrs(addrs), ",")
	want := "203.0.113.7,2001:db8::5,192.168.1.20,fd00::1,169.254.1.1,fe80::1"
	if got != want {
		t.Errorf("sortAddrs = %s, want %s", got, want)
	}
	for _, a := range LocalIPs() {
		if ip := netip.MustParseAddr(a); ip.IsLoopback() || ip.Zone() != "" {
			t.Errorf("LocalIPs contains %s", a)
		}
	}
}
