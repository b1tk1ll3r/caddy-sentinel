package cli

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/b1tk1ll3r/caddy-sentinel/client/internal/device"
)

func tok(t *testing.T) string {
	t.Helper()
	s, err := device.NewToken()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func code(err error) int {
	var ee *exitErr
	if errors.As(err, &ee) {
		return ee.code
	}
	if err != nil {
		return exitError
	}
	return exitOK
}

func TestParseInstallArgsPairs(t *testing.T) {
	t1, t2 := tok(t), tok(t)
	cases := []struct {
		name string
		args []string
		want []serverArg
	}{
		{"single", []string{"--url", "https://a.firma.de/", "--token", t1},
			[]serverArg{{"https://a.firma.de", credential{Token: t1}}}},
		{"equals and single dash", []string{"-url=https://a", "-key=K1"},
			[]serverArg{{"https://a", credential{Key: "K1"}}}},
		{"each own", []string{"--url", "https://a", "--token", t1, "--url", "https://b", "--key", "K"},
			[]serverArg{{"https://a", credential{Token: t1}}, {"https://b", credential{Key: "K"}}}},
		{"last one applies", []string{"--url", "https://a", "--token", t1, "--url", "https://b", "--url", "https://c", "--token", t2},
			[]serverArg{{"https://a", credential{Token: t1}}, {"https://b", credential{Token: t1}}, {"https://c", credential{Token: t2}}}},
		{"credential first", []string{"--key", "K", "--url", "https://a", "--url", "https://b"},
			[]serverArg{{"https://a", credential{Key: "K"}}, {"https://b", credential{Key: "K"}}}},
		{"credential at the end", []string{"--url", "https://a", "--url", "https://b", "--token", t1},
			[]serverArg{{"https://a", credential{Token: t1}}, {"https://b", credential{Token: t1}}}},
		{"options mixed in", []string{"--name", "PC-1", "--url", "https://a", "--allow-http", "--token", t1, "--ca-file", "/x.pem", "--log-level", "DEBUG"},
			[]serverArg{{"https://a", credential{Token: t1}}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ia, err := parseInstallArgs(c.args)
			if err != nil {
				t.Fatal(err)
			}
			if len(ia.Servers) != len(c.want) {
				t.Fatalf("servers = %+v", ia.Servers)
			}
			for i := range c.want {
				if ia.Servers[i] != c.want[i] {
					t.Errorf("server %d = %+v, want %+v", i, ia.Servers[i], c.want[i])
				}
			}
		})
	}
	ia, _ := parseInstallArgs([]string{"--name", "PC-1", "--url", "http://a", "--allow-http", "--token", t1, "--ca-file", "/x.pem", "--log-level", "DEBUG"})
	if ia.Name != "PC-1" || !ia.NameSet || !ia.AllowHTTP || ia.CAFile != "/x.pem" || ia.LogLevel != "debug" {
		t.Errorf("options = %+v", ia)
	}
	// update mode: no --url at all
	if ia, err := parseInstallArgs([]string{"--name", "X"}); err != nil || len(ia.Servers) != 0 {
		t.Errorf("update mode: %+v %v", ia, err)
	}
}

func TestParseInstallArgsErrors(t *testing.T) {
	t1 := tok(t)
	for _, args := range [][]string{
		{"--url", "https://a"},                              // no credential
		{"--url"},                                           // missing value
		{"--url", "http://a", "--token", t1},                // http without --allow-http
		{"--url", "https://a", "--token", "sdv1_x"},         // bad token
		{"--url", "https://a", "--token", t1, "--key", "K"}, // two credentials
		{"--token", t1, "--key", "K", "--url", "https://a"},
		{"--token", t1},                                              // credential without url
		{"--url", "https://a", "--url", "https://a/", "--token", t1}, // duplicate
		{"--url", "https://a", "--token", t1, "--bogus"},
		{"--url", "https://a", "--token", t1, "stray"},
		{"--url", "https://a", "--key", "has space"},
		{"--url", "https://a", "--token", t1, "--log-level", "loud"},
		{"--url", "https://a", "--token", t1, "--allow-http=maybe"},
	} {
		if _, err := parseInstallArgs(args); code(err) != exitUsage {
			t.Errorf("%q: err = %v (code %d), want usage error", args, err, code(err))
		}
	}
}

func TestBuildConfigTokens(t *testing.T) {
	t1, old := tok(t), tok(t)
	existing := &device.Config{Servers: []device.Server{
		{URL: "https://a.firma.de", Token: old, EnrollKey: "K"},
		{URL: "https://x.firma.de", Token: tok(t)},
	}, Name: "OLD"}

	// --key for a known URL keeps its token; a second URL with the same key
	// shares it; an explicit --token wins
	ia, _ := parseInstallArgs([]string{"--url", "https://a.firma.de", "--key", "K", "--url", "https://b.firma.de", "--url", "https://c.firma.de", "--token", t1})
	cfg, ca, notes, err := buildConfig(ia, existing, "/etc/sentinel-device/ca.pem")
	if err != nil {
		t.Fatal(err)
	}
	if ca != nil || cfg.CAFile != "" || cfg.Name != "" || cfg.LogLevel != "info" {
		t.Errorf("cfg = %+v", cfg)
	}
	if len(cfg.Servers) != 3 ||
		cfg.Servers[0].Token != old || cfg.Servers[0].EnrollKey != "K" ||
		cfg.Servers[1].Token != old || cfg.Servers[1].EnrollKey != "K" ||
		cfg.Servers[2].Token != t1 || cfg.Servers[2].EnrollKey != "" {
		t.Fatalf("servers = %+v", cfg.Servers)
	}
	if !strings.Contains(strings.Join(notes, "\n"), "beibehalten") {
		t.Errorf("notes = %q", notes)
	}

	// same key, new URL: the token of the server with that key is reused
	ia, _ = parseInstallArgs([]string{"--url", "https://neu.firma.de", "--key", "K"})
	cfg, _, _, _ = buildConfig(ia, existing, "")
	if cfg.Servers[0].Token != old {
		t.Errorf("token for same key not reused: %+v", cfg.Servers)
	}

	// new key without history: fresh token, shared by both URLs
	ia, _ = parseInstallArgs([]string{"--key", "NEW", "--url", "https://p.firma.de", "--url", "https://q.firma.de"})
	cfg, _, notes, _ = buildConfig(ia, nil, "")
	if !device.ValidToken(cfg.Servers[0].Token) || cfg.Servers[0].Token != cfg.Servers[1].Token || cfg.Servers[0].Token == old {
		t.Errorf("new token: %+v", cfg.Servers)
	}
	if !strings.Contains(strings.Join(notes, "\n"), "neues Token") {
		t.Errorf("notes = %q", notes)
	}
	// generated again on a fresh install → different token
	cfg2, _, _, _ := buildConfig(ia, nil, "")
	if cfg2.Servers[0].Token == cfg.Servers[0].Token {
		t.Error("tokens not random")
	}
	// reinstall with the generated config: kept
	cfg3, _, _, _ := buildConfig(ia, cfg, "")
	if cfg3.Servers[0].Token != cfg.Servers[0].Token {
		t.Error("generated token not kept on reinstall")
	}
}

func TestBuildConfigUpdateModeAndCA(t *testing.T) {
	existing := &device.Config{Servers: []device.Server{{URL: "https://a", Token: tok(t)}}, Name: "PC", LogLevel: "info", CAFile: "/etc/sentinel-device/ca.pem"}
	ia, _ := parseInstallArgs(nil)
	if _, _, _, err := buildConfig(ia, nil, ""); code(err) != exitUsage {
		t.Errorf("no url, no config: %v", err)
	}
	ia, _ = parseInstallArgs([]string{"--log-level", "debug"})
	cfg, _, _, err := buildConfig(ia, existing, "/etc/sentinel-device/ca.pem")
	if err != nil || cfg.Servers[0] != existing.Servers[0] || cfg.Name != "PC" || cfg.LogLevel != "debug" || cfg.CAFile != existing.CAFile {
		t.Fatalf("update: %+v %v", cfg, err)
	}
	if existing.LogLevel != "info" {
		t.Error("existing config modified")
	}

	dir := t.TempDir()
	caPath := filepath.Join(dir, "ca.pem")
	os.WriteFile(caPath, selfSignedPEM(t), 0o644)
	ia, _ = parseInstallArgs([]string{"--url", "https://a", "--token", tok(t), "--ca-file", caPath})
	cfg, ca, _, err := buildConfig(ia, nil, "/dest/ca.pem")
	if err != nil || len(ca) == 0 || cfg.CAFile != "/dest/ca.pem" {
		t.Fatalf("ca: %+v %v", cfg, err)
	}
	bad := filepath.Join(dir, "bad.pem")
	os.WriteFile(bad, []byte("junk"), 0o644)
	ia, _ = parseInstallArgs([]string{"--url", "https://a", "--token", tok(t), "--ca-file", bad})
	if _, _, _, err := buildConfig(ia, nil, "/dest/ca.pem"); err == nil {
		t.Error("bad CA accepted")
	}
}

func selfSignedPEM(t *testing.T) []byte {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestMainExitCodes(t *testing.T) {
	var out, errOut bytes.Buffer
	for args, want := range map[string]int{
		"":                        exitUsage,
		"bogus":                   exitUsage,
		"help":                    exitOK,
		"--help":                  exitOK,
		"version":                 exitOK,
		"install --url":           exitUsage,
		"install --url https://a": exitUsage,
		"uninstall --force":       exitUsage,
		"run extra":               exitUsage,
		"once extra":              exitUsage,
		"status extra":            exitUsage,
	} {
		out.Reset()
		errOut.Reset()
		var a []string
		if args != "" {
			a = strings.Fields(args)
		}
		if got := Main(a, &out, &errOut); got != want {
			t.Errorf("Main(%q) = %d, want %d (stderr %q)", args, got, want, errOut.String())
		}
	}
	out.Reset()
	Main([]string{"help"}, &out, &errOut)
	for _, s := range []string{"install", "uninstall", "--purge", "once", "status", "--key", "--token", "Exit-Codes"} {
		if !strings.Contains(out.String(), s) {
			t.Errorf("help lacks %q", s)
		}
	}
}

func TestLineHandler(t *testing.T) {
	type rec struct {
		level slog.Level
		line  string
	}
	var got []rec
	h := newLineHandler(slog.LevelInfo, func(l slog.Level, s string) error {
		got = append(got, rec{l, s})
		return nil
	})
	log := slog.New(h).With("server", "https://a").WithGroup("g")
	log.Debug("hidden")
	log.Info("Meldung", "status", "active", "text", "zwei Worte")
	log.Error("kaputt", slog.Group("x", "y", 1))
	if len(got) != 2 {
		t.Fatalf("records = %+v", got)
	}
	if got[0].line != `Meldung server=https://a g.status=active g.text="zwei Worte"` || got[0].level != slog.LevelInfo {
		t.Errorf("line = %q", got[0].line)
	}
	if got[1].line != "kaputt server=https://a g.x.y=1" || got[1].level != slog.LevelError {
		t.Errorf("line = %q", got[1].line)
	}
	if !h.Enabled(context.Background(), slog.LevelWarn) || h.Enabled(context.Background(), slog.LevelDebug) {
		t.Error("Enabled")
	}
}

func TestPrintResults(t *testing.T) {
	var b bytes.Buffer
	printResults(&b, []device.Result{
		{Server: "https://a", Family: device.IPv4, Status: device.StatusActive, IP: "203.0.113.5"},
		{Server: "https://a", Family: device.IPv6, Status: device.StatusUnreachable, Error: "keine Verbindung über IPv6"},
	})
	s := b.String()
	for _, w := range []string{"SERVER", "FAMILIE", "aktiv", "203.0.113.5", "IPv6", "keine Verbindung"} {
		if !strings.Contains(s, w) {
			t.Errorf("table lacks %q:\n%s", w, s)
		}
	}
}
