//go:build !windows

package cli

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/b1tk1ll3r/caddy-sentinel/client/internal/device"
)

func TestSystemdUnit(t *testing.T) {
	u := systemdUnit("/usr/local/bin/sentinel-device", "/etc/sentinel-device/config.json", "")
	for _, line := range []string{
		"ExecStart=/usr/local/bin/sentinel-device run",
		"Restart=always",
		"RestartSec=10",
		"DynamicUser=yes",
		"StateDirectory=sentinel-device",
		"LoadCredential=config:/etc/sentinel-device/config.json",
		"NoNewPrivileges=yes",
		"ProtectSystem=strict",
		"ProtectHome=yes",
		"PrivateTmp=yes",
		"PrivateDevices=yes",
		"CapabilityBoundingSet=",
		"RestrictAddressFamilies=AF_INET AF_INET6 AF_NETLINK AF_UNIX",
		"SystemCallFilter=@system-service",
		"ProtectKernelTunables=yes",
		"ProtectControlGroups=yes",
		"LockPersonality=yes",
		"MemoryDenyWriteExecute=yes",
		"RestrictNamespaces=yes",
		"WantedBy=multi-user.target",
	} {
		if !strings.Contains(u, "\n"+line+"\n") {
			t.Errorf("unit lacks %q", line)
		}
	}
	if strings.Contains(u, "LoadCredential=ca:") {
		t.Error("CA credential without CA")
	}
	u = systemdUnit("/b", "/c", "/etc/sentinel-device/ca.pem")
	if !strings.Contains(u, "\nLoadCredential=ca:/etc/sentinel-device/ca.pem\n") {
		t.Error("CA credential missing")
	}
}

func TestCredentialPaths(t *testing.T) {
	dir := t.TempDir()
	p := paths{ConfigFile: "/etc/sentinel-device/config.json", StatusFile: "/var/lib/sentinel-device/status.json"}
	t.Setenv("CREDENTIALS_DIRECTORY", dir)
	t.Setenv("STATE_DIRECTORY", "/var/lib/sentinel-device:/other")
	if got := runConfigPath(p); got != p.ConfigFile {
		t.Errorf("without credential file: %s", got)
	}
	os.WriteFile(filepath.Join(dir, "config"), []byte("{}"), 0o600)
	os.WriteFile(filepath.Join(dir, "ca"), []byte("x"), 0o600)
	if got := runConfigPath(p); got != filepath.Join(dir, "config") {
		t.Errorf("credential: %s", got)
	}
	if got := runCAPath(p, &device.Config{CAFile: "/etc/sentinel-device/ca.pem"}); got != filepath.Join(dir, "ca") {
		t.Errorf("CA credential: %s", got)
	}
	if got := runCAPath(p, &device.Config{}); got != "" {
		t.Errorf("CA without ca_file: %s", got)
	}
	if got := statusWritePath(p); got != "/var/lib/sentinel-device/status.json" {
		t.Errorf("status path: %s", got)
	}
}

// TestInstallFlow runs install → once → status → uninstall under a scratch
// root with a systemctl stub. It needs root (install checks it).
func TestInstallFlow(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	root := t.TempDir()
	t.Setenv(testRootEnv, root)
	stub := filepath.Join(root, "stubbin")
	os.MkdirAll(stub, 0o755)
	log := filepath.Join(root, "systemctl.log")
	os.WriteFile(filepath.Join(stub, "systemctl"), []byte("#!/bin/sh\necho \"$*\" >> "+log+"\n"), 0o755)
	t.Setenv("PATH", stub+":"+os.Getenv("PATH"))
	os.MkdirAll(filepath.Join(root, "run/systemd/system"), 0o755)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req device.Request
		json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		if req.EnrollKey == "K" && device.ValidToken(req.Token) {
			w.Write([]byte(`{"status":"active","ip":"127.0.0.1","interval":60,"valid":300}`))
			return
		}
		w.WriteHeader(401)
		w.Write([]byte(`{"status":"unknown"}`))
	}))
	defer srv.Close()

	var out, errOut bytes.Buffer
	if c := Main([]string{"install", "--url", srv.URL, "--key", "K", "--allow-http", "--name", "TEST-PC"}, &out, &errOut); c != 0 {
		t.Fatalf("install = %d\n%s\n%s", c, out.String(), errOut.String())
	}
	p := currentPaths()
	cfg, err := device.LoadConfig(p.ConfigFile)
	if err != nil || cfg.Name != "TEST-PC" || cfg.Servers[0].EnrollKey != "K" {
		t.Fatalf("config: %+v %v", cfg, err)
	}
	if fi, _ := os.Stat(p.ConfigDir); fi.Mode().Perm() != 0o700 {
		t.Errorf("config dir mode %v", fi.Mode().Perm())
	}
	if fi, err := os.Stat(p.BinFile); err != nil || fi.Mode().Perm() != 0o755 {
		t.Fatalf("binary: %v", err)
	}
	if !strings.Contains(out.String(), "aktiv") {
		t.Errorf("first report missing:\n%s", out.String())
	}
	calls, _ := os.ReadFile(log)
	if string(calls) != "daemon-reload\nenable sentinel-device.service\nrestart sentinel-device.service\n" {
		t.Errorf("systemctl calls:\n%s", calls)
	}

	// reinstall keeps the generated token
	out.Reset()
	if c := Main([]string{"install", "--url", srv.URL + "/", "--key", "K", "--allow-http"}, &out, &errOut); c != 0 {
		t.Fatalf("reinstall = %d: %s", c, errOut.String())
	}
	cfg2, _ := device.LoadConfig(p.ConfigFile)
	if cfg2.Servers[0].Token != cfg.Servers[0].Token {
		t.Error("token changed on reinstall")
	}

	out.Reset()
	if c := Main([]string{"once"}, &out, &errOut); c != 0 {
		t.Errorf("once = %d: %s", c, out.String())
	}
	// status: no service ran → no file yet
	if c := Main([]string{"status"}, &out, &errOut); c != exitError {
		t.Errorf("status without file = %d", c)
	}

	os.WriteFile(log, nil, 0o644)
	if c := Main([]string{"uninstall", "--purge"}, &out, &errOut); c != 0 {
		t.Fatalf("uninstall = %d: %s", c, errOut.String())
	}
	for _, f := range []string{p.BinFile, p.UnitFile, p.ConfigDir} {
		if _, err := os.Stat(f); !os.IsNotExist(err) {
			t.Errorf("%s still exists", f)
		}
	}
	calls, _ = os.ReadFile(log)
	if string(calls) != "disable --now sentinel-device.service\ndaemon-reload\n" {
		t.Errorf("systemctl calls on uninstall:\n%s", calls)
	}
}
