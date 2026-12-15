//go:build !windows

package cli

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/b1tk1ll3r/caddy-sentinel/client/internal/device"
)

const (
	exeName   = "sentinel-device"
	adminHint = "Root-Rechte nötig (mit sudo ausführen)"
	unitName  = "sentinel-device.service"
	// testRootEnv prefixes every absolute path (practical tests in a scratch
	// directory). Not for production use.
	testRootEnv = "SENTINEL_DEVICE_TEST_ROOT"
)

func currentPaths() paths {
	root := os.Getenv(testRootEnv)
	j := func(p string) string { return filepath.Join(root, p) }
	return paths{
		ConfigDir:  j("/etc/sentinel-device"),
		ConfigFile: j("/etc/sentinel-device/config.json"),
		CAFile:     j("/etc/sentinel-device/ca.pem"),
		StatusFile: j("/var/lib/sentinel-device/status.json"),
		BinDir:     j("/usr/local/bin"),
		BinFile:    j("/usr/local/bin/sentinel-device"),
		UnitFile:   j("/etc/systemd/system/" + unitName),
		// DynamicUser keeps the state in /var/lib/private/… behind a symlink
		StateDirs: []string{j("/var/lib/sentinel-device"), j("/var/lib/private/sentinel-device")},
	}
}

func isAdmin() bool { return os.Geteuid() == 0 }

// runConfigPath prefers the systemd credential (LoadCredential=config:…):
// the service runs as a dynamic user that cannot read /etc/sentinel-device.
func runConfigPath(p paths) string {
	if f := systemdCredential("config"); f != "" {
		return f
	}
	return p.ConfigFile
}

func runCAPath(_ paths, cfg *device.Config) string {
	if cfg.CAFile == "" {
		return ""
	}
	if f := systemdCredential("ca"); f != "" {
		return f
	}
	return cfg.CAFile
}

func systemdCredential(name string) string {
	d := os.Getenv("CREDENTIALS_DIRECTORY")
	if d == "" {
		return ""
	}
	f := filepath.Join(d, name)
	if _, err := os.Stat(f); err != nil {
		return ""
	}
	return f
}

// statusWritePath uses systemd's StateDirectory= when set.
func statusWritePath(p paths) string {
	if d := os.Getenv("STATE_DIRECTORY"); d != "" {
		d, _, _ = strings.Cut(d, ":")
		return filepath.Join(d, "status.json")
	}
	return p.StatusFile
}

// prepareConfigDir creates the configuration directory (root, 0700).
func prepareConfigDir(dir string) error {
	if fi, err := os.Lstat(dir); err == nil && fi.Mode()&fs.ModeSymlink != 0 {
		return errors.New("ist ein symbolischer Link – bitte entfernen")
	}
	if err := os.MkdirAll(filepath.Dir(dir), 0o755); err != nil {
		return err
	}
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	if err := os.Chown(dir, 0, 0); err != nil {
		return err
	}
	return os.Chmod(dir, 0o700)
}

func replaceFile(tmp, dst string) error { return os.Rename(tmp, dst) }

func hasSystemd() bool {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return false
	}
	fi, err := os.Stat(filepath.Join(os.Getenv(testRootEnv), "/run/systemd/system"))
	return err == nil && fi.IsDir()
}

func systemctl(args ...string) error {
	out, err := exec.Command("systemctl", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func platformInstall(p paths, cfg *device.Config, stdout io.Writer) error {
	copied, err := copyExecutable(p.BinFile)
	if err != nil {
		return fmt.Errorf("Binärdatei nach %s kopieren: %v", p.BinFile, err)
	}
	if copied {
		fmt.Fprintf(stdout, "Binärdatei installiert: %s\n", p.BinFile)
	} else {
		fmt.Fprintf(stdout, "Binärdatei unverändert: %s\n", p.BinFile)
	}
	if !hasSystemd() {
		return fmt.Errorf("systemd nicht gefunden – Binärdatei und Konfiguration sind installiert, ein Dienst wurde aber nicht eingerichtet. "+
			"Den Dienst mit dem vorhandenen Init-System als root starten: %s run", p.BinFile)
	}
	if err := os.MkdirAll(filepath.Dir(p.UnitFile), 0o755); err != nil {
		return err
	}
	unit := systemdUnit(p.BinFile, p.ConfigFile, cfg.CAFile)
	if err := device.WriteFileAtomic(p.UnitFile, []byte(unit), 0o644); err != nil {
		return fmt.Errorf("systemd-Unit: %v", err)
	}
	for _, args := range [][]string{{"daemon-reload"}, {"enable", unitName}, {"restart", unitName}} {
		if err := systemctl(args...); err != nil {
			return err
		}
	}
	fmt.Fprintf(stdout, "Dienst %s eingerichtet und gestartet (Protokoll: journalctl -u %s)\n", unitName, unitName)
	return nil
}

func platformUninstall(p paths, purge bool, stdout io.Writer) error {
	var errs []error
	_, unitErr := os.Stat(p.UnitFile)
	if _, err := exec.LookPath("systemctl"); err == nil && unitErr == nil {
		if err := systemctl("disable", "--now", unitName); err != nil {
			fmt.Fprintln(stdout, "Warnung:", err)
		}
	}
	if err := os.Remove(p.UnitFile); err == nil {
		fmt.Fprintf(stdout, "Dienst entfernt: %s\n", p.UnitFile)
		if hasSystemd() {
			if err := systemctl("daemon-reload"); err != nil {
				fmt.Fprintln(stdout, "Warnung:", err)
			}
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		errs = append(errs, err)
	}
	if err := os.Remove(p.BinFile); err == nil {
		fmt.Fprintf(stdout, "Binärdatei entfernt: %s\n", p.BinFile)
	} else if !errors.Is(err, fs.ErrNotExist) {
		errs = append(errs, err)
	}
	if purge {
		for _, d := range append([]string{p.ConfigDir}, p.StateDirs...) {
			if err := os.RemoveAll(d); err != nil {
				errs = append(errs, err)
			}
		}
		fmt.Fprintln(stdout, "Konfiguration und Status entfernt.")
	}
	return errors.Join(errs...)
}

func cmdService() error {
	return usageErr("»service« gibt es nur unter Windows – unter Linux startet systemd »%s run«", exeName)
}

// systemdUnit renders the hardened unit. The service runs as a dynamic,
// unprivileged user and gets its configuration as a credential.
func systemdUnit(bin, configFile, caFile string) string {
	var b strings.Builder
	w := func(s string) { b.WriteString(s + "\n") }
	w("# Erzeugt von »sentinel-device install« – Änderungen werden beim nächsten install überschrieben.")
	w("[Unit]")
	w("Description=Caddy Sentinel Device (Geräte-Freigabe)")
	w("Documentation=https://github.com/b1tk1ll3r/caddy-sentinel/blob/main/client/README.md")
	w("Wants=network-online.target")
	w("After=network-online.target")
	w("")
	w("[Service]")
	w("Type=simple")
	w("ExecStart=" + bin + " run")
	w("Restart=always")
	w("RestartSec=10")
	w("DynamicUser=yes")
	w("StateDirectory=sentinel-device")
	w("LoadCredential=config:" + configFile)
	if caFile != "" {
		w("LoadCredential=ca:" + caFile)
	}
	w("NoNewPrivileges=yes")
	w("ProtectSystem=strict")
	w("ProtectHome=yes")
	w("PrivateTmp=yes")
	w("PrivateDevices=yes")
	w("CapabilityBoundingSet=")
	w("AmbientCapabilities=")
	w("RestrictAddressFamilies=AF_INET AF_INET6 AF_NETLINK AF_UNIX")
	w("SystemCallFilter=@system-service")
	w("SystemCallArchitectures=native")
	w("ProtectKernelTunables=yes")
	w("ProtectKernelModules=yes")
	w("ProtectKernelLogs=yes")
	w("ProtectControlGroups=yes")
	w("LockPersonality=yes")
	w("MemoryDenyWriteExecute=yes")
	w("RestrictNamespaces=yes")
	w("RestrictRealtime=yes")
	w("RestrictSUIDSGID=yes")
	w("")
	w("[Install]")
	w("WantedBy=multi-user.target")
	return b.String()
}
