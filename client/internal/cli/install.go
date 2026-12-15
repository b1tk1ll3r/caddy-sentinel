package cli

import (
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/b1tk1ll3r/caddy-sentinel/client/internal/device"
)

// paths are the platform's file locations (see platform_*.go).
type paths struct {
	ConfigDir  string // directory with config.json and ca.pem (admins only)
	ConfigFile string
	CAFile     string // copy of --ca-file
	StatusFile string // read by "status"
	BinDir     string
	BinFile    string // installed executable
	UnitFile   string // Linux: systemd unit
	StateDirs  []string
}

// cmdInstall installs or updates binary, configuration and service.
func cmdInstall(args []string, stdout io.Writer) error {
	ia, err := parseInstallArgs(args)
	if err != nil {
		return err
	}
	if !isAdmin() {
		return errNoAdmin
	}
	p := currentPaths()

	var existing *device.Config
	switch c, err := device.LoadConfig(p.ConfigFile); {
	case err == nil:
		existing = c
	case !errors.Is(err, fs.ErrNotExist):
		fmt.Fprintf(stdout, "Warnung: vorhandene Konfiguration nicht verwendbar (%v) – sie wird ersetzt.\n", err)
	}
	cfg, caData, notes, err := buildConfig(ia, existing, p.CAFile)
	if err != nil {
		return err
	}

	if err := prepareConfigDir(p.ConfigDir); err != nil {
		return fmt.Errorf("Konfigurationsverzeichnis %s: %v", p.ConfigDir, err)
	}
	switch {
	case caData != nil:
		if err := device.WriteFileAtomic(p.CAFile, caData, 0o600); err != nil {
			return fmt.Errorf("CA-Datei: %v", err)
		}
	case cfg.CAFile == "":
		if err := os.Remove(p.CAFile); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("alte CA-Datei: %v", err)
		}
	}
	if err := device.SaveConfig(p.ConfigFile, cfg); err != nil {
		return fmt.Errorf("Konfiguration: %v", err)
	}
	fmt.Fprintf(stdout, "Konfiguration geschrieben: %s\n", p.ConfigFile)
	for _, n := range notes {
		fmt.Fprintln(stdout, "  "+n)
	}
	if cfg.AllowHTTP {
		fmt.Fprintln(stdout, "Warnung: --allow-http ist gesetzt – Meldungen über http:// sind unverschlüsselt.")
	}

	if err := platformInstall(p, cfg, stdout); err != nil {
		return err
	}

	fmt.Fprintln(stdout, "\nErste Meldung:")
	if err := reportOnce(cfg, cfg.CAFile, stdout); err != nil {
		fmt.Fprintln(stdout, "Hinweis:", err, "– der Dienst meldet sich weiter regelmäßig.")
	}
	return nil
}

// buildConfig turns install arguments into a configuration. With --url the
// command line defines the configuration completely; only tokens of
// already configured URLs are kept. Without --url the existing
// configuration is reused and only the given options change.
func buildConfig(ia *installArgs, existing *device.Config, caDest string) (cfg *device.Config, caData []byte, notes []string, err error) {
	if len(ia.Servers) == 0 {
		if existing == nil {
			return nil, nil, nil, usageErr("--url fehlt (und es gibt keine vorhandene Konfiguration, die aktualisiert werden könnte)")
		}
		c := *existing
		c.Servers = append([]device.Server(nil), existing.Servers...)
		cfg = &c
		if ia.NameSet {
			cfg.Name = ia.Name
		}
		if ia.AllowHTTP {
			cfg.AllowHTTP = true
		}
		if ia.LogLevel != "" {
			cfg.LogLevel = ia.LogLevel
		}
		notes = append(notes, "vorhandene Konfiguration übernommen")
	} else {
		cfg = &device.Config{Name: ia.Name, AllowHTTP: ia.AllowHTTP, LogLevel: ia.LogLevel}
		if cfg.LogLevel == "" {
			cfg.LogLevel = "info"
		}
		old := map[string]device.Server{}
		if existing != nil {
			for _, s := range existing.Servers {
				old[s.URL] = s
			}
		}
		// One token per enrolment key: several Caddy servers of the same
		// installation share the key and must see the same device.
		keyToken := map[string]string{}
		keyNote := map[string]string{}
		for _, s := range ia.Servers {
			if s.Key == "" || keyToken[s.Key] != "" {
				continue
			}
			if o, ok := old[s.URL]; ok && device.ValidToken(o.Token) {
				keyToken[s.Key], keyNote[s.Key] = o.Token, "vorhandenes Token beibehalten"
			}
		}
		for _, s := range ia.Servers {
			if s.Key == "" || keyToken[s.Key] != "" {
				continue
			}
			if existing != nil {
				for _, o := range existing.Servers {
					if o.EnrollKey == s.Key && device.ValidToken(o.Token) {
						keyToken[s.Key], keyNote[s.Key] = o.Token, "vorhandenes Token beibehalten"
						break
					}
				}
			}
			if keyToken[s.Key] == "" {
				t, err := device.NewToken()
				if err != nil {
					return nil, nil, nil, err
				}
				keyToken[s.Key], keyNote[s.Key] = t, "neues Token erzeugt – Gerät im Panel freigeben"
			}
		}
		for _, s := range ia.Servers {
			srv := device.Server{URL: s.URL, Token: s.Token}
			note := "Token aus --token"
			if s.Key != "" {
				srv.Token, srv.EnrollKey, note = keyToken[s.Key], s.Key, "Registrierungsschlüssel, "+keyNote[s.Key]
			}
			cfg.Servers = append(cfg.Servers, srv)
			notes = append(notes, fmt.Sprintf("%s: %s", s.URL, note))
		}
	}

	if ia.CAFile != "" {
		abs, _ := filepath.Abs(ia.CAFile)
		data, err := readLimited(abs, 1<<20)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("--ca-file: %v", err)
		}
		if !x509.NewCertPool().AppendCertsFromPEM(data) {
			return nil, nil, nil, fmt.Errorf("--ca-file %s enthält kein PEM-Zertifikat", abs)
		}
		caData = data
		cfg.CAFile = caDest
		notes = append(notes, "CA-Zertifikat übernommen nach "+caDest)
	}
	if err := cfg.Validate(); err != nil {
		return nil, nil, nil, usageErr("%v", err)
	}
	return cfg, caData, notes, nil
}

func readLimited(path string, n int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, n+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > n {
		return nil, errors.New(path + ": Datei ist zu groß")
	}
	return data, nil
}

// copyExecutable installs the running executable at dst (atomic replace).
// It does nothing when dst already is the running executable.
func copyExecutable(dst string) (copied bool, err error) {
	src, err := os.Executable()
	if err != nil {
		return false, err
	}
	if s, err := filepath.EvalSymlinks(src); err == nil {
		src = s
	}
	if a, err := os.Stat(src); err == nil {
		if b, err := os.Stat(dst); err == nil && os.SameFile(a, b) {
			return false, nil
		}
	}
	in, err := os.Open(src)
	if err != nil {
		return false, err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return false, err
	}
	tmp := dst + ".new"
	out, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o755)
	if err != nil {
		return false, err
	}
	_, err = io.Copy(out, in)
	if err == nil {
		err = out.Chmod(0o755)
	}
	if err == nil {
		err = out.Sync()
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(tmp)
		return false, err
	}
	if err := replaceFile(tmp, dst); err != nil {
		os.Remove(tmp)
		return false, err
	}
	return true, nil
}

// cmdUninstall removes service and binary (with --purge also configuration
// and status).
func cmdUninstall(args []string, stdout io.Writer) error {
	purge := false
	for _, a := range args {
		switch a {
		case "--purge", "-purge":
			purge = true
		default:
			return usageErr("unbekannte Option %q (nur --purge)", a)
		}
	}
	if !isAdmin() {
		return errNoAdmin
	}
	if err := platformUninstall(currentPaths(), purge, stdout); err != nil {
		return err
	}
	fmt.Fprintln(stdout, "sentinel-device deinstalliert.")
	return nil
}
