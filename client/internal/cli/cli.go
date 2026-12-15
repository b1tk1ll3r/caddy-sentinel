// Package cli implements the sentinel-device command line: install,
// uninstall, run, once, status, version and help, plus the service
// integration (systemd on Linux, the service control manager on Windows).
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/b1tk1ll3r/caddy-sentinel/client/internal/device"
)

// Exit codes (stable, for software distribution such as Empirum).
const (
	exitOK      = 0
	exitError   = 1
	exitUsage   = 2
	exitNoAdmin = 3
)

// exitErr carries an exit code with an error message.
type exitErr struct {
	code int
	err  error
}

func (e *exitErr) Error() string { return e.err.Error() }

func usageErr(format string, a ...any) error {
	return &exitErr{exitUsage, fmt.Errorf(format, a...)}
}

var errNoAdmin = &exitErr{exitNoAdmin, errors.New(adminHint)}

// Main runs the command line and returns the exit code.
func Main(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printHelp(stderr)
		return exitUsage
	}
	var err error
	switch cmd, rest := args[0], args[1:]; cmd {
	case "install":
		err = cmdInstall(rest, stdout)
	case "uninstall":
		err = cmdUninstall(rest, stdout)
	case "run":
		err = cmdRun(rest, stderr)
	case "once":
		err = cmdOnce(rest, stdout)
	case "status":
		err = cmdStatus(rest, stdout)
	case "service":
		err = cmdService()
	case "version", "--version", "-version", "-v":
		fmt.Fprintf(stdout, "sentinel-device %s (%s)\n", device.Version, device.UserAgent())
	case "help", "--help", "-help", "-h", "/?":
		printHelp(stdout)
	default:
		err = usageErr("unbekannter Befehl %q – siehe »sentinel-device help«", cmd)
	}
	if err == nil {
		return exitOK
	}
	fmt.Fprintln(stderr, "Fehler:", err)
	var ee *exitErr
	if errors.As(err, &ee) {
		return ee.code
	}
	return exitError
}

func noArgs(cmd string, args []string) error {
	if len(args) > 0 {
		return usageErr("%s erwartet keine Argumente (%q)", cmd, args[0])
	}
	return nil
}

// cmdRun runs in the foreground until SIGINT/SIGTERM (systemd uses this).
func cmdRun(args []string, stderr io.Writer) error {
	if err := noArgs("run", args); err != nil {
		return err
	}
	p := currentPaths()
	cfg, err := loadConfig(runConfigPath(p))
	if err != nil {
		return err
	}
	level, _ := device.ParseLevel(cfg.LogLevel)
	log := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: level}))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runDaemon(ctx, cfg, runCAPath(p, cfg), log, statusWritePath(p))
}

// runDaemon is shared by "run" and the Windows service.
func runDaemon(ctx context.Context, cfg *device.Config, caFile string, log *slog.Logger, statusPath string) error {
	rep, err := device.NewReporter(device.ReporterOptions{AllowHTTP: cfg.AllowHTTP, CAFile: caFile})
	if err != nil {
		log.Error("Start fehlgeschlagen", "fehler", err)
		return err
	}
	if cfg.AllowHTTP {
		log.Warn("allow_http ist gesetzt: Meldungen über http:// sind unverschlüsselt – Token kann mitgelesen werden")
	}
	urls := make([]string, len(cfg.Servers))
	for i, s := range cfg.Servers {
		urls[i] = s.URL
	}
	log.Info("sentinel-device gestartet", "version", device.Version, "name", cfg.DeviceName(), "server", urls, "status", statusPath)
	r := &device.Runner{
		Config:   cfg,
		Reporter: rep,
		Log:      log,
		Status:   device.NewStatusFile(statusPath, cfg.DeviceName()),
	}
	err = r.Run(ctx)
	log.Info("sentinel-device beendet")
	return err
}

// cmdOnce sends one report per server and family and prints the results.
func cmdOnce(args []string, stdout io.Writer) error {
	if err := noArgs("once", args); err != nil {
		return err
	}
	p := currentPaths()
	cfg, err := loadConfig(runConfigPath(p))
	if err != nil {
		return err
	}
	return reportOnce(cfg, runCAPath(p, cfg), stdout)
}

func reportOnce(cfg *device.Config, caFile string, stdout io.Writer) error {
	rep, err := device.NewReporter(device.ReporterOptions{AllowHTTP: cfg.AllowHTTP, CAFile: caFile})
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	res := device.Once(ctx, rep, cfg, device.LocalIPs())
	printResults(stdout, res)
	if !device.AnyActive(res) {
		return errors.New("kein Server meldet »active«")
	}
	return nil
}

func printResults(w io.Writer, rs []device.Result) {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "SERVER\tFAMILIE\tSTATUS\tFREIGEGEBENE IP\tMELDUNG")
	for _, r := range rs {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", r.Server, r.Family.Label(), statusLabel(r.Status), dash(r.IP), dash(r.Text()))
	}
	tw.Flush()
}

// cmdStatus prints the status file of the service.
func cmdStatus(args []string, stdout io.Writer) error {
	if err := noArgs("status", args); err != nil {
		return err
	}
	p := currentPaths()
	doc, err := device.ReadStatus(p.StatusFile)
	if errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("keine Statusdatei %s – läuft der Dienst? (sentinel-device install)", p.StatusFile)
	}
	if errors.Is(err, fs.ErrPermission) {
		return &exitErr{exitNoAdmin, fmt.Errorf("%s nicht lesbar – %s", p.StatusFile, adminHint)}
	}
	if err != nil {
		return err
	}
	now := time.Now()
	fmt.Fprintf(stdout, "Statusdatei:  %s\n", p.StatusFile)
	fmt.Fprintf(stdout, "Dienst:       Version %s, PID %d, gestartet %s\n", doc.Version, doc.PID, stamp(doc.Started))
	fmt.Fprintf(stdout, "Aktualisiert: %s (vor %s)\n", stamp(doc.Updated), ago(now.Sub(doc.Updated)))
	fmt.Fprintf(stdout, "Gerätename:   %s\n\n", doc.Name)
	if len(doc.Entries) == 0 {
		fmt.Fprintln(stdout, "Noch keine Meldung.")
		return nil
	}
	tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "SERVER\tFAMILIE\tZEIT\tSTATUS\tFREIGEGEBENE IP\tNÄCHSTE\tMELDUNG/FEHLER")
	stale := false
	for _, e := range doc.Entries {
		next := "–"
		if !e.Next.IsZero() {
			next = e.Next.Local().Format("15:04:05")
			if now.Sub(e.Next) > 2*time.Minute {
				stale = true
			}
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", e.Server, e.Family.Label(), stamp(e.Time), statusLabel(e.Status), dash(e.IP), next, dash(e.Text()))
	}
	tw.Flush()
	if stale {
		fmt.Fprintln(stdout, "\nHinweis: geplante Meldungen sind überfällig – der Dienst läuft vermutlich nicht.")
	}
	return nil
}

func loadConfig(path string) (*device.Config, error) {
	cfg, err := device.LoadConfig(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, fmt.Errorf("keine Konfiguration %s – zuerst »sentinel-device install --url … --token …« ausführen", path)
	case errors.Is(err, fs.ErrPermission):
		return nil, &exitErr{exitNoAdmin, fmt.Errorf("%s nicht lesbar – %s", path, adminHint)}
	}
	return cfg, err
}

func statusLabel(s string) string {
	switch s {
	case device.StatusActive:
		return "aktiv"
	case device.StatusPending:
		return "wartet auf Freigabe"
	case device.StatusDisabled:
		return "gesperrt"
	case device.StatusUnknown:
		return "unbekannt (Token/Schlüssel)"
	case device.StatusOff:
		return "im Panel ausgeschaltet"
	case device.StatusRateLimited:
		return "zu viele Versuche"
	case device.StatusUnreachable:
		return "keine Verbindung"
	case device.StatusError:
		return "Fehler"
	}
	return s
}

func dash(s string) string {
	if s == "" {
		return "–"
	}
	return s
}

func stamp(t time.Time) string {
	if t.IsZero() {
		return "–"
	}
	return t.Local().Format("2006-01-02 15:04:05")
}

func ago(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	return d.Round(time.Second).String()
}

func printHelp(w io.Writer) {
	fmt.Fprint(w, strings.ReplaceAll(helpText, "{exe}", exeName))
}

const helpText = `sentinel-device – Geräte-Client für Caddy Sentinel (Geräte-Freigabe)

Meldet dieses Gerät regelmäßig bei einer oder mehreren Sentinel-Sites. Sentinel
gibt die Quell-IP-Adresse frei, von der die Meldung ankommt – getrennt über
IPv4 und IPv6.

Aufruf:
  {exe} install --url URL (--token TOKEN | --key SCHLÜSSEL) [--url URL2 [--token T2 | --key K2]] …
                [--name NAME] [--ca-file DATEI] [--allow-http] [--log-level STUFE]
      Installiert Binärdatei, Konfiguration und Dienst und startet ihn (Admin-/Root-
      Rechte nötig). Je --url gilt das folgende --token/--key, fehlt es, das zuletzt
      angegebene. --token: im Panel angelegtes Gerät. --key: Registrierungsschlüssel
      des Panels – das Gerät erzeugt ein eigenes Token und erscheint im Panel als
      »wartet auf Freigabe«. Erneut ausführen = aktualisieren (Tokens gleicher URLs
      bleiben erhalten). Ohne --url: vorhandene Konfiguration übernehmen und nur
      Binärdatei und Dienst aktualisieren.
  {exe} uninstall [--purge]
      Dienst und Binärdatei entfernen, mit --purge auch Konfiguration und Status.
  {exe} run
      Im Vordergrund laufen (Strg+C beendet).
  {exe} once
      Je Server und Adressfamilie eine Meldung senden und das Ergebnis zeigen.
  {exe} status
      Letzte Meldungen des Dienstes anzeigen.
  {exe} version | help

Exit-Codes: 0 Erfolg, 1 Fehler (once: kein Server »active«), 2 Aufruf falsch,
3 keine Admin-/Root-Rechte.
`
